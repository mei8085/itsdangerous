# 客服后台“票据诊断页”评估：不验签读取（`loads_unsafe`）

> 结论针对本仓库 `itsdangerous` 的实际实现（`src/itsdangerous/`）。诊断页如果直接接收外部提交的票据字符串，最可能走的读取路径就是
> `Serializer.loads_unsafe()` / `TimedSerializer.loads_unsafe()`。以下所有结论都能在源码中找到对应行号，并在文末给出可复现实验记录。

## 0. 结论速览

1. **`loads_unsafe` 返回的布尔值不是“验签结论”，而是“按本页配置 + 给定参数，整条读取路径是否走通”。**
   它在 `False` 时把“签名不符、密钥配置不符、盐/派生参数不符、过期、未来时间戳、票据格式不对、载荷无法解码”等多种完全不同的原因压成同一个结果；在 `True` 时也不检查过期（除非页面自己传了 `max_age`）。
2. **`False` 分支返回的 payload 是未验证的外部数据，账户字段由提交者完全可控。** 页面可以把它们显示成“票据声称的字段”，但不能显示成“该账户的身份/登录状态”。
3. **文档所称的 “This function never fails” 并不成立。** 当签名通过、但载荷无法反序列化时，`BadPayload` 会直接从 `loads_unsafe` 抛出；“无点号”“空串”等能返回 `(False, None)`，而 `None`、整数、含孤立代理字符的字符串等输入会抛 `TypeError` / `UnicodeEncodeError`。页面必须自己兜住这些异常，否则会 500。
4. **这条路径对“外部任意提交”的输入没有内建资源上限。** `URLSafeSerializer.load_payload` 会在验签失败分支对攻击者可控的 payload 执行 `zlib.decompress`（`url_safe.py:44-51`），存在解压炸弹；签名验证成本随票据长度和配置的密钥/备选签名器数量线性放大。实测 1.39 MB 票据可解压出 1 GB 内存、耗时 4.3 s（详见 §3.2）。
5. **页面展示与授权判断必须彻底分离：** 展示结果只能用于向客服解释“为什么这个票据不被接受”，不能作为登录、解锁、重置密码、绑定账号等任何授权决策的输入；即使布尔值为 `True`，也只表示“签名在本页配置下对得上”，不代表会话仍有效、也不代表提交者拥有该账号。

建议把页面上的两列文案改名为：**“读取结果：通过/未通过”** 与 **“票据声称的账户字段（未验证）”**，不要写“验签有效/无效”“已过期”“被篡改”。

---

## 1. 实际代码路径

### 1.1 `loads_unsafe` 的真实语义

`src/itsdangerous/serializer.py`：

```python
# serializer.py:349-365
def loads_unsafe(self, s, salt=None):
    """Like :meth:`loads` but without verifying the signature. ...
    The return value is ``(signature_valid, payload)`` ...
    This function never fails.          # ← 与实际行为不符
    """
    return self._loads_unsafe_impl(s, salt)
```

```python
# serializer.py:367-395
def _loads_unsafe_impl(self, s, salt, load_kwargs=None, load_payload_kwargs=None):
    ...
    try:
        return True, self.loads(s, salt=salt, **load_kwargs)   # 381
    except BadSignature as e:                                  # 382
        if e.payload is None:
            return False, None                                 # 383-384
        ...
        try:
            return (False, self.load_payload(e.payload, ...))  # 389-393
        except BadPayload:
            return False, None                                 # 394-395
```

注意三个事实：

- 第一分支走的是**完整** `loads()`（验签 + 反序列化 + 时间校验），所以 `signature_valid=True` 实际含义是“验签、解析、（若传了 `max_age`）时效检查全部通过”。
- 第二分支只捕获 `BadSignature`。`loads()` 内部在“签名可用但载荷不可解码”时抛出的是 `BadPayload`（`serializer.py:259-269`，`url_safe.py:36-51`），**不属于 `BadSignature`**，因此会穿透 `loads_unsafe` 抛给调用方。
- `BadSignature.payload` 只在有 `payload` 时被反序列化。`Signer.unsign` 在找不到分隔符时抛的 `BadSignature` 不带 payload（`signer.py:248-249`），此时直接 `(False, None)`。

另外，docstring 自己就写了这条 API 的定位（`serializer.py:359-361`）：

> “Use it for debugging only and if you know that your serializer module is not exploitable (for example, do not use it with a pickle serializer).”

“仅用于调试”和“确认反序列化器不可被利用”这两个前提，诊断页必须显式满足（序列化器固定为与线上一致的 JSON/URL-safe 实现，绝不暴露给提交者选择）。

`TimedSerializer.loads_unsafe` 只是把 `max_age` 透传进去（`timed.py:222-228`）：

```python
def loads_unsafe(self, s, max_age=None, salt=None):
    return self._loads_unsafe_impl(s, salt, load_kwargs={"max_age": max_age})
```

### 1.2 过期检查发生在哪里

`TimestampSigner.unsign`（`timed.py:88-158`）：

- 先调用 `Signer.unsign` 验签；失败时把 `BadSignature` 暂存为 `sig_error`（88-93）。
- 从（可能是攻击者伪造的）票据里拆出时间戳段；即使验签失败，只要时间戳字节能解码，也会把它放进 `date_signed`（119-130）。
- 只有验签成功之后才做时效判断：`age > max_age` 或 `age < 0` 抛 `SignatureExpired`（138-153）。`SignatureExpired` 是 `BadTimeSignature` 的子类，`BadTimeSignature` 又是 `BadSignature` 的子类（`exc.py:36-63`）。
- `TimedSerializer.loads` 对 `SignatureExpired` 立即 `raise`，不再尝试下一个 signer；其余 `BadSignature` 才继续（`timed.py:213-220`）。

因此：**“已过期”这个结论只在异常对象上存在**（`SignatureExpired.date_signed`），`loads_unsafe` 的元组把它丢了。想从元组区分“过期”和“被篡改”是不可能的。

### 1.3 URL-safe 载荷处理（压缩/Base64）

`url_safe.py:23-53`：载荷以 `.` 开头即视为 zlib 压缩，先 `zlib.decompress`（44-51），再 base64 解码、JSON 解析。这个分支在 `loads_unsafe` 的**验签失败**分支里同样会被执行（对攻击者可控的 `e.payload`），这是 §3 解压炸弹的来源。

---

## 2. 第一部分：结论标志与返回数据分别能支撑哪些页面说法

### 2.1 元组组合 → 页面可支撑 / 不可支撑的说法

| 读取结果 | 能支撑的页面说法 | 不能支撑（或会误判）的说法 |
|---|---|---|
| `(True, payload)` | “按本页配置（同一 serializer 类型、同一 salt、同一组密钥与签名参数、相同 `max_age`），这条票据被完整读取通过。” | ❌“未过期”——`max_age` 不传时根本不检查（实测 2001 年签的票据返回 `(True, …)`）；❌“未篡改”在本页配置比线上宽松时会误报；❌“提交者拥有该账号”；❌“会话仍然有效”；❌“payload 一定是 dict” |
| `(False, payload)` | “本页没有以完整校验接受这张票据（签名不符、时效不符或格式不符之一）；shown payload 是未验证的声称内容。” | ❌“签名无效/票据被篡改”（可能是密钥/salt/派生参数不对、密钥轮换后旧 key 被移除、页面的 fallback 配置缺失、已过期、时间戳在未来）；❌“账户字段是真的”（payload 完全由提交者控制）；❌“已过期”（签名失败的票据也走这里） |
| `(False, None)` | “这条票据没有产出任何可解析的载荷。” | ❌不能说明任何具体原因：空串/无分隔符、乱码、非本 serializer 格式、伪造载荷不是合法 JSON/base64、已过期但载荷也解析不了、自定义签名器不带 payload 等，全部合并为这一种结果 |
| 抛出 `BadPayload` | “签名在本页配置下通过，但载荷无法反序列化。” | ❌不是“验签失败”；通常是**服务端配置/序列化器不一致或数据损坏**，而不是用户票据被篡改（篡改者没有密钥，不可能带着有效签名交上坏载荷） |
| 抛出 `TypeError` / `UnicodeEncodeError` / `AttributeError` | “页面入参不是一条合法的字符串票据。” | 与票据本身无关，属于页面输入处理缺陷（见 §3.1） |

> 关键措辞：`False` **不等于**“签名无效”。在 `TimedSerializer` 下，一个用同一密钥、同一 salt 签出的**普通（非时间戳）票据**，HMAC 其实是有效的，但因 `timestamp missing` 被抛成 `BadTimeSignature`，`loads_unsafe` 返回 `(False, payload)`；一个**已过期**的票据同样会返回 `(False, payload)`。反过来，`True` 也不含时效信息。把布尔值直接展示为“验签结论”一定会误导客服。

### 2.2 原因不同、结果相同（页面上无法区分）

**全部得到 `(False, <可解析的账户字段>)`：**

1. 载荷被篡改、签名不匹配；
2. 服务端密钥更换，或页面/线上使用了两把不同的密钥；
3. 密钥轮换时页面缺少线上仍在接受的旧 key（`secret_keys` 列表不一致）；
4. salt/上下文不一致（例如页面用默认 salt，而线上登录用 `salt="auth"`；或把 `remember`/`activate` 等其它上下文的票据提交过来）；
5. `key_derivation`、`digest_method`、`algorithm` 不一致（`signer.py:160-173`）；
6. 线上有 `fallback_signers`、页面没配（或相反）；
7. **已过期**（`TimedSerializer` + `max_age`，此时签名本身是有效的）；
8. **时间戳在未来**（时钟漂移，`age < 0`，`timed.py:148-153`，同样签名有效）；
9. 用 `TimedSerializer` 读取一张非时间戳格式但用同 key/salt 签过的票据（`timestamp missing`，`timed.py:102-106`）；
10. 攻击者伪造任意账户字段——上面所有情况展示的 `uid`/账户名都可能与真实票据无关。

**全部得到 `(False, None)`：**

1. 空串、缺少 `.` 分隔符（`signer.py:248-249`，`BadSignature.payload is None`）；
2. 非 Base64/非本格式的垃圾串；
3. 伪造载荷无法 Base64 解码 / 无法解压 / 不是 JSON（`serializer.py:394-395` 吞掉 `BadPayload`）；
4. 页面与线上 serializer 类型不同（如 `Serializer` vs `URLSafeSerializer`）导致载荷解码失败（有时是 `(False, None)`，有时直接抛异常，见 §2.3）；
5. 自定义/不兼容的签名器返回不带 payload 的 `BadSignature`（`tests/test_itsdangerous/test_serializer.py:101-110` 就覆盖了这一情形）。

**全部得到 `(True, …)`：**

1. 真正有效且（若传 `max_age`）未过期的票据；
2. **已过期但页面没传 `max_age`**（实测 2001 年签的票据得到 `(True, payload)`）；
3. 页面配置比线上**宽松**（页面保留了线上已移除的旧 key、或额外的 fallback 签名器/算法），线上拒绝、页面却显示通过；
4. 页面 salt 配错、恰好配到别的业务上下文。

### 2.3 还会直接抛异常的输入/情形（这些无法作为“诊断结论”）

| 情形 | 结果 | 代码依据 |
|---|---|---|
| 签名有效、载荷不可反序列化（非 JSON、压缩数据损坏、serializer 类型不匹配） | 抛 `BadPayload` | `serializer.py:381` 只捕获 `BadSignature`；`load_payload` 的 `BadPayload` 穿透 |
| `URLSafeSerializer` 读到 `Serializer` 的裸 JSON 票据，或反之 | 抛 `BadPayload`（“Could not base64 decode …” / “Could not load the payload …”） | `url_safe.py:36-51`，`serializer.py:259-269` |
| `URLSafeSerializer` 读到 `URLSafeTimedSerializer` 票据（未传 `max_age`） | 抛 `BadPayload`（签名对 `value.timestamp` 有效，但后续把含时间戳的字节当载荷解码） | 同上 |
| `None`（表单字段缺失）、整数、浮点 | 抛 `TypeError: argument of type '...' is not iterable` | `signer.py:248` 的 `self.sep not in signed_value` |
| 字符串包含孤立 UTF-16 代理字符（如请求 JSON 里的 `"\ud800"`） | 抛 `UnicodeEncodeError` | `encoding.py:11-16` `want_bytes(..., errors="strict")` |
| `dict`/`list` 里恰好含分隔符 | 抛 `AttributeError: ... has no attribute 'rsplit'` | `signer.py:251` |
| 极深嵌套的 JSON（已签名的合法票据） | `json.loads` 的 `RecursionError` 被包成 `BadPayload` 后穿透（合法签名路径） | `serializer.py:264-269` |

> 也就是说：**页面对 `loads_unsafe` 的调用必须同时捕获 `BadData`（`BadSignature`/`BadPayload` 的公共基类）以及 `TypeError`、`UnicodeError`、`AttributeError`，并且对输入先做类型与长度检查**，否则“不验签读取”反而会让诊断页比登录页更容易 500。

### 2.4 其它容易误判的细节

- **payload 类型不可信。** 合法 JSON 的任意顶层类型都会返回，例如 `s.dumps(None)` → `(True, None)`；伪造票据也可以让 payload 是字符串/列表。页面读 `payload["uid"]` 之前必须 `isinstance(payload, dict)` 并逐字段白名单。
- **`(True, None)` 与 `(False, None)` 的 `None` 含义不同**（前者是合法 JSON `null`，后者是解析失败/无 payload），但只看返回数据无法区分，必须结合布尔值。
- **`date_signed` 不可信（除非来自 `SignatureExpired`）。** 对于验签失败的 `BadTimeSignature`，`date_signed` 是直接从未验证的时间戳字节算出来的（`timed.py:119-130`）；`tests/test_itsdangerous/test_timed.py:87-93` 明确验证了“签名错误时 date_signed 仍被填充”。因此页面若想展示“签发时间”，只能取 `SignatureExpired.date_signed`（此时已验签），不能用坏签名的 `date_signed`。
- **同一逻辑票据存在多种通过验签的文本形式。** 签名段 Base64 解码会忽略非 ASCII 字符（`encoding.py:32`，`errors="ignore"`），尾部 `=` 填充可多余添加，末位字符的低位是 Base64 非规范位（实测 64 个可选末位字符中有 4 个仍能通过）。对“同一张票”做字符串去重/指纹/相等比较会误判；应按解析后的语义比较。
- **页面配置必须与线上登录路径逐项一致**（serializer 类、`salt`、`secret_keys` 及顺序、`signer_kwargs`、`fallback_signers`、`max_age`）。不一致时页面显示的是“页面配置下的结论”，不能代表线上。尤其不要为了“多认几张票”给诊断页加线上没有的 fallback/旧 key——那会把线上拒绝的票据标成通过。
- **`TimestampSigner.validate()` 会把过期吞成 `False`**（`timed.py:160-167` 捕获所有 `BadSignature`）。诊断页不要用 `validate`，否则连异常路径的区分能力都丢掉了。

### 2.5 若想真正区分“篡改 / 过期 / 配置错误”，应改用异常路径

`loads_unsafe` 是为“尽量返回数据”设计的，不适合做归因。诊断页可以用 `loads()` + 捕获具体异常来保留原因（思路与 `docs/serializer.rst:44-64` 一致）：

```python
from itsdangerous.exc import BadData, BadPayload, BadSignature, BadTimeSignature, SignatureExpired

def decode_unverified(serializer, payload):
    # 仅用于展示；payload 来自 *未验签* 的票据，必须标注“未验证”，
    # 先做长度/类型约束，失败就返回 None（不要 raise）。
    if payload is None:
        return None
    try:
        return serializer.load_payload(payload)
    except BadData:
        return None

def diagnose(ticket, serializer, max_age):
    # 先做输入检查：类型、长度、字符集（见 §3）
    try:
        payload = serializer.loads(ticket, max_age=max_age)
        return {"status": "valid", "payload": payload, "trusted_fields": True}
    except SignatureExpired as e:      # 已验签，只是时效不满足
        return {"status": "expired", "date_signed": e.date_signed,
                "payload": decode_unverified(serializer, e.payload)}
    except BadPayload:                 # 已验签，但载荷无法解码 => 服务端配置/格式问题
        return {"status": "config_or_format_error"}
    except BadTimeSignature as e:      # 签名不匹配（date_signed 不可信）/ 时间戳缺失或畸形
        return {"status": "signature_or_format_mismatch",
                "payload": decode_unverified(serializer, e.payload)}
    except BadSignature as e:          # 无分隔符、签名不匹配等
        return {"status": "signature_mismatch_or_malformed",
                "payload": decode_unverified(serializer, e.payload)}
```

能支撑的归因边界：

| 异常/结果 | 可确定的结论 | 仍需人工/其它证据 |
|---|---|---|
| `SignatureExpired` | 签名有效、时间戳可解析，不满足 `max_age`（或时间在未来）；`date_signed` 可信 | 是自然过期还是服务器时钟漂移（看 `age < 0` 的提示） |
| `BadPayload`（来自 `loads`） | 签名有效、载荷无法解码 | 是 serializer 类配错、压缩数据损坏还是线上数据问题；**不是**用户篡改 |
| `BadTimeSignature("timestamp missing")` | 签名可能有效，但票据不是时间戳格式 | 是否把普通票据/别的上下文票据提交到了登录诊断 |
| `BadTimeSignature`（消息含 “does not match”） | 签名与本页配置不匹配 | 篡改 vs 密钥/salt/参数/轮换配置——单张票无法区分，需与线上配置比对或服务端签发样本自检 |
| `BadSignature("No ... found")` | 票据形态损坏 | — |
| `BadPayload`/其它输入异常 | 页面配置或入参有问题 | — |

**“服务端密钥配置有误”不能由单张外部票据推出。** 同样一张真实票据在“页面密钥错误”和“票据被篡改”下都得到签名不匹配。要支撑这个说法，需要独立证据，例如：
- 用线上同一份配置构造的签发自检票据（启动时生成、只存内存）在诊断页验签；
- 与线上日志中该票据的来源/签发时间对照；
- 线上与页面配置指纹（密钥版本号、salt、派生参数、fallback 列表）一致性检查。

同时注意 `BadTimeSignature` 的区分依赖异常消息文案（`"timestamp missing"` / `"Malformed timestamp"` / `str(sig_error)`），这是实现细节，升级库时要回归测试，不要把它当稳定 API。

---

## 3. 第二部分：直接接收外部任意提交时的健壮性与资源风险

### 3.1 文档承诺与实际的差距

`loads_unsafe` 的 docstring 声明 “This function never fails”（`serializer.py:357`），`docs/serializer.rst:67-74` 也只说明返回布尔值。但实际存在多条逃逸路径（§2.3）：

- 签名有效 + 载荷不可解码 → `BadPayload`；
- 非字符串入参（尤其表单字段缺失时的 `None`）→ `TypeError`；
- 含孤立代理字符的字符串（来自 `request.get_json()`）→ `UnicodeEncodeError`；
- 容器类型且含分隔符 → `AttributeError`。

即使异常都被兜住，**“返回 `False`”本身也可能付出巨大资源代价**（下节）。测试只覆盖了 JSON 序列化器的 3 种正常/坏签名/坏载荷情形（`tests/test_itsdangerous/test_serializer.py:90-110`），没有覆盖异常逃逸和资源上限。

### 3.2 解压炸弹（最严重的在线风险）

`URLSafeSerializer.load_payload` 在载荷以 `.` 开头时无条件 `zlib.decompress`（`url_safe.py:32-34, 44-51`）。这条分支在 `loads_unsafe` 的**验签失败**分支也会执行——而验签失败恰恰是外部提交者可以随意制造的。

实测（`URLSafeSerializer("key", salt="auth")`，Zlib 最高压缩比的零字节流，签名段填假值）：

| 原始数据 | 票据长度 | 解压耗时 | 进程峰值 RSS 增量 |
|---|---|---|---|
| 64 MB | 约 87 KB | 0.27 s | 约 +65 MB |
| 256 MB | 约 348 KB | 1.09 s | 约 +258 MB |
| 1 GB | 约 1.39 MB | 4.35 s | 约 +1032 MB |

- 压缩比可达 **约 1029 : 1**。页面若只做常见的 1 MB 请求体限制，单请求仍可诱导约 1 GB 解压内存；并发几个就能触发 OOM/驱逐。
- 解压发生在 HMAC 验签失败之后、JSON 解析之前；攻击者不需要知道密钥。
- 该路径的 `BadPayload` 会被 `loads_unsafe` 吞成 `(False, None)`，从响应上看不出异常，但资源已经被消耗。

对照：同样 1 MB 票据走**正常**入口 `loads()`（签名不匹配，不进入解压分支）只耗时约 1 ms、不额外占内存。差别就在“不验签读取”绕到了解压分支。

**缓解措施（按优先级）：**

1. **入库前硬性长度上限**：登录票据通常只有几百字节，建议诊断页只接受长度 ≤ 2–4 KB 的票据（先测线上真实票据最大长度再定）。在 4 KB 上限下，最坏解压约 4 MB / 8 ms 量级，可以接受。
2. **字符集白名单**：只允许 `[A-Za-z0-9_\-\.=]`，拒绝孤立代理字符和其它非 ASCII（`want_bytes` 对字符串是 `errors="strict"`，含代理字符会直接抛 `UnicodeEncodeError`）。
3. **禁止/限额压缩载荷**：如果线上票据实际上不做压缩（或小票据不会被压缩），诊断页可以在自己的 serializer 子类里拒绝以 `.` 开头的未验签载荷；或改用 `zlib.decompressobj().decompress(data, max_length=N)` 显式限制解压上限，解压后超过 N 即报“格式不支持”。注意不要改变线上登录路径的行为。
4. **隔离与限额**：把根因不确定的外部载荷解析放到有内存/时间限额的子进程或 worker（如 `resource.setrlimit` + 超时），失败按“无法诊断”处理。
5. **限流与审计**：诊断页必须要求客服已登录（独立于用户票据的会话）+ CSRF 保护 + 每账号/IP 限流；不要匿名开放。

### 3.3 CPU 与内存放大（非解压路径）

- **HMAC 成本与票据长度、密钥/备选签名器数量成正比**。`iter_unsigners`（`serializer.py:287-307`）会先试主签名器（遍历所有 `secret_keys`），再对每个 `fallback_signers` 条目遍历所有 `secret_keys`。
  实测对 1 MB 票据（必然验签失败）：

  | 配置 | 1 KB 票据 | 1 MB 票据 |
  |---|---|---|
  | 单密钥 | 0.1 ms | 4.6 ms |
  | 20 密钥 | 0.2 ms | 14.1 ms |
  | 20 密钥 + 4 组 fallback（共 5 个 signer × 20 key） | 1.3 ms | 60.1 ms |

  攻击者反复提交大票据即可按“并发 × 60 ms”放大 CPU。结合 §3.2 的长度上限即可把成本压回毫秒级；诊断页不要额外增加线上没有的 key/fallback 配置。
- **载荷解析内存与输入长度线性相关**：Base64 解码 + JSON 解析会临时持有约 1–2 倍票据大小的字节/对象；10 MB 票据本身已耗几十 ms。长度上限同样覆盖这一点。
- **JSON 解析的异常被吞**：对伪造的极深嵌套 JSON，`json.loads` 的 `RecursionError` 在坏签名分支被 `load_payload` 包成 `BadPayload` 后吞成 `(False, None)`（`serializer.py:264-269`、`394-395`），响应看似正常，但解析已消耗资源。
- **自定义反序列化器是另一个数量级的风险**：`docs/serializer.rst:60-64` 和 `loads_unsafe` docstring 都警告不要对 pickle 之类可执行的反序列化器使用不验签读取。诊断页必须固定使用与线上一致的 JSON/URL-safe serializer，**不得**把 serializer 选择暴露给提交者或据此切换反序列化器。

### 3.4 结论

- “不会失败”不成立；“失败时返回 `False`”也不等于“安全”。
- 面对外部任意提交，这条路径在**默认库行为 + 常规 Web 请求体限额**下可被利用造成秒级 CPU 放大（配置越多越明显）和接近 GB 级瞬时内存占用（解压炸弹）。必须由页面侧加**输入长度/字符集上限、限流、隔离/超时**，不能只依赖库的返回值。

---

## 4. 页面展示与授权判断之间的边界

1. **展示结论不得参与任何授权判断。** 诊断结果只能用于“解释为什么这张票据不被接受”。登录态建立必须仍由线上 `loads(..., max_age=线上配置)` 走完整校验；不可用诊断结果去解锁账号、重置密码、绑定身份、延长会话、找回工单权限。
2. **`True` ≠ 授权有效。** 它只表示“签名在本页配置下对得上”：可能是别的业务上下文票据（salt 配错时）、可能是线上已撤销/已轮换的旧票据、也可能提交者只是拿到了别人的票据。签名有效不证明提交者拥有该账号，也不证明会话未被服务端注销。
3. **`False` 分支的账户字段必须标注“未验证/提交者可伪造”。** 建议 UI 分成两块：`已验签（可信）` 与 `未验签（仅展示声称内容）`。未验签字段要逐字段白名单展示、强转字符串、截断长度、HTML 转义；不要整段回显原始 JSON/票据（避免 XSS/注入），也不要把它们写进“该用户当前登录账号”等结论性文案。
4. **原因归因要克制。** 单张票据无法区分“篡改”“密钥/salt/派生参数配置错误”“密钥轮换缺 key”“过期”“未来时间戳”——它们都表现为 `(False, payload)`。页面上应显示为“签名与本页配置不匹配，可能原因：…（需进一步核对配置）”而不是“票据被篡改”。要给出“服务端密钥配置有误”的结论，必须有 §2.5 所述的独立证据（自检测签票据、配置指纹比对、线上日志对照）。
5. **页面配置必须与线上完全一致，且不得更宽松。** 同一 serializer 类/版本、salt、`secret_keys` 顺序、`signer_kwargs`、`fallback_signers`、`max_age`。页面若带线上没有的旧 key/fallback，会把线上拒绝的票据显示为通过；反之会把线上接受的票据显示为失败。建议从线上登录路径共享同一个配置对象/工厂，并在页面显示配置指纹（密钥版本号，而非密钥本身）。
6. **不要展示未验签的 `date_signed`。** 只有 `SignatureExpired.date_signed` 来自已验签的时间戳；`BadTimeSignature` 里被填入的 `date_signed` 是攻击者可控的（`timed.py:119-130`）。
7. **不要基于字符串比较票据。** 同一逻辑票据可加 `=` 填充、可夹带非 ASCII 签名段字符、Base64 末位存在非规范位（§2.4），文本相等判断/去重/缓存键会错误合并或分裂；需要指纹时用“解析后载荷 + 验签结论”的语义值。
8. **不要把票据（或其字段）写入可被其它客服/用户看到的审计明文。** 票据本身是凭证；日志记录应做哈希/脱敏，并与客服操作审计关联。

---

## 5. 复现实验记录

以下均使用本仓库源码（`PYTHONPATH=src`，Python 3.12），无需安装项目依赖。代表性脚本：

```python
import sys; sys.path.insert(0, "src")
from itsdangerous import URLSafeSerializer, URLSafeTimedSerializer
from itsdangerous.timed import TimestampSigner

u  = URLSafeSerializer("key", salt="auth")
t  = URLSafeTimedSerializer("key", salt="auth")
tok = u.dumps({"uid": 42})
```

关键观测：

| 输入 | `loads_unsafe` 结果 |
|---|---|
| 正常票据 | `(True, {'uid': 42})` |
| 篡改载荷（尾字符替换） | `(False, {'uid': 13})` |
| 换密钥 / 换 salt / 换 digest / 删旧 key | 均为 `(False, {'uid': 42})` |
| 空串、`###`、伪 JSON 载荷 | `(False, None)` |
| 2001 年签发的时间戳票据，不传 `max_age` | `(True, {'uid': 42})` |
| 同票据，`max_age=60` | `(False, {'uid': 42})`（`loads` 则抛 `SignatureExpired(date_signed=2001-09-09…)`） |
| 未来时间戳 (`age < 0`)，`max_age=60` | `(False, {'uid': 42})`（`loads` 同样抛 `SignatureExpired`） |
| 普通票据喂给 `TimedSerializer` | `(False, {'uid': 42})`（`loads` 抛 `BadTimeSignature("timestamp missing")`） |
| `URLSafeSerializer` 读 `URLSafeTimedSerializer` 票据 | 抛 `BadPayload` |
| 签名有效、载荷 `b"%%%"` | 抛 `BadPayload` |
| `None` / `42` / `"\ud800"` / `[b"."]` | 分别抛 `TypeError` / `TypeError` / `UnicodeEncodeError` / `AttributeError` |
| 1.39 MB 解压炸弹票据 | 返回 `(False, None)`，耗时 4.35 s，RSS 增量约 1 GB |
| 1 MB 票据 + 20 key + 4 fallback | 验签失败耗时约 60 ms，无资源上限时可持续放大 |

仓库现有测试：`test_serializer.py` / `test_signer.py` / `test_encoding.py` 共 66 项通过；`test_timed.py` / `test_url_safe.py` 因环境缺少 `freezegun` 未能在本机收集（不影响上述手工验证的结论）。`loads_unsafe` 的异常逃逸路径没有现成测试。
