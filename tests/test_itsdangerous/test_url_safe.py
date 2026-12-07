import random
import zlib
from functools import partial

import pytest

from itsdangerous.encoding import base64_encode
from itsdangerous.exc import BadPayload
from itsdangerous.url_safe import DEFAULT_MAX_SIZE
from itsdangerous.url_safe import URLSafeSerializer
from itsdangerous.url_safe import URLSafeTimedSerializer
from test_itsdangerous.test_serializer import TestSerializer
from test_itsdangerous.test_timed import TestTimedSerializer


class TestURLSafeSerializer(TestSerializer):
    @pytest.fixture()
    def serializer_factory(self):
        return partial(URLSafeSerializer, secret_key="secret-key")

    @pytest.fixture(params=({"id": 42}, pytest.param("a" * 1000, id="zlib")))
    def value(self, request):
        return request.param


class TestURLSafeTimedSerializer(TestURLSafeSerializer, TestTimedSerializer):
    @pytest.fixture()
    def serializer_factory(self):
        return partial(URLSafeTimedSerializer, secret_key="secret-key")


def make_compressed_payload(data: bytes) -> bytes:
    """Build the payload portion of a URL-safe token for compressed data,
    including the leading ``.`` marker that requests decompression."""
    return b"." + base64_encode(zlib.compress(data))


@pytest.mark.parametrize(
    "serializer_cls", (URLSafeSerializer, URLSafeTimedSerializer)
)
class TestDecompressionLimit:
    def test_default_max_size(self, serializer_cls):
        serializer = serializer_cls("secret-key")
        assert serializer.max_size == DEFAULT_MAX_SIZE
        assert DEFAULT_MAX_SIZE == 1024 * 1024

    def test_custom_max_size(self, serializer_cls):
        serializer = serializer_cls("secret-key", max_size=4096)
        assert serializer.max_size == 4096

    def test_none_disables_limit(self, serializer_cls):
        serializer = serializer_cls("secret-key", max_size=None)
        assert serializer.max_size is None

    @pytest.mark.parametrize("bad_max_size", (-1, "1024", 1.5, True))
    def test_invalid_max_size(self, serializer_cls, bad_max_size):
        with pytest.raises(ValueError):
            serializer_cls("secret-key", max_size=bad_max_size)

    def test_round_trip_under_limit(self, serializer_cls):
        serializer = serializer_cls("secret-key", max_size=4096)
        # Compressible enough that the compressed form is much smaller.
        value = "a" * 2048
        signed = serializer.dumps(value)
        assert serializer.loads(signed) == value
        assert serializer.loads_unsafe(signed) == (True, value)

    def test_exact_limit_round_trips(self, serializer_cls):
        raw = b'"' + b"a" * 256 + b'"'
        serializer = serializer_cls("secret-key", max_size=len(raw))
        signed = serializer.dumps("a" * 256)
        assert serializer.loads(signed) == "a" * 256
        # A hand-built payload decompressing to exactly the limit is accepted.
        assert serializer.load_payload(make_compressed_payload(raw)) == "a" * 256

    def test_oversized_payload_rejected_as_bad_payload(self, serializer_cls):
        raw = b'"' + b"a" * 4096 + b'"'
        serializer = serializer_cls("secret-key", max_size=1024)
        payload = make_compressed_payload(raw)

        with pytest.raises(BadPayload) as exc_info:
            serializer.load_payload(payload)

        assert "maximum allowed size" in exc_info.value.message

    def test_oversized_signed_token_raises_bad_payload(self, serializer_cls):
        # A validly signed token whose decompressed payload exceeds the limit
        # is still a payload error rather than a signature error.
        big = "a" * 4096
        signer = serializer_cls("secret-key", max_size=None)
        signed = signer.dumps(big)

        limited = serializer_cls("secret-key", max_size=1024)

        with pytest.raises(BadPayload):
            limited.loads(signed)

    def test_oversized_unsafe_read_returns_failure_flag(self, serializer_cls):
        # loads_unsafe must never raise; an oversized payload becomes
        # (False, None) just like any other unreadable payload.
        raw = b'"' + b"a" * 4096 + b'"'
        serializer = serializer_cls("secret-key", max_size=1024)
        forged = make_compressed_payload(raw) + b".bad-signature"

        assert serializer.loads_unsafe(forged) == (False, None)

    def test_decompression_bomb_is_bounded(self, serializer_cls):
        # A few KB of highly compressible data that would expand to many MB.
        raw = b'"' + b"0" * (32 * 1024 * 1024) + b'"'
        compressed = zlib.compress(raw, 9)
        assert len(compressed) < 100 * 1024

        serializer = serializer_cls("secret-key")
        forged = b"." + base64_encode(compressed) + b".bad-signature"

        assert serializer.loads_unsafe(forged) == (False, None)

        with pytest.raises(BadPayload):
            serializer.load_payload(
                b"." + base64_encode(compressed)
            )

    def test_none_limit_accepts_large_payload(self, serializer_cls):
        serializer = serializer_cls("secret-key", max_size=None)
        value = "a" * (2 * 1024 * 1024)
        signed = serializer.dumps(value)
        assert serializer.loads(signed) == value

    def test_uncompressed_payload_not_limited(self, serializer_cls):
        # Payloads without the leading "." marker are never decompressed and
        # therefore are not subject to max_size.
        serializer = serializer_cls("secret-key", max_size=16)
        value = {"id": 42}
        signed = serializer.dumps(value)
        assert serializer.loads(signed) == value

    def test_truncated_compressed_payload_is_bad_payload(self, serializer_cls):
        serializer = serializer_cls("secret-key")
        payload = b"." + base64_encode(zlib.compress(b"a" * 32))[:8]

        with pytest.raises(BadPayload):
            serializer.load_payload(payload)

    def test_large_decompression_uses_flush(self, serializer_cls):
        # A compressed stream spanning several input chunks so decompression
        # loops more than once and the final flush path is exercised. Random
        # data is incompressible, keeping the compressed form above the
        # 64 KiB streaming chunk size.
        bulk = bytes(random.Random(0).getrandbits(8) for _ in range(200_000))
        value = {"bulk": bulk.hex()}
        signed = serializer_cls("secret-key", max_size=None).dumps(value)

        limited = serializer_cls("secret-key", max_size=1024 * 1024)
        assert limited.loads(signed) == value
        assert limited.loads_unsafe(signed) == (True, value)

    def test_truncated_stream_is_rejected_even_within_limit(
        self, serializer_cls
    ):
        # A truncated stream whose partial output fits the limit must still
        # be rejected via the end-of-stream check rather than silently
        # accepted as partial data.
        raw = b'"' + b"a" * 4096 + b'"'
        compressed = zlib.compress(raw)
        # Cut well before the end-of-stream marker, while the produced output
        # is still below the generous limit.
        cut = compressed[: len(compressed) // 2]
        partial = zlib.decompressobj().decompress(cut)
        serializer = serializer_cls("secret-key", max_size=len(raw) * 2)
        assert len(partial) < len(raw) * 2

        with pytest.raises(BadPayload):
            serializer.load_payload(b"." + base64_encode(cut))

    def test_subclass_default_override(self, serializer_cls):
        class MySerializer(serializer_cls):
            default_max_size = 128

        assert MySerializer("secret-key").max_size == 128
        # Explicit values still win over the class default.
        assert MySerializer("secret-key", max_size=256).max_size == 256
        assert MySerializer("secret-key", max_size=None).max_size is None
