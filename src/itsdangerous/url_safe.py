from __future__ import annotations

import typing as t
import zlib

from ._json import _CompactJSON
from .encoding import base64_decode
from .encoding import base64_encode
from .exc import BadPayload
from .serializer import _PDataSerializer
from .serializer import Serializer
from .timed import TimedSerializer

#: The default maximum size in bytes that a compressed payload is allowed
#: to decompress to. This prevents a small compressed payload from expanding
#: into a much larger amount of memory while it is being read (a
#: "decompression bomb"). Can be overridden per serializer with the
#: ``max_size`` argument.
DEFAULT_MAX_SIZE: t.Final[int] = 1024 * 1024


class _Unset(t.NamedTuple):
    """Sentinel type marking that a keyword argument was not provided."""


#: Sentinel used to tell apart "``max_size`` was not passed" from an
#: explicit ``max_size=None`` (which disables the limit).
_unset: t.Final[_Unset] = _Unset()


def _zlib_decompress(data: bytes, max_size: int | None) -> bytes:
    """Decompress zlib-compressed ``data`` without allowing the result to
    grow without bound.

    Decompression is streamed in small chunks so that memory usage stays
    proportional to ``max_size`` instead of the compression ratio. If the
    decompressed data would exceed ``max_size`` bytes, :exc:`BadPayload` is
    raised as soon as the limit is crossed. A ``max_size`` of ``None``
    disables the limit.
    """
    if max_size is None:
        return zlib.decompress(data)

    decompressor = zlib.decompressobj()
    chunks: list[bytes] = []
    total = 0
    # Keep the working buffer small regardless of how large the input or its
    # decompressed form is.
    view = memoryview(data)
    chunk_size = 64 * 1024

    try:
        for i in range(0, len(view), chunk_size):
            # Allow one byte beyond the remaining budget so crossing the
            # limit is detected immediately instead of buffering a full
            # oversized chunk.
            chunk = decompressor.decompress(
                view[i : i + chunk_size], max_size - total + 1
            )
            chunks.append(chunk)
            total += len(chunk)

            if total > max_size:
                raise BadPayload(
                    "Decompressed payload is larger than the maximum allowed"
                    f" size of {max_size} bytes."
                )

        tail = decompressor.flush(max(1, max_size - total))
        chunks.append(tail)

        if not decompressor.eof:
            # The stream ended before its end-of-stream marker, for example
            # because it was truncated.
            raise zlib.error("incomplete or truncated compressed stream")

        return b"".join(chunks)
    except BadPayload:
        raise
    except Exception as e:
        raise BadPayload(
            "Could not zlib decompress the payload before decoding the payload",
            original_error=e,
        ) from e


class URLSafeSerializerMixin(Serializer[str]):
    """Mixed in with a regular serializer it will attempt to zlib
    compress the string to make it shorter if necessary. It will also
    base64 encode the string so that it can safely be placed in a URL.

    :param max_size: The maximum size in bytes that a compressed payload
        may decompress to when reading. A payload that expands beyond this
        raises :exc:`.BadPayload`. This guards against decompression bombs,
        including when reading without verifying the signature through
        :meth:`~.Serializer.loads_unsafe`. Defaults to
        :data:`DEFAULT_MAX_SIZE`. Pass ``None`` to remove the limit.

    .. versionchanged:: 2.3
        Added the ``max_size`` parameter to limit decompressed payload
        size.
    """

    default_serializer: _PDataSerializer[str] = _CompactJSON

    #: The maximum size in bytes a compressed payload may decompress to.
    #: ``None`` removes the limit. Subclasses may override this default.
    default_max_size: int | None = DEFAULT_MAX_SIZE

    def __init__(
        self,
        *args: t.Any,
        max_size: int | None | _Unset = _unset,
        **kwargs: t.Any,
    ) -> None:
        super().__init__(*args, **kwargs)

        # Only fall back to the class default when the argument was omitted.
        # An explicit None disables the limit.
        if isinstance(max_size, _Unset):
            max_size = self.default_max_size

        if max_size is not None and (
            isinstance(max_size, bool) or not isinstance(max_size, int) or max_size < 0
        ):
            raise ValueError(
                "'max_size' must be a non-negative integer or None, not"
                f" {max_size!r}."
            )

        #: Maximum size in bytes a compressed payload may decompress to,
        #: or ``None`` for no limit.
        self.max_size: int | None = max_size

    def load_payload(
        self,
        payload: bytes,
        *args: t.Any,
        serializer: t.Any | None = None,
        **kwargs: t.Any,
    ) -> t.Any:
        decompress = False

        if payload.startswith(b"."):
            payload = payload[1:]
            decompress = True

        try:
            json = base64_decode(payload)
        except Exception as e:
            raise BadPayload(
                "Could not base64 decode the payload because of an exception",
                original_error=e,
            ) from e

        if decompress:
            json = _zlib_decompress(json, self.max_size)

        return super().load_payload(json, *args, **kwargs)

    def dump_payload(self, obj: t.Any) -> bytes:
        json = super().dump_payload(obj)
        is_compressed = False
        compressed = zlib.compress(json)

        if len(compressed) < (len(json) - 1):
            json = compressed
            is_compressed = True

        base64d = base64_encode(json)

        if is_compressed:
            base64d = b"." + base64d

        return base64d


class URLSafeSerializer(URLSafeSerializerMixin, Serializer[str]):
    """Works like :class:`.Serializer` but dumps and loads into a URL
    safe string consisting of the upper and lowercase character of the
    alphabet as well as ``'_'``, ``'-'`` and ``'.'``.
    """


class URLSafeTimedSerializer(URLSafeSerializerMixin, TimedSerializer[str]):
    """Works like :class:`.TimedSerializer` but dumps and loads into a
    URL safe string consisting of the upper and lowercase character of
    the alphabet as well as ``'_'``, ``'-'`` and ``'.'``.
    """
