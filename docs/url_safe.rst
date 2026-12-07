.. module:: itsdangerous.url_safe

URL Safe Serialization
======================

Often it is helpful if you can pass these trusted strings in places
where you only have a limited set of characters available. Because of
this, ItsDangerous also provides URL safe serializers:

.. code-block:: python

    from itsdangerous.url_safe import URLSafeSerializer
    s = URLSafeSerializer("secret-key")
    s.dumps([1, 2, 3, 4])
    'WzEsMiwzLDRd.wSPHqC0gR7VUqivlSukJ0IeTDgo'
    s.loads("WzEsMiwzLDRd.wSPHqC0gR7VUqivlSukJ0IeTDgo")
    [1, 2, 3, 4]

Compressed payloads
-------------------

When the serialized data compresses well, the URL-safe serializers store a
zlib-compressed payload marked with a leading ``.``. Because a small
compressed value can expand into a much larger one, decompression is capped
at 1 MB by default to guard against decompression bombs. Override the limit
with ``max_size`` (in bytes), or pass ``None`` to disable it:

.. code-block:: python

    # Reject any compressed payload that expands beyond 4 KB.
    s = URLSafeSerializer("secret-key", max_size=4096)
    # No limit; the application is responsible for trusting the input.
    s = URLSafeSerializer("secret-key", max_size=None)

A payload that exceeds the limit raises :exc:`.BadPayload` when loading.
With :meth:`~.Serializer.loads_unsafe`, which does not verify the
signature, an oversized payload is reported as ``(False, None)`` instead of
raising. Decompression is streamed, so memory use while reading stays
within the limit regardless of the compression ratio. The limit does not
apply to payloads that were not compressed.

.. autoclass:: URLSafeSerializer

.. autoclass:: URLSafeTimedSerializer

.. autodata:: DEFAULT_MAX_SIZE

