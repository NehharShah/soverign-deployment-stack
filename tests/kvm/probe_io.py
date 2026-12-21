"""Wire encoding/decoding for test probes only; no host enforcement."""

import struct
import time

MAX_FRAME = 1024
TIMEOUT = 1.0


def receive_exact(stream, size, deadline):
    result = bytearray()
    while len(result) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('Frame deadline expired')
        stream.settimeout(remaining)
        chunk = stream.recv(size - len(result))
        if not chunk:
            raise EOFError('Incomplete frame')
        result.extend(chunk)
    return bytes(result)


def receive_frame(stream, timeout=TIMEOUT):
    deadline = time.monotonic() + timeout
    size = struct.unpack('!I', receive_exact(stream, 4, deadline))[0]
    if not 1 <= size <= MAX_FRAME:
        raise ValueError('Invalid frame length')
    return receive_exact(stream, size, deadline)


def send_frame(stream, payload, timeout=TIMEOUT):
    if not 1 <= len(payload) <= MAX_FRAME:
        raise ValueError('Invalid outgoing frame length')
    stream.settimeout(timeout)
    stream.sendall(struct.pack('!I', len(payload)) + payload)
