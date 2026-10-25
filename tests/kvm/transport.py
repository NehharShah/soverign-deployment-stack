"""Test-only bounded endpoint, not the production identity service or gateway."""

import json
import os
from pathlib import Path
import socket
import stat
import struct
import threading
import time
import uuid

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


def process_start(pid):
    try:
        fields = (Path('/proc') / str(pid) / 'stat').read_text().rsplit(') ', 1)[1].split()
        return None if fields[0] == 'Z' else fields[19]
    except (OSError, IndexError):
        return None


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate field')
        result[key] = value
    return result


def reject_constant(_value):
    raise ValueError('Non-JSON number')


class Endpoint:
    """One immutable host binding, with revocation and no endpoint lookup from data."""

    def __init__(self, path, principal, cid, expected_pid, expected_uid):
        self.path = Path(path)
        self.principal, self.cid = principal, cid
        self.pid, self.uid = expected_pid, expected_uid
        self.birth = process_start(expected_pid)
        if self.birth is None:
            raise ValueError('VMM process is not live')
        self.generation = uuid.uuid4().hex
        self.revoked = threading.Event()
        self.lock = threading.Lock()
        self.current = None
        self.listener = None
        self.thread = None
        self.path_identity = None
        self.failure = None
        self.accepted = self.rejected = 0

    def start(self):
        self.listener = socket.socket(socket.AF_UNIX)
        try:
            self.listener.bind(str(self.path))
            identity = self.path.lstat()
            self.path_identity = (identity.st_dev, identity.st_ino)
            self.path.chmod(0o600)
            os.chown(self.path, self.uid, -1)
            self.listener.listen(4)
            self.listener.settimeout(0.1)
            self.thread = threading.Thread(target=self._serve, daemon=False)
            self.thread.start()
        except BaseException:
            self.close()
            raise

    def _response(self, payload):
        claim = json.loads(payload.decode('utf-8'), object_pairs_hook=unique_pairs,
                           parse_constant=reject_constant)
        if type(claim) is not dict or set(claim) != {'principal', 'cid', 'message'}:
            raise ValueError('Unknown or missing field')
        if claim['principal'] != self.principal or type(claim['cid']) is not int or claim['cid'] != self.cid:
            raise ValueError('Guest identity assertion does not match host binding')
        if type(claim['message']) is not str or len(claim['message'].encode('utf-8')) > 512:
            raise ValueError('Message too large')
        # The identity in the response comes from the host record, never the claim.
        reply = json.dumps(dict(instance=self.principal, generation=self.generation,
                                message=claim['message']), ensure_ascii=False).encode('utf-8')
        if len(reply) > MAX_FRAME:
            raise ValueError('Response exceeds frame limit')
        return reply

    def _serve(self):
        try:
            while not self.revoked.is_set():
                try:
                    client, _ = self.listener.accept()
                except TimeoutError:
                    continue
                with client:
                    with self.lock:
                        if self.revoked.is_set():
                            return
                        self.current = client
                    try:
                        pid, uid, _gid = struct.unpack('3i', client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                        if (pid, uid) != (self.pid, self.uid) or process_start(self.pid) != self.birth:
                            self.rejected += 1
                            send_frame(client, b'DENIED')
                            continue
                        while not self.revoked.is_set():
                            try:
                                response = self._response(receive_frame(client))
                            except (ValueError, UnicodeError, TimeoutError, RecursionError):
                                self.rejected += 1
                                send_frame(client, b'DENIED')
                                break
                            with self.lock:
                                if self.revoked.is_set() or process_start(self.pid) != self.birth:
                                    break
                                send_frame(client, response)
                                self.accepted += 1
                    except (EOFError, OSError):
                        pass  # An incomplete or disconnected peer obtains no response.
                    finally:
                        with self.lock:
                            self.current = None
        except OSError as error:
            if not self.revoked.is_set():
                self.failure = repr(error)
        except Exception as error:
            self.failure = repr(error)

    def close(self):
        with self.lock:
            self.revoked.set()
            if self.current is not None:
                try:
                    self.current.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            if self.listener is not None:
                self.listener.close()
        if self.thread is not None and self.thread.ident is not None:
            self.thread.join(timeout=3)
            if self.thread.is_alive():
                raise RuntimeError('Endpoint worker survived revocation')
        if self.path_identity is not None and os.path.lexists(self.path):
            identity = self.path.lstat()
            if not stat.S_ISSOCK(identity.st_mode) or (identity.st_dev, identity.st_ino) != self.path_identity:
                raise RuntimeError('Endpoint path was replaced; refusing to unlink it')
            self.path.unlink()
        if self.failure is not None:
            raise RuntimeError('Endpoint worker failed: ' + self.failure)
