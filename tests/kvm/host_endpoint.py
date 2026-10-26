"""Process orchestration for the Rust endpoint. No guest-facing policy here."""

import json
import os
from pathlib import Path
import select
import subprocess
import time

from issue_010 import defer_interrupts

ROOT = Path(__file__).resolve().parents[2]


class Endpoint:
    def __init__(self, path, principal, cid, expected_pid, expected_uid, *, binary=None, extra_args=(), command_prefix=()):
        self.path = Path(path)
        self.principal, self.cid = principal, cid
        self.pid, self.uid = expected_pid, expected_uid
        self.binary = binary or ROOT / 'target/debug/transport-harness'
        self.extra_args = tuple(extra_args)
        self.command_prefix = tuple(command_prefix)
        self.ready = None
        self.process = None
        self.generation = None
        self.final_stats = None

    def _read(self):
        deadline = time.monotonic() + 4
        line = bytearray()
        while not line.endswith(b'\n') and len(line) <= 4096:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([self.process.stdout], [], [], remaining)[0]:
                raise RuntimeError('Rust endpoint controller response timeout')
            byte = os.read(self.process.stdout.fileno(), 1)
            if not byte:
                raise RuntimeError('Rust endpoint exited without a controller response')
            line.extend(byte)
        if len(line) > 4096:
            raise RuntimeError('Rust endpoint controller response too large')
        return json.loads(line)

    def start(self):
        try:
            with defer_interrupts():
                self.process = subprocess.Popen([*self.command_prefix, str(self.binary), str(self.path), self.principal,
                                                 str(self.cid), str(self.pid), str(self.uid), *self.extra_args],
                                                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                                stderr=subprocess.PIPE, start_new_session=True, bufsize=0)
                ready = self._read()
                if ready.get('ready') is not True:
                    raise RuntimeError('Rust endpoint was not ready')
                self.generation = ready['generation']
                self.ready = ready
        except BaseException as interrupted:
            try:
                self.close()
            except BaseException as cleanup_error:
                raise interrupted from cleanup_error
            raise

    def stats(self):
        if self.final_stats is not None:
            return self.final_stats
        with defer_interrupts():
            self.process.stdin.write(b'stats\n')
            return self._read()

    @property
    def accepted(self):
        return self.stats()['accepted']

    @property
    def rejected(self):
        return self.stats()['rejected']

    @property
    def revoked(self):
        return self.stats()['revoked']

    def close(self):
        with defer_interrupts():
            self._close()

    def _close(self):
        if self.process is None or self.final_stats is not None:
            return
        errors = []
        try:
            if self.process.poll() is not None:
                raise RuntimeError('Rust endpoint exited before requested stop')
            self.process.stdin.write(b'close\n')
            self.final_stats = self._read()
            if self.final_stats.get('revoked') is not True:
                raise RuntimeError('Rust endpoint did not report revocation')
        except Exception as error:
            errors.append(repr(error))
        finally:
            self.process.stdin.close()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)
                errors.append('Rust endpoint did not stop; forced termination was required')
            diagnostic = self.process.stderr.read(4096).decode(errors='replace')
            self.process.stdout.close()
            self.process.stderr.close()
        if self.process.returncode != 0:
            errors.append('Rust endpoint failed: ' + diagnostic)
        if errors:
            raise RuntimeError('; '.join(errors))
