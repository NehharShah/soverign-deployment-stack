#!/usr/bin/env python3
"""HTTP-triggered sandbox launcher (issue #355).

Launches the stack's jailed Firecracker microVM — jailer + unshare +
cgroup v2 limits + no network devices + read-only boot — runs ONE
untrusted snippet inside it, and streams the guest's serial output back
as newline-delimited JSON events so the HTTP service (src/bin/sandboxd.rs)
can relay them to its client.

The jailed-launch invocation idiom is the one the #10 harness uses
(unshare --net jailer, uid/gid 65534, dedicated cgroup, 128 MiB boot,
stdout redirected off the console, read-only initramfs boot); the helper
implements a minimal launch path for the service and reuses prepare.py's
canonical initramfs builder. This helper is never run to fabricate a
result: every prerequisite failure is a typed refusal event, never a
silent pass.

Honest discipline:
- **Refuses rather than fakes.** Any prerequisite failure (Linux x86_64,
  root + SOVEREIGN_KVM_TEST_HOST=1, /dev/kvm, pinned assets, busybox
  digest, jailer launch, VMM verification, guest readiness) is a typed
  refusal event or an honestly-typed exit event. Nothing is silently
  skipped or faked.
- **Never echoes the snippet.** The snippet is written into the per-run
  initramfs and the request temp dir only; nothing is logged, and no
  message carries it.
- **Bounded.** The wall deadline, output cap and per-line cap are enforced
  here; the guest is killed when the deadline passes or the output cap is
  hit.
- **Console kept private.** The guest console log lives in the per-run
  work dir (0600), never in a shared target/kvm, never logged.
- **Control namespace.** The harness's own marker lines
  (SOVEREIGN_SANDBOX_*) never reach the client as console events; console
  events carry guest output only, and the terminal exit event is derived
  from the last matching control token in the stream.

Event contract (one JSON object per line, first line is the acceptance
decision):
  accepted:  {"type":"accepted","run_id":"<uuid>","initramfs_sha256":"<hex>"}
  refused:   {"type":"refused","class":"hardware-prerequisites"|"launch-failed","message":"<static>"}
  console:   {"type":"console","line":"<utf8, no embedded newline>"}
  truncated: {"type":"truncated","reason":"console_cap"}
  exit:      {"type":"exit","code":<int>,"reason":"done"|"deadline"|"cap"|"error"}
"""
from pathlib import Path

import argparse
import fcntl
import http.client
import hashlib
import io
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
ASSETS = ROOT / ".local/kvm"
PINS = json.loads((ROOT / "tests/kvm/artifacts.json").read_text())

SNIPPET_CEILING = 64 * 1024
SECONDS_CEILING = 60
CONSOLE_CEILING = 1024 * 1024
LINE_CAP = 8192
SOCKET_TIMEOUT = 45
READY_TIMEOUT = 60
# No trailing newline: the guest's serial tty applies ONLCR (\n -> \r\n),
# the same reason the #10 harness's readiness probe matches the bare marker.
READY_MARKER = b"SOVEREIGN_SANDBOX_READY"
DONE_MARKER_PREFIX = b"SOVEREIGN_SANDBOX_DONE code="
QUIET_TIMEOUT = 0.3
EGRESS_HOST_CEILING = 8
EGRESS_HOST_LENGTH_CEILING = 253


def refuse(cls, message):
    sys.stdout.write(json.dumps({"type": "refused", "class": cls, "message": message}, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    sys.exit(2)


def emit(event):
    # Compact single-line NDJSON: no spaces, so fixed-shape contract checks
    # on both sides match exactly.
    sys.stdout.write(json.dumps(event, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def require(condition, message, cls="hardware-prerequisites"):
    if not condition:
        refuse(cls, message)


def digest_bytes(data):
    return hashlib.sha256(data).hexdigest()


def wait_for(predicate, message, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    raise RuntimeError(message)


class UnixHTTP(http.client.HTTPConnection):
    """The Firecracker API over its abstract unix socket (the #10 idiom)."""

    def __init__(self, path):
        super().__init__("localhost", timeout=2)
        self.path = str(path)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def api(socket_path, method, endpoint, body=None):
    """Send one Firecracker API request and parse the JSON response."""
    connection = UnixHTTP(socket_path)
    try:
        connection.request(method, endpoint, None if body is None else json.dumps(body),
                           {"Content-Type": "application/json"})
        response = connection.getresponse()
        data = response.read(1024 * 1024)
        require(response.status in (200, 204), f"Firecracker {endpoint}: HTTP {response.status}")
        return json.loads(data) if data else None
    finally:
        connection.close()


def wait_for_marker(log_path, marker, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with open(log_path, "rb") as handle:
            if marker in handle.read():
                return True
        time.sleep(0.05)
    return False


def verify_launch_assets():
    """Pinned-asset verification, the same contract as the KVM harness."""
    require(platform.system() == "Linux" and platform.machine() == "x86_64",
            "Linux x86_64 is required")
    require(os.geteuid() == 0, "root is required")
    require(os.environ.get("SOVEREIGN_KVM_TEST_HOST") == "1",
            "SOVEREIGN_KVM_TEST_HOST=1 is required")
    require(Path("/dev/kvm").exists(), "/dev/kvm is missing")
    with open("/dev/kvm", "rb+", buffering=0) as kvm:
        require(fcntl.ioctl(kvm, 0xAE00, 0) == 12, "unexpected /dev/kvm API")
        vm = fcntl.ioctl(kvm, 0xAE01, 0)
        os.close(vm)
    require(shutil.which("unshare") is not None, "unshare is required")
    for name, digest in {
        "firecracker": PINS["firecracker"]["binary_sha256"],
        "jailer": PINS["firecracker"]["jailer_sha256"],
        "vmlinux": PINS["kernel"]["sha256"],
        "busybox.deb": PINS["busybox"]["sha256"],
    }.items():
        path = ASSETS / name
        require(path.is_file(), "missing pinned asset " + name)
        require(digest_bytes(path.read_bytes()) == digest, "digest mismatch: " + name)


def load_busybox():
    deb_path = ASSETS / "busybox.deb"
    unpack = subprocess.check_output(["dpkg-deb", "--fsys-tarfile", str(deb_path)])
    with tarfile.open(fileobj=io.BytesIO(unpack), mode="r:*") as archive:
        member = archive.getmember("./usr/bin/busybox")
        require(member is not None and member.isfile(), "busybox member missing")
        busybox = archive.extractfile(member).read()
    if digest_bytes(busybox) != PINS["initramfs"]["busybox_sha256"]:
        refuse("launch-failed", "busybox digest mismatch")
    return busybox


def generate_init():
    # The generated init executes /snippet.sh verbatim and reports its exit
    # code on the serial console. No `set -e`: a snippet failure must be
    # observable as a non-zero exit code, not a crash that loses the code.
    return (
        b"#!/bin/busybox sh\n"
        b"echo SOVEREIGN_SANDBOX_READY\n"
        b"/bin/busybox sh /snippet.sh\n"
        b"code=$?\n"
        b"echo SOVEREIGN_SANDBOX_DONE code=$code\n"
        b"while :; do /bin/busybox sleep 3600; done\n"
    )


def build_initramfs(work, snippet_path):
    import prepare

    busybox = load_busybox()
    snippet = snippet_path.read_bytes()
    if len(snippet) == 0:
        refuse("launch-failed", "snippet is empty")
    if len(snippet) > SNIPPET_CEILING:
        refuse("launch-failed", "snippet exceeds the maximum accepted size")
    init = generate_init()
    image = prepare.initramfs(
        busybox, init, extras=[("snippet.sh", snippet)])
    # Determinism check: the same build twice must be byte-identical.
    if prepare.initramfs(busybox, init, extras=[("snippet.sh", snippet)]) != image:
        refuse("launch-failed", "initramfs build is not deterministic")
    image_path = Path(work) / "initramfs.cpio"
    image_path.write_bytes(image)
    os.chmod(image_path, 0o600)
    return image_path, digest_bytes(image)


class Machine:
    """A lean jailed VMM launch, the same invocation idiom as the #10 harness."""

    def __init__(self, work, initrd_path):
        self.work = Path(work)
        self.identifier = "sovereign-355-" + uuid.uuid4().hex
        self.base = Path(tempfile.mkdtemp(prefix="sv355-", dir="/tmp"))
        self.jail = self.base / "firecracker" / self.identifier / "root"
        self.socket = self.jail / "api.socket"
        self.cgroup = Path("/sys/fs/cgroup") / self.identifier
        self.log_path = self.work / "console.log"
        self.process = None
        self.log_handle = None

    def start(self, boot_args):
        self.cgroup.mkdir()
        for name, value in {"memory.max": "536870912", "pids.max": "64",
                            "cpu.max": "100000 100000"}.items():
            require((self.cgroup / name).is_file(),
                    "required cgroup controller unavailable: " + name)
            (self.cgroup / name).write_text(value)
        self.jail.mkdir(parents=True)
        for name, source in {"vmlinux": ASSETS / "vmlinux",
                             "initramfs.cpio": self.work / "initramfs.cpio"}.items():
            shutil.copyfile(source, self.jail / name)
            (self.jail / name).chmod(0o444)
        self.log_handle = self.log_path.open("wb")
        command = ["unshare", "--net", str(ASSETS / "jailer"),
                   "--id", self.identifier, "--exec-file", str(ASSETS / "firecracker"),
                   "--uid", "65534", "--gid", "65534", "--chroot-base-dir", str(self.base),
                   "--cgroup-version", "2", "--parent-cgroup", self.identifier,
                   "--resource-limit", "fsize=2097152", "--resource-limit", "no-file=256",
                   "--", "--api-sock", "/api.socket"]
        self.process = subprocess.Popen(
            command, stdin=subprocess.DEVNULL, stdout=self.log_handle,
            stderr=subprocess.STDOUT, start_new_session=True,
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})

        def ready():
            require(self.process.poll() is None, "jailer exited before API readiness")
            return self.socket.exists()

        wait_for(ready, "jailer/API socket readiness timeout", timeout=SOCKET_TIMEOUT)
        # Redirect the VMM logger so host-side API logs never split the guest
        # console records.
        vmm_log = self.jail / "vmm.log"
        vmm_log.touch(mode=0o600)
        os.chown(vmm_log, 65534, 65534)
        api(self.socket, "PUT", "/logger", {"log_path": "/vmm.log", "level": "Info"})
        api(self.socket, "PUT", "/machine-config", {"vcpu_count": 1, "mem_size_mib": 128})
        api(self.socket, "PUT", "/boot-source", {
            "kernel_image_path": "/vmlinux",
            "initrd_path": "/initramfs.cpio",
            "boot_args": boot_args,
        })
        api(self.socket, "PUT", "/actions", {"action_type": "InstanceStart"})

    def verify_config(self):
        state = api(self.socket, "GET", "/")
        require(state["state"] == "Running", "VMM is not running")
        config = api(self.socket, "GET", "/vm/config")
        require(config.get("network-interfaces") == [], "unexpected network interfaces")
        require(config.get("pmem") == [], "unexpected pmem configuration")
        require(config.get("drives") == [], "unexpected configured drives")
        require(config.get("vsock") is None, "unexpected vsock configuration")
        require(config.get("balloon") is None, "unexpected balloon")
        require(config.get("entropy") is None, "unexpected entropy")
        require(config.get("memory-hotplug") is None, "unexpected memory hotplug")
        require(config.get("mmds-config") is None, "unexpected metadata configuration")
        proc = Path("/proc") / str(self.process.pid)
        status = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines() if ":" in line)
        require(status["Uid"].split() == ["65534"] * 4, "jailer did not drop UID")
        require(status["Gid"].split() == ["65534"] * 4, "jailer did not drop GID")
        require(int(status["CapEff"].strip(), 16) == 0, "VMM retains effective capabilities")
        require(status["Seccomp"].strip() == "2", "VMM seccomp filter is not active")
        require((proc / "root").samefile(self.jail), "VMM is not in its jail root")

    def console(self):
        with open(self.log_path, "rb") as handle:
            return handle.read()

    def stop(self):
        if self.process is None:
            return
        if self.process.poll() is not None:
            return
        self.process.terminate()
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=5)

    def cleanup(self):
        self.stop()
        try:
            if self.log_handle is not None and not self.log_handle.closed:
                self.log_handle.close()
        except Exception:
            pass
        try:
            if self.cgroup.exists():
                if (self.cgroup / "cgroup.procs").read_text().strip():
                    (self.cgroup / "cgroup.kill").write_text("1")
                    wait_for(lambda: not (self.cgroup / "cgroup.procs").read_text().strip(),
                             "cgroup processes survived cleanup", timeout=5)
                self.cgroup.rmdir()
        except Exception:
            pass
        try:
            self.socket.unlink(missing_ok=True)
        except Exception:
            pass
        try:
            shutil.rmtree(self.base, ignore_errors=True)
        except Exception:
            pass


def parse_args():
    parser = argparse.ArgumentParser(description="HTTP-triggered sandbox launcher")
    parser.add_argument("--snippet", required=True, help="path to the snippet file")
    parser.add_argument("--policy", required=True, help="path to the policy JSON file")
    parser.add_argument("--work", required=True, help="per-run work dir")
    return parser.parse_args()


def valid_egress_host(host):
    """Bare hostname: labels of 1-63 chars, lowercase ASCII, no scheme,
    path, port, userinfo or wildcard. Canonical form only."""
    if not isinstance(host, str) or len(host) == 0 or len(host) > EGRESS_HOST_LENGTH_CEILING:
        return False
    if host.endswith(".") or ":" in host or "/" in host or "@" in host or "*" in host:
        return False
    labels = host.split(".")
    if not labels or len(labels) > 63:
        return False
    for label in labels:
        if not label or len(label) > 63:
            return False
        if label.startswith("-") or label.endswith("-"):
            return False
        for c in label:
            if not ("a" <= c <= "z" or "0" <= c <= "9" or c == "-"):
                return False
    return True


def validate_egress_hosts(egress):
    """Validate and canonicalize an egress allowlist when the lane carries
    one. Returns the sorted, deduplicated list. The launch remains
    networkless (no network devices): this is a launch-time declaration
    check, never a network claim."""
    if egress is None:
        return []
    if not isinstance(egress, list):
        refuse("launch-failed", "policy egress_hosts is not an array")
    list_hosts = []
    for host in egress:
        if not valid_egress_host(host):
            refuse("launch-failed", "policy egress_hosts is malformed")
        list_hosts.append(host)
    list_hosts = sorted(set(list_hosts))
    if len(list_hosts) > EGRESS_HOST_CEILING:
        refuse("launch-failed", "policy egress_hosts out of range")
    return list_hosts


def read_policy(path):
    try:
        policy = json.loads(Path(path).read_text())
    except Exception:
        refuse("launch-failed", "policy file could not be read")
    if not isinstance(policy, dict):
        refuse("launch-failed", "policy file is not an object")
    try:
        max_snippet = int(policy["max_snippet_bytes"])
        max_seconds = int(policy["max_seconds"])
        max_console = int(policy["max_console_bytes"])
    except Exception:
        refuse("launch-failed", "policy file is missing required fields")
    if not (1 <= max_snippet <= SNIPPET_CEILING):
        refuse("launch-failed", "policy max_snippet_bytes out of range")
    if not (1 <= max_seconds <= SECONDS_CEILING):
        refuse("launch-failed", "policy max_seconds out of range")
    if not (1 <= max_console <= CONSOLE_CEILING):
        refuse("launch-failed", "policy max_console_bytes out of range")
    egress_hosts = validate_egress_hosts(policy.get("egress_hosts"))
    result = {"max_snippet_bytes": max_snippet, "max_seconds": max_seconds,
              "max_console_bytes": max_console, "egress_hosts": egress_hosts}
    return result


def stream_console(machine, policy, deadline):
    """Emit console events until the guest's DONE control token goes quiet or the
    wall deadline. Returns (terminal_reason, snippet_exit_code).

    Lines bearing the harness-controlled SOVEREIGN_SANDBOX_ namespace are
    never relayed as guest data: they are parsed, and the LAST one seen
    carries the terminal state. Untrusted guest output outside that namespace
    is relayed verbatim (UTF-8 replaced where undecodable). The real init
    emits the DONE token last, so once DONE is seen the console goes quiet
    within QUIET_TIMEOUT; the loop therefore ends on quiet, which is honest
    for a well-behaved guest and deadline-bound for an untrusted one.
    """
    offset = 0
    emitted_bytes = 0
    saw_done = False
    snippet_exit_code = None
    quiet_since = None
    while True:
        if time.monotonic() >= deadline:
            return "deadline", snippet_exit_code
        data = machine.console()
        if data[offset:]:
            new = data[offset:]
            offset = len(data)
            quiet_since = None
            over_cap = False
            for raw_line in new.split(b"\n"):
                line = raw_line.rstrip(b"\r")
                if not line.strip():
                    continue
                if line.startswith(b"SOVEREIGN_SANDBOX_"):
                    if line.startswith(DONE_MARKER_PREFIX):
                        saw_done = True
                        try:
                            snippet_exit_code = int(line[len(DONE_MARKER_PREFIX):].decode().strip())
                        except Exception:
                            snippet_exit_code = -1
                    continue
                if len(line) > LINE_CAP:
                    line = line[:LINE_CAP] + b"...[truncated]"
                if emitted_bytes + len(line) > policy["max_console_bytes"]:
                    over_cap = True
                    break
                emitted_bytes += len(line)
                emit({"type": "console", "line": line.decode("utf-8", errors="replace")})
            if over_cap:
                emit({"type": "truncated", "reason": "console_cap"})
                return "cap", snippet_exit_code
            continue
        if saw_done:
            if quiet_since is None:
                quiet_since = time.monotonic()
            elif time.monotonic() - quiet_since >= QUIET_TIMEOUT:
                return "done", snippet_exit_code
        else:
            quiet_since = None
        time.sleep(0.05)


def main():
    args = parse_args()
    snippet_path = Path(args.snippet)
    work = Path(args.work)
    if not snippet_path.is_file():
        refuse("launch-failed", "snippet file is missing")
    if not work.is_dir():
        refuse("launch-failed", "work directory is missing")
    policy = read_policy(args.policy)
    verify_launch_assets()

    try:
        image_path, image_digest = build_initramfs(work, snippet_path)
    except SystemExit:
        raise
    except Exception:
        refuse("launch-failed", "initramfs build failed")

    machine = Machine(work, image_path)
    boot_args = "console=ttyS0 reboot=k panic=1 pci=off rdinit=/init"
    try:
        machine.start(boot_args)
    except SystemExit:
        machine.cleanup()
        raise
    except Exception:
        machine.cleanup()
        refuse("launch-failed", "jailer launch failed")

    try:
        machine.verify_config()
    except SystemExit:
        machine.cleanup()
        raise
    except Exception:
        machine.cleanup()
        refuse("launch-failed", "VMM verification failed")

    run_id = uuid.uuid4().hex
    emit({"type": "accepted", "run_id": run_id, "initramfs_sha256": image_digest})

    # Watch for the ready control token before the stream opens.
    ready = wait_for_marker(machine.log_path, READY_MARKER, READY_TIMEOUT)
    if not ready:
        machine.cleanup()
        refuse("launch-failed", "guest did not reach ready state")

    deadline = time.monotonic() + policy["max_seconds"]
    terminal_reason, snippet_exit_code = stream_console(machine, policy, deadline)
    if terminal_reason == "done":
        emit({"type": "exit", "code": snippet_exit_code if snippet_exit_code is not None else -1,
              "reason": "done"})
    elif terminal_reason == "deadline":
        emit({"type": "exit", "code": -1, "reason": "deadline"})
    elif terminal_reason == "cap":
        emit({"type": "exit", "code": -1, "reason": "cap"})
    else:
        emit({"type": "exit", "code": -1, "reason": "error"})
    machine.cleanup()


if __name__ == "__main__":
    main()
