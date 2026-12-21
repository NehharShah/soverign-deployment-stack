#!/usr/bin/env python3
"""Real, fail-closed Firecracker lifecycle experiment on an isolated KVM host.

Run scripts/kvm/prepare.py first, then execute as root with
SOVEREIGN_KVM_TEST_HOST=1. Local absence of hardware is a failure, never a skip.
"""

import fcntl
from contextlib import contextmanager
import hashlib
import http.client
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[2]
ASSETS = ROOT / ".local/kvm"
OUTPUT = ROOT / "target/kvm"
RECORDS = []


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def prerequisites(kvm_path=Path("/dev/kvm"), jailer=ASSETS / "jailer"):
    require(platform.system() == "Linux" and platform.machine() == "x86_64", "Linux x86_64 is required")
    require(kvm_path.exists(), "Required /dev/kvm is missing; no guest test executed")
    require(stat.S_ISCHR(kvm_path.stat().st_mode), "KVM path is not a character device")
    require(jailer.is_file() and os.access(jailer, os.X_OK), "Jailer is missing or inaccessible")
    require(os.geteuid() == 0 and os.environ.get("SOVEREIGN_KVM_TEST_HOST") == "1",
            "Use root with SOVEREIGN_KVM_TEST_HOST=1 on an isolated disposable test host")
    with kvm_path.open("rb+", buffering=0) as kvm:
        require(fcntl.ioctl(kvm, 0xAE00, 0) == 12, "Unsupported KVM API")
        vm = fcntl.ioctl(kvm, 0xAE01, 0)
        os.close(vm)
    require(Path("/sys/fs/cgroup/cgroup.controllers").is_file(), "cgroup v2 is required")
    require(shutil.which("unshare") is not None, "util-linux unshare is required")


def verify_assets():
    pins = json.loads((ROOT / "tests/kvm/artifacts.json").read_text())
    expected = {"firecracker": pins["firecracker"]["binary_sha256"],
                "jailer": pins["firecracker"]["jailer_sha256"],
                "vmlinux": pins["kernel"]["sha256"],
                "initramfs.cpio": pins["initramfs"]["sha256"]}
    for name, digest in expected.items():
        path = ASSETS / name
        require(path.is_file(), f"Missing pinned asset {name}; run scripts/kvm/prepare.py")
        require(hashlib.sha256(path.read_bytes()).hexdigest() == digest, f"Digest mismatch: {name}")
    return expected


class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=2)
        self.path = str(path)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def api(path, method, endpoint, body=None):
    connection = UnixHTTP(path)
    try:
        connection.request(method, endpoint, None if body is None else json.dumps(body),
                           {"Content-Type": "application/json"})
        response = connection.getresponse()
        data = response.read(1024 * 1024)
        require(response.status in (200, 204), f"Firecracker {endpoint}: HTTP {response.status}: {data!r}")
        return json.loads(data) if data else None
    finally:
        connection.close()


def wait_for(predicate, message, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    raise RuntimeError(message)


def assert_clean(process, socket_path, cgroup, jail):
    require(process is None or process.poll() is not None, "Leaked VMM/jailer process")
    require(not socket_path.exists(), "Leaked API socket")
    require(not cgroup.exists(), "Leaked cgroup or descendant process")
    require(not jail.exists(), "Leaked jail directory")


class InjectedFailure(Exception):
    """A deliberate harness failure after real guest readiness."""


class HarnessInterrupted(KeyboardInterrupt):
    """Abort the suite while allowing each active machine's finally to clean up."""


@contextmanager
def handle_interrupts():
    watched = (signal.SIGINT, signal.SIGTERM)
    previous = {number: signal.getsignal(number) for number in watched}

    def interrupted(number, _frame):
        # A second graceful signal must not interrupt bounded cleanup. SIGKILL
        # cannot be handled; the disposable runner remains the final boundary.
        for sig in watched:
            signal.signal(sig, signal.SIG_IGN)
        raise HarnessInterrupted(number)

    try:
        for number in watched:
            signal.signal(number, interrupted)
        yield
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)


@contextmanager
def defer_interrupts():
    """Finish bounded teardown before propagating a first graceful interruption."""
    watched = (signal.SIGINT, signal.SIGTERM)
    old_mask = signal.pthread_sigmask(signal.SIG_BLOCK, watched)
    previous = {number: signal.getsignal(number) for number in watched}
    pending = []
    try:
        for number in watched:
            signal.signal(number, lambda sig, _frame: pending.append(sig))
        signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_BLOCK, watched)
        for number, handler in previous.items():
            signal.signal(number, handler)
        signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)
        if pending:
            raise HarnessInterrupted(pending[0])


class Machine:
    def __init__(self, name, *, cid=None, initrd=None, root_disk=None, root_probe_alias=False):
        self.name = name
        self.cid = cid
        self.root_disk = root_disk
        require(not root_probe_alias or root_disk is not None, "Probe alias requires root backing")
        self.root_probe_alias = root_probe_alias
        self.initrd = (initrd or ASSETS / "initramfs.cpio") if root_disk is None else None
        self.identifier = "sovereign-010-" + uuid.uuid4().hex
        self.base = Path(tempfile.mkdtemp(prefix="sv010-", dir="/tmp"))
        self.jail = self.base / "firecracker" / self.identifier / "root"
        self.socket = self.jail / "api.socket"
        self.cgroup = Path("/sys/fs/cgroup") / self.identifier
        self.process = None
        self.log = None
        self.record = {"scenario": name, "id": self.identifier, "boot_observed": False,
                       "cleanup_verified": False}

    def start(self):
        self.cgroup.mkdir()
        # No host-wide controller or firewall changes. Missing controllers fail.
        for name, value in {"memory.max": "536870912", "pids.max": "64",
                            "cpu.max": "100000 100000"}.items():
            require((self.cgroup / name).is_file(), "Required cgroup controller unavailable: " + name)
            (self.cgroup / name).write_text(value)
        self.jail.mkdir(parents=True)
        files = {"vmlinux": ASSETS / "vmlinux"}
        if self.initrd is not None:
            files["initramfs.cpio"] = self.initrd
        if self.root_disk is not None:
            files["root.ext4"] = self.root_disk
            self.record["root_sha256_before"] = hashlib.sha256(self.root_disk.read_bytes()).hexdigest()
        for name, source in files.items():
            shutil.copyfile(source, self.jail / name)
            (self.jail / name).chmod(0o444)
        self.log = (OUTPUT / f"{self.name}.log").open("wb")
        command = ["unshare", "--net", str(ASSETS / "jailer"),
                   "--id", self.identifier, "--exec-file", str(ASSETS / "firecracker"),
                   "--uid", "65534", "--gid", "65534", "--chroot-base-dir", str(self.base),
                   "--cgroup-version", "2", "--parent-cgroup", self.identifier,
                   "--resource-limit", "fsize=2097152", "--resource-limit", "no-file=256",
                   "--", "--api-sock", "/api.socket"]
        self.process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=self.log,
                                        stderr=subprocess.STDOUT, start_new_session=True,
                                        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})
        def ready():
            require(self.process.poll() is None, "Jailer exited before API readiness")
            return self.socket.exists()
        wait_for(ready, "Jailer/API socket readiness timeout")
        # Firecracker defaults to stdout, which is also the guest serial stream.
        # Redirect its logger before boot so host API logs cannot split guest records.
        vmm_log = self.jail / "vmm.log"
        vmm_log.touch(mode=0o600)
        os.chown(vmm_log, 65534, 65534)
        api(self.socket, "PUT", "/logger", {"log_path": "/vmm.log", "level": "Info"})
        api(self.socket, "PUT", "/machine-config", {"vcpu_count": 1, "mem_size_mib": 128})
        boot = {"kernel_image_path": "/vmlinux",
                "boot_args": "console=ttyS0 reboot=k panic=1 pci=off"}
        if self.root_disk is None:
            boot.update(initrd_path="/initramfs.cpio", boot_args=boot["boot_args"] + " rdinit=/init")
        else:
            boot["boot_args"] += " root=/dev/vda ro rootfstype=ext4 init=/init sovereign.instance=" + self.identifier
            api(self.socket, "PUT", "/drives/root", {"drive_id": "root", "path_on_host": "/root.ext4",
                                                     "is_root_device": True, "is_read_only": True})
            if self.root_probe_alias:
                api(self.socket, "PUT", "/drives/root_probe", {"drive_id": "root_probe", "path_on_host": "/root.ext4",
                                                               "is_root_device": False, "is_read_only": True})
        api(self.socket, "PUT", "/boot-source", boot)
        if self.cid is not None:
            api(self.socket, "PUT", "/vsock", {"guest_cid": self.cid, "uds_path": "/v.sock"})
        api(self.socket, "PUT", "/actions", {"action_type": "InstanceStart"})
        def booted():
            require(self.process.poll() is None, "VMM exited before guest readiness")
            console = (OUTPUT / f"{self.name}.log").read_bytes()
            if self.root_disk is not None:
                require(b"SOVEREIGN_012_FAILURE" not in console, "Image initializer reported a failure")
            return b"SOVEREIGN_010_READY" in console
        wait_for(booted, "Guest readiness timeout", timeout=45)
        self.inspect()

    def inspect(self):
        config = api(self.socket, "GET", "/vm/config")
        state = api(self.socket, "GET", "/")
        require(state["state"] == "Running", "VMM is not running")
        for device in ["network-interfaces", "pmem"]:
            require(config.get(device) == [], "Unexpected configured devices: " + device)
        drives = config.get("drives")
        if self.root_disk is None:
            require(drives == [], "Unexpected configured drives")
        else:
            expected_ids = {"root", "root_probe"} if self.root_probe_alias else {"root"}
            require(isinstance(drives, list) and len(drives) == len(expected_ids) and
                    {drive.get("drive_id") for drive in drives} == expected_ids, "Unexpected root/probe drives")
            for drive in drives:
                require(all(drive.get(key) == value for key, value in
                            {"path_on_host": "/root.ext4", "is_root_device": drive["drive_id"] == "root",
                             "is_read_only": True}.items()), "Drive is not the expected read-only backing")
        vsock = config.get("vsock")
        require((vsock is None if self.cid is None else
                 vsock == {"guest_cid": self.cid, "uds_path": "/v.sock"}),
                "Unexpected vsock configuration")
        require(config.get("mmds-config") is None, "Unexpected metadata configuration")
        for device in ["balloon", "entropy", "memory-hotplug"]:
            require(config.get(device) is None, "Unexpected configured device: " + device)
        proc = Path("/proc") / str(self.process.pid)
        status = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines() if ":" in line)
        require(status["Uid"].split() == ["65534"] * 4, "Jailer did not drop UID")
        require(status["Gid"].split() == ["65534"] * 4, "Jailer did not drop GID")
        require(int(status["CapEff"].strip(), 16) == 0, "VMM retains effective capabilities")
        require(status["Seccomp"].strip() == "2", "VMM seccomp filter is not active")
        require((proc / "root").samefile(self.jail), "VMM is not in its jail root")
        if self.root_disk is not None:
            flags = []
            for descriptor in (proc / "fd").iterdir():
                try:
                    matches_root = descriptor.samefile(self.jail / "root.ext4")
                except FileNotFoundError:
                    continue
                if matches_root:
                    info = dict(line.split(":", 1) for line in (proc / "fdinfo" / descriptor.name).read_text().splitlines() if ":" in line)
                    access = int(info["flags"].strip(), 8) & os.O_ACCMODE
                    require(access == os.O_RDONLY, "VMM holds writable root backing descriptor")
                    flags.append(access)
            require(len(flags) == (2 if self.root_probe_alias else 1), "Missing root backing descriptors")
            self.record["root_fd_access_modes"] = flags
        for namespace in ["mnt", "net"]:
            require(os.readlink(proc / "ns" / namespace) != os.readlink(Path("/proc/self/ns") / namespace),
                    "VMM shares host " + namespace + " namespace")
        require((proc / "cgroup").read_text().strip() == "0::/" + self.identifier,
                "VMM is outside its dedicated cgroup")
        lines = (OUTPUT / f"{self.name}.log").read_text(errors="replace").splitlines()
        start = lines.index("SOVEREIGN_010_INVENTORY_BEGIN")
        end = lines.index("SOVEREIGN_010_READY", start)
        inventory = {kind: [] for kind in ["net", "block", "virtio"]}
        for line in lines[start + 1:end]:
            kind, _, value = line.partition(":")
            if kind in inventory:
                inventory[kind].append(value)
        expected_virtio = (["0x0002"] * (2 if self.root_probe_alias else 1) if self.root_disk is not None else []) + ([] if self.cid is None else ["0x0013"])
        require(inventory["net"] == ["lo"] and sorted(inventory["virtio"]) == sorted(expected_virtio),
                "Unexpected guest NIC or virtio device")
        self.record.update({"boot_observed": True, "pid": self.process.pid,
                            "guest_inventory": inventory, "vmm_configuration": config,
                            "uid": status["Uid"].split(), "seccomp": status["Seccomp"].strip(),
                            "effective_capabilities": status["CapEff"].strip(),
                            "mount_namespace_isolated": True, "network_namespace_isolated": True,
                            "resource_observation": {
                                "vmm_rss_kib": int(status["VmRSS"].split()[0]),
                                "cgroup_memory_bytes": int((self.cgroup / "memory.current").read_text()),
                                "cgroup_cpu_stat": dict(line.split() for line in
                                                        (self.cgroup / "cpu.stat").read_text().splitlines())},
                            "cgroup_limits": {name: (self.cgroup / name).read_text().strip()
                                              for name in ["memory.max", "pids.max", "cpu.max"]}})

    def close(self):
        with defer_interrupts():
            self._close()

    def _close(self):
        errors = []

        def attempt(label, operation):
            try:
                operation()
            except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
                errors.append(f"{label}: {error!r}")

        def stop():
            if self.process is None:
                return
            if self.process.poll() is not None:
                errors.append(f"VMM exited before requested stop: {self.process.returncode}")
                return
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                errors.append("VMM did not stop on SIGTERM")
                os.killpg(self.process.pid, signal.SIGKILL)
                self.process.wait(timeout=5)
            if self.process.returncode != -signal.SIGTERM:
                errors.append(f"Unexpected VMM shutdown status: {self.process.returncode}")

        def remove_cgroup():
            if self.cgroup.exists():
                if (self.cgroup / "cgroup.procs").read_text().strip():
                    errors.append("Processes survived VMM shutdown")
                    (self.cgroup / "cgroup.kill").write_text("1")
                    wait_for(lambda: not (self.cgroup / "cgroup.procs").read_text().strip(),
                             "Cgroup processes survived cleanup", timeout=5)
                self.cgroup.rmdir()

        attempt("stop VMM", stop)
        def verify_root_backing():
            if self.root_disk is not None and (self.jail / "root.ext4").exists():
                after = hashlib.sha256((self.jail / "root.ext4").read_bytes()).hexdigest()
                self.record["root_sha256_after_stop"] = after
                require(after == self.record["root_sha256_before"], "Guest changed root backing bytes")
        attempt("verify root backing after stop", verify_root_backing)
        if (self.jail / "vmm.log").exists():
            attempt("retain VMM diagnostics", lambda: shutil.copyfile(
                self.jail / "vmm.log", OUTPUT / f"{self.name}.vmm.log"))
        attempt("remove cgroup", remove_cgroup)
        if self.log is not None:
            attempt("close log", self.log.close)
        if self.process is None or self.process.poll() is not None:
            attempt("remove socket", lambda: self.socket.unlink(missing_ok=True))
            attempt("remove jail", lambda: shutil.rmtree(self.base))
        attempt("verify cleanup", lambda: assert_clean(self.process, self.socket, self.cgroup, self.base))
        self.record["cleanup_verified"] = not errors
        self.record["cleanup_errors"] = errors
        self.record["exit_code"] = None if self.process is None else self.process.returncode
        RECORDS.append(self.record)
        require(not errors, "; ".join(errors))


class LaunchTests(unittest.TestCase):
    def test_launch_inventory_and_stop(self):
        machine = Machine("normal")
        try:
            machine.start()
            api(machine.socket, "PATCH", "/vm", {"state": "Paused"})
            self.assertEqual(api(machine.socket, "GET", "/")["state"], "Paused")
        finally:
            machine.close()

    def test_cleanup_after_injected_harness_failure(self):
        machine = Machine("injected-failure")
        with self.assertRaises(InjectedFailure):
            try:
                machine.start()
                raise InjectedFailure("controlled failure after real guest readiness")
            finally:
                machine.close()
        self.assertTrue(machine.record["boot_observed"])
        self.assertTrue(machine.record["cleanup_verified"])

    def test_cleanup_after_sigterm(self):
        machine = Machine("sigterm")
        with self.assertRaises(HarnessInterrupted), handle_interrupts():
            try:
                machine.start()
                os.kill(os.getpid(), signal.SIGTERM)
                self.fail("SIGTERM did not interrupt the controller")
            finally:
                machine.close()
        self.assertTrue(machine.record["boot_observed"])
        self.assertTrue(machine.record["cleanup_verified"])

    def test_sigterm_during_cleanup(self):
        machine = Machine("sigterm-during-cleanup")
        with self.assertRaises(HarnessInterrupted), handle_interrupts():
            try:
                machine.start()
                log = machine.log

                class SignalOnClose:
                    def close(self):
                        log.close()
                        os.kill(os.getpid(), signal.SIGTERM)

                machine.log = SignalOnClose()
            finally:
                machine.close()
        self.assertTrue(machine.record["boot_observed"])
        self.assertTrue(machine.record["cleanup_verified"])


def main():
    OUTPUT.mkdir(parents=True, exist_ok=True)
    report_path = OUTPUT / "report.json"
    report_path.unlink(missing_ok=True)
    # Preflight precedes test discovery: no zero-test/skip result can report success.
    prerequisites()
    hashes = verify_assets()
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(LaunchTests))
    report = {"commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
              "kernel": platform.release(), "architecture": platform.machine(), "asset_sha256": hashes,
              "os": {key: value for key, value in platform.freedesktop_os_release().items()
                     if key in ("ID", "VERSION_ID")}, "python": platform.python_version(),
              "tests_run": result.testsRun, "failures": len(result.failures), "errors": len(result.errors),
              "skipped": len(result.skipped), "scenarios": RECORDS,
              "diagnostics": [text for _, text in result.errors + result.failures],
              "scope": "controlled jailed guest boot, inventory and cleanup; not RCE containment"}
    if not result.wasSuccessful():
        report["escaped_console_tails"] = {p.name: p.read_bytes()[-3000:].decode(errors="replace")
                                           for p in OUTPUT.glob("*.log")}
    report_path.write_text(json.dumps(report, indent=2) + "\n")
    # Separate bounded records avoid GitHub's per-annotation truncation. The full
    # report and console logs remain in the artifact. Never emit raw guest bytes.
    def notice(title, value):
        message = json.dumps(value).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        print(f"::notice title={title}::" + message)

    notice("KVM experiment evidence", {key: value for key, value in report.items()
                                       if key not in ("scenarios", "diagnostics", "escaped_console_tails")})
    for record in RECORDS:
        notice("KVM scenario " + record["scenario"], record)
    for index, diagnostic in enumerate(report["diagnostics"]):
        notice(f"KVM failure {index}", diagnostic[-1500:])
    return 0 if result.wasSuccessful() and result.testsRun == 4 and not result.skipped else 1


if __name__ == "__main__":
    try:
        with handle_interrupts():
            sys.exit(main())
    except HarnessInterrupted as error:
        print("KVM EXPERIMENT INTERRUPTED; active machine cleanup was attempted", file=sys.stderr)
        if error.__context__ is not None:
            print(f"Interruption context: {error.__context__!r}", file=sys.stderr)
        sys.exit(128 + error.args[0])
    except (OSError, RuntimeError) as error:
        print(f"KVM EXPERIMENT FAILED: {error!r}", file=sys.stderr)
        sys.exit(1)
