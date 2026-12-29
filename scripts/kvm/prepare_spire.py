#!/usr/bin/env python3
"""Live-SPIRE fixture preparation (issue #291 tranche 4): a DISPOSABLE,
loopback-only HashiCorp-class SPIRE server plus agent (release 1.9.6,
digest-pinned musl statics), so the EXISTING ``src/spiffe.rs`` identity
semantics are driven against a REAL SPIFFE/SPIRE authority on the CI
lane - the same discipline the Vault limb (tranche 3) established.

Everything here is fixture-class: the binaries are digest-pinned and
extracted once per job, the server binds loopback with an in-process
data store and dies with the job, the agent attests over the loopback
with a single-use join token, and the Workload API socket lives in the
shared /tmp fixture directory. NOTHING in this path is production or
carries real identity material.

The fixture does NOT reimplement the identity contract: it only runs a
real SPIRE authority so tests can prove the mapper accepts the live
issuance and refuses the foreign/tampered/stale/cross-workload
analogues."""

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
ASSETS = ROOT / ".local/kvm"
STATE = Path("/tmp/sovereign-291")

# Pinned SPIRE release: the linux/amd64 musl static the KVM runner
# executes. The digest is the upstream spiffe/spire published
# SHA256SUMS row, and verified_download refuses any mismatch.
SPIRE_VERSION = "1.9.6"
SPIRE_TARBALL = f"spire-{SPIRE_VERSION}-linux-amd64-musl.tar.gz"
SPIRE_SHA256 = "f9032479b42d9fc9d1b0c7cd4f789bb5b3882f8bb5b0cf2236b66d60801f8bde"
SPIRE_URL = (
    f"https://github.com/spiffe/spire/releases/download/"
    f"v{SPIRE_VERSION}/{SPIRE_TARBALL}"
)

# Disposable loopback coordinates (distinct ports from the Vault limb).
SERVER_PORT = 8293
TRUST_DOMAIN = "sovereign-291"
WORKLOAD_SPIFFE_ID = f"spiffe://{TRUST_DOMAIN}/payments"
AGENT_SPIFFE_ID = f"spiffe://{TRUST_DOMAIN}/agent"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def verified_download(url: str, digest: str, destination: Path):
    destination.parent.mkdir(parents=True, exist_ok=True)
    for attempt in range(5):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "sovereign-291-fixture"})
            with urllib.request.urlopen(request, timeout=120) as response:
                data = response.read()
            if hashlib.sha256(data).hexdigest() == digest:
                destination.write_bytes(data)
                return
            print(f"digest mismatch on attempt {attempt + 1}", file=sys.stderr)
        except (urllib.error.URLError, OSError) as error:
            print(f"download attempt {attempt + 1} failed: {error}", file=sys.stderr)
        time.sleep(2 + attempt * 5)
    raise RuntimeError(f"the pinned download {url} never verified")


def wait_port(port, deadline_seconds=30):
    deadline = time.monotonic() + deadline_seconds
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError(f"nothing listened on 127.0.0.1:{port}")


def run_checked(binary, arguments):
    """One SPIRE CLI call; failures dump the FULL stderr (diagnostics
    are the bring-up contract - a silent fixture wastes a dispatch)."""
    completed = subprocess.run(
        [str(binary)] + arguments, capture_output=True, text=True, timeout=120
    )
    if completed.returncode != 0:
        raise RuntimeError(
            f"{' '.join([Path(binary).name] + arguments)} failed"
            f" (exit {completed.returncode}):"
            f"\nstdout:\n{completed.stdout[-2000:]}\nstderr:\n{completed.stderr[-2000:]}"
        )
    return completed.stdout


def main():
    require(platform.system() == "Linux" and platform.machine() == "x86_64",
            "the live SPIRE limb runs on the Linux x86_64 CI lane")
    STATE.mkdir(parents=True, exist_ok=True)
    ASSETS.mkdir(parents=True, exist_ok=True)

    # 1. The pinned binaries (digest-verified, extracted once per job).
    server_bin = ASSETS / "spire-server-291"
    agent_bin = ASSETS / "spire-agent-291"
    if not server_bin.exists() or not agent_bin.exists():
        archive = ASSETS / SPIRE_TARBALL
        verified_download(SPIRE_URL, SPIRE_SHA256, archive)
        extract_dir = ASSETS / f"spire-{SPIRE_VERSION}"
        with tarfile.open(archive) as bundle:
            bundle.extractall(extract_dir)
        src = extract_dir / f"spire-{SPIRE_VERSION}" / "bin"
        (src / "spire-server").replace(server_bin)
        (src / "spire-agent").replace(agent_bin)
        shutil.rmtree(extract_dir)
        archive.unlink()
    for binary in (server_bin, agent_bin):
        binary.chmod(0o544)
        version = subprocess.run([str(binary), "--version"], capture_output=True, text=True)
        version_out = (version.stdout + version.stderr).strip()
        require(
            f"SPIRE {SPIRE_VERSION}" in version_out or SPIRE_VERSION in version_out,
            f"unexpected spire binary version {version_out!r}",
        )

    # 2. The server: in-memory data store, loopback only.
    server_config = STATE / "spire-server.conf"
    write_header = (
        "# Fixture-class SPIRE server configuration (issue 291 tranche 4).\n"
    ).rstrip("\n")
    server_config.write_text(
        f"{write_header}\n"
        "server {\n"
        f"    bind_address = \"127.0.0.1\"\n"
        f"    bind_port = \"{SERVER_PORT}\"\n"
        f"    socket_path = \"{STATE / 'spire-server.sock'}\"\n"
        f"    trust_domain = \"{TRUST_DOMAIN}\"\n"
        f"    data_dir = \"{STATE / 'spire-server-data'}\"\n"
        "    ca_ttl = \"24h\"\n"
        "    default_x509_svid_ttl = \"1h\"\n"
        "    log_level = \"INFO\"\n"
        "}\n"
        "plugins {\n"
        "    DataStore \"sql\" {\n"
        "        plugin_data {\n"
        f"            database_type = \"sqlite3\"\n"
        f"            connection_string = \"{STATE / 'spire-datastore.sqlite3'}\"\n"
        "        }\n"
        "    }\n"
        "    NodeAttestor \"join_token\" {\n"
        "        plugin_data {}\n"
        "    }\n"
        "    KeyManager \"disk\" {\n"
        "        plugin_data {\n"
        f"            keys_path = \"{STATE / 'spire-keys.json'}\"\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    server_log = (STATE / "spire-server.log").open("wb")
    server = subprocess.Popen(
        [str(server_bin), "run", "-config", str(server_config)],
        stdout=server_log, stderr=subprocess.STDOUT, start_new_session=True,
    )
    deadline = time.monotonic() + 30
    server_sock = STATE / "spire-server.sock"
    while True:
        if server.poll() is not None:
            raise RuntimeError(
                "spire-server exited early; log tail:\n"
                + open(STATE / "spire-server.log").read()[-3000:]
            )
        if server_sock.exists() and run_effective_exit(server_bin, ["healthcheck", "-socketPath", str(server_sock)]):
            break
        require(time.monotonic() < deadline, "spire-server readiness timeout; log tail:\n" + open(STATE / "spire-server.log").read()[-3000:])
        time.sleep(0.3)

    # 3. The single-use join token attests the agent.
    token = run_checked(
        server_bin,
        ["token", "generate", "-spiffeID", AGENT_SPIFFE_ID, "-socketPath", str(STATE / "spire-server.sock")],
    )
    join_token = ""
    for line in token.splitlines():
        if line.strip().startswith("Token:"):
            join_token = line.split("Token:", 1)[1].strip()
    require(join_token, f"no join token parsed from the server output: {token!r}")

    # 4. The workload registration, parented by the join-token agent.
    workload_uid = str(os.getuid())
    run_checked(
        server_bin,
        [
            "entry", "create",
            "-parentID", f"spiffe://{TRUST_DOMAIN}/spire/agent/join_token/{join_token}",
            "-spiffeID", WORKLOAD_SPIFFE_ID,
            # The selector binds the identity to the PREPARING process:
            # this very uid fetches the SVID below (host-fact vouching,
            # not guest choice - the same rule the mapper enforces).
            "-selector", f"unix:uid:{workload_uid}",
            "-socketPath", str(STATE / "spire-server.sock"),
        ],
    )

    # 5. The agent: loopback attestation, Workload API socket in the
    #    shared /tmp fixture directory.
    agent_config = STATE / "spire-agent.conf"
    agent_config.write_text(
        "# Fixture-class SPIRE agent configuration (issue 291 tranche 4).\n"
        "agent {\n"
        f"    server_address = \"127.0.0.1\"\n"
        f"    server_port = \"{SERVER_PORT}\"\n"
        f"    trust_domain = \"{TRUST_DOMAIN}\"\n"
        f"    data_dir = \"{STATE / 'spire-agent-data'}\"\n"
        f"    socket_path = \"{STATE / 'spire-agent.sock'}\"\n"
        "    # Fixture-only: the join token attests the NODE; the bootstrap\n"
        "    # skip is safe precisely because the fixture is loopback-bound\n"
        "    # and dies with the job (documented trust assumption).\n"
        "    insecure_bootstrap = true\n"
        "}\n"
        "plugins {\n"
        "    NodeAttestor \"join_token\" {\n"
        "        plugin_data {}\n"
        "    }\n"
        "    KeyManager \"disk\" {\n"
        "        plugin_data {\n"
        f"            directory = \"{STATE / 'spire-agent-keys'}\"\n"
        "        }\n"
        "    }\n"
        "    WorkloadAttestor \"unix\" {\n"
        "        plugin_data {}\n"
        "    }\n"
        "}\n"
    )
    agent_log = (STATE / "spire-agent.log").open("wb")
    # The disk KeyManager writes into its directory but never creates it.
    (STATE / "spire-agent-keys").mkdir(exist_ok=True)
    agent = subprocess.Popen(
        [str(agent_bin), "run", "-config", str(agent_config), "-joinToken", join_token],
        stdout=agent_log, stderr=subprocess.STDOUT, start_new_session=True,
    )

    # 6. Wait for the agent's attestation to appear on the server.
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if agent.poll() is not None:
            raise RuntimeError(
                "spire-agent exited early; log tail:\n"
                + open(STATE / "spire-agent.log").read()[-3000:]
            )
        agents, code = run_text(server_bin, ["agent", "list", "-socketPath", str(STATE / "spire-server.sock")])
        if code == 0 and "join_token" in agents:
            break
        time.sleep(0.5)
    else:
        raise RuntimeError(
            "agent was never attested; server log tail:\n"
            + open(STATE / "spire-server.log").read()[-3000:]
            + "\nagent log tail:\n"
            + open(STATE / "spire-agent.log").read()[-3000:]
        )

    # 7. Fetch the LIVE X.509-SVID through the Workload API using the
    #    agent CLI (no gRPC dependency anywhere in the lane). The fetch
    #    runs as THIS process, which is exactly the host fact the
    #    workload selector above binds - SPIRE's unix WorkloadAttestor
    #    enforces it, which is the limb's genuine host-bound
    #    evidence.
    svid_dir = STATE / "svids"
    svid_dir.mkdir(exist_ok=True)
    fetch_args = ["api", "fetch", "x509", "-write", str(svid_dir), "-socketPath", str(STATE / "spire-agent.sock")]
    deadline = time.monotonic() + 30
    while True:
        fetch_out, fetch_code = run_text(agent_bin, fetch_args)
        if fetch_code == 0 and (svid_dir / "svid.0.pem").exists():
            break
        require(
            time.monotonic() < deadline,
            f"the live SVID fetch never succeeded ({fetch_out[-500:]}); agent log tail:\n"
            + open(STATE / "spire-agent.log").read()[-2000:],
        )
        time.sleep(1)
    cert = (svid_dir / "svid.0.pem").read_text()
    require("BEGIN CERTIFICATE" in cert, "no live X.509-SVID written")
    bundle = (svid_dir / "bundle.0.pem").read_text()
    require("BEGIN CERTIFICATE" in bundle, "no live bundle root written")

    # The SPIFFE ID is read back FROM THE LIVE CERTIFICATE (the SAN
    # URI inside DER), not from our own configuration: the record the
    # tests consume carries what the real SPIRE authority minted.
    import base64

    der = base64.b64decode(
        "".join(
            part for part in cert.splitlines() if not part.startswith("-----")
        )
    )
    marker = b"spiffe://"
    start = der.find(marker)
    require(start >= 0, "the live certificate carries no SPIFFE URI")
    # The SAN URI is a DER context-[6] primitive: tag byte at start-2,
    # length byte at start-1, exactly <len> payload bytes. Reading the
    # exact length is required - printable DER length/tag bytes would
    # otherwise be swallowed into the text scan (observed live: a
    # trailing '0' came from a 0x30 SEQUENCE tag).
    require(der[start - 2] == 0x86, "the SAN URI is not a context-[6] primitive")
    uri_len = der[start - 1]
    svid_spiffe_id = der[start : start + uri_len].decode("ascii")
    key_file = STATE / "svid.0.key"
    if key_file.exists():
        key_file.chmod(0o600)
    require(
        svid_spiffe_id == WORKLOAD_SPIFFE_ID,
        f"the live SVID names {svid_spiffe_id!r}, expected {WORKLOAD_SPIFFE_ID!r}",
    )

    # 8. The state record the live limb consumes.
    record = {
        "commit_currency": datetime.now(timezone.utc).isoformat(),
        "spire_version": SPIRE_VERSION,
        "spire_binary_sha256": SPIRE_SHA256,
        "server_port": SERVER_PORT,
        "trust_domain": TRUST_DOMAIN,
        "workload_spiffe_id": WORKLOAD_SPIFFE_ID,
        "svid_spiffe_id": svid_spiffe_id,
        "svid_key_path": str(svid_dir / "svid.0.key"),
        "svid_path": str(svid_dir / "svid.0.pem"),
        "bundle_path": str(svid_dir / "bundle.0.pem"),
        "server_socket": str(STATE / "spire-server.sock"),
        "agent_socket": str(STATE / "spire-agent.sock"),
    }
    (STATE / "sovereign-291-spire.json").write_text(json.dumps(record, indent=2) + "\n")
    print(json.dumps(record))


def run_effective_exit(binary, arguments):
    """A readiness probe: True ONLY on a zero exit (stderr clinging to
    a failing CLI call never counts as health)."""
    text, code = run_text(binary, arguments)
    return code == 0


def run_text(binary, arguments):
    """The probe's full output and exit status, crash-tolerant."""
    try:
        completed = subprocess.run(
            [str(binary)] + arguments, capture_output=True, text=True, timeout=30
        )
        return completed.stdout + completed.stderr, completed.returncode
    except (OSError, subprocess.TimeoutExpired):
        return "", 1


if __name__ == "__main__":
    main()
