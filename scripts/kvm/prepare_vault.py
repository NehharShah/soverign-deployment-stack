#!/usr/bin/env python3
"""Live-Vault limb preparation (issue #291 tranche 3): a DISPOSABLE,
in-memory HashiCorp Vault dev server plus a disposable PostgreSQL for
the database secrets engine, so the existing VaultLeaseBroker wire
frames drive a REAL short-lived dynamic credential exchange on the CI
lane.

Everything here is fixture-class: the Vault binary is digest-pinned,
the dev server binds loopback with a synthetic root token and dies
with the process, the database is an ephemeral initdb cluster in a
scratch directory, and NOTHING in this path is production or carries
real credentials. The pinned binary is downloaded once per job with a
verified sha256 (verified_download discipline: a stale or corrupted
cache fails the run rather than silently proceeding)."""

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
import time
import urllib.error
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[2]
ASSETS = ROOT / ".local/kvm"
STATE = Path("/tmp/sovereign-291")

VAULT_VERSION = "1.16.3"
VAULT_SHA256 = "ca33d4adc55cc3ac37249198254f2a85fee5fb878b37bcf5e1f5535de82161d8"
# The Linux x86_64 runner is the only supported lane (the KVM job image).
VAULT_URL = f"https://releases.hashicorp.com/vault/{VAULT_VERSION}/vault_{VAULT_VERSION}_linux_amd64.zip"

# Disposable loopback coordinates + synthetic credentials.
VAULT_ADDR = "http://127.0.0.1:8291"
VAULT_TOKEN = "sovereign-291-disposable-root"
PG_PORT = 5491
PG_DIR = Path("/tmp/sovereign-291-pgdata")
PG_GATE = Path("/tmp/sovereign-291/pg-comm.txt")

# The approved broker tuple (mirrors the wire contract the #029 suite
# exercises, now against the LIVE engine).
MOUNT_NAME = "sovereign-291"
CREDS_PATH = "payments-readonly"
FULL_MOUNT = f"{MOUNT_NAME}/creds/{CREDS_PATH}"
ROLE = "app-role"
TTL_SECONDS = 60
MAX_TTL_SECONDS = 600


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


def vault_api_call(method: str, path: str, payload=None) -> dict:
    request = urllib.request.Request(
        f"{VAULT_ADDR}/v1/{path}",
        data=None if payload is None else json.dumps(payload).encode(),
        method=method,
        headers={"X-Vault-Token": VAULT_TOKEN, "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as error:
        raise RuntimeError(f"vault {method} {path}: {error.code}: {error.read()!r}")


def find_postgres() -> str:
    """The ubuntu-24.04 runner image ships PostgreSQL server binaries."""
    candidates = sorted((Path("/usr/lib/postgresql")).glob("*/bin/initdb")) + [
        shutil.which("initdb") and Path(shutil.which("initdb"))
    ]
    candidates = [str(x) for x in candidates if x and x.exists()]
    require(candidates, "no PostgreSQL server binaries found for the live limb")
    return candidates[-1].replace("initdb", "")


def prepare_postgres(pg_bindir: str):
    """A scratch cluster: loopback only, trust-local for the fixture."""
    require(platform.system() == "Linux", "the live limb is the Linux CI lane")
    if not PG_DIR.exists():
        subprocess.run([pg_bindir + "initdb", "-D", str(PG_DIR), "-A", "trust", "-U", "postgres"],
                       check=True, capture_output=True)
    config = PG_DIR / "postgresql.conf"
    config.write_text(
        f"\nlisten_addresses = '127.0.0.1'\nport = {PG_PORT}\nmax_connections = 20\n"
    )
    log = (STATE / "sovereign-291-postgres.log").open("wb")
    return subprocess.Popen(
        [pg_bindir + "postgres", "-D", str(PG_DIR), "-k", str(PG_DIR)],
        stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
    )


def main():
    require(platform.system() == "Linux" and platform.machine() == "x86_64",
            "the live Vault limb runs on the Linux x86_64 CI lane")
    STATE.mkdir(parents=True, exist_ok=True)
    ASSETS.mkdir(parents=True, exist_ok=True)
    # The vault binary cache lives under the runner-owned .local tree;
    # the volatile state under the shared /tmp fixture directory.

    # 1. The pinned binary (digest-verified, cached per job).
    binary = ASSETS / "vault-291"
    if not binary.exists():
        archive = ASSETS / f"vault-{VAULT_VERSION}.zip"
        verified_download(VAULT_URL, VAULT_SHA256, archive)
        with zipfile.ZipFile(archive) as bundle:
            bundle.extract("vault", ASSETS)
        moved = ASSETS / "vault"
        moved.replace(binary)
        archive.unlink()
    binary.chmod(0o544)
    version = subprocess.run([str(binary), "version"], capture_output=True, text=True).stdout.strip()
    require(VAULT_VERSION in version, f"unexpected vault binary version {version!r}")

    # 2. The disposable database.
    pg_bindir = find_postgres()
    postgres = prepare_postgres(pg_bindir)
    wait_port(PG_PORT)
    # The brokered role restrictions: a dedicated Vault client user.
    # CREATEROLE (not CREATEDB): the Vault client user must mint dynamic
    # roles per the creation statement - a CREATE-ROLE grant, verified
    # locally against PostgreSQL 17 (SQLSTATE 42501 without it).
    create_role = f"CREATE ROLE vault WITH LOGIN PASSWORD 'disposable-291' CREATEROLE;"
    subprocess.run(
        [pg_bindir + "psql", "-h", "127.0.0.1", "-p", str(PG_PORT), "-U", "postgres",
         "-d", "postgres", "-c", create_role, "-c", "GRANT SELECT ON ALL TABLES IN SCHEMA public TO vault;"],
        check=True, capture_output=True,
    )

    # 3. The disposable Vault dev server (in-memory, loopback).
    vault_log = (STATE / "sovereign-291-vault.log").open("wb")
    vault = subprocess.Popen(
        [str(binary), "server", "-dev", "-dev-root-token-id", VAULT_TOKEN,
         "-address", VAULT_ADDR, "-dev-listen-address", "127.0.0.1:8291"],
        stdout=vault_log, stderr=subprocess.STDOUT, start_new_session=True,
    )
    deadline = time.monotonic() + 30
    while True:
        try:
            if vault_api_call("GET", "sys/health").get("initialized") is True:
                break
        except (urllib.error.URLError, RuntimeError):
            pass
        require(vault.poll() is None, "vault dev server exited early")
        require(time.monotonic() < deadline, "vault readiness timeout")
        time.sleep(0.3)

    # 4. Enable + configure the LIVE database engine and the role.
    vault_api_call("POST", "sys/mounts/" + MOUNT_NAME, {
        "type": "database",
        "config": {"default_lease_ttl": f"{TTL_SECONDS}s", "max_lease_ttl": f"{MAX_TTL_SECONDS}s"},
    })
    vault_api_call("POST", f"{MOUNT_NAME}/config/postgres-291", {
        "plugin_name": "postgresql-database-plugin",
        "allowed_roles": CREDS_PATH,
        "connection_url": f"postgresql://vault:disposable-291@127.0.0.1:{PG_PORT}/postgres?sslmode=disable",
        "username": "vault",
        "password": "disposable-291",
    })
    vault_api_call("POST", f"{MOUNT_NAME}/roles/{CREDS_PATH}", {
        "db_name": "postgres-291",
        "creation_statements": [
            "CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' "
            "VALID UNTIL '{{expiration}}'; GRANT SELECT ON ALL TABLES IN SCHEMA public TO \"{{name}}\";"
        ],
        "default_ttl": f"{TTL_SECONDS}s",
        "max_ttl": f"{MAX_TTL_SECONDS}s",
    })

    # 5. The state record the adaptFES r and the live limb consume.
    record = {
        "commit_currency": datetime.now(timezone.utc).isoformat(),
        "vault_binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
        "vault_version": VAULT_VERSION,
        "vault_addr": VAULT_ADDR,
        "vault_token": VAULT_TOKEN,
        "postgres_port": PG_PORT,
        "mount": FULL_MOUNT,
        "role": ROLE,
        "ttl_seconds": TTL_SECONDS,
        "max_ttl_seconds": MAX_TTL_SECONDS,
        "pg_directory": str(PG_DIR),
    }
    (STATE / "sovereign-291-live.json").write_text(json.dumps(record, indent=2) + "\n")
    PG_GATE.write_text(str(postgres.pid))
    print(json.dumps(record))


if __name__ == "__main__":
    main()
