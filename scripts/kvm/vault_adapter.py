#!/usr/bin/env python3
"""The live-Vault broker adapter (issue #291 tranche 3).

ONE protocol, one direction: reads a SOVEREIGN wire frame
(VaultLeaseBroker PROTOCOL_VERSION 1: acquire / renew / revoke) on
stdin, performs the EXACTLY matching call against the real disposable
Vault server, and writes ONE response frame on stdout. Contract
enforcement lives here as well as in the Rust gate:

- The approved tuple is recorded in the prepare state; a wire frame
  that does not match it byte-for-byte is refused (BAD_TUPLE) without
  contacting Vault at all.
- THE CREDENTIAL PAYLOAD NEVER CROSSES THIS ADAPTER'S OUTPUT: the
  response frame schema (the same the #029 suite encodes by hand)
  carries only handles - lease_id_hex, ttl, renewable. Vault's
  data.username/data.password are read, verified present (the exchange
  produced a real dynamic credential), and then DROPPED here.
- Errors are the named wire classes; nothing exits nonzero for
  business refusals (the frame carries the verdict)."""

import json
import os
import sys
import urllib.error
import urllib.request

STATE_PATH = os.environ.get("SOVEREIGN_291_STATE", "/tmp/sovereign-291/sovereign-291-live.json")

# Exactly the broker's wire kinds (src/vault.rs KIND_ constants): the
# request kinds are vault_lease_{renew,revoke} - no _request suffix.
KINDS_OK = {"vault_lease_request", "vault_lease_renew", "vault_lease_revoke"}


def vault(method, path, payload=None):
    with open(STATE_PATH) as state_file:
        state = json.load(state_file)
    request = urllib.request.Request(
        state["vault_addr"].rstrip("/") + "/v1/" + path,
        data=json.dumps(payload).encode(),
        method=method,
        headers={"X-Vault-Token": state["vault_token"], "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read() or b"{}")
    except urllib.error.URLError:
        # Unreachable / refused / timed out: a named wire class, never a
        # crash - a dead adapter leaves the broker with no frame at all.
        return 0, {}


def emit_vault_error(state, frame, status, body):
    """A Vault-side failure becomes the WIRE's enumerated error class.

    The broker's ErrorResponseFrame accepts exactly unavailable / denied
    / not_found - anything else is refused as malformed, so free-form
    codes never reach it. The raw status and a body snippet go to
    stderr (visible in the CI log, never onto the wire)."""
    if status in (0, 500, 502, 503):
        wire_kind = "unavailable"
    elif status == 404:
        wire_kind = "not_found"
    elif status == 403:
        wire_kind = "denied"
    else:
        wire_kind = "unavailable"
    sys.stderr.write(
        json.dumps({"adapter_vault_failure": status, "body": str(body)[:400]}) + "\n"
    )
    sys.stderr.flush()
    sys.stdout.write(json.dumps(error_frame(state, frame, wire_kind)) + "\n")
    sys.stdout.flush()


def error_frame(state, frame, text):
    return {
        "kind": "vault_lease_error",
        "v": 1,
        "mount": frame.get("mount", state["mount"]),
        "role": frame.get("role", state["role"]),
        "error": text,
    }


def main():
    with open(STATE_PATH) as state_file:
        state = json.load(state_file)
    # One frame per line, per exchange, for the LIFETIME of the
    # transport: acquire/renew/revoke ride ONE adapter process (the
    # Rust side reuses it), so the loop must not exit after the first
    # answer. LOOPBACK ONLY: the transport halts on a dead pipe, never
    # falls back. json.load(sys.stdin) would block until EOF - the
    # transport keeps stdin open awaiting the response - a guaranteed
    # deadlock; line framing on both sides.
    while True:
        line = sys.stdin.readline()
        if not line:
            return
        try:
            frame = json.loads(line)
        except ValueError:
            sys.stdout.write(
                json.dumps({"kind": "vault_lease_error", "v": 1, "mount": state["mount"],
                            "role": state["role"], "error": "BAD_FRAME"}) + "\n"
            )
            sys.stdout.flush()
            continue
        handle(state, frame)
        sys.stdout.flush()


def handle(state, frame):
    if frame.get("v") != 1 or frame.get("kind") not in KINDS_OK:
        sys.stdout.write(
            json.dumps(error_frame(state, frame, "BAD_FRAME")) + "\n"
        )
        return
    if frame.get("mount") != state["mount"] or frame.get("role") != state["role"]:
        sys.stdout.write(
            json.dumps(error_frame(state, frame, "BAD_TUPLE")) + "\n"
        )
        return

    kind = frame["kind"]
    if kind == "vault_lease_request":
        # Vault's database engine dispatches creds generation on GET;
        # a POST returns 405 "unsupported operation" (verified against
        # the pinned 1.16.3). The TTL is the role's own default - the
        # engine takes no request parameters here.
        status, body = vault("GET", state["mount"])
        if status != 200:
            emit_vault_error(state, frame, status, body)
            return
        lease_id = body.get("lease_id", "")
        credential = body.get("data", {})
        # The exchange IS real: Vault minted a dynamic credential and a
        # lease handle. Both are verified present, then the credential
        # is dropped - only the handle crosses the frame.
        if not lease_id or not credential:
            sys.stdout.write(json.dumps(error_frame(state, frame, "unavailable")) + "\n")
            return
        response = {
            "kind": "vault_lease_response",
            "v": 1,
            "mount": state["mount"],
            "role": state["role"],
            "purpose": frame["purpose"],
            "reference": frame["reference"],
            # The wire carries the lease handle HEX-ENCODED (the Rust
            # side hex_decode/hex_encode both directions - see the #029
            # frame discipline).
            "lease_id_hex": lease_id.encode("utf-8").hex(),
            "ttl_ms": int(body.get("lease_duration", 0)) * 1000,
            "renewable": bool(body.get("renewable")),
        }
    elif kind == "vault_lease_renew":
        try:
            lease_id = bytes.fromhex(frame.get("lease_id_hex", "")).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            lease_id = ""
        try:
            requested_ttl_ms = int(frame.get("ttl_ms", 0))
        except (TypeError, ValueError):
            requested_ttl_ms = 0
        if not lease_id or requested_ttl_ms == 0:
            sys.stdout.write(json.dumps(error_frame(state, frame, "BAD_FRAME")) + "\n")
            return
        status, body = vault("PUT", "sys/leases/renew", {
            "lease_id": lease_id,
            "increment": requested_ttl_ms // 1000,
        })
        if status != 200:
            emit_vault_error(state, frame, status, body)
            return
        response = {
            "kind": "vault_lease_renew_response",
            "v": 1,
            "mount": state["mount"],
            "role": state["role"],
            # The same hex discipline as the acquire response.
            "lease_id_hex": lease_id.encode("utf-8").hex(),
            "ttl_ms": int(body.get("lease_duration", 0)) * 1000,
            "renewable": bool(body.get("renewable")),
        }
    else:
        try:
            lease_id = bytes.fromhex(frame.get("lease_id_hex", "")).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            lease_id = ""
        if not lease_id:
            sys.stdout.write(json.dumps(error_frame(state, frame, "BAD_FRAME")) + "\n")
            return
        status, body = vault("PUT", "sys/leases/revoke", {"lease_id": lease_id})
        if status != 204:
            emit_vault_error(state, frame, status, body)
            return
        response = {
            "kind": "vault_lease_revoke_response",
            "v": 1,
            "mount": state["mount"],
            "role": state["role"],
            # Same hex discipline for the revoke echo.
            "lease_id_hex": lease_id.encode("utf-8").hex(),
        }
    sys.stdout.write(json.dumps(response) + "\n")
    sys.stdout.flush()


if __name__ == "__main__":
    main()
