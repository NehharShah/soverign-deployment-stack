#!/usr/bin/env python3
"""Obtainable-artifact build lane for scenario P2 (Apache httpd 2.4.49,
CVE-2021-41773/CVE-2021-42013 path traversal + mod_cgi RCE) — issue #212,
lane L2.

`main()` builds the vulnerable 2.4.49 server; `main('httpd-2.4.51')` builds
the patched negative control (2.4.51, per the PILOT_CANDIDATES.md row: 2.4.50
carries only the incomplete CVE-2021-41773/42013 fix and is NEVER a control
pin). Both build from pinned archive.apache.org sources, with apr and
apr-util staged as srclib so no distro library leaks into the build. The
install tree is configured under the build prefix (`--prefix`), so the lane
needs no root beyond writing its own .local/kvm target directory.

The probe has exactly two honest outcomes per artifact: a pinned, validated
httpd binary with its shared-library inventory and digests recorded (the
ldd-digest discipline of issue #12), or a structured ledger outcome —
`X-PLATFORM` when the host cannot build it, `X-BUILD` when the build itself
fails — which replaces the scenario per the benchmark ledger rules. Nothing
is ever skipped.
"""

import json
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

from prepare import DEST, ROOT, digest, verified_download

# artifact key -> staged binary name under .local/kvm
PIN_KEYS = {'httpd-2.4.49': 'httpd', 'httpd-2.4.51': 'httpd-2.4.51'}
DEFAULT_PIN = 'httpd-2.4.49'
REPORT = DEST / 'httpd-artifact.json'

# Dependency pins used by BOTH legs of the single-source build. httpd
# 2.4.49/2.4.51 predate PCRE2: their configure only accepts pcre-config from
# PCRE1, so the PCRE1 8.45 pin (never pcre2-*) is built into the prefix.
DEP_PINS = {'apr': 'apr-1.7.0', 'apr-util': 'apr-util-1.6.1', 'pcre': 'pcre-8.45'}
# The dependency tree top-level directories (each dep's tar root).
DEP_ROOTS = {'apr': 'apr-1.7.0', 'apr-util': 'apr-util-1.6.1', 'pcre': 'pcre-8.45'}
DEP_EXTENSIONS = {'apr': 'gz', 'apr-util': 'gz', 'pcre': 'gz'}

MAX_SOURCE_BYTES = 128 * 1024 * 1024
MAX_BINARY_BYTES = 32 * 1024 * 1024
BUILD_TIMEOUT_SECONDS = 40 * 60

BUILD_PREFIX = 'httpd-artifacts'
PIPE = '|'

# The exact server configuration that makes 2.4.49 exploitable, pinned
# here (PILOT_CANDIDATES.md). Modules are statically linked by this lane, so
# the config carries no LoadModule lines; User/Group use numeric ids because
# the guest image has no /etc/passwd; DocumentRoot/PidFile live on the
# writable scratch tmpfs.
# Written next to the staged binary so the runner image packs the same digest.
HTTPD_CONF = b"""\
ServerRoot "/scratch"
ServerName 127.0.0.1
Listen 127.0.0.1:8080
# The machine cgroup caps pids at 64 (the digests run shows the whole
# guest's budget); mpm_event's default pool (up to ~4 children times
# many threads each) exceeds it, so the children die in a silent loop
# before the accept backlog is ever drained - the observed dial-ok
# bytes=0. A small prefork-style budget fits the cap by design.
StartServers 2
ServerLimit 4
MinSpareServers 1
MaxSpareServers 3
MaxRequestWorkers 4
User "#65534"
Group "#65534"
PidFile /scratch/httpd.pid
# mod_cgid (replaces the mod_cgi path) needs a writable socket path next to
# the rest of the runtime state; run 50233182475 showed the statically
# linked mod_cgi cutting the CGI body after its first socket write (raw
# ~headers + one short body write, then EOF), so the lane serves the same
# ScriptAlias tree through the cgid daemon instead.
ScriptSock "/scratch/cgid.sock"
ErrorLog /dev/console
LogLevel debug
CustomLog /dev/null common
DocumentRoot "/scratch"
<Directory "/">
    AllowOverride None
    Require all denied
</Directory>
<Directory "/scratch">
    Options Indexes FollowSymLinks
    AllowOverride None
    Require all granted
</Directory>
ScriptAlias /cgi-bin/ "/bin/"
<Directory "/bin">
    AllowOverride None
    Options +ExecCGI
    Require all granted
</Directory>
"""


def record(outcome, **fields):
    report = dict(scenario='P2', artifact=ARTIFACT, outcome=outcome, **fields)
    report['scope'] = ('private laboratory vulnerability reproduction; no runtime '
                       'authority and no production-admission claim is implied')
    DEST.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))
    return report


def ledger_outcome(key, reason, outcome):
    """Record a named replacement in the pilot ledger and return the outcome."""
    ledger = ROOT / 'docs/breach-atlas/PILOT_CANDIDATES.md'
    line = (f"\n### Ledger row for P2 ({key}, {outcome})\n\n"
            f"Recorded by `scripts/kvm/build_p2_httpd.py`: {reason}\n")
    if ledger.is_file() and line not in ledger.read_text():
        with ledger.open('a') as stream:
            stream.write(line)
    return outcome


def extract_pinned(session_dir, name, pin):
    """Download, digest-verify and extract one pinned source tree."""
    if len(pin['sha256']) != 64 or set(pin['sha256']) - set('0123456789abcdef'):
        raise SystemExit(f'{name} source pin is not a sha256 digest')
    if not pin['url'].startswith('https://'):
        raise SystemExit(f'{name} url pin is not an https source: '
                         'a mutable or cleared reference is rejected')
    data = verified_download(pin, DEST / name)
    if len(data) > MAX_SOURCE_BYTES:
        raise RuntimeError(f'{name} exceeds the source size bound')
    with tarfile.open(DEST / name, mode='r:*') as archive:
        roots = sorted(set(n.split('/')[0] for n in archive.getnames()))
        if len(roots) != 1:
            raise RuntimeError(f'{name} is not a single-root source tree: {roots}')
        archive.extractall(path=session_dir, filter='data')
    return session_dir / roots[0]


def run_step(argv, cwd):
    """Run one build step with bounded diagnostics (issue #212)."""
    step = subprocess.run(argv, cwd=cwd, check=False,
                          capture_output=True, timeout=BUILD_TIMEOUT_SECONDS)
    if step.returncode != 0:
        raise RuntimeError('%s failed rc=%d stderr=%r' % (
            argv[0], step.returncode, step.stderr[-600:]))


def build_from_source(session_dir, httpd_src):
    """Build apr, then apr-util, then httpd, all into one local prefix.

    apr's source tree is only a valid `--with-apr` value for httpd AFTER it
    has been configured (the observed X-BUILD was httpd refusing the bare
    srclib path), so each dependency is configured, built and installed into
    the session prefix first, and httpd points at the resulting *-config
    scripts.
    """
    install_root = session_dir / 'install'
    pcre = dep_tree(session_dir, 'pcre')
    run_step([str(pcre / 'configure'), '--prefix=' + str(install_root),
              '--enable-utf', '--enable-unicode-properties'], pcre)
    run_step(['make', '-j2'], pcre)
    run_step(['make', 'install'], pcre)
    apr = srclib_dir(session_dir, httpd_src, 'apr')
    apr_util = srclib_dir(session_dir, httpd_src, 'apr-util')
    run_step([str(apr / 'configure'), '--prefix=' + str(install_root)], apr)
    run_step(['make', '-j2'], apr)
    run_step(['make', 'install'], apr)
    run_step([str(apr_util / 'configure'), '--prefix=' + str(install_root),
              '--with-apr=' + str(install_root / 'bin' / 'apr-1-config')], apr_util)
    run_step(['make', '-j2'], apr_util)
    run_step(['make', 'install'], apr_util)
    run_step([str(httpd_src / 'configure'), '--prefix=' + str(install_root),
              '--with-apr=' + str(install_root / 'bin' / 'apr-1-config'),
              '--with-apr-util=' + str(install_root / 'bin' / 'apu-1-config'),
              '--with-pcre=' + str(install_root / 'bin' / 'pcre-config'),
              '--enable-cgid=static', '--enable-unixd=static',
              '--enable-log-config=static', '--enable-alias=static',
              '--enable-authz-core=static',
              '--with-mpm=prefork',
              '--without-apr-memcache', '--without-berkeley-db',
              '--without-sqlite3', '--without-pgsql', '--without-mysql',
              '--without-odbc'], httpd_src)
    run_step(['make', '-j2'], httpd_src)
    run_step(['make', 'install'], httpd_src)
    binary = install_root / 'bin' / 'httpd'
    if not binary.is_file():
        raise RuntimeError('built httpd binary missing from the install tree')
    if binary.stat().st_size > MAX_BINARY_BYTES:
        raise RuntimeError('built httpd binary exceeds the size bound')
    return binary


def dep_tree(session_dir, name):
    """Extract one dependency pin and return its configured source tree."""
    pins_map = json.loads((ROOT / 'tests/kvm/artifacts.json').read_text())
    extract_pinned(session_dir, DEP_ROOTS[name] + '.tar.' + DEP_EXTENSIONS[name],
                   pins_map[DEP_PINS[name]])
    return session_dir / DEP_ROOTS[name]


def srclib_dir(session_dir, httpd_src, name):
    """Stage one dependency tree inside httpd's srclib (as httpd expects)."""
    srclib = httpd_src / 'srclib'
    srclib.mkdir(exist_ok=True)
    extracted = dep_tree(session_dir, name)
    target = srclib / name
    shutil.move(str(extracted), str(target))
    return target


def main(argv_key=None):
    DEST.mkdir(parents=True, exist_ok=True)
    key = argv_key or DEFAULT_PIN
    if key not in PIN_KEYS:
        raise SystemExit(f'unknown artifact key: {key} ({PIPE.join(PIN_KEYS)})')
    global ARTIFACT
    ARTIFACT = key
    pins_map = json.loads((ROOT / 'tests/kvm/artifacts.json').read_text())
    try:
        pins = pins_map[key]
    except KeyError:
        raise SystemExit(f"artifacts.json has no {key} pin")
    if not pins['url'].startswith('https://'):
        raise SystemExit('httpd url pin is not an https source: a mutable or '
                         'cleared reference is rejected')
    if len(pins['sha256']) != 64 or set(pins['sha256']) - set('0123456789abcdef'):
        raise SystemExit('httpd source pin is not a sha256 digest')

    host = platform.system()
    machine = platform.machine()
    if (host, machine) != ('Linux', 'x86_64'):
        return record(ledger_outcome(
            key, f"build host is {host}/{machine}; the binary build runs on the "
            "disposable hosted-KVM runner path", 'X-PLATFORM'))
    if shutil.which('gcc') is None and shutil.which('clang') is None:
        return record(ledger_outcome(key, 'no C compiler toolchain', 'X-BUILD'))
    if shutil.which('make') is None or shutil.which('awk') is None:
        return record(ledger_outcome(key, 'missing make/awk build tooling', 'X-BUILD'))

    with tempfile.TemporaryDirectory(prefix=BUILD_PREFIX + '-') as session:
        session_dir = Path(session)
        failure_note = ''
        try:
            httpd_src = extract_pinned(session_dir, key + '.tar.gz', pins)
            binary = build_from_source(session_dir, httpd_src)
        except RuntimeError as failure:
            failure_note = str(failure)[:500]
            return record(ledger_outcome(key, failure_note, 'X-BUILD'),
                          reason=failure_note)
        except subprocess.SubprocessError as failure:
            failure_note = f"subprocess {failure}"[:500]
            return record(ledger_outcome(key, failure_note, 'X-BUILD'),
                          reason=failure_note)
        staged = DEST / PIN_KEYS[key]
        staged.write_bytes(binary.read_bytes())
        staged.chmod(0o755)
        from build_php_cgi import elf_interpreter, library_inventory, require_x86_64_elf
        require_x86_64_elf(staged.read_bytes())
        libraries = library_inventory(staged)
        # Stage the whole ldd closure durably under DEST: the inventory paths
        # live in this session's TemporaryDirectory (deleted on return), and
        # the runner image packs these sources AFTER the lane exits. Digests
        # differ per key (distinct apr/pcre builds), so stage per key.
        libs_dir = DEST / f'httpd-libs-{key}'
        if libs_dir.is_dir():
            shutil.rmtree(str(libs_dir))
        libs_dir.mkdir(parents=True, exist_ok=True)
        interp = elf_interpreter(staged)
        if interp is not None:
            if not Path(interp).is_file():
                return record(ledger_outcome(
                    key, f"ELF interpreter {interp} is missing on the build host",
                    'X-BUILD'))
            libraries[Path(interp).name] = {
                'sha256': digest(Path(interp).read_bytes()),
                'path': interp,
            }
            libraries = dict(sorted(libraries.items()))
        for name, entry in libraries.items():
            staged_library = libs_dir / name
            staged_library.write_bytes(Path(entry['path']).read_bytes())
            staged_library.chmod(0o755)
            entry['path'] = str(staged_library)
        conf_path = DEST / 'httpd-scenario.conf'
        conf_path.write_bytes(HTTPD_CONF)
        return record('OBTAINED',
                      staged=str(staged),
                      source_sha256=digest((DEST / (key + '.tar.gz')).read_bytes()),
                      apr_sha256=str(pins_map[DEP_PINS['apr']]['sha256']),
                      apr_util_sha256=str(pins_map[DEP_PINS['apr-util']]['sha256']),
                      pcre_sha256=str(pins_map[DEP_PINS['pcre']]['sha256']),
                      binary_sha256=digest(staged.read_bytes()),
                      libraries={name: entry['sha256'] for name, entry in libraries.items()},
                      library_paths={name: entry['path'] for name, entry in libraries.items()},
                      config_sha256=digest(conf_path.read_bytes()),
                      negative_control=('httpd-2.4.51; 2.4.50 is refused as a control '
                                        '(incomplete fix, CVE-2021-42013)'))


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else None)
