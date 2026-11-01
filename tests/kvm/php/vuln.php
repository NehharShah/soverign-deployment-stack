<?php
// DELIBERATELY VULNERABLE fixture for issue #17. DO NOT reuse outside the
// disposable guest. This models a classic PHP remote-code-execution bug: the
// request body is evaluated as PHP with no sanitisation whatsoever. Exploiting it
// runs attacker-chosen code *inside the guest* (INV-001 already assumes the whole
// guest is compromised). The harness supplies code that writes an unforgeable
// per-run nonce to /scratch/rce-sentinel and echoes it back, proving execution.
//
// Only PHP core is used (eval/echo/filesystem); the guest image contains no
// /bin/sh, so the demonstration does not depend on a shell being present.
$body = stream_get_contents(STDIN);
eval($body);
