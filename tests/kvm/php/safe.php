<?php
// Patched negative control for issue #17. Byte-for-byte it receives the SAME
// request as the vulnerable fixture, but the body is treated strictly as inert
// data: it is never evaluated, executed, included, or passed to a shell. The
// identical exploit payload therefore cannot run any attacker code and cannot
// write the RCE sentinel. The handler only reports the input length, so a
// successful command execution can never be mistaken for this safe reply.
$body = stream_get_contents(STDIN);
echo 'safe:' . strlen($body);
