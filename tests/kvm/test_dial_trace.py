"""Observer regressions: missing or unapproved kernel records cannot pass."""
import unittest
from dial_trace import validate

V4 = b'123 connect(4, {sa_family=AF_INET, sin_port=htons(8080), sin_addr=inet_addr("127.0.0.1")}, 16) = -1 EINPROGRESS (Operation now in progress)\n'
V6 = b'124 connect(4, {sa_family=AF_INET6, sin6_port=htons(8081), sin6_flowinfo=htonl(0), inet_pton(AF_INET6, "::1", &sin6_addr), sin6_scope_id=0}, 28) = 0\n'

class DialTraceTests(unittest.TestCase):
    def test_observes_exact_ipv4_and_ipv6_attempts(self):
        self.assertEqual(validate(V4, ('127.0.0.1',8080),1)['connect_calls'],1)
        self.assertEqual(validate(V4.replace(b'123 connect', b'123   connect'), ('127.0.0.1',8080),1)['connect_calls'],1)
        self.assertEqual(validate(V6, ('::1',8081),1)['connect_calls'],1)
        self.assertEqual(validate(b'', ('::1',8081),0)['connect_calls'],0)

    def test_missing_extra_wrong_address_and_wrong_port_fail(self):
        for data, address, count in [(b'',('127.0.0.1',8080),1), (V4*2,('127.0.0.1',8080),1),
                                     (V4,('127.0.0.2',8080),1),(V4,('127.0.0.1',8081),1),
                                     (V4.replace(b'127.0.0.1',b'169.254.169.254'),('127.0.0.1',8080),1)]:
            with self.assertRaises(RuntimeError):
                validate(data,address,count)

    def test_unknown_incomplete_or_failed_trace_cannot_be_ignored(self):
        for data in [b'not a trace\n', V4[:-10], V4+b'unknown\n',
                     V4.replace(b'EINPROGRESS (Operation now in progress)',b'ECONNREFUSED (Connection refused)'),
                     b'123 connect(4, {sa_family=AF_UNIX, sun_path="/other"}, 10) = 0\n', b'x'*65537]:
            with self.assertRaises(RuntimeError):
                validate(data,('127.0.0.1',8080),1)
