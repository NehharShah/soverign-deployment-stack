"""Validate host strace observations; this is test evidence, not authorization."""
import hashlib
import ipaddress
import re

END = r'\) = (?:0|-1 EINPROGRESS \(Operation now in progress\))'
V4 = re.compile(r'([0-9]+)[ \t]+connect\([0-9]+, \{sa_family=AF_INET, sin_port=htons\(([0-9]+)\), '
                r'sin_addr=inet_addr\("([^"]+)"\)\}, 16' + END)
V6 = re.compile(r'([0-9]+)[ \t]+connect\([0-9]+, \{sa_family=AF_INET6, sin6_port=htons\(([0-9]+)\), '
                r'sin6_flowinfo=htonl\(0\), inet_pton\(AF_INET6, "([^"]+)", &sin6_addr\), '
                r'sin6_scope_id=0\}, 28' + END)


def validate(data, address, count):
    if len(data) > 65536 or count < 0:
        raise RuntimeError('Invalid or oversized dial trace')
    host, port = address
    expected = (str(ipaddress.ip_address(host)), port)
    records = []
    for line in data.decode('ascii').splitlines():
        match = V4.fullmatch(line) or V6.fullmatch(line)
        if match is None:
            raise RuntimeError('Unknown, incomplete or failed connect trace record')
        tid, observed_port, observed_host = match.groups()
        actual = (str(ipaddress.ip_address(observed_host)), int(observed_port))
        if actual != expected:
            raise RuntimeError('Unapproved connect syscall observed')
        records.append(dict(tid=int(tid), destination=actual[0], port=actual[1]))
    if len(records) != count:
        raise RuntimeError('Dial trace count does not match admitted operations')
    return dict(connect_calls=len(records), approved_destination=expected[0], approved_port=port,
                sha256=hashlib.sha256(data).hexdigest(), bytes=len(data), records=records)
