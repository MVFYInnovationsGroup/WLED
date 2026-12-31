# SPDX-License-Identifier: EUPL-1.2
"""The first name lookup holds lwIP's core lock (wled00/asyncDNS.h).

Without it a board aborts and restarts without end. Only a board can show
that the lock is enough: this keeps the call and its lock together."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class DnsLock(unittest.TestCase):
    def test_every_raw_lookup_is_locked(self):
        source = (ROOT / "wled00/asyncDNS.h").read_text()
        calls = re.findall(r"= dns_gethostbyname\(", source)
        locked = re.findall(
            r"#if LWIP_TCPIP_CORE_LOCKING\n\s*LOCK_TCPIP_CORE\(\);\n#endif\n"
            r"[^\n]*= dns_gethostbyname\([^;]*;\n"
            r"#if LWIP_TCPIP_CORE_LOCKING\n\s*UNLOCK_TCPIP_CORE\(\);\n#endif", source)
        self.assertEqual((len(calls), len(locked)), (1, 1))
        self.assertIn("#include <lwip/tcpip.h>", source)

    def test_nothing_else_makes_a_raw_lookup(self):
        users = [p.name for p in (ROOT / "wled00").rglob("*") if p.suffix in (".h", ".cpp")
                 and re.search(r"\bdns_gethostbyname\s*\(", p.read_text(errors="replace"))]
        self.assertEqual(users, ["asyncDNS.h"])


if __name__ == "__main__":
    unittest.main()
