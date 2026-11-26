import io
import json
import socket
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from packet_builder import demo_frames, dns_query, handshake, tcp, udp, write_pcap, write_pcapng  # noqa: E402
from tools import file_integrity_monitor as fim  # noqa: E402
from tools import password_auditor as pa  # noqa: E402
from tools import pcap_analyzer as pcap  # noqa: E402
from tools import port_scanner as ps  # noqa: E402


class PcapAnalyzerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def analyze(self, frames, fmt="pcap"):
        path = self.tmp / f"t.{fmt}"
        (write_pcap if fmt == "pcap" else write_pcapng)(path, frames)
        return pcap.analyze(path)

    def test_demo_capture_findings(self):
        for fmt in ("pcap", "pcapng"):
            r = self.analyze(demo_frames(), fmt)
            self.assertEqual(len(r.handshakes), 4, fmt)
            self.assertEqual(r.dns_queries, ["example.com", "intranet.cedarcart.local"])
            self.assertIn("GET http://example.com/admin", r.http_requests)
            creds = "\n".join(r.credentials)
            self.assertIn("HTTP Basic auth to example.com: admin:h*****2", creds)
            self.assertIn("HTML form POST to shop.example.com: ali:S*********!", creds)
            self.assertIn("FTP USER to 192.168.1.5: backup", creds)
            self.assertIn("FTP PASS", creds)
            self.assertNotIn("s3cretFTP", creds, "passwords must be masked")
            self.assertEqual(r.protocols["UDP"], 2)

    def test_incomplete_handshake_not_counted(self):
        r = self.analyze([tcp("1.1.1.1", 1, "2.2.2.2", 80, 0x02),
                          tcp("2.2.2.2", 80, "1.1.1.1", 1, 0x14)])      # SYN then RST/ACK
        self.assertEqual(r.handshakes, [])

    def test_handshake_direction(self):
        r = self.analyze(handshake("10.0.0.1", 4444, "10.0.0.2", 22))
        self.assertEqual(r.handshakes, ["10.0.0.1:4444 → 10.0.0.2:22"])

    def test_dns_response_ignored(self):
        resp = bytearray(dns_query("a.com"))
        resp[2] |= 0x80                                               # QR bit = response
        r = self.analyze([udp("8.8.8.8", 53, "10.0.0.1", 5000, bytes(resp))])
        self.assertEqual(r.dns_queries, [])

    def test_bad_file(self):
        bad = self.tmp / "x.pcap"
        bad.write_bytes(b"definitely not a capture file....")
        with self.assertRaises(ValueError):
            pcap.analyze(bad)

    def test_mask(self):
        self.assertEqual(pcap._mask("bob:hunter2"), "bob:h*****2")
        self.assertEqual(pcap._mask("bob:ab"), "bob:**")


class PortScannerTests(unittest.TestCase):
    def test_parse_ports(self):
        self.assertEqual(ps.parse_ports("80, 22,20-23,22"), [20, 21, 22, 23, 80])
        self.assertEqual(ps.parse_ports("25-23"), [23, 24, 25])
        with self.assertRaises(ValueError):
            ps.parse_ports("0,70000")

    def test_finds_open_port_and_banner(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen()
        port = srv.getsockname()[1]

        def serve():
            conn, _ = srv.accept()
            conn.sendall(b"SSH-2.0-OpenSSH_9.6 test\r\n")
            conn.close()
        threading.Thread(target=serve, daemon=True).start()

        closed = socket.socket()
        closed.bind(("127.0.0.1", 0))
        closed_port = closed.getsockname()[1]
        closed.close()

        results = ps.scan("127.0.0.1", [port, closed_port], timeout=1, banner=True)
        srv.close()
        self.assertEqual([r.port for r in results], [port])
        self.assertTrue(results[0].banner.startswith("SSH-2.0"))


class FileIntegrityTests(unittest.TestCase):
    def test_detects_changes(self):
        root = Path(tempfile.mkdtemp())
        (root / "sub").mkdir()
        (root / "a.txt").write_text("hello")
        (root / "sub" / "b.txt").write_text("world")
        (root / "c.txt").write_text("bye")
        base = fim.build_baseline(root)
        self.assertTrue(fim.compare(base, fim.build_baseline(root)).clean)

        (root / "a.txt").write_text("hacked")
        (root / "c.txt").unlink()
        (root / "sub" / "new.sh").write_text("evil")
        rep = fim.compare(base, fim.build_baseline(root))
        self.assertEqual(rep.modified, ["a.txt"])
        self.assertEqual(rep.removed, ["c.txt"])
        self.assertEqual(rep.added, [str(Path("sub") / "new.sh")])

    def test_cli_exit_codes(self):
        root = Path(tempfile.mkdtemp()) / "d"
        root.mkdir()
        (root / "f").write_text("1")
        bl = root.parent / "bl.json"
        with redirect_stdout(io.StringIO()):
            self.assertEqual(fim.main(["baseline", str(root), "-o", str(bl)]), 0)
            self.assertEqual(fim.main(["check", str(root), "-b", str(bl)]), 0)
            (root / "f").write_text("2")
            self.assertEqual(fim.main(["check", str(root), "-b", str(bl)]), 1)
        self.assertIn("f", json.loads(bl.read_text()))

    def test_sha256_known_value(self):
        p = Path(tempfile.mkdtemp()) / "x"
        p.write_bytes(b"abc")
        self.assertEqual(fim.sha256_file(p), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")


class PasswordAuditorTests(unittest.TestCase):
    def test_common_and_variants(self):
        for pw in ("password", "P@ssw0rd", "qwerty123", "letmein2024"):
            self.assertLess(pa.audit(pw).score, 20, pw)

    def test_strong(self):
        a = pa.audit("Tram!Velvet-Okra#Lantern9")
        self.assertEqual(a.rating, "strong")
        self.assertEqual(a.issues, [])

    def test_specific_issues(self):
        issues = " ".join(pa.audit("aaaabcd2019").issues)
        for expected in ("repeats", "sequence", "year", "uppercase", "symbol", "characters"):
            self.assertIn(expected, issues)

    def test_entropy(self):
        self.assertEqual(pa.entropy(""), 0)
        self.assertAlmostEqual(pa.entropy("abcd"), 4 * 4.7004, places=3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
