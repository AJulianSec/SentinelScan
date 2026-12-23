import importlib.util
import tempfile
import unittest
import asyncio
import json
import socket
import struct
import threading
import time
from unittest import mock
from pathlib import Path


spec = importlib.util.spec_from_file_location(
    "sentinelscan",
    Path(__file__).with_name("SentinelScan.py"),
)
sentinelscan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sentinelscan)


class SentinelScanTests(unittest.TestCase):
    def test_parser_accepts_documented_formats(self):
        parser = sentinelscan.build_parser()
        for report_format in ("txt", "json", "csv", "html", "both", "all"):
            args = parser.parse_args(["--target", "localhost", "--format", report_format])
            self.assertEqual(args.format, report_format)

    def test_validate_port(self):
        self.assertTrue(sentinelscan.validate_port(1))
        self.assertTrue(sentinelscan.validate_port(65535))
        self.assertFalse(sentinelscan.validate_port(0))
        self.assertFalse(sentinelscan.validate_port(65536))
        self.assertFalse(sentinelscan.validate_port("80"))

    def test_parse_banner_service_version(self):
        service, version = sentinelscan.parse_banner_service_version("OpenSSH_6.7")
        self.assertEqual(service, "openssh")
        self.assertEqual(version, "6.7")

    def test_version_matches_substring_and_ranges(self):
        self.assertTrue(sentinelscan.version_matches("6.7", "6."))
        self.assertTrue(sentinelscan.version_matches("6.7", ">=6.0,<7.0"))
        self.assertFalse(sentinelscan.version_matches("7.4", ">=6.0,<7.0"))
        self.assertTrue(sentinelscan.version_matches("6.7", ">6.0,<7.0"))
        self.assertTrue(sentinelscan.version_matches("6.7", "<7.0"))
        self.assertFalse(sentinelscan.version_matches("7.0", "<7.0"))

    def test_csv_banner_formula_is_neutralized(self):
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "report.txt"
            payload = {
                "target": "localhost",
                "ip": "127.0.0.1",
                "duration": 0.1,
                "ports": {"tcp/80": {"open": True, "banner": "=HYPERLINK(\"https://example.com\")"}},
                "vuln_matches": [],
            }
            csv_path = sentinelscan.write_csv_report(payload, report)
            csv_text = csv_path.read_text(encoding="utf-8")
            self.assertIn("'=HYPERLINK", csv_text)

    def test_csv_banner_leading_whitespace_formula_is_neutralized(self):
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "report.txt"
            payload = {
                "target": "localhost",
                "ip": "127.0.0.1",
                "duration": 0.1,
                "ports": {"tcp/80": {"open": True, "banner": "  =SUM(1,1)"}},
                "vuln_matches": [],
            }
            csv_path = sentinelscan.write_csv_report(payload, report)
            csv_text = csv_path.read_text(encoding="utf-8")
            self.assertIn("'  =SUM", csv_text)

    def test_vulnerability_requires_service_and_version(self):
        matches = sentinelscan.vuln_analysis_from_banners_txt(
            {"tcp/22": "OpenSSH_6.7", "tcp/80": "nginx/1.27.0"}
        )
        self.assertTrue(matches)
        self.assertTrue(all(match["service"] == "openssh" for match in matches))

    def test_json_report_writes_valid_json(self):
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "report.txt"
            payload = {
                "target": "localhost",
                "ip": "127.0.0.1",
                "duration": 0.1,
                "ports": {},
                "vuln_matches": [],
            }
            json_path = sentinelscan.write_json_report(payload, report)
            self.assertTrue(json_path.exists())
            import json

            loaded = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(loaded["target"], "localhost")

    def test_csv_report_writes_port_status(self):
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "report.txt"
            payload = {
                "target": "localhost",
                "ip": "127.0.0.1",
                "duration": 0.1,
                "ports": {
                    "tcp/22": {"open": True, "banner": "OpenSSH_6.7"},
                    "udp/53": {"open": False, "banner": "open|filtered"},
                },
                "vuln_matches": [],
            }
            csv_path = sentinelscan.write_csv_report(payload, report)
            csv_text = csv_path.read_text(encoding="utf-8")
            self.assertIn("tcp,22,open,OpenSSH_6.7", csv_text)
            self.assertIn("udp,53,open|filtered,open|filtered", csv_text)

    def test_html_report_is_standalone_and_escaped(self):
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "report.txt"
            payload = {
                "target": "<localhost>",
                "ip": "127.0.0.1",
                "duration": 0.1,
                "ports": {"tcp/80": {"open": True, "banner": "<Nginx>"}},
                "vuln_matches": [],
            }
            html_path = sentinelscan.write_html_report(payload, report)
            html_text = html_path.read_text(encoding="utf-8")
            self.assertIn("&lt;localhost&gt;", html_text)
            self.assertIn("&lt;Nginx&gt;", html_text)

    def test_reports_sort_ports_numerically(self):
        # Regression: string sorting put tcp/110 before tcp/22.
        keys = ["tcp/445", "tcp/22", "udp/53", "tcp/110", "tcp/3306"]
        self.assertEqual(sorted(keys, key=sentinelscan._port_sort_key),
                         ["tcp/22", "tcp/110", "tcp/445", "tcp/3306", "udp/53"])
        with tempfile.TemporaryDirectory() as directory:
            payload = {"target": "t", "ip": "127.0.0.1", "duration": 0.1, "vuln_matches": [],
                       "ports": {k: {"open": True, "banner": None} for k in keys}}
            html_text = sentinelscan.write_html_report(payload, Path(directory) / "r.txt").read_text(encoding="utf-8")
            self.assertLess(html_text.index("<td>22</td>"), html_text.index("<td>110</td>"))
            csv_lines = sentinelscan.write_csv_report(payload, Path(directory) / "r.txt").read_text(encoding="utf-8").splitlines()
            self.assertEqual([line.split(",")[1] for line in csv_lines[1:]], ["22", "110", "445", "3306", "53"])

    def test_mysql_handshake_becomes_readable_banner(self):
        # Regression: the binary MySQL greeting was shown as raw bytes.
        handshake = b"J\x00\x00\x00\n8.0.43\x00\x0b\x00\x00\x00Jd.=\x01n\x00r<rT*x\xff\xff"
        self.assertEqual(sentinelscan._clean_banner(handshake), "MySQL 8.0.43")
        mariadb = b"Y\x00\x00\x00\n5.5.5-10.11.6-MariaDB\x00\x01\x02"
        self.assertEqual(sentinelscan._clean_banner(mariadb), "MariaDB 5.5.5-10.11.6")
        self.assertEqual(sentinelscan.parse_banner_service_version("MySQL 8.0.43"), ("mysql", "8.0.43"))

    def test_text_banners_are_single_line_and_bounded(self):
        self.assertEqual(sentinelscan._clean_banner(b"SSH-2.0-OpenSSH_9.6\r\n"), "SSH-2.0-OpenSSH_9.6")
        self.assertEqual(sentinelscan._clean_banner(b"220 ftp\x00\x01 ready\r\n"), "220 ftp ready")
        self.assertLessEqual(len(sentinelscan._clean_banner(b"A" * 5000)), sentinelscan.MAX_BANNER_LENGTH)

    def test_output_never_crashes_on_legacy_console_encoding(self):
        # Regression: the rich spinner raised UnicodeEncodeError on cp1252.
        import io, sys
        stream = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
        original = sys.stdout
        try:
            sys.stdout = stream
            sentinelscan._configure_output_encoding()
            print("\u280b scanning", file=stream)
        finally:
            sys.stdout = original
        stream.flush()
        self.assertIn(b"? scanning", stream.buffer.getvalue())


    def test_concurrency_option_is_really_used(self):
        # Regression: asyncio.to_thread capped the pool at min(32, CPUs + 4) threads.
        def slow_check(ip, port, timeout):
            time.sleep(0.3)
            return port, False, None
        tasks = [(p, "tcp") for p in range(1, 201)]
        with mock.patch.object(sentinelscan, "_blocking_tcp_check", slow_check):
            start = time.perf_counter()
            results = asyncio.run(sentinelscan._run_port_pool("127.0.0.1", tasks, 1.0, 200))
            elapsed = time.perf_counter() - start
        self.assertEqual(len(results), 200)
        self.assertLess(elapsed, 1.5)  # 200 checks of 0.3 s in parallel; a 32-thread cap needs about 2 s

    def _fake_socket(self, connect_result=0, data=b"", recv_error=None):
        fake = mock.MagicMock()
        fake.__enter__.return_value = fake
        fake.connect_ex.return_value = connect_result
        fake.recv.side_effect = recv_error if recv_error else [data]
        return fake

    def test_tcp_check_with_mocked_sockets(self):
        with mock.patch.object(sentinelscan.socket, "socket", return_value=self._fake_socket(0, b"SSH-2.0-OpenSSH_9.6\r\n")):
            self.assertEqual(sentinelscan._blocking_tcp_check("127.0.0.1", 22, 1.0), (22, True, "SSH-2.0-OpenSSH_9.6"))
        with mock.patch.object(sentinelscan.socket, "socket", return_value=self._fake_socket(10061)):
            self.assertEqual(sentinelscan._blocking_tcp_check("127.0.0.1", 23, 1.0), (23, False, None))
        with mock.patch.object(sentinelscan.socket, "socket", return_value=self._fake_socket(0, recv_error=socket.timeout())):
            self.assertEqual(sentinelscan._blocking_tcp_check("127.0.0.1", 80, 1.0), (80, True, None))
        self.assertEqual(sentinelscan._blocking_tcp_check("127.0.0.1", 0, 1.0), (0, False, None))

    def test_udp_without_answer_is_open_filtered(self):
        fake = mock.MagicMock()
        fake.__enter__.return_value = fake
        fake.recvfrom.side_effect = socket.timeout()
        with mock.patch.object(sentinelscan.socket, "socket", return_value=fake):
            self.assertEqual(sentinelscan._blocking_udp_check("127.0.0.1", 161, 1.0), (161, False, "open|filtered"))

    def test_siem_report_is_one_json_event_per_line(self):
        with tempfile.TemporaryDirectory() as directory:
            payload = {"target": "lab", "ip": "127.0.0.1", "duration": 0.1,
                       "ports": {"tcp/3306": {"open": True, "banner": "MySQL 8.0.43"},
                                 "tcp/22": {"open": True, "banner": "SSH-2.0-OpenSSH_9.6"},
                                 "tcp/23": {"open": False, "banner": None}},
                       "vuln_matches": [{"port": 3306, "service": "mysql", "version_detected": "8.0.43",
                                         "cve_id": "CVE-0000-0000", "cvss": 5.0, "severity": "MEDIUM", "summary": "x"}]}
            path = sentinelscan.write_siem_report(payload, Path(directory) / "r.txt")
            events = [json.loads(line)["sentinelscan"] for line in path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual([(e["event"], e["port"]) for e in events], [("open_port", 22), ("open_port", 3306), ("vulnerability", 3306)])
        self.assertEqual(events[1]["service"], "mysql")
        self.assertEqual(events[2]["severity"], "medium")
        self.assertTrue(all(e["scanner"] == "sentinelscan" and e["ip"] == "127.0.0.1" for e in events))

    def _serve_once(self, reply):
        """Local server that waits for the client to speak and then sends reply."""
        server = socket.create_server(("127.0.0.1", 0))
        received = []

        def run():
            connection, _ = server.accept()
            with connection:
                received.append(connection.recv(1024))
                connection.sendall(reply)
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        self.addCleanup(server.close)
        self.addCleanup(thread.join, 2)
        return server.getsockname()[1], received

    def test_http_probe_reads_server_header(self):
        port, received = self._serve_once(b"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\n\r\n")
        banner = sentinelscan.probe_service("127.0.0.1", port, 1.0)
        self.assertEqual(banner, "nginx/1.18.0 [HTTP]")
        self.assertEqual(sentinelscan.parse_banner_service_version(banner), ("nginx", "1.18.0"))
        self.assertTrue(received[0].startswith(b"HEAD / HTTP/1.0\r\n"))

    def test_rdp_probe_reports_nla(self):
        confirm = bytes.fromhex("030000130ed000001234000200080002000000")
        port, received = self._serve_once(confirm)
        self.assertEqual(sentinelscan._probe_rdp("127.0.0.1", port, 1.0), "RDP service (NLA)")
        self.assertEqual(len(received[0]), received[0][3])  # the TPKT header declares the real length

    def test_smb_probe_reports_dialect_and_signing(self):
        reply = b"\x00\x00\x00\x80\xfeSMB" + b"\x00" * 60 + struct.pack("<HHH", 65, 1, 0x0302) + b"\x00" * 58
        port, received = self._serve_once(reply)
        self.assertEqual(sentinelscan._probe_smb("127.0.0.1", port, 1.0), "SMB 3.0.2 (signing not required)")
        self.assertEqual(struct.unpack(">I", received[0][:4])[0], len(received[0]) - 4)

    def test_probes_only_touch_open_silent_tcp_ports(self):
        results = {"tcp/22": {"open": True, "banner": "OpenSSH_9.6"}, "tcp/80": {"open": True, "banner": None},
                   "tcp/81": {"open": False, "banner": None}, "udp/53": {"open": True, "banner": None}}
        with mock.patch.object(sentinelscan, "probe_service", return_value="nginx [HTTP]") as probe:
            asyncio.run(sentinelscan.probe_silent_ports("127.0.0.1", results, 1.0, 10))
        probe.assert_called_once_with("127.0.0.1", 80, 1.0)
        self.assertEqual(results["tcp/80"]["banner"], "nginx [HTTP]")
        self.assertFalse(sentinelscan.build_parser().parse_args([]).probes)


if __name__ == "__main__":
    unittest.main()
