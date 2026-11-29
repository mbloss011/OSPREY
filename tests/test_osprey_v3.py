import json, sys, tempfile, threading, unittest, urllib.request, urllib.error
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from osprey import __version__
from osprey.charter import Charter
from osprey.config import Config
from osprey.audit import AuditLedger
from osprey.errors import CharterError, ValidationError
from osprey.killswitch import KillSwitch
from osprey.tools.xdp_monitor import XdpMonitor
from osprey.tools import uploads, bot_swarm, auth_spray
import importlib.util as _ilu
_spec = _ilu.spec_from_file_location("osprey_edge_loader", str(Path(__file__).resolve().parents[1] / "edge" / "loader.py"))
_loader = _ilu.module_from_spec(_spec); _spec.loader.exec_module(_loader)
check_prereqs, attach_cmd, build_object_cmd = _loader.check_prereqs, _loader.attach_cmd, _loader.build_object_cmd

class TestHardening(unittest.TestCase):
    def test_charter_malformed_and_bad_url(self):
        with tempfile.TemporaryDirectory() as d:
            bad = Path(d) / "c.json"; bad.write_text("{not json")
            with self.assertRaises(CharterError): Charter.from_file(bad)
            missing = Path(d) / "nope.json"
            with self.assertRaises(CharterError): Charter.from_file(missing)
        ch = Charter(owner="M", hosts=["example.com"], signed_by="M")
        self.assertFalse(ch.is_enrolled_url("https://example.com:99999/x"))
        self.assertFalse(ch.is_enrolled_url("javascript:alert(1)"))
        self.assertFalse(ch.is_enrolled_url("https://example.com.evil.com/"))
        self.assertTrue(ch.is_enrolled_url("https://EXAMPLE.com./page"))
        self.assertIn("duplicate", " ".join(Charter(owner="M", hosts=["a.com", "A.com"], signed_by="M").validate()))
    def test_config_bad_port(self):
        import os
        os.environ["OSPREY_PORT"] = "not-a-port"
        try:
            with self.assertRaises(ValidationError): Config()
        finally:
            del os.environ["OSPREY_PORT"]
        self.assertIn("loopback", " ".join(Config(bind_host="0.0.0.0").validate()))
    def test_audit_corrupt_never_crashes(self):
        with tempfile.TemporaryDirectory() as d:
            led = AuditLedger(Path(d) / "a.jsonl")
            led.append({"kind": "x"})
            self.assertTrue(led.verify())
            with open(led.path, "a") as f: f.write("not json at all\n")
            self.assertFalse(led.verify())
            with self.assertRaises(ValidationError): led.append({"kind": "y"})
            with self.assertRaises(ValidationError): led.append("not-a-dict")  # type: ignore
    def test_tools_tolerate_bad_input(self):
        self.assertIn("invalid_size", uploads.validate_upload("a.jpg", -5)["issues"])
        self.assertEqual(bot_swarm.analyze_requests([{}, {"ip": "1.1.1.1"}])["total_requests"], 2)
        self.assertEqual(auth_spray.detect_spray([{}])["per_ip_spray"], [])
    def test_killswitch(self):
        ks = KillSwitch(disarm_file="/tmp/does-not-exist-osprey-test")
        self.assertFalse(ks.is_killed("host1"))
        ks.kill("host1"); self.assertTrue(ks.is_killed("host1"))
        ks.clear("host1"); self.assertFalse(ks.is_killed("host1"))

class TestXdpMonitor(unittest.TestCase):
    def _syn(self, n, src="10.0.0.1"):
        return [{"ts": 1000.0 + i * 0.01, "src_ip": src, "dst_port": 80, "protocol": "tcp", "flags": "SYN"} for i in range(n)]
    def test_syn_flood_and_dedupe(self):
        mon = XdpMonitor(window_s=60, syn_threshold=10)
        alerts = []
        for e in self._syn(12): alerts += mon.feed(e)
        self.assertEqual([a["kind"] for a in alerts], ["syn_flood"])
        self.assertEqual(alerts[0]["action_class_proposal"], "A1")
    def test_port_scan(self):
        mon = XdpMonitor(window_s=60, port_scan_threshold=5)
        alerts = []
        for i in range(6):
            alerts += mon.feed({"ts": 1000.0 + i, "src_ip": "10.0.0.2", "dst_port": 1000 + i, "protocol": "tcp", "flags": "SYN"})
        self.assertTrue(any(a["kind"] == "port_scan" for a in alerts))
    def test_benign_and_malformed(self):
        mon = XdpMonitor()
        self.assertEqual(mon.feed({"ts": 1000.0, "src_ip": "10.0.0.3", "dst_port": 443, "protocol": "tcp", "flags": "ACK"}), [])
        self.assertEqual(mon.feed({"ts": "bad", "src_ip": "x"}), [])
        self.assertEqual(mon.feed({"ts": 1000.0, "src_ip": "x", "dst_port": 99999}), [])
        with self.assertRaises(ValueError): XdpMonitor(syn_threshold=0)
    def test_loader(self):
        self.assertIn("tools_present", check_prereqs())
        self.assertIn("clang", build_object_cmd())
        with self.assertRaises(ValueError): attach_cmd("eth0", mode="bogus")
        self.assertIn("eth0", attach_cmd("eth0"))

class TestServer(unittest.TestCase):
    def test_health_version_bad_json_and_auth(self):
        from osprey.server import make_handler
        from http.server import ThreadingHTTPServer
        cfg = Config(api_token="secret-test", bind_port=8775)
        ch = Charter(owner="M", hosts=["example.com"], signed_by="M")
        srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(cfg, ch))
        t = threading.Thread(target=srv.serve_forever, daemon=True); t.start()
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        try:
            with urllib.request.urlopen(base + "/version") as r:
                self.assertEqual(json.loads(r.read())["version"], __version__)
            with urllib.request.urlopen(base + "/health") as r:
                self.assertEqual(json.loads(r.read())["status"], "ok")
            # unauthenticated charter check -> 401
            req = urllib.request.Request(base + "/charter/check", data=b'{"url":"https://example.com"}', method="POST")
            try:
                urllib.request.urlopen(req); self.fail("expected 401")
            except urllib.error.HTTPError as e: self.assertEqual(e.code, 401)
            # bad JSON with token -> 400
            req = urllib.request.Request(base + "/charter/check", data=b'{bad', method="POST",
                                         headers={"Authorization": "Bearer secret-test"})
            try:
                urllib.request.urlopen(req); self.fail("expected 400")
            except urllib.error.HTTPError as e: self.assertEqual(e.code, 400)
            # good, authed
            req = urllib.request.Request(base + "/charter/check", data=b'{"url":"https://example.com"}', method="POST",
                                         headers={"Authorization": "Bearer secret-test"})
            with urllib.request.urlopen(req) as r:
                self.assertTrue(json.loads(r.read())["enrolled"])
        finally:
            srv.shutdown(); srv.server_close()

if __name__ == "__main__":
    unittest.main()

class TestLogo(unittest.TestCase):
    def test_readme_references_logo_and_file_is_png(self):
        root = Path(__file__).resolve().parents[1]
        readme = (root / "README.md").read_text()
        self.assertIn("brand/osprey-logo.png", readme)
        logo = root / "brand" / "osprey-logo.png"
        self.assertTrue(logo.is_file())
        self.assertEqual(logo.read_bytes()[:8], b"\x89PNG\r\n\x1a\n")
        self.assertGreater(logo.stat().st_size, 100_000)
