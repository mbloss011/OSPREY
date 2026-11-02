import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from osprey.tools import auth_spray, bot_swarm, uploads, exposure, sessions, logs, backup, api_abuse, brand, incident

class TestV2(unittest.TestCase):
    def test_spray_per_ip_and_distributed(self):
        ev = [{"ip": "1.2.3.4", "user": f"u{i}", "success": False} for i in range(25)]
        ev += [{"ip": f"5.6.7.{i}", "user": "victim", "success": False} for i in range(6)]
        r = auth_spray.detect_spray(ev)
        self.assertEqual(r["per_ip_spray"][0]["ip"], "1.2.3.4")
        self.assertEqual(r["distributed_spray_users"][0]["user"], "victim")
    def test_bot_swarm_probing(self):
        req = [{"ip": "9.9.9.9", "path": f"/x{i}", "status": 404} for i in range(25)]
        r = bot_swarm.analyze_requests(req)
        self.assertEqual(r["high_rate_or_probing_ips"][0]["distinct_404_paths"], 25)
    def test_upload_rules(self):
        self.assertFalse(uploads.validate_upload("shell.php", 100)["ok"])
        self.assertFalse(uploads.validate_upload("photo.php.jpg", 100)["ok"])
        self.assertTrue(uploads.validate_upload("photo.jpg", 100)["ok"])
        self.assertFalse(uploads.validate_upload("big.png", 99 * 1024 * 1024)["ok"])
    def test_exposure_and_sessions(self):
        self.assertTrue(exposure.audit_paths(["/var/www/.env", "/index.html"]))
        self.assertTrue(any(i.startswith("memcached_without_auth") for i in sessions.audit_session_config({"store": "memcached"})["issues"]))
        self.assertFalse(sessions.audit_session_config({"secure_cookie": True, "httponly": True, "samesite": "Strict", "session_rotation_on_login": True})["issues"])
    def test_logs_backup_api_brand_incident(self):
        self.assertEqual(logs.scan_log_lines(["GET /x union select 1"])[0]["pattern"], "sql_injection")
        b = backup.verify_backup({"a.txt": "h1"}, {"a.txt": {"sha256": "h1", "age_days": 2}})
        self.assertTrue(b["ok"])
        a = api_abuse.analyze_api([{"token": "t", "ip": "1.1.1.1", "status": 404, "object_id": str(i)} for i in range(60)])
        self.assertEqual(a["enumeration"][0]["distinct_ids"], 60)
        br = brand.check_page("evil.example", '<form><input type="password"></form> MyBrand', "MyBrand", ["mybrand.com"])
        self.assertTrue(br["impersonation_suspect"])
        self.assertFalse(brand.check_page("mybrand.com", '<form><input type="password"></form> MyBrand', "MyBrand", ["mybrand.com"])["impersonation_suspect"])
        self.assertTrue(any(s["action_class"] == "A4" for s in incident.playbook("data_exfiltration_suspect")["steps"]))

if __name__ == "__main__":
    unittest.main()
