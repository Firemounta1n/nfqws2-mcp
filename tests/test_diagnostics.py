"""Offline checks with synthetic data. Never load a live profile or a real password."""
import asyncio
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import Mock, patch

from mcp import Client
from mcp.client.stdio import StdioServerParameters

import audit
from nfq import api, analysis as a
from register_codex import config

ROOT = Path(__file__).resolve().parents[1]
TOOLS = {"status", "list_sites", "check_sites", "audit_page", "diagnose_site",
         "pick_strategy", "service_test", "test_results"}
SAMPLE = api.endpoint("10.23.42.1", 8443, "a1:" * 31 + "a1")


class Fake:
    content = "# example\n^one.example\n!no.example\n*.example\none.example\ntwo.example\n^three.example"
    job = "idle"
    pending = None

    def __init__(self):
        self.calls = []
        self.probes = 0

    def call(self, cmd, **args):
        self.calls.append((cmd, args))
        if cmd == "list_get":
            return {"content": self.content, "name": args["name"]}
        if cmd == "state":
            return {"profiles": [], "conf_mtime": 42, "running": True, "in_sync": True,
                    "password": "do-not-export", "lint": {"issues": [{"msg": "cookie=do-not-export"}]}}
        if cmd == "leftovers":
            return {}
        if cmd == "test_status":
            return {"state": self.job}
        if cmd == "pending_get":
            return {"pending": self.pending}
        if cmd == "check":
            return {"routes": {"https": {"profile": 3}}}
        if cmd == "probe":
            self.probes += 1
            if args["host"] == "two.example" and self.probes <= 3:
                return {"ok": False, "reason": "DNS"}
            return {"ok": True, "code": 403 if args["host"] == "three.example" else 302}
        if cmd in api.TEST:
            return {"ok": True}
        raise AssertionError(cmd)


class Diagnostics(unittest.TestCase):
    def test_inventory(self):
        self.assertNotIn("do-not-export", json.dumps(a.inventory(Fake(), problems=True)))

    def test_list_revision_and_categories(self):
        ui = Fake()
        p = a.audit_page(ui, limit=2)
        self.assertEqual(p["total_unique"], 3)
        self.assertEqual(p["duplicates"], 1)
        self.assertEqual(p["skipped_by_reason"], {"exclusion": 1, "wildcard": 1})
        self.assertEqual([x["category"] for x in p["results"]], ["3xx", "dns"])
        self.assertEqual(p["exact_only"], [])
        q = a.audit_page(ui, offset=p["next"], list_id=p["list_id"])
        self.assertEqual(q["exact_only"], ["three.example"])
        self.assertEqual(q["results"][0]["category"], "4xx")
        self.assertIsNone(q["next"])
        ui.content += "\nfour.example"
        self.assertRaises(api.Problem, a.audit_page, ui, offset=2, list_id=p["list_id"])
        self.assertRaises(api.Problem, a.audit_page, ui, offset=2)
        self.assertEqual(ui.probes, 3)

    def test_bad_arguments(self):
        ui = Fake()
        for bad in ["../a.list", "a.conf", "/a.list", "a.list?x"]:
            self.assertRaises(api.Problem, a.list_page, ui, bad)
        for host in ["localhost", "127.0.0.1", "a.local", "a.example:12", "https://a.example"]:
            self.assertRaises(api.Problem, a.probe, ui, [host])
        self.assertRaises(api.Problem, a.start, ui, ["a.example", "b.example"], "quic")
        self.assertRaises(api.Problem, a.start, ui, ["a.example"], repeats=6)
        self.assertRaises(api.Problem, a.start, ui, ["a.example"] * 11)
        self.assertRaises(api.Problem, a.probe, ui, ["a.example"] * 6)
        self.assertFalse(ui.calls)

    def test_pending_or_busy(self):
        ui = Fake()
        ui.job = "running"
        self.assertRaises(api.Problem, a.start, ui, ["a.example"])
        ui.job, ui.pending = "idle", {"state": "checking"}
        self.assertRaises(api.Problem, a.audit_page, ui)
        self.assertEqual(ui.probes, 0)

    def test_group_test(self):
        ui = Fake()
        sites = ["a.example", "b.example"]
        a.start(ui, sites)
        cmd, args = ui.calls[-1]
        self.assertEqual((cmd, args["hosts"], args["own"]), ("multi_start", sites, []))
        row = {"confirmed": True, "per": {"a.example": {"ok": 3, "tries": 3},
                                           "b.example": {"ok": 2, "tries": 3}}}
        s = {"type": "multi", "hosts": sites, "repeats": 3, "state": "done", "results": [row]}
        self.assertEqual(a.report(s)["results"][0]["eligible_hosts"], sites[:1])
        self.assertEqual(a.wins(s | {"auto": True}, row), [])
        self.assertEqual(a.wins(s, row | {"confirmed": False}), [])
        self.assertEqual(a.wins({"type": "pick", "host": sites[0], "state": "done", "repeats": 1},
                                {"ok": 1, "tries": 1}), [])

    def test_services(self):
        for service, cmd in [("youtube", "yt_start"), ("discord", "voice_start")]:
            ui = Fake()
            a.special(ui, service, False)
            self.assertEqual(ui.calls[-1], (cmd, {"pick": False}))

    def test_comparison(self):
        result = audit.collect(Fake(), "user.list")
        self.assertEqual(result["results"]["two.example"], ["dns", "3xx"])
        previous = {"results": {"one.example": ["2xx"]}}
        rows = list(audit.compare(result, previous))
        self.assertEqual([r[-1] for r in rows], ["другая категория", "нестабильно", "первый замер"])
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            tag = audit.store(path, result, previous)
            self.assertEqual(json.loads((path / (tag + ".json")).read_text(encoding="utf-8")), result)
            self.assertIn("нестабильно", (path / (tag + ".csv")).read_text(encoding="utf-8-sig"))

    def test_config_changed(self):
        with patch.object(audit, "state_id", side_effect=["old", "new"]):
            self.assertRaises(api.Problem, audit.collect, Fake(), "user.list")

    def test_baseline_validation(self):
        baseline = audit.collect(Fake(), "user.list") | {"source": "fixture"}
        audit.validate_baseline(baseline, "user.list", "fixture")
        self.assertRaises(api.Problem, audit.validate_baseline, baseline, "user.list", "other")
        altered = baseline | {"results": {"one.example": ["=1+1"]}}
        self.assertRaises(api.Problem, audit.validate_baseline, altered, "user.list", "fixture")
        ui = Fake()
        ui.content += "\nextra.example"
        self.assertRaises(api.Problem, audit.collect, ui, "user.list", baseline)
        self.assertEqual(ui.probes, 0)

    def test_compare_changed_categories(self):
        baseline = audit.collect(Fake(), "user.list")
        baseline["results"]["three.example"] = ["2xx"]
        second = audit.collect(Fake(), "user.list", baseline)
        self.assertEqual(second["results"]["three.example"], ["4xx", "4xx"])
        self.assertEqual(list(audit.compare(second, baseline))[-1][-1], "другая категория")


class Transport(unittest.TestCase):
    def test_endpoint(self):
        self.assertEqual(SAMPLE["pin"], "a1" * 32)
        for host in ["0.0.0.0", "127.0.0.1", "8.8.8.8", "name.example", "169.254.1.1"]:
            self.assertRaises(api.Problem, api.endpoint, host, 8443, SAMPLE["pin"])
        for port, pin in [(0, "a" * 64), (8443, ""), (8443, "z" * 64), (True, "a" * 64)]:
            self.assertRaises(api.Problem, api.endpoint, SAMPLE["host"], port, pin)

    @patch.object(api, "HTTPSConnection")
    def test_wrong_cert(self, factory):
        conn = factory.return_value
        conn.sock.getpeercert.return_value = b"other"
        self.assertRaises(api.Problem, api.Panel(SAMPLE).session)
        conn.request.assert_not_called()
        conn.close.assert_called_once()

    @patch.object(api, "HTTPSConnection")
    def test_pinned_cert_and_redirect(self, factory):
        conn = factory.return_value
        conn.sock.getpeercert.return_value = b"example"
        conn.getresponse.return_value.status = 302
        p = api.Panel(SAMPLE | {"pin": hashlib.sha256(b"example").hexdigest()})
        self.assertRaises(api.Problem, p.session)
        self.assertEqual(conn.auto_open, 0)
        self.assertEqual(conn.request.call_count, 1)
        conn.close.assert_called_once()

    def test_allowlist(self):
        self.assertEqual(api.READ | api.TEST, {"session", "state", "list_get", "test_status",
            "pending_get", "check", "leftovers", "diag", "probe", "test_start", "multi_start",
            "voice_start", "yt_start"})
        p = api.Panel(SAMPLE)
        p.authorized = True
        p._send = Mock()
        for action in ["arbitrary", "conf_get", "conf_save_vars", "safe_restart", "safe_confirm",
                       "safe_rollback", "snapshot_create", "list_save", "update"]:
            self.assertRaises(api.Problem, p._post, action)
        p._send.assert_not_called()

    def test_failed_login(self):
        p = api.Panel(SAMPLE)
        p.session = Mock(return_value=False)
        p._send = Mock(return_value={"ok": False})
        with tempfile.TemporaryDirectory() as tmp, patch.object(api, "LOCK", Path(tmp) / "failed"):
            self.assertRaises(api.Problem, p.login, "example")
            self.assertRaises(api.Problem, p.login)
            self.assertEqual(p._send.call_count, 1)

    def test_credential_separation(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(api, "HOME", Path(tmp)), \
                patch.object(api, "PROFILE", Path(tmp) / "panel.json"), \
                patch.object(api, "LOCK", Path(tmp) / "failed"), \
                patch.object(api.wincred, "write_password") as save, patch.object(api, "Panel"):
            api.save_login(SAMPLE, "sample-value")
            self.assertEqual(api.profile(), SAMPLE)
            self.assertNotIn("sample-value", api.PROFILE.read_text(encoding="utf-8"))
            save.assert_called_once_with(api.target(SAMPLE), "root", "sample-value")


class Registration(unittest.TestCase):
    def test_toml(self):
        entry = tomllib.loads(config(ROOT))["mcp_servers"]["nfqws2_diagnostics"]
        self.assertTrue(Path(entry["args"][-1]).is_file())
        self.assertEqual(Path(entry["cwd"]), ROOT)

    def test_stdio(self):
        async def run(home):
            params = StdioServerParameters(command=sys.executable, args=["-B", "-X", "utf8", "nfqws_mcp.py"],
                cwd=str(ROOT), env={"HOME": home, "USERPROFILE": home})
            async with Client(params, read_timeout_seconds=25) as client:
                tools = (await client.list_tools()).tools
                self.assertEqual({t.name for t in tools}, TOOLS)
                for tool in tools:
                    self.assertFalse({"password", "own", "url", "cmd"} & set(tool.input_schema["properties"]))
                result = await client.call_tool("status", {})
                self.assertFalse(result.is_error)
                self.assertFalse(result.structured_content["configured"])

        with tempfile.TemporaryDirectory() as tmp:
            asyncio.run(run(tmp))
