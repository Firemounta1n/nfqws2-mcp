"""Installation checks. All MCP responses are synthetic and no connection is opened."""
import asyncio
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

import check_setup as check
from register_codex import config
from setup_panel import bind_entry_editing


class EntryEditingTests(unittest.TestCase):
    def test_ctrl_v_uses_windows_keycode_with_a_cyrillic_keysym(self):
        entry = Mock()
        with patch("setup_panel.tk.Menu"):
            bind_entry_editing(entry)
        shortcut = dict(call.args for call in entry.bind.call_args_list)["<Control-KeyPress>"]

        self.assertEqual(shortcut(SimpleNamespace(keycode=ord("V"), keysym="Cyrillic_em")), "break")
        entry.event_generate.assert_called_once_with("<<Paste>>")

    def test_ctrl_a_selects_all_with_a_cyrillic_keysym(self):
        for secret in (False, True):
            with self.subTest(secret=secret), patch("setup_panel.tk.Menu"):
                entry = Mock()
                bind_entry_editing(entry, secret=secret)
                shortcut = dict(call.args for call in entry.bind.call_args_list)["<Control-KeyPress>"]

                self.assertEqual(shortcut(SimpleNamespace(keycode=ord("A"), keysym="Cyrillic_ef")), "break")
                entry.event_generate.assert_called_once_with("<<SelectAll>>")

    def test_password_context_menu_does_not_offer_copy_or_cut(self):
        entry = Mock()
        with patch("setup_panel.tk.Menu") as menu:
            bind_entry_editing(entry, secret=True)
        commands = {call.kwargs["label"]: call.kwargs["command"]
                    for call in menu.return_value.add_command.call_args_list}
        self.assertEqual(set(commands), {"Вставить", "Выделить всё"})
        commands["Вставить"]()
        entry.event_generate.assert_called_once_with("<<Paste>>")


class SetupTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name) / "Проект MCP"
        exe = self.root / ".venv/Scripts/python.exe"
        exe.parent.mkdir(parents=True)
        exe.touch()
        self.file = self.root / ".codex/config.toml"
        self.file.parent.mkdir()
        self.file.write_text(config(self.root), encoding="utf-8")
        self.client = AsyncMock()
        self.client.list_tools.return_value = SimpleNamespace(
            tools=[SimpleNamespace(name=name) for name in check.TOOLS])

    def test_local_registration(self):
        params = check.parameters(self.root)
        self.assertEqual(Path(params.cwd), self.root)
        self.assertEqual(Path(params.command), self.root / ".venv/Scripts/python.exe")
        self.assertEqual(Path(params.args[-1]), self.root / "nfqws_mcp.py")

    def test_registration_rejected(self):
        self.file.unlink()
        self.assertRaises(check.CheckError, check.parameters, self.root)
        for text in ["[incomplete", "", config(self.root) + "enabled = false\n",
                     config(self.root.parent), config(self.root).replace("python.exe", "wrong.exe")]:
            self.file.write_text(text, encoding="utf-8")
            self.assertRaises(check.CheckError, check.parameters, self.root)

    def test_no_router_by_default(self):
        with redirect_stdout(StringIO()):
            asyncio.run(check.verify(self.client))
        self.client.call_tool.assert_not_awaited()

    def test_missing_tool(self):
        self.client.list_tools.return_value = SimpleNamespace(tools=[])
        self.assertRaises(check.CheckError, asyncio.run, check.verify(self.client, True))
        self.client.call_tool.assert_not_awaited()

    def test_stdio_missing_profile_preserves_setup_hint(self):
        project = Path(__file__).resolve().parents[1]
        home = str(self.root)
        params = check.StdioServerParameters(
            command=sys.executable, args=["-B", "-X", "utf8", "nfqws_mcp.py"],
            cwd=str(project), env={"HOME": home, "USERPROFILE": home})
        with patch.object(check, "parameters", return_value=params), redirect_stdout(StringIO()):
            with self.assertRaisesRegex(check.CheckError, "setup[.]cmd"):
                asyncio.run(check.run(True))

    def test_status_only_and_no_profile_output(self):
        data = {"running": True, "profiles": [{"name": "PRIVATE-VALUE"}]}
        self.client.call_tool.return_value = SimpleNamespace(is_error=False, structured_content=data)
        with redirect_stdout(StringIO()) as output:
            asyncio.run(check.verify(self.client, True))
        self.client.call_tool.assert_awaited_once_with("status", {})
        self.assertNotIn("PRIVATE-VALUE", output.getvalue())

    def test_unavailable_panel_and_service(self):
        for data in [None, {}, {"configured": False}, {"running": False},
                     {"running": True, "in_sync": False}, {"running": True, "restart_needed": True}]:
            self.client.call_tool.return_value = SimpleNamespace(is_error=data is None, structured_content=data)
            with redirect_stdout(StringIO()):
                self.assertRaises(check.CheckError, asyncio.run, check.verify(self.client, True))
