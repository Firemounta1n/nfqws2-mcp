"""Optional, project-local Codex registration. Never overwrites an existing file."""
import json
from pathlib import Path


def config(root):
    def path(name):
        return json.dumps((root / name).as_posix(), ensure_ascii=False)

    return f"""[mcp_servers.nfqws2_diagnostics]
command = {path(".venv/Scripts/python.exe")}
args = ["-B", "-X", "utf8", {path("nfqws_mcp.py")}]
cwd = {path(".")}
startup_timeout_sec = 30
tool_timeout_sec = 240
"""


def main():
    root = Path(__file__).resolve().parent
    if not (root / ".venv/Scripts/python.exe").is_file():
        raise SystemExit("Сначала запустите install.cmd.")
    target = root / ".codex/config.toml"
    content = config(root)
    target.parent.mkdir(exist_ok=True)
    try:
        with target.open("x", encoding="utf-8") as file:
            file.write(content)
    except FileExistsError:
        print("Файл уже существует. Проверьте раздел вручную.\n\n" + content)
    else:
        print("Создан только проектный файл .codex/config.toml. Откройте эту папку в Codex.")


if __name__ == "__main__":
    main()
