"""Verify the local project registration and stdio endpoint. Router access is opt-in."""
import argparse
import asyncio
from pathlib import Path
import tomllib

from mcp import Client
from mcp.client.stdio import StdioServerParameters

from register_codex import config


SERVER = "nfqws2_diagnostics"
TOOLS = {"status", "list_sites", "audit_page", "check_sites", "diagnose_site",
         "pick_strategy", "service_test", "test_results"}


class CheckError(Exception):
    """Fixed local messages. Do not echo arbitrary config or panel output."""


def parameters(root):
    expected = tomllib.loads(config(root))["mcp_servers"][SERVER]
    try:
        text = (root / ".codex/config.toml").read_text(encoding="utf-8-sig")
        actual = tomllib.loads(text)["mcp_servers"][SERVER]
    except (OSError, KeyError, TypeError, ValueError):
        raise CheckError("Проверьте .codex/config.toml и запустите register_codex.py.") from None
    if not isinstance(actual, dict) or actual.get("enabled", True) is not True:
        raise CheckError("Проверьте, включён ли сервер nfqws2_diagnostics в проекте.")
    keys = ("command", "args", "cwd")
    if any(actual.get(k) != expected[k] for k in keys):
        raise CheckError("Пути или аргументы отличаются от настроек register_codex.py.")
    if not Path(expected["command"]).is_file():
        raise CheckError("Нет Python в .venv. Запустите install.cmd.")
    # Never execute commands or environment overrides read from an existing TOML file.
    return StdioServerParameters(**{k: expected[k] for k in keys})


async def verify(client, status=False):
    catalog = await client.list_tools()
    if {t.name for t in catalog.tools} != TOOLS:
        raise CheckError("Каталог инструментов отличается от ожидаемого.")
    print(f"Пути проекта и запуск MCP через stdio проверены. Инструментов — {len(TOOLS)}.")
    if not status:
        print("Подключение к роутеру не проверялось.")
        return
    result = await client.call_tool("status", {})
    if result.is_error or not isinstance(result.structured_content, dict):
        raise CheckError("Панель не подтвердила статус. Проверьте подключение в setup.cmd и SETUP.md.")
    data = result.structured_content
    if data.get("configured") is False:
        raise CheckError("Профиль панели отсутствует. Запустите setup.cmd.")
    if type(data.get("running")) is not bool:
        raise CheckError("Неизвестный ответ status.")
    if not data["running"]:
        raise CheckError("Панель доступна, но служба nfqws2 остановлена.")
    if data.get("in_sync") is False or data.get("restart_needed") is True:
        raise CheckError("Панель доступна. Конфигурация службы требует проверки в nfqws2-ui.")
    print("Ответ status получен. Панель доступна, служба nfqws2 работает.")


async def run(status):
    params = parameters(Path(__file__).resolve().parent)
    async with Client(params, read_timeout_seconds=60) as client:
        try:
            return await verify(client, status)
        except CheckError as error:
            # Report local diagnostics after closing the SDK's task group.
            message = str(error)
    raise CheckError(message)


def main():
    parser = argparse.ArgumentParser(description="Проверка локальной установки nfqws2 MCP.")
    parser.add_argument("--status", action="store_true", help="Также запросить статус у настроенной панели")
    args = parser.parse_args()
    try:
        asyncio.run(run(args.status))
    except CheckError as error:
        raise SystemExit(str(error)) from None
    except Exception:
        raise SystemExit("Проверка MCP прервана. Сверьте окружение и регистрацию сервера.") from None


if __name__ == "__main__":
    main()
