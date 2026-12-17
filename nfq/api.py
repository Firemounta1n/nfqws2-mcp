"""Single-origin client for nfqws2-ui. No secrets in RPC arguments, stdout or logs."""
from __future__ import annotations

import hashlib
import hmac
from http.client import HTTPSConnection, HTTPException
from http.cookies import SimpleCookie
import ipaddress
import json
import re
import ssl
from pathlib import Path

from . import wincred

HOME = Path.home() / ".nfqws2-mcp"
PROFILE = HOME / "panel.json"
LOCK = HOME / "login-failed"
SETUP = "Откройте setup.cmd и выполните вход локально."
READ = frozenset({"session", "state", "list_get", "test_status", "pending_get", "check", "leftovers"})
TEST = frozenset({"diag", "probe", "test_start", "multi_start", "voice_start", "yt_start"})
LAN = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


class Problem(Exception):
    """Only locally generated, safe-to-display messages."""


def endpoint(host: str, port: int, pin: str) -> dict:
    try:
        addr = ipaddress.IPv4Address(host.strip())
    except (ValueError, AttributeError):
        raise Problem("Введите локальный IPv4 роутера без порта и протокола.") from None
    if not any(addr in net for net in LAN):
        raise Problem("Нужен адрес из локальной сети RFC 1918.")
    if type(port) is not int or not 1 <= port <= 65535:
        raise Problem("Некорректный порт HTTPS.")
    if not isinstance(pin, str):
        raise Problem("Укажите отпечаток HTTPS.")
    pin = pin.replace(":", "").replace(" ", "").lower()
    if not re.fullmatch("[a-f0-9]{64}", pin):
        raise Problem("Нужен SHA-256 сертификата, 64 шестнадцатеричные цифры.")
    return {"host": str(addr), "port": port, "pin": pin}


def target(p: dict) -> str:
    return f"Nfqws2MCP/{p['host']}:{p['port']}/{p['pin']}"


def profile() -> dict:
    try:
        obj = json.loads(PROFILE.read_text(encoding="utf-8"))
        if obj == endpoint(**obj):
            return obj
    except (OSError, KeyError, TypeError, ValueError):
        pass
    raise Problem(SETUP)


def connection(p: dict):
    # Trust is established by checking the exact DER fingerprint on each socket.
    p = endpoint(**p)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    conn = HTTPSConnection(p["host"], p["port"], timeout=5, context=ctx)
    conn.auto_open = 0  # Never allow http.client to reopen an unchecked socket.
    try:
        conn.connect()
        digest = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
        if not hmac.compare_digest(digest, p["pin"]):
            raise Problem("Отпечаток не совпадает. Вход запрещён. Проверьте сертификат.")
        conn.sock.settimeout(24)
        return conn
    except Exception:
        conn.close()
        raise


class Panel:
    def __init__(self, p: dict):
        self.p = p
        self.cookie = ""
        self.authorized = False

    def _post(self, cmd: str, **fields):
        if cmd not in READ | TEST | {"login", "logout"}:
            raise Problem("Команда вне разрешённого набора.")
        if cmd not in {"session", "login", "logout"} and not self.authorized:
            raise Problem(SETUP)
        try:
            result = self._send(cmd, fields)
        except (Problem, HTTPException, OSError, ValueError, RecursionError) as err:
            if cmd == "login":
                LOCK.touch()

            if isinstance(err, Problem):
                raise
            if isinstance(err, ssl.SSLError):
                raise Problem("Не удалось проверить сертификат HTTPS.") from None
            raise Problem(f"Не получен корректный ответ на {cmd}. Проверьте состояние, "
                          "не повторяйте операцию автоматически.") from None

        return result

    def _send(self, cmd, fields):
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.cookie:
            headers["Cookie"] = self.cookie
        conn = connection(self.p)
        try:
            conn.request("POST", "/api.php", json.dumps({"cmd": cmd, **fields}).encode(), headers)
            reply = conn.getresponse()
            if reply.status in (401, 403, 429):
                self.authorized = False
                self.cookie = ""
                if cmd == "login" or reply.status == 429:
                    LOCK.touch()
                    raise Problem(f"Вход остановлен (HTTP {reply.status}). Проверьте данные в setup.cmd.")
                raise Problem("Сеанс истёк. Проверьте статус перед продолжением.")
            if reply.status != 200:
                raise Problem(f"Панель отклонила {cmd} (HTTP {reply.status}). Проверьте состояние в панели.")
            if reply.headers.get_content_type() != "application/json":
                raise Problem("Ожидался JSON от nfqws2-ui. Проверьте адрес панели.")
            for header in reply.headers.get_all("Set-Cookie", []):
                sid = SimpleCookie(header).get("PHPSESSID")
                if sid and re.fullmatch(r"[a-zA-Z0-9,-]{16,160}", sid.value):
                    self.cookie = "PHPSESSID=" + sid.value
            raw = reply.read(8 * 1024 * 1024 + 1)
            if len(raw) > 8 * 1024 * 1024:
                raise Problem("Ответ превышает 8 МиБ.")
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise Problem("Неподдерживаемый ответ API.")
            # A probe failure is valid data if the API successfully ran the diagnostic.
            probe_result = (cmd == "diag" and fields.get("step") in {"direct", "http"}
                            and data.get("ok") is False and isinstance(data.get("kind"), str)
                            and type(data.get("rc")) is int)
            job_result = cmd in {"test_status"} and "state" in data
            if data.get("error") and not (probe_result or job_result):
                raise Problem(f"Ошибка панели при выполнении {cmd}.")
            return data
        finally:
            conn.close()

    def session(self):
        data = self._post("session")
        if data.get("auth_enabled") is not True or type(data.get("auth")) is not bool or not self.cookie:
            raise Problem("Не подтверждён API с авторизацией nfqws2-ui.")
        return data["auth"]

    def login(self, password: str | None = None):
        if password is None and LOCK.exists():
            raise Problem("После отказа автоматический вход заблокирован. " + SETUP)
        if self.session():
            raise Problem("Неожиданный авторизованный сеанс.")
        if password is None:
            try:
                password = wincred.read_password(target(self.p), "root")
            except wincred.CredentialError:
                raise Problem(SETUP) from None
        if self._post("login", user="root", password=password).get("ok") is not True or not self.session():
            LOCK.touch()
            raise Problem("Вход не подтверждён. " + SETUP)
        self.authorized = True

    def close(self):
        try:
            if self.authorized:
                self._post("logout")
        except (Problem, OSError):
            pass
        self.authorized = False
        self.cookie = ""

    def call(self, cmd: str, **fields):
        if cmd not in READ | TEST:
            raise Problem("Запись недоступна через диагностический клиент.")
        return self._post(cmd, **fields)


def save_login(p: dict, password: str):
    if not password or "\0" in password:
        raise Problem("Введите пароль Entware.")
    HOME.mkdir(parents=True, exist_ok=True)
    ui = Panel(p)
    try:
        ui.login(password)
        wincred.write_password(target(p), "root", password)
        tmp = PROFILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(p), encoding="utf-8")
        tmp.replace(PROFILE)
        LOCK.unlink(missing_ok=True)
    finally:
        ui.close()
