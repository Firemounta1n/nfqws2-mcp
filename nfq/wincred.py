"""Windows generic credentials scoped to a single Nfqws2MCP profile."""
import ctypes as ct
from ctypes import wintypes as wt
import sys


class CredentialError(Exception):
    pass


class Credential(ct.Structure):
    _fields_ = [
        ("Flags", wt.DWORD), ("Type", wt.DWORD), ("TargetName", wt.LPWSTR),
        ("Comment", wt.LPWSTR), ("LastWritten", wt.FILETIME),
        ("CredentialBlobSize", wt.DWORD), ("CredentialBlob", ct.c_void_p),
        ("Persist", wt.DWORD), ("AttributeCount", wt.DWORD), ("Attributes", ct.c_void_p),
        ("TargetAlias", wt.LPWSTR), ("UserName", wt.LPWSTR),
    ]


GENERIC = 1
LOCAL_MACHINE = 2
NOT_FOUND = 1168
PCredential = ct.POINTER(Credential)


def _api():
    if sys.platform != "win32":
        raise CredentialError("Для доступа к паролю нужна Windows.")
    api = ct.WinDLL("Advapi32.dll", use_last_error=True)
    api.CredReadW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ct.POINTER(PCredential)]
    api.CredReadW.restype = wt.BOOL
    api.CredWriteW.argtypes = [PCredential, wt.DWORD]
    api.CredWriteW.restype = wt.BOOL
    api.CredFree.argtypes = [ct.c_void_p]
    api.CredFree.restype = None
    return api


def _check_target(target):
    if not target.startswith("Nfqws2MCP/") or "\0" in target:
        raise CredentialError("Недопустимый идентификатор профиля.")


def read_password(target: str, login: str) -> str:
    _check_target(target)
    api = _api()
    ptr = PCredential()
    if not api.CredReadW(target, GENERIC, 0, ct.byref(ptr)):
        code = ct.get_last_error()
        if code == NOT_FOUND:
            raise CredentialError("Пароль для этого профиля отсутствует. Запустите setup.cmd.")
        raise CredentialError(f"Диспетчер учётных данных Windows недоступен. Код {code}.")
    try:
        item = ptr.contents
        if item.UserName != login or not item.CredentialBlob or not item.CredentialBlobSize:
            raise CredentialError("Запись не соответствует профилю. Запустите setup.cmd.")
        try:
            value = ct.string_at(item.CredentialBlob, item.CredentialBlobSize).decode("utf-16-le")
        except UnicodeError:
            raise CredentialError("Повреждённая запись. Запустите setup.cmd.") from None
        if not value or "\0" in value:
            raise CredentialError("Повреждённая запись. Запустите setup.cmd.")
        return value
    finally:
        if ptr.contents.CredentialBlob:
            ct.memset(ptr.contents.CredentialBlob, 0, ptr.contents.CredentialBlobSize)
        api.CredFree(ptr)


def write_password(target: str, login: str, password: str) -> None:
    _check_target(target)
    if not password or "\0" in password:
        raise CredentialError("Пароль пуст или содержит недопустимый символ.")
    api = _api()
    try:
        blob = ct.create_string_buffer(password.encode("utf-16-le"))
    except UnicodeError:
        raise CredentialError("Пароль содержит некорректный символ.") from None
    try:
        item = Credential(Type=GENERIC, TargetName=target, UserName=login, Persist=LOCAL_MACHINE,
                          Comment="nfqws2 MCP", CredentialBlobSize=ct.sizeof(blob) - 1,
                          CredentialBlob=ct.addressof(blob))
        if not api.CredWriteW(ct.byref(item), 0):
            raise CredentialError(f"Не удалось сохранить пароль. Код Windows {ct.get_last_error()}.")
    finally:
        ct.memset(blob, 0, ct.sizeof(blob))
