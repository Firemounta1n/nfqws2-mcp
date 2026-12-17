"""Curated diagnostics. No passthrough of arbitrary commands, files or host URLs."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from .api import Problem

PROTOCOLS = ("https", "http", "quic")
SETS = {"config", "ports", "std", "hist", "ext", "full"}
SECRET = re.compile(r"(?i)(password|passwd|secret|cookie|authorization|credential|(?:api[_-]?)?token|private[_-]?key)\b")


def digest(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def domain(value: str):
    try:
        s = value.strip().rstrip(".").encode("idna").decode("ascii").lower()
    except (UnicodeError, AttributeError):
        raise Problem("Нужно имя сайта.") from None
    if (len(s) > 253 or not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}", s)
            or s.split(".")[-1] in {"lan", "local", "internal", "localhost", "home", "arpa", "invalid", "onion"}):
        raise Problem("Укажите внешний домен без адреса IP, порта, пути или маски.")
    return s


def domains(hosts, limit=10):
    if not isinstance(hosts, list) or not 1 <= len(hosts) <= limit:
        raise Problem(f"Укажите от 1 до {limit} сайтов.")
    return list(dict.fromkeys(domain(h) for h in hosts))


def bounded(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise Problem(f"Ожидалось целое число от {low} до {high}.")
    return value


def short(value):
    """Bound untrusted text, also hiding anything that looks like a credential."""
    if isinstance(value, str):
        if SECRET.search(value):
            return "[скрыто]"
        return " ".join(value.split())[:280]
    if value is None or isinstance(value, (int, float, bool)):
        return value
    return None


def fields(obj, names):
    if not isinstance(obj, dict):
        return {}
    return {k: short(obj[k]) for k in names.split() if k in obj and not isinstance(obj[k], (dict, list))}


def inventory(ui, profile_index=None, problems=False):
    state = ui.call("state")
    if not isinstance(state.get("profiles"), list) or type(state.get("running")) is not bool:
        raise Problem("Неизвестный формат состояния nfqws2-ui.")
    brief = fields(state, "version running in_sync restart_needed cmdline_cut conf_mtime")
    brief["ui"] = fields(state.get("ui"), "version platform auth https_port")
    brief["updates"] = fields(state.get("nfq_update"), "latest available")
    brief["curl_errors"] = [s for s in ("php_curl", "curl") if state.get(s)]
    brief["autopick_enabled"] = (state.get("auto") or {}).get("enabled")
    brief["pending"] = fields(state.get("pending"), "id state deadline")
    brief["rollback_files"] = [short(x) for x in (state.get("rollback") or {}).get("files", [])][:25]
    brief["profiles"] = []
    for p in state["profiles"]:
        if profile_index is not None and p.get("index") != profile_index:
            continue
        row = fields(p, "index name l7 empty_hostlists")
        args = p.get("args", [])
        row["filters"] = [short(t) for t in args if t.startswith(("--filter-", "--hostlist", "--ipset", "--payload="))][:30]
        row["strategies"] = sum(t.startswith("--lua-desync=") for t in args)
        if profile_index is not None:
            row["steps"] = [short(t) for t in args if t.startswith("--lua-desync=")][:80]
            row["step_context"] = [short(t) if t.startswith(("--payload=", "--in-range=", "--out-range=", "--filter-l7="))
                                   else t.split(":", 1)[0].split("=", 1)[-1][:40]
                                   for t in args if t.startswith(("--payload=", "--in-range=", "--out-range=",
                                                                 "--filter-l7=", "--lua-desync="))][:140]
        brief["profiles"].append(row)
    brief["lists"] = [fields(x, "name kind entries exists") for x in state.get("lists", [])][:100]
    if problems:
        brief["issues"] = [fields(x, "level var tok msg") for x in
                           (state.get("lint") or {}).get("issues", [])[:100]]
        for item, src in zip(brief["lists"], state.get("lists", [])):
            item["problems"] = fields(src.get("problems"), "error warning info")
        brief["leftovers"] = [fields(x, "name own same size") for x in ui.call("leftovers").get("items", [])[:100]]
    return brief


def list_page(ui, name, offset=0, limit=10):
    if not re.fullmatch(r"[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,100}\.list", name) or ".." in name:
        raise Problem("Ожидается имя списка с расширением .list без пути.")
    bounded(offset, 0, 1000000)
    bounded(limit, 1, 100)
    raw = ui.call("list_get", name=name)
    if raw.get("name") != name or not isinstance(raw.get("content"), str):
        raise Problem("Список не прочитан.")
    rows = {}
    skipped = {}
    duplicate = 0
    for line in raw["content"].splitlines():
        # Match nfqws2-ui listEntry: first token only, comments start a line.
        item = line.lstrip(" \t")
        if not item or item.startswith(("#", ";", "/")):
            continue
        item = re.split(r"[ \t]", item, maxsplit=1)[0]
        reason = None
        try:
            if "!" in item[:len(item)-len(item.lstrip("^!"))]:
                reason = "exclusion"
            elif "*" in item:
                reason = "wildcard"
            elif "/" in item or ":" in item:
                reason = "address_or_path"
            elif re.fullmatch(r"[0-9.]+", item):
                reason = "ip_or_number"
            elif "." not in item:
                reason = "single_label"
            else:
                host = domain(item.removeprefix("^"))
                duplicate += int(host in rows)
                rows[host] = item.startswith("^") and rows.get(host, True)
        except Problem:
            reason = "invalid_or_local"
        if reason:
            skipped[reason] = skipped.get(reason, 0) + 1
    page = list(rows)[offset:offset+limit]
    issues = []
    lines = raw["content"].split("\n")
    for msg in (raw.get("issues") or [])[:100]:
        i = msg.get("line")
        if type(i) is not int or not 0 <= i < len(lines):
            continue
        issue = dict(fields(msg, "level msg"), line=i+1)
        if msg.get("level") == "info" and lines[i].split():
            try:
                host = domain(lines[i].split()[0])
                if host in page:
                    issue["host"] = host
            except Problem:
                pass
        issues.append(issue)
    return {"list": name, "total_unique": len(rows), "skipped": sum(skipped.values()),
            "issues": issues,
            "skipped_by_reason": skipped, "duplicates": duplicate, "list_id": digest(raw["content"]),
            "hosts": page, "exact_only": [h for h in page if rows[h]], "offset": offset,
            "next": offset + limit if offset + limit < len(rows) else None}


def ensure_idle(ui):
    job = ui.call("test_status")
    if job.get("state") not in {"idle", "done", "stopped", "error"}:
        raise Problem("Уже идёт проверка или её состояние неизвестно. Проверьте test_results.")
    pending = ui.call("pending_get")
    if "pending" not in pending or (pending["pending"] or {}).get("state") in {"waiting", "checking", "rollback_failed"}:
        raise Problem("Сначала завершите проверку изменений в панели.")


def route(ui, host):
    r = ui.call("check", host=host)
    profiles = {k: fields(v, "profile port l7") for k, v in r["routes"].items() if k in PROTOCOLS}
    return {"host": host, "routes": profiles,
            "lists": [fields(x, "list used entry") for x in r.get("in_lists", [])][:20]}


def probe(ui, hosts):
    hosts = domains(hosts, 5)
    ensure_idle(ui)
    results = []
    for host in hosts:
        r = route(ui, host)
        x = ui.call("probe", host=host)
        r.update(fields(x, "ok code ms reason"))
        r["direct"] = fields(x.get("direct"), "ok profile ms code")
        results.append(r)
    return {"source": "router", "results": results}


def diagnosis(ui, host, quic=True):
    host = domain(host)
    ensure_idle(ui)
    def step(name, **kwargs):
        return ui.call("diag", host=host, step=name, **kwargs)

    dns = step("dns")
    report = {"dns": dns}
    ips = []
    for item in dns.get("ips", [])[:3]:
        addr = ipaddress.IPv4Address(item)
        if addr.is_global and not addr.is_multicast:
            ips.append(str(addr))
    if ips:
        report["tcp"] = step("tcp", ips=ips)["results"]
        ip = next((t["ip"] for t in report["tcp"] if t.get("ok") and t.get("ip") in ips), None)
        if ip:
            report["direct"] = step("direct", ip=ip)
            if not report["direct"].get("ok"):
                report["sni"] = step("sni", ip=ip)
        report["http"] = step("http", ip=ip or ips[0])
        report["via"] = step("via")
        if quic:
            report["quic"] = step("quic", ip=ip or ips[0])
    elif dns.get("status") != "nxdomain":
        raise Problem("Для диагностики нет публичного IPv4.")
    verdict = step("verdict", r=report)
    return {"host": host, "dns": {**fields(dns, "status doh_answered"),
                                   "system_count": len(dns.get("system", [])),
                                   "ref_count": len(dns.get("ref", []))},
            "tcp": [fields(x, "ok ms") for x in report.get("tcp", [])],
            "verdict": fields(verdict, "code pick profile"),
            **{k: fields(v, "ok code ms kind reason profile isp_page status by_name tls rc")
               for k, v in report.items() if k in {"via", "direct", "sni", "http", "quic"}}}


def start(ui, hosts, proto="https", sets=None, repeats=3, tls12=False):
    sites = domains(hosts)
    multi = len(sites) > 1
    if proto not in PROTOCOLS or (multi and proto == "quic") or (tls12 and proto != "https"):
        raise Problem("QUIC доступен для одного сайта. TLS 1.2 доступен только для HTTPS.")
    sets = ["config", "std"] if sets is None else list(dict.fromkeys(sets))
    if (not sets or set(sets) - SETS or ("ports" in sets and "config" not in sets)
            or (multi or proto == "quic") and set(sets) & {"ext", "full"}):
        raise Problem("Проверьте наборы стратегий. Расширенный каталог доступен для одного сайта по TCP.")
    params = dict(proto=proto, sets=sets, repeats=bounded(repeats, 1, 5), tls12=tls12,
                  own=[])
    ensure_idle(ui)
    # This never passes a list file as the target of an eventual automatic change.
    result = (ui.call("multi_start", hosts=sites, **params) if multi
              else ui.call("test_start", host=sites[0], **params))
    if result.get("ok") is not True:
        raise Problem("Запуск не подтверждён. Сначала проверьте test_results.")
    return {"accepted": True, "hosts": sites, "proto": proto, "poll": "test_results"}


def special(ui, service, pick):
    cmd = {"discord": "voice_start", "youtube": "yt_start"}.get(service)
    if not cmd:
        raise Problem("Поддерживаются discord и youtube.")
    ensure_idle(ui)
    if ui.call(cmd, pick=pick).get("ok") is not True:
        raise Problem("Запуск не подтверждён. Проверьте test_results.")
    return {"accepted": True, "service": service, "pick": pick, "poll": "test_results"}


def wins(s, row):
    count = s.get("repeats")
    def success(item):
        return (type(count) is int and count >= 1 and type(item.get("ok")) is int
                and item["ok"] == item.get("tries") == count)
    if type(count) is not int or count < 2 or s.get("state") != "done" or s.get("auto") or s.get("dns"):
        return []
    if s.get("type") == "multi" and row.get("confirmed") and isinstance(row.get("per"), dict):
        return [h for h in s["hosts"] if success(row["per"].get(h, {}))]
    if s.get("type") == "pick" and (not row.get("par") or row.get("confirmed")) and success(row):
        return [s["host"]]
    return []


def report(s, offset=0, limit=10):
    bounded(offset, 0, 10000)
    bounded(limit, 1, 25)
    summary = fields(s, "type host state phase proto current started finished repeats done total verdict "
                        "error title all_open tls12 udp_need tcp_need pick")
    summary["result_id"] = digest(s)
    summary["sites"] = [fields(x, "host skip baseline") for x in s.get("sites", [])][:10]
    stats = "name ok ms ttfb code reason got sent tries kb secs froze_ms uncovered nohs freeze speed down status"
    for k in ("baseline", "config", "best", "unstable"):
        if k in s:
            summary[k] = fields(s[k], stats)
    if isinstance(s.get("tcp"), dict):
        summary["tcp"] = {"closed": [short(x) for x in s["tcp"].get("closed", [])][:15],
                          "best": fields(s["tcp"].get("best"), "name ok")}
        if isinstance(s["tcp"].get("ports"), dict):
            summary["tcp"]["ports"] = {p: fields(v, "base conf covered")
                                       for p, v in s["tcp"]["ports"].items() if p.isdigit()}
    if s.get("type") == "youtube":
        summary["nodes"] = [{**fields(t, "host tcp"), "direct": fields(t.get("base"), stats),
                             "current": fields(t.get("conf"), stats)} for t in s.get("targets", [])[:35]]
        summary["counts"] = {key: len(s.get(key) or []) for key in ("unreach", "blocked", "missed", "stale")}
        summary["current_speed"] = fields((s.get("speed") or {}).get("conf"), stats)
        if isinstance(s.get("best"), dict):
            summary["best"]["steps"] = [short(x) for x in s["best"].get("steps", [])][:20]
            summary["best"]["confirm_speed"] = fields(s["best"].get("confirm_speed"), stats)
    rows = []
    for i, item in enumerate(s.get("results", [])):
        row = fields(item, stats + " from par confirmed scan opened par_ok")
        row.update(index=i, eligible_hosts=wins(s, item))
        if "long" in item:
            row["long"] = fields(item["long"], stats)
        if isinstance(item.get("opened"), list):
            row["opened"] = len(item["opened"])
        if isinstance(item.get("per"), dict):
            row["per"] = {domain(h): fields(x, "ok tries ms reason") for h, x in item["per"].items()}
        if s.get("type") == "multi" and isinstance(item.get("scan_sites"), list):
            row["preliminary_hosts"] = [short(h) for h in item["scan_sites"][:10]]
        rows.append(row)
    rows.sort(key=lambda x: (-len(x["eligible_hosts"]), -int(x.get("long", {}).get("ok") or 0),
                             -int(x.get("ok") or 0), x.get("ms") or 10**9))
    summary["total_results"] = len(rows)
    summary["results"] = rows[offset:offset+limit]
    for row in summary["results"]:
        row["steps"] = [short(t) for t in s["results"][row["index"]].get("steps", [])][:20]
    return summary

def classify(row):
    """Distinguish network reachability, HTTP outcomes and indeterminate answers."""
    code = row.get("code")
    if row.get("ok") is False:
        return "dns" if "dns" in str(row.get("reason")).lower() else "failed"
    if row.get("ok") is not True or type(code) is not int or not 200 <= code < 600:
        return "unknown"
    return f"{code // 100}xx"


def audit_page(ui, name="user.list", offset=0, list_id=None, limit=5):
    """Check one page only, never silently moving between list revisions."""
    bounded(limit, 1, 5)
    page = list_page(ui, name, offset, limit)
    if (offset or list_id is not None) and page["list_id"] != list_id:
        raise Problem("Для продолжения нужен тот же list_id. Перечитайте список с начала.")
    hosts = page.pop("hosts")
    page.pop("issues")
    rows = probe(ui, hosts)["results"] if hosts else []
    page["source"] = "router"
    page["results"] = [
        {**fields(row, "host ok code ms reason"), "category": classify(row),
         "https_profile": row["routes"].get("https", {}).get("profile")} for row in rows
    ]
    return page
