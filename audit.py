"""Optional local comparison of two router checks. No chat or MCP client needed."""
from collections import Counter
import argparse
import csv
from datetime import datetime
import json
import re
from uuid import uuid4

from nfq import api, analysis

CATEGORIES = {"2xx", "3xx", "4xx", "5xx", "failed", "dns", "unknown"}


def validate_baseline(previous, name, source):
    if previous["name"] != name or previous["source"] != source:
        raise api.Problem("Другой список или подключение. Сравнение отменено.")
    if not re.fullmatch(r"[a-f0-9]{64}", previous["list_id"]) or not previous["results"]:
        raise api.Problem("Повреждён исходный отчёт.")
    for host, values in previous["results"].items():
        if (analysis.domain(host) != host or not isinstance(values, list) or not 1 <= len(values) <= 2
                or not all(v in CATEGORIES for v in values)):
            raise api.Problem("Некорректная запись в исходном отчёте.")


def state_id(ui):
    state = analysis.inventory(ui)
    if not state.get("running") or state.get("in_sync") is not True or not state.get("conf_mtime"):
        raise api.Problem("Нет работающей службы с синхронизированным конфигом.")
    return analysis.digest([state["conf_mtime"], state["profiles"]])


def collect(ui, name, previous=None, progress=lambda count, total: None):
    before = state_id(ui)
    offset = 0
    revision = previous["list_id"] if previous else None
    results = {}
    while offset is not None:
        page = analysis.audit_page(ui, name, offset, revision)
        revision = page["list_id"]
        for row in page["results"]:
            results[row["host"]] = [row["category"]]
        offset = page["next"]
        progress(len(results), page["total_unique"])
    if not results:
        raise api.Problem("Нет подходящих доменов.")
    # Repeat only network failures, unclassified answers, and changes since the first pass.
    prior = previous["results"] if previous else {}
    repeat = [host for host, values in results.items()
              if values[0] in {"dns", "failed", "unknown"}
              or host in prior and prior[host][-1] != values[0]]
    for i in range(0, len(repeat), 5):
        for row in analysis.probe(ui, repeat[i:i+5])["results"]:
            results[row["host"]].append(analysis.classify(row))
    if (analysis.list_page(ui, name, limit=1)["list_id"] != revision or state_id(ui) != before
            or len(results) != page["total_unique"]):
        raise api.Problem("Список или конфиг менялся при проверке. Сравнение отменено.")
    return {"name": name, "list_id": revision, "state_id": before,
            "skipped": page["skipped_by_reason"], "results": results}


def compare(current, previous):
    rows = current["results"]
    prior = previous["results"] if previous else {}
    for host, attempts in rows.items():
        old = prior.get(host, [])
        if len(set(attempts)) > 1 or len(set(old)) > 1:
            change = "нестабильно"
        elif not old:
            change = "первый замер"
        else:
            change = "без изменений" if old[-1] == attempts[-1] else "другая категория"
        yield host, " / ".join(old), " / ".join(attempts), change


def store(directory, data, previous):
    run_id = datetime.now().strftime("%Y%m%d-%H%M%S-") + uuid4().hex[:8]
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / (run_id + ".json")).open("x", encoding="utf-8") as file:
        json.dump(data, file, ensure_ascii=False, indent=2)
    with (directory / (run_id + ".csv")).open("x", newline="", encoding="utf-8-sig") as file:
        writer = csv.writer(file, delimiter=";")
        writer.writerow(["Домен", "Было", "Текущие пробы", "Сравнение категорий"])
        writer.writerows(compare(data, previous))
    return run_id


def main():
    parser = argparse.ArgumentParser(description="Локальный отчёт о проверке с роутера.")
    parser.add_argument("--run", required=True, metavar="NAME.list", help="Проверить все допустимые имена из списка")
    parser.add_argument("--compare", metavar="ID", help="ID предыдущего замера того же списка")
    args = parser.parse_args()
    directory = api.HOME / "reports"
    previous = None
    profile = api.profile()
    source = analysis.digest(profile)
    if args.compare:
        if not re.fullmatch(r"[0-9]{8}-[0-9]{6}-[a-f0-9]{8}", args.compare):
            raise api.Problem("Укажите ID без расширения.")
        previous = json.loads((directory / (args.compare + ".json")).read_text(encoding="utf-8"))
        validate_baseline(previous, args.run, source)
    ui = api.Panel(profile)
    try:
        ui.login()
        data = collect(ui, args.run, previous, lambda i, n: print(f"Проверено {i}/{n}", flush=True))
        if previous and previous["results"].keys() != data["results"].keys():
            raise api.Problem("Список изменился. Сравнение отменено.")
    finally:
        ui.close()
    data["source"] = source
    data["compare"] = args.compare
    run_id = store(directory, data, previous)
    print("ID", run_id)
    print("Последняя проба", dict(Counter(x[-1] for x in data["results"].values())))
    print("Сравнение", dict(Counter(row[-1] for row in compare(data, previous))))
    print("Пропуски", data["skipped"])
    print(r"Отчёты в %USERPROFILE%\.nfqws2-mcp\reports")


if __name__ == "__main__":
    try:
        main()
    except api.Problem as error:
        raise SystemExit(str(error)) from None
    except Exception:
        raise SystemExit("Проверка прервана. Сверьте ID, статус панели и доступ к папке отчётов.") from None
