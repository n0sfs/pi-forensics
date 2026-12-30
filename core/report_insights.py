"""Figures behind the report's summary, charts and maps (2026-12-29).

Everything here is counted from the case's own index. Nothing is estimated,
and each figure can be traced to records the examiner can open: the wording
says what was counted, and what was left out.
"""
import datetime
import json
import re
import urllib.parse

from core import report_charts as charts
from core.file_type_check import ARTIFACT_TYPE as FILE_TYPE_MISMATCH
from core.case_index_db import (_build_evidence_id_resolvers, _case_index_open_readonly, _resolve_row_evidence_id,
                                correlate_contacts)
from core.paths import format_epoch

# Written by the system on its own, thousands at a time. They stay in every
# total; the activity charts leave them out and say so, because a person's
# own few hundred records would otherwise not be visible at all.
BACKGROUND_TYPES = {
    "srum_app_usage", "srum_network_usage", "srum_network_connection", "evtx_service_state_change", "evtx_power_event",
    "registry_service", "registry_amcache", "registry_shimcache", "registry_scheduled_task", "registry_autorun",
    "registry_installed_programs", "winsearch_indexed_item", "linux_journald_log", "linux_package_change",
    "macos_launchd_item", "mft_file_record", "usnjrnl_change_record", "chrome_cookies", "firefox_cookies",
    "safari_cookies", "takeout_location_history", "live_collection_process", "macos_software_install", "windows_scheduled_task",
}
HEAT_CATEGORIES = {"Communications", "Web Activity", "Social Media", "Programs", "Files Opened"}
SYSTEM_ACCOUNTS = re.compile(r"^(system|local service|network service|anonymous logon|-|iusr|dwm-\d+|umfd-\d+|.*\$)?$", re.I)
SEARCH_KEYS = {"google": "q", "bing": "q", "duckduckgo": "q", "ecosia": "q", "brave": "q", "yahoo": "p",
               "youtube": "search_query", "yandex": "text", "baidu": "wd", "startpage": "query"}
TOP_ROWS = 10
SAME_PLACE_KM = 0.2
EARLIEST = 315532800  # 1980: anything before is an unset clock, not a date


def _plural(n, word, plural=None):
    return f"{n:,} {word if n == 1 else plural or word + 's'}"


def _duration(seconds):
    hours, minutes = divmod(int(round(seconds / 60)), 60)
    return f"{hours:,} h {minutes:02d} min" if hours else f"{minutes} min"


def _json(raw):
    try:
        value = json.loads(raw) if raw else {}
        return value if isinstance(value, dict) else {}
    except (ValueError, TypeError):
        return {}


def program_name(raw):
    """The program a path, package or title stands for: 'NOTEPAD.EXE'."""
    name = str(raw or "").strip().strip('"')
    if name.lower().startswith(("http://", "https://")):
        return ""
    name = re.split(r"[\\/]", name)[-1]
    if "!" in name:
        name = name.split("!")[0]
    name = re.sub(r"_[a-z0-9]{13}$|_[\d.]+_[a-z0-9]*_[a-z0-9~]*_[a-z0-9]{13}$", "", name, flags=re.I)
    return name.strip()


def site_name(url):
    try:
        parts = urllib.parse.urlsplit(str(url or "").strip())
    except ValueError:
        return ""
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return ""
    host = parts.hostname.lower()
    return host[4:] if host.startswith("www.") else host


def search_term(url):
    """What was typed into a known search engine, from its results address."""
    try:
        parts = urllib.parse.urlsplit(str(url or ""))
        host = parts.hostname or ""
        key = next((SEARCH_KEYS[label] for label in host.split(".") if label in SEARCH_KEYS), None)
        if not key or parts.path in ("/url", "/imgres"):
            return ""
        return " ".join(urllib.parse.parse_qs(parts.query).get(key, [""])[0].split())
    except ValueError:
        return ""


class _Case:
    """One read-only pass over the index, limited to the exported evidence."""

    def __init__(self, conn, case_folder, evidence_ids):
        self.conn = conn
        image_map, source_map = _build_evidence_id_resolvers(case_folder)
        every = set(image_map.values()) | set(source_map.values())
        self.left_out = every - set(evidence_ids) if evidence_ids is not None else set()
        cache = {}

        def ev(image, source):
            key = (image, source)
            if key not in cache:
                if len(cache) > 50000:
                    cache.clear()
                cache[key] = _resolve_row_evidence_id(image, source, image_map, source_map)
            return cache[key]
        conn.create_function("ev", 2, ev)
        conn.create_function("keep", 2, lambda i, s: 0 if ev(i, s) in self.left_out else 1)
        self.where = "keep(image_path, source_path) = 1" if self.left_out else "1 = 1"

    def rows(self, condition, args=(), order="timestamp DESC", limit=20000):
        sql = (f"SELECT artifact_type, title, url, value, timestamp, extra_json, ev(image_path, source_path) "
               f"FROM parsed_artifacts WHERE ({condition}) AND {self.where} ORDER BY {order} LIMIT {int(limit)}")
        for kind, title, url, value, ts, extra, evidence in self.conn.execute(sql, args):
            yield {"type": kind, "title": title or "", "url": url or "", "value": value or "", "ts": ts,
                   "extra": _json(extra), "ev": evidence or "Not attributed"}

    def of(self, *types, **kw):
        return self.rows(f"artifact_type IN ({','.join('?' * len(types))})", types, **kw)


def _latest(rows, key, limit=TOP_ROWS):
    """The newest row for each distinct key, and how many keys there were."""
    seen = {}
    for r in rows:
        k = key(r)
        if k and k not in seen:
            seen[k] = r
    return list(seen.values())[:limit], len(seen)


def _table(title, columns, rows, total=None, note="", kind=""):
    """columns: [(heading, relative width)]. An empty table is left out."""
    if not rows:
        return None
    if total and total > len(rows):
        note = (note + " " if note else "") + f"Showing {len(rows)} of {total:,}."
    return {"title": title, "columns": columns, "rows": [[str(c if c is not None else "") for c in r] for r in rows],
            "note": note, "kind": kind}


def _when(ts):
    return (format_epoch(ts) or "")[:16] if ts and ts > 0 else "no date"


def _programs(case):
    """[(name, seconds)], [(name, runs)]. Several logs record the same use, so
    each device's largest figure counts and they are never added together."""
    seconds, runs = {}, {}

    def note(store, evidence, name, source, amount, add):
        if not name or not amount or amount <= 0:
            return
        by_source = store.setdefault((evidence, name.lower()), {"name": name, "by": {}})["by"]
        by_source[source] = by_source.get(source, 0) + amount if add else max(by_source.get(source, 0), amount)

    # SRUM's own timer is left out: it runs for background services too, so it
    # does not show what was on the screen.
    for r in case.of("windows_timeline_activity", "macos_app_usage", "registry_userassist",
                     "prefetch_execution", limit=300000):
        x, name = r["extra"], program_name(r["title"])
        try:
            if name.lower().endswith(".lnk") or name in ("com.apple.loginwindow", "com.apple.ScreenSaver.Engine"):
                continue  # a shortcut's program is recorded too, and a locked screen is not use
            if r["type"] == "windows_timeline_activity":
                note(seconds, r["ev"], name, "timeline",
                     (x.get("end_timestamp") or 0) - (x.get("start_timestamp") or 0) if x.get("end_timestamp") else 0, True)
            elif r["type"] == "macos_app_usage":
                note(seconds, r["ev"], name, "macos", x.get("seconds") or 0, True)
            elif r["type"] == "registry_userassist":
                note(seconds, r["ev"], name, "userassist", (x.get("focus_duration_ms") or 0) / 1000, False)
                note(runs, r["ev"], name, "userassist", x.get("run_count") or 0, False)
            else:
                note(runs, r["ev"], name, "prefetch", x.get("run_count") or 0, False)
        except TypeError:
            continue

    def total(store):
        out = {}
        for (_, key), entry in store.items():
            slot = out.setdefault(key, [entry["name"], 0])
            slot[1] += max(entry["by"].values())
        return sorted(out.values(), key=lambda e: -e[1])
    return total(seconds), total(runs)


def _web(case):
    sites, searches = {}, []
    for r in case.rows("artifact_type LIKE '%history%' OR artifact_type IN ('webcache_entry', 'registry_typed_urls', "
                       "'leapp_browser_web_visit', 'browser_search_term', 'browser_form_entry', 'registry_wordwheelquery', "
                       "'macos_app_usage')", limit=300000):
        kind, x = r["type"], r["extra"]
        term = where = ""
        if kind in ("browser_search_term", "takeout_search_history"):
            term, where = r["title"], "Browser" if kind == "browser_search_term" else "Google account"
        elif kind == "browser_form_entry":
            if str(x.get("field", "")).lower() in ("q", "query", "search", "searchbar-history", "s", "search_query", "p"):
                term, where = x.get("entered") or "", "Browser form"
        elif kind == "registry_wordwheelquery":
            term, where = r["title"], "File Explorer"
        elif kind == "webcache_entry" and x.get("kind") != "history":
            continue
        elif "shell_history" in kind or "console_history" in kind:
            continue
        else:
            site = site_name(r["url"])
            if site:
                slot = sites.setdefault(site, {"n": 0, "last": None, "ev": set()})
                slot["n"] += 1
                slot["ev"].add(r["ev"])
                if r["ts"] and (slot["last"] is None or r["ts"] > slot["last"]):
                    slot["last"] = r["ts"]
            term, where = search_term(r["url"]), site
        if term:
            searches.append({**r, "term": str(term), "where": where})
    top = sorted(sites.items(), key=lambda kv: (-kv[1]["n"], kv[0]))
    found, total = _latest(sorted(searches, key=lambda r: -(r["ts"] or 0)), lambda r: r["term"].lower())
    return top, found, total


def _accounts(case):
    """Sign-ins and failures per account, leaving out the system's own."""
    out = {}
    for r in case.of("evtx_logon_success", "evtx_logon_failure", "linux_wtmp_login", "registry_user_account", limit=300000):
        x = r["extra"]
        if r["title"] == "System boot" or x.get("layout_check_failed"):
            continue
        name = x.get("TargetUserName") or x.get("user") or x.get("username") or (
            r["title"] if r["type"] == "registry_user_account" else r["title"].split(": ")[-1])
        if SYSTEM_ACCOUNTS.match(str(name)):
            continue
        slot = out.setdefault((r["ev"], str(name).lower()), {"name": str(name), "ev": r["ev"], "ok": 0, "bad": 0,
                                                             "last": None, "note": ""})
        if r["type"] == "registry_user_account":
            slot["note"] = ", ".join(w for w, on in (("administrator", x.get("administrator")), ("disabled", x.get("disabled"))) if on)
            slot["ok"] = max(slot["ok"], x.get("logon_count") or 0)
            if not x.get("logon_count"):
                continue
        elif r["type"] == "evtx_logon_failure" or "fail" in r["title"].lower():
            slot["bad"] += 1
            continue
        else:
            slot["ok"] += 1
        if r["ts"] and (slot["last"] is None or r["ts"] > slot["last"]):
            slot["last"] = r["ts"]
    return sorted(out.values(), key=lambda a: (-a["bad"] - a["ok"], a["name"]))


def _flags(case, flag, flag_types):
    """Records that carry a warning of their own, grouped by the warning."""
    groups = {}
    for r in case.of(*flag_types, limit=20000):
        reason = flag(r["type"], r["title"], r["value"], r["extra"])
        if reason:
            slot = groups.setdefault(re.sub(r" by [\d.,]+ .*?(?=,|$)", "", reason), {"n": 0, "last": None, "ev": set(), "one": reason,
                                         "example": r["title"][:80] if reason.startswith("A typed command") or r["type"] == FILE_TYPE_MISMATCH else ""})
            slot["n"] += 1
            slot["ev"].add(r["ev"])
            if r["ts"] and (slot["last"] is None or r["ts"] > slot["last"]):
                slot["last"] = r["ts"]
    return sorted(groups.items(), key=lambda kv: -kv[1]["n"])


def _activity(case, category_of, now):
    """[(local time, category, count)] per half hour for charted records, plus
    what was left out and each evidence item's own totals."""
    entries, heat = [], [[0] * 24 for _ in range(7)]
    background = undated = heat_total = 0
    per_item, categories = {}, {}
    sql = (f"SELECT artifact_type, ev(image_path, source_path), CAST(timestamp / 1800 AS INTEGER), "
           f"instr(coalesce(extra_json, ''), '\"timestamp_is_file_mtime\": true') > 0, "
           f"instr(coalesce(extra_json, ''), '\"timestamp_is\"') > 0, COUNT(*) "
           f"FROM parsed_artifacts WHERE {case.where} GROUP BY 1, 2, 3, 4, 5")
    for kind, evidence, slot, file_time, other_time, n in case.conn.execute(sql):
        category = category_of("parsed_artifact", kind)
        item = per_item.setdefault(evidence or "Not attributed", {"records": 0, "values": {}, "first": None, "last": None})
        item["records"] += n
        categories[category] = categories.get(category, 0) + n
        if kind in BACKGROUND_TYPES:
            background += n
            continue
        item["values"][category] = item["values"].get(category, 0) + n
        ts = slot * 1800 if slot is not None else None
        if ts is None or file_time or ts < EARLIEST or ts > now + 86400:
            undated += n
            continue
        when = datetime.datetime.fromtimestamp(ts)
        entries.append((when, category, n))
        item["first"] = min(item["first"] or ts, ts)
        item["last"] = max(item["last"] or ts, ts)
        if category in HEAT_CATEGORIES and not other_time:
            heat[when.weekday()][when.hour] += n
            heat_total += n
    return {"entries": entries, "heat": heat, "heat_total": heat_total, "background": background, "undated": undated,
            "per_item": per_item, "categories": categories, "total": sum(i["records"] for i in per_item.values())}


def _busiest_window(entries, days=30):
    """The `days`-long stretch holding the most records, as its own entries."""
    by_day = {}
    for when, _, n in entries:
        by_day[when.date()] = by_day.get(when.date(), 0) + n
    dates = sorted(by_day)
    best, best_start, running, lo = 0, None, 0, 0
    for d in dates:
        running += by_day[d]
        while (d - dates[lo]).days >= days:
            running -= by_day[dates[lo]]
            lo += 1
        if running > best:
            best, best_start = running, dates[lo]
    if best_start is None:
        return []
    end = best_start + datetime.timedelta(days=days)
    return [e for e in entries if best_start <= e[0].date() < end]


def _systems(case):
    """What each evidence item says about itself: name, system, time zone."""
    out = {}
    first = ("computer name", "windows version", "operating system", "last logged-on user", "time zone")
    rank = lambda r: next((n for n, name in enumerate(first) if name in r["title"].lower()), len(first))
    for r in sorted(case.of("registry_system_info"), key=rank):
        out.setdefault(r["ev"], []).append(f"{r['title']}: {r['value']}")
    return {ev: "; ".join(dict.fromkeys(v)) for ev, v in out.items()}


def _places(points, frequent, left_out, regroup):
    points = [p for p in points if p.get("evidence_id") not in left_out and not p.get("duplicate")]
    if not points:
        return None
    if left_out:
        frequent = regroup(points)
    # The screen's grid can split one building over two squares, which reads
    # as two places on a printed map. Points near a place are counted to it.
    snapped = []
    for p in points:
        near = next((f for f in frequent if abs(f["lat"] - p["lat"]) < 0.004
                     and charts.distance_km(f["lat"], f["lon"], p["lat"], p["lon"]) <= SAME_PLACE_KM), None)
        snapped.append({**p, "lat": near["lat"], "lon": near["lon"]} if near else p)
    marks = regroup(snapped)[:8]
    dated = [p["timestamp"] for p in points if p.get("timestamp")]
    return {"points": points, "marks": marks, "first": min(dated) if dated else None, "last": max(dated) if dated else None,
            "devices": sorted({p["evidence_id"] for p in points if p.get("evidence_id")})}


def _same_drive(history_value, serial):
    """Windows adds "&0" to a drive's own serial number in its USB history."""
    serial = str(serial or "").strip().upper()
    return len(serial) >= 6 and re.sub(r"&\d+$", "", history_value.strip().upper()) == serial


def _acquired_drives(devices, drives):
    """Sentences for each USB drive in a computer's history that is itself an
    evidence item of this case, matched by serial number."""
    found = {}
    for r in devices:
        if r["type"] == "registry_usb_history":
            for evidence_id, serial in drives:
                if evidence_id != r["ev"] and _same_drive(r["value"], serial):
                    r["value"] += f" (this is {evidence_id})"
                    found[(r["ev"], evidence_id)] = f"{evidence_id} had been connected to {r['ev']}: same serial number, {serial}."
    return list(found.values())


def build_report_insights(case_folder, evidence_ids, geo, category_of, flag, flag_types, regroup, visits_text, type_label, now, drives=()):
    """Everything the summary, charts and maps show, or None when the case has
    no index. geo is _collect_case_geo_activity()'s result."""
    conn = _case_index_open_readonly(case_folder)
    if not conn:
        return None
    try:
        case = _Case(conn, case_folder, evidence_ids)
        activity = _activity(case, category_of, now)
        seconds, runs = _programs(case)
        sites, searches, search_total = _web(case)
        accounts = _accounts(case)
        flags = _flags(case, flag, flag_types)
        systems = _systems(case)
        downloads, download_total = _latest(
            case.rows("artifact_type LIKE '%downloads' OR artifact_type = 'macos_quarantine_event'"), lambda r: r["title"].lower())
        deleted, deleted_total = _latest(case.of("recyclebin_deleted_file"), lambda r: (r["ev"], r["title"].lower()))
        opened, opened_total = _latest(
            case.of("registry_recent_docs", "office_mru_file", "jumplist_automatic_entry", "lnk_shortcut"),
            lambda r: "" if r["title"].lower().startswith(("http:", "https:")) else r["title"].lower())
        devices, device_total = _latest(
            case.of("registry_usb_history", "registry_bluetooth_device", "registry_network_profile", "leapp_wifi_network"),
            lambda r: (r["type"], r["ev"], r["title"], r["value"]), 15)
        acquired_usb = _acquired_drives(devices, drives)
        types = conn.execute(f"SELECT COUNT(DISTINCT artifact_type) FROM parsed_artifacts WHERE {case.where}").fetchone()[0]
        type_rows = conn.execute(
            f"SELECT artifact_type, COUNT(*), MIN(timestamp), MAX(timestamp), group_concat(DISTINCT ev(image_path, source_path)) "
            f"FROM parsed_artifacts WHERE {case.where} GROUP BY 1").fetchall()
    finally:
        conn.close()

    people = correlate_contacts(case_folder)
    contacts = []
    for c in people["contacts"]:
        by_device = c.get("device_communications") or {}
        if by_device and case.left_out:
            kept = sum(n for ev, n in by_device.items() if ev not in case.left_out)
            if not kept:
                continue
        else:
            kept = c["total_communications"]
        if kept:
            contacts.append({**c, "n": kept})
    contacts.sort(key=lambda c: -c["n"])
    places = _places(*geo[:2], case.left_out, regroup) if geo else None

    kinds = {"registry_usb_history": "USB drive", "registry_bluetooth_device": "Bluetooth",
             "registry_network_profile": "Network", "leapp_wifi_network": "Wi-Fi"}
    tables = [
        _table("Searches", [("Searched for", 4), ("Where", 2), ("Last time", 1.7), ("Evidence", 1.4)],
               [[r["term"], r["where"], _when(r["ts"]), r["ev"]] for r in searches], search_total, "Most recent first."),
        _table("Accounts and sign-ins", [("Account", 2.4), ("Signed in", 1), ("Failed", 0.9), ("Last sign-in", 1.7), ("Note", 1.8), ("Evidence", 1.4)],
               [[a["name"], f"{a['ok']:,}", f"{a['bad']:,}", _when(a["last"]) if a["last"] else "none recorded", a["note"], a["ev"]]
                for a in accounts[:12]], len(accounts), "The system's own accounts are left out."),
        _table("Connected devices and networks", [("Kind", 1.1), ("Name", 2.6), ("Details", 3.6), ("When", 1.7), ("Evidence", 1.4)],
               [[kinds[r["type"]], r["title"], r["value"], _when(r["ts"]), r["ev"]] for r in devices], device_total),
        _table("Downloaded files", [("File", 3), ("From", 3), ("When", 1.7), ("Evidence", 1.4)],
               [[re.split(r"[\\/]", r["title"])[-1] or r["title"], site_name(r["url"]) or r["value"], _when(r["ts"]), r["ev"]]
                for r in downloads], download_total, "Most recent first."),
        _table("Files opened", [("File", 6), ("When", 1.7), ("Evidence", 1.4)],
               [[r["title"], _when(r["ts"]), r["ev"]] for r in opened], opened_total, "Most recent first."),
        _table("Deleted files", [("Original location", 6), ("Deleted", 1.7), ("Evidence", 1.4)],
               [[r["title"], _when(r["ts"]), r["ev"]] for r in deleted], deleted_total, "From the Recycle Bin, most recent first."),
    ]
    place_rows = []
    for i, m in enumerate((places or {}).get("marks") or [], 1):
        place_rows.append([str(i), f"{m['lat']:.5f}, {m['lon']:.5f}", charts.near_place(m["lat"], m["lon"]) or "",
                           visits_text(m), _when(m.get("first_seen")), _when(m.get("last_seen"))])
    places_table = _table("Places returned to most", [("No.", 0.5), ("Coordinates", 2), ("Nearest town", 2.6), ("Visits", 3), ("First", 1.5), ("Last", 1.5)],
                          place_rows, note="Points within 200 m of each other are counted as one place.")

    entries = activity["entries"]
    unit, buckets = charts.time_buckets(entries)
    zoom = charts.time_buckets(_busiest_window(entries), "day")[1] if unit not in ("hour", "day") else []
    by_day = {}
    for when, _, n in entries:
        by_day[when.date()] = by_day.get(when.date(), 0) + n
    busiest = max(by_day.items(), key=lambda kv: kv[1]) if by_day else None

    return {
        "total": activity["total"], "types": types, "background": activity["background"], "undated": activity["undated"],
        "first": min(e[0] for e in entries).strftime("%Y-%m-%d") if entries else None,
        "last": max(e[0] for e in entries).strftime("%Y-%m-%d") if entries else None,
        "busiest": (busiest[0].isoformat(), busiest[1]) if busiest else None,
        "charted": sum(e[2] for e in entries), "unit": unit, "buckets": buckets, "zoom": zoom,
        "heat": activity["heat"], "heat_total": activity["heat_total"],
        "items": [{"id": ev, "records": i["records"], "values": i["values"], "first": i["first"], "last": i["last"],
                   "system": systems.get(ev, "")} for ev, i in sorted(activity["per_item"].items())],
        "categories": activity["categories"],
        "program_seconds": [{"label": n, "value": s, "text": _duration(s)} for n, s in seconds if s >= 60][:TOP_ROWS],
        "program_runs": [{"label": n, "value": r, "text": _plural(r, "run")} for n, r in runs][:TOP_ROWS],
        "sites": [{"label": s, "value": d["n"], "text": _plural(d["n"], "record")} for s, d in sites[:TOP_ROWS]],
        "site_total": len(sites), "search_total": search_total,
        "contacts": [{"label": (c.get("display_names") or [c["key"]])[0], "value": c["n"],
                      "text": _plural(c["n"], "message or call", "messages and calls")
                      + (f", {_duration(c['total_duration_seconds'])} on calls" if c.get("total_duration_seconds", 0) >= 60 else "")}
                     for c in contacts[:TOP_ROWS]],
        "contact_total": len(contacts), "communications": sum(c["n"] for c in contacts),
        "failed_logons": sum(a["bad"] for a in accounts), "most_failed": max(accounts, key=lambda a: a["bad"])["name"] if any(a["bad"] for a in accounts) else None,
        "flags": [{"reason": reason if g["n"] > 1 else g["one"], "count": g["n"], "last": _when(g["last"]), "evidence": sorted(g["ev"]),
                   "example": g["example"]}
                  for reason, g in flags],
        "acquired_usb": acquired_usb,
        "deleted_total": deleted_total, "download_total": download_total,
        "usb": sorted({r["title"] for r in devices if r["type"] == "registry_usb_history"}),
        "tables": [t for t in tables if t], "places": places, "places_table": places_table,
        "type_rows": sorted(({"type": t, "label": type_label(t), "category": category_of("parsed_artifact", t), "count": n,
                              "first": a, "last": b, "evidence": sorted(filter(None, (evs or "").split(",")))}
                             for t, n, a, b, evs in type_rows), key=lambda r: (r["category"], -r["count"])),
    }
