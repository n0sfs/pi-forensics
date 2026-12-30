"""What "Case at a Glance" and "Activity Analysis" contain, in order, for both
report formats (2026-12-29). A block is a tuple the PDF and HTML renderers in
routes/reporting.py each know how to draw:

  ("chart", title, note, draw)   draw(width) returns a report_charts.Scene
  ("table", table)               see report_insights._table()
  ("facts", title, note, [(text, status)])
  ("note", text)
"""
from core import report_charts as charts
from core.report_insights import _plural, _when

ORDER = list(charts.CATEGORY_COLORS)
CLOSE_KM = 25
UNIT_TITLES = {"hour": "by hour", "day": "by day", "week": "by week", "month": "by month", "quarter": "by quarter", "year": "by year"}


def _hash_states(statuses):
    """statuses: [(label, 'good'|'warn'|'bad'|None)] one per item."""
    order, counts = {}, {}
    for label, state in statuses:
        order.setdefault(label, state)
        counts[label] = counts.get(label, 0) + 1
    rank = {"bad": 0, "warn": 1, None: 2, "good": 3}
    return [(label, counts[label], order[label]) for label in sorted(order, key=lambda k: rank[order[k]])]


def overview_blocks(insights, event_count, incomplete, statuses, findings, key_events=None, item_count=None):
    findings = findings or {}
    marked = [("table", {"title": "Key events", "note": "Marked in the timeline by the examiner.", "kind": "", "lines": 40, "rows": key_events,
                         "columns": [("When", 1.9), ("What", 1.7), ("Details", 3.3), ("Examiner's note", 2.4), ("Evidence", 1.4)]})] if key_events else []
    states = _hash_states(statuses)
    good = sum(n for _, n, st in states if st == "good")
    bad = sum(n for _, n, st in states if st == "bad")
    # Counted in copies from here on: a phone copied two ways is one item
    # with two hashes to check.
    item_count = event_count if item_count is None else item_count
    copies = f"{event_count} copies, " if event_count != item_count else ""
    tiles = [{"label": "Evidence items", "value": f"{item_count:,}",
              "note": f"{copies}{incomplete} incomplete" if incomplete else f"{copies}all finished" if event_count else "none acquired",
              "status": "bad" if incomplete else None},
             {"label": "Hash verified", "value": f"{good} of {event_count}" + (" copies" if copies else ""),
              "note": _plural(bad, "problem") if bad else "no mismatch found" if good else "not verified yet",
              "status": "bad" if bad else "good" if event_count and good == event_count else "warn" if event_count else None}]
    facts = []
    for label, n, state in states:
        if state == "bad":
            facts.append((f"{_plural(n, 'evidence item')}: {label.lower()}. The copy can't be relied on until this is explained.", "bad"))
    if incomplete:
        facts.append((f"{_plural(incomplete, 'acquisition')} did not finish, so what is missing is not in this report.", "bad"))

    hits = findings.get("keyword_hits") or []
    hit_total = sum(h.get("count") or 0 for h in hits)
    tagged = findings.get("flagged_total") or 0
    if not insights:
        blocks = [("chart", "", "", lambda w: charts.tiles(w, tiles))]
        if len(states) > 1:
            blocks.append(("chart", "Evidence integrity", "", lambda w: charts.status_bar(w, states)))
        blocks.append(("note", "No analysis tool has been run against this case, so there are no records to summarise."))
        return blocks + ([("facts", "What stands out", "", facts)] if facts else []) + marked

    i, places = insights, insights["places"]
    flag_total = sum(f["count"] for f in i["flags"])
    tiles += [
        {"label": "Records found", "value": f"{i['total']:,}", "note": _plural(i["types"], "kind")},
        {"label": "Warnings in the records", "value": f"{flag_total:,}", "note": _plural(len(i["flags"]), "kind") if flag_total else "none",
         "status": "warn" if flag_total else None},
        {"label": "Period covered", "value": f"{i['first'][:7]} to {i['last'][:7]}" if i["first"] else "no dates",
         "note": f"{i['first']} to {i['last']}" if i["first"] else ""},
        {"label": "Busiest day", "value": i["busiest"][0] if i["busiest"] else "none",
         "note": _plural(i["busiest"][1], "record") if i["busiest"] else ""},
        {"label": "People contacted", "value": f"{i['contact_total']:,}", "note": _plural(i["communications"], "message or call", "messages and calls")},
        {"label": "Location points", "value": f"{len(places['points']):,}", "note": _plural(len(places["marks"]), "repeated place")}
        if places else
        {"label": "Tagged by examiner", "value": f"{tagged:,}", "note": _plural(hit_total, "keyword match", "keyword matches")},
    ]

    for f in i["flags"][:6]:
        dated = f["last"] and f["last"] != "no date"
        often = "once" if f["count"] == 1 else f"{f['count']:,} times" + (", last" if dated else "")
        when = f" {f['last']}" if dated else ", time not recorded"
        what = f": {f['example']}" if f.get("example") else ""
        facts.append((f"{f['reason']}{what} ({often}{when}, {', '.join(f['evidence'][:3])}).", "warn"))
    for text in i.get("acquired_usb") or []:
        facts.append((text, "warn"))
    if i["failed_logons"]:
        facts.append((f"{_plural(i['failed_logons'], 'failed sign-in')}, most for the account {i['most_failed']}.", "warn"))
    if tagged:
        named = [f"{x.get('name')} ({x.get('tag')})" for x in (findings.get("flagged") or [])[:3]]
        facts.append((f"The examiner tagged {_plural(tagged, 'item')}: {', '.join(named)}{', and more' if tagged > len(named) else ''}.", None))
    if hit_total:
        facts.append((f"{_plural(hit_total, 'keyword or indicator match', 'keyword or indicator matches')}, most in "
                      + ", ".join(f"{h.get('label') or h.get('category')} ({h.get('count')})" for h in hits[:3]) + ".", None))
    if i["contacts"]:
        top = i["contacts"][0]
        facts.append((f"Most contacted: {top['label']}, {top['text']}.", None))
    if places and places["marks"]:
        m = places["marks"][0]
        near = charts.near_place(m["lat"], m["lon"])
        facts.append((f"Most visited place: {m['lat']:.5f}, {m['lon']:.5f}{', ' + near if near else ''}.", None))
    if i["usb"]:
        facts.append((f"{_plural(len(i['usb']), 'USB drive')} had been connected: {', '.join(i['usb'][:3])}{', and more' if len(i['usb']) > 3 else ''}.", None))
    if i["deleted_total"]:
        facts.append((f"{_plural(i['deleted_total'], 'deleted file')} recorded in the Recycle Bin.", None))

    blocks = [("chart", "", "", lambda w: charts.tiles(w, tiles))]
    if facts:
        blocks.append(("facts", "What stands out", "Picked out of the records by software. Not an examiner's conclusion.", facts))
    blocks += marked
    if i["buckets"]:
        blocks.append(("chart", f"Activity {UNIT_TITLES[i['unit']]}", _left_out(i),
                       lambda w: charts.columns(w, i["buckets"], ORDER)))
    blocks.append(("table", {"title": "What each evidence item holds", "kind": "", "lines": 8, "note": "",
                             "columns": [("Evidence", 1.4), ("Records", 0.9), ("First", 1.1), ("Last", 1.1), ("What it says about itself", 4)],
                             "rows": [[x["id"], f"{x['records']:,}", _when(x["first"])[:10], _when(x["last"])[:10], x["system"] or "not recorded"]
                                      for x in i["items"]]}))
    if len(states) > 1:
        blocks.append(("chart", "Evidence integrity", "", lambda w: charts.status_bar(w, states)))
    return blocks


def _left_out(i):
    parts = []
    if i["background"]:
        parts.append(f"{i['background']:,} records that the system wrote on its own (usage counters, service logs, location points)")
    if i["undated"]:
        parts.append(f"{i['undated']:,} without a usable date")
    return f"{i['charted']:,} records charted. Left out: {' and '.join(parts)}." if parts else f"{i['charted']:,} records charted."


def activity_blocks(insights):
    if not insights:
        return [("note", "No analysis tool has been run against this case, so there is no activity to chart. "
                         "This does not mean that a tool was run and found nothing.")]
    i, places, blocks = insights, insights["places"], []
    if i["zoom"]:
        blocks.append(("chart", "Busiest 30 days", f"{i['zoom'][0]['label']} to {i['zoom'][-1]['label']}, by day.",
                       lambda w: charts.columns(w, i["zoom"], ORDER)))
    rows = [{"label": x["id"], "value": sum(x["values"].values()), "text": f"{sum(x['values'].values()):,}", "values": x["values"]}
            for x in i["items"] if x["values"]]
    if rows:
        blocks.append(("chart", "Kinds of record on each evidence item", "Without the records that the system wrote on its own.",
                       lambda w: charts.bars(w, rows, series=ORDER)))
    if i["heat_total"] >= 20:
        blocks.append(("chart", "When the devices were used",
                       f"{i['heat_total']:,} records of messages, web use, programs and opened files, in this station's local time.",
                       lambda w: charts.heatmap(w, i["heat"])))
    if places:
        points = [{**p, "label": f"{p.get('name') or ''} {_when(p['timestamp']) if p.get('timestamp') else ''}".strip()} for p in places["points"]]
        marks = [{**m, "tip": f"{m['lat']:.5f}, {m['lon']:.5f}"} for m in places["marks"]]
        when = f", {_when(places['first'])[:10]} to {_when(places['last'])[:10]}" if places["first"] else ""
        blocks.append(("chart", "Where the devices were", f"{_plural(len(points), 'recorded point')}{when}. Red dots are recorded points. "
                       "Numbers match the table below." if marks else f"{_plural(len(points), 'recorded point')}{when}.",
                       lambda w: charts.location_map(w, points, marks)))
        close = _busiest_area(points, marks)
        if close:
            blocks.append(("chart", "Close-up of the busiest area", f"{_plural(len(close[0]), 'point')} within {CLOSE_KM} km.",
                           lambda w: charts.location_map(w, close[0], close[1], height=max(170, w * 0.4))))
        if i["places_table"]:
            blocks.append(("table", i["places_table"]))
        blocks.append(("note", "Map data: Natural Earth. Coordinates come from the evidence and can be off by the accuracy of the device."))
    if i["contacts"]:
        blocks.append(("chart", "People contacted most", f"{i['contact_total']:,} in all." if i["contact_total"] > len(i["contacts"]) else "",
                       lambda w: charts.bars(w, i["contacts"])))
    if i["program_seconds"]:
        blocks.append(("chart", "Programs by time in use", "Where several logs cover the same program on one device, the largest figure is used.",
                       lambda w: charts.bars(w, i["program_seconds"])))
    if i["program_runs"]:
        blocks.append(("chart", "Programs by number of runs", "", lambda w: charts.bars(w, i["program_runs"])))
    if i["sites"]:
        blocks.append(("chart", "Websites with the most history records", f"{i['site_total']:,} sites in all." if i["site_total"] > len(i["sites"]) else "",
                       lambda w: charts.bars(w, i["sites"])))
    blocks += [("table", t) for t in i["tables"]]
    return blocks or [("note", "The analysis found no dated activity in this case.")]


def _busiest_area(points, marks):
    """The points and marks within CLOSE_KM of the place with most points
    around it, when the whole map is too wide to tell them apart."""
    lats, lons = [p["lat"] for p in points], [p["lon"] for p in points]
    if charts.distance_km(min(lats), min(lons), max(lats), max(lons)) < 4 * CLOSE_KM:
        return None
    cells = {}
    for p in points:
        cells.setdefault((round(p["lat"], 2), round(p["lon"], 2)), []).append(p)
    around = lambda at: [p for p in points if charts.distance_km(*at, p["lat"], p["lon"]) <= CLOSE_KM]
    lat, lon = max(sorted(cells, key=lambda k: -len(cells[k]))[:12], key=lambda at: len(around(at)))
    near = around((lat, lon))
    if len(near) < 5:
        return None
    # Numbers must stay those of the table, so a mark outside keeps its place.
    return near, [dict(m, number=n) for n, m in enumerate(marks, 1) if charts.distance_km(lat, lon, m["lat"], m["lon"]) <= CLOSE_KM]
