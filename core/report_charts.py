"""Charts and maps for exported reports (2026-12-29).

Each chart is laid out once, into a Scene of plain shapes, and drawn from
there either as SVG text (HTML report) or on the reportlab canvas (PDF), so
the two formats cannot show different figures. Nothing here needs a network
connection, a browser or an extra package. Coordinates are points, y down.
"""
import datetime
import gzip
import html
import json
import math
import os

INK, MUTED, GRID, BASE = "#191919", "#666666", "#e7e7e7", "#c2c2c2"
GOOD, WARN, BAD = "#0aac23", "#fbb315", "#dc3c3d"
BLUE = "#257de0"
# Light to dark, one hue: how much, never which.
SEQUENTIAL = ["#deebfb", "#b3d1f6", "#7fb2ee", "#4a92e4", "#1f6cc4", "#134a8a"]
# Fixed colour per category, so a category looks the same in every chart.
CATEGORY_COLORS = {
    "Communications": "#257de0", "Web Activity": "#f47230", "Social Media": "#00b894", "Programs": "#f2a600",
    "Logons & Accounts": "#ee7fac", "Files Opened": "#008a17", "Device & System": "#6a4ce2", "Filesystem": "#8c8c8c",
}
SMALL, LABEL = 7.5, 8.5


def text_width(text, size, bold=False):
    """Replaced by the report module with the width the PDF really uses."""
    return len(str(text)) * size * (0.58 if bold else 0.53)


def fit(text, width, size, bold=False):
    text = " ".join(str(text).split())
    if text_width(text, size, bold) <= width:
        return text
    lo, hi = 0, len(text)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if text_width(text[:mid] + "…", size, bold) <= width:
            lo = mid
        else:
            hi = mid - 1
    return text[:lo].rstrip() + "…"


class Scene:
    """Shapes in drawing order. `label` describes the whole figure in words."""

    def __init__(self, width, height, label=""):
        self.w, self.h, self.label, self.items = width, height, label, []

    def rect(self, x, y, w, h, fill, r=0, side=None, tip=None, stroke=None):
        """side: 'top' or 'right' rounds only that end; None rounds all four."""
        self.items.append(("rect", x, y, w, h, fill, min(r, w / 2, h / 2), side, tip, stroke))

    def line(self, x1, y1, x2, y2, color=GRID, width=0.6):
        self.items.append(("line", x1, y1, x2, y2, color, width))

    def text(self, x, y, text, size=SMALL, color=MUTED, anchor="start", bold=False, halo=False):
        self.items.append(("text", x, y, str(text), size, color, anchor, bold, halo))

    def circle(self, x, y, r, fill, stroke="#ffffff", tip=None, opacity=1):
        self.items.append(("circle", x, y, r, fill, stroke, tip, opacity))

    def paths(self, lines, fill=None, stroke=None, width=0.5):
        """Many polygons or lines sharing one style."""
        if lines:
            self.items.append(("paths", lines, fill, stroke, width))

    def clip(self, x, y, w, h):
        self.items.append(("clip", x, y, w, h))

    def unclip(self):
        self.items.append(("unclip",))

    # --- SVG ---
    def svg(self, css_class="", uid="c"):
        esc, n = html.escape, lambda v: f"{v:.2f}".rstrip("0").rstrip(".")
        out = [f'<svg class="chart {css_class}" viewBox="0 0 {n(self.w)} {n(self.h)}" role="img" '
               f'aria-label="{esc(self.label)}" xmlns="http://www.w3.org/2000/svg">']
        clips = 0
        for item in self.items:
            kind = item[0]
            if kind == "rect":
                _, x, y, w, h, fill, r, side, tip, stroke = item
                d = "".join(f"{op}{' '.join(n(v) for v in pts)}" for op, pts in _rect_path(x, y, w, h, r, side))
                line = f' stroke="{stroke}" stroke-width=".6"' if stroke else ''
                title = f"<title>{esc(tip)}</title>" if tip else ""
                out.append(f'<path d="{d}Z" fill="{fill}"{line}>{title}</path>')
            elif kind == "line":
                _, x1, y1, x2, y2, color, width = item
                out.append(f'<line x1="{n(x1)}" y1="{n(y1)}" x2="{n(x2)}" y2="{n(y2)}" stroke="{color}" stroke-width="{n(width)}"/>')
            elif kind == "text":
                _, x, y, text, size, color, anchor, bold, halo = item
                extra = ' font-weight="bold"' if bold else ''
                if halo:
                    extra += ' stroke="#fff" stroke-width="2.2" stroke-linejoin="round" paint-order="stroke"'
                if anchor != "start":
                    extra += f' text-anchor="{anchor}"'
                out.append(f'<text x="{n(x)}" y="{n(y)}" font-size="{n(size)}" fill="{color}"{extra}>{esc(text)}</text>')
            elif kind == "circle":
                _, x, y, r, fill, stroke, tip, opacity = item
                title = f"<title>{esc(tip)}</title>" if tip else ""
                out.append(f'<circle cx="{n(x)}" cy="{n(y)}" r="{n(r)}" fill="{fill}" fill-opacity="{n(opacity)}" '
                           f'stroke="{stroke}">{title}</circle>')
            elif kind == "paths":
                _, lines, fill, stroke, width = item
                d = "".join("M" + "L".join(f"{x:.1f} {y:.1f}" for x, y in pts) + ("Z" if fill else "") for pts in lines)
                out.append(f'<path d="{d}" fill="{fill or "none"}" stroke="{stroke or "none"}" stroke-width="{n(width)}"/>')
            elif kind == "clip":
                clips += 1
                _, x, y, w, h = item
                out.append(f'<clipPath id="{uid}-{clips}"><rect x="{n(x)}" y="{n(y)}" width="{n(w)}" height="{n(h)}"/></clipPath>'
                           f'<g clip-path="url(#{uid}-{clips})">')
            else:
                out.append("</g>")
        out.append("</svg>")
        return "".join(out)

    # --- PDF ---
    def draw(self, c, left, top):
        """Draws on a reportlab canvas with the scene's top-left at (left, top)."""
        from reportlab.lib.colors import HexColor
        X, Y = (lambda x: left + x), (lambda y: top - y)
        c.saveState()
        for item in self.items:
            kind = item[0]
            if kind == "rect":
                _, x, y, w, h, fill, r, side, tip, stroke = item
                p = c.beginPath()
                for op, v in _rect_path(x, y, w, h, r, side):
                    v = [X(a) if i % 2 == 0 else Y(a) for i, a in enumerate(v)]
                    (p.moveTo if op == "M" else p.lineTo if op == "L" else p.curveTo)(*v)
                p.close()
                c.setFillColor(HexColor(fill))
                if stroke:
                    c.setStrokeColor(HexColor(stroke))
                    c.setLineWidth(0.6)
                c.drawPath(p, stroke=1 if stroke else 0, fill=1)
            elif kind == "line":
                _, x1, y1, x2, y2, color, width = item
                c.setStrokeColor(HexColor(color))
                c.setLineWidth(width)
                c.line(X(x1), Y(y1), X(x2), Y(y2))
            elif kind == "text":
                _, x, y, text, size, color, anchor, bold, halo = item
                font = "Helvetica-Bold" if bold else "Helvetica"
                draw = {"start": c.drawString, "middle": c.drawCentredString, "end": c.drawRightString}[anchor]
                if halo:
                    w = text_width(text, size, bold)
                    x0 = x - (w if anchor == "end" else w / 2 if anchor == "middle" else 0)
                    c.setFillColor(HexColor("#ffffff"))
                    c.setFillAlpha(0.75)
                    c.rect(X(x0) - 1, Y(y) - size * 0.22, w + 2, size * 1.02, stroke=0, fill=1)
                    c.setFillAlpha(1)
                c.setFont(font, size)
                c.setFillColor(HexColor(color))
                draw(X(x), Y(y), text)
            elif kind == "circle":
                _, x, y, r, fill, stroke, tip, opacity = item
                c.setFillColor(HexColor(fill))
                c.setStrokeColor(HexColor(stroke))
                c.setLineWidth(1)
                c.setFillAlpha(opacity)
                c.circle(X(x), Y(y), r, stroke=1, fill=1)
                c.setFillAlpha(1)
            elif kind == "paths":
                _, lines, fill, stroke, width = item
                p = c.beginPath()
                for pts in lines:
                    p.moveTo(X(pts[0][0]), Y(pts[0][1]))
                    for x, y in pts[1:]:
                        p.lineTo(X(x), Y(y))
                    if fill:
                        p.close()
                if fill:
                    c.setFillColor(HexColor(fill))
                if stroke:
                    c.setStrokeColor(HexColor(stroke))
                    c.setLineWidth(width)
                c.drawPath(p, stroke=1 if stroke else 0, fill=1 if fill else 0, fillMode=0)
            elif kind == "clip":
                _, x, y, w, h = item
                c.saveState()
                p = c.beginPath()
                p.rect(X(x), Y(y + h), w, h)
                c.clipPath(p, stroke=0, fill=0)
            else:
                c.restoreState()
        c.restoreState()


def _rect_path(x, y, w, h, r, side):
    """Move, line and curve steps of a rectangle with some rounded corners."""
    k = r * 0.4477
    tl = tr = bl = br = r
    if side == "top":
        bl = br = 0
    elif side == "right":
        tl = bl = 0
    path = [("M", (x + tl, y)), ("L", (x + w - tr, y))]
    if tr:
        path.append(("C", (x + w - k, y, x + w, y + k, x + w, y + r)))
    path.append(("L", (x + w, y + h - br)))
    if br:
        path.append(("C", (x + w, y + h - k, x + w - k, y + h, x + w - r, y + h)))
    path.append(("L", (x + bl, y + h)))
    if bl:
        path.append(("C", (x + k, y + h, x, y + h - k, x, y + h - r)))
    path.append(("L", (x, y + tl)))
    if tl:
        path.append(("C", (x, y + k, x + k, y, x + r, y)))
    return path


def _nice_ticks(top, count=4):
    """0 and round numbers up to at least `top`."""
    if top <= 0:
        return [0, 1]
    raw = top / count
    mag = 10 ** math.floor(math.log10(raw)) if raw > 0 else 1
    step = next(m * mag for m in (1, 2, 2.5, 5, 10) if m * mag >= raw)
    step = max(1, math.ceil(step))
    return [step * i for i in range(int(math.ceil(top / step)) + 1)]


def compact(value):
    if value >= 1_000_000:
        return f"{value / 1_000_000:.1f}".rstrip("0").rstrip(".") + "M"
    if value >= 10_000:
        return f"{value / 1000:.1f}".rstrip("0").rstrip(".") + "K"
    return f"{value:,}"


def _legend(s, entries, y, left=0, right=None):
    """Swatch and name, wrapping. Returns the y below the last row."""
    right, x = right or s.w, left
    for name, color in entries:
        need = 12 + text_width(name, SMALL) + 12
        if x > left and x + need > right:
            x, y = left, y + 12
        s.rect(x, y - 6.5, 8, 8, color, r=2)
        s.text(x + 11, y, name)
        x += need
    return y + 12


def _legend_height(width, names):
    x, rows = 0, 1
    for name in names:
        need = 24 + text_width(name, SMALL)
        if x and x + need > width:
            x, rows = 0, rows + 1
        x += need
    return rows * 12


def tiles(width, items):
    """Headline numbers. items: [{label, value, note, status}]."""
    cols = 4 if width >= 440 else 2
    gap, h = 8, 56
    w = (width - gap * (cols - 1)) / cols
    s = Scene(width, math.ceil(len(items) / cols) * (h + gap) - gap,
              "Key figures: " + "; ".join(f"{i['label']}: {i['value']}" for i in items))
    for n, item in enumerate(items):
        x, y = (n % cols) * (w + gap), (n // cols) * (h + gap)
        s.rect(x, y, w, h, "#ffffff", r=5, stroke="#d9d9d9")
        color = {"good": GOOD, "warn": WARN, "bad": BAD}.get(item.get("status"))
        if color:
            s.rect(x, y + 6, 3, h - 12, color, r=1.5)
        s.text(x + 9, y + 14, fit(item["label"], w - 16, SMALL), SMALL)
        size = 17
        while size > 10 and text_width(item["value"], size, True) > w - 16:
            size -= 1
        s.text(x + 9, y + 33, fit(item["value"], w - 16, size, True), size, INK, bold=True)
        s.text(x + 9, y + 47, fit(item.get("note") or "", w - 16, 7), 7)
    return s


def columns(width, buckets, series, noun="records", height=150):
    """Stacked columns over time. buckets: [{label, tick, values: {name: n}}];
    series: names, bottom to top. tick False leaves a label out of the axis."""
    series = [name for name in series if any(b["values"].get(name) for b in buckets)]
    totals = [sum(b["values"].values()) for b in buckets]
    ticks = _nice_ticks(max(totals or [0]))
    legend = _legend_height(width, series) if len(series) > 1 else 0
    left = max(text_width(compact(t), SMALL) for t in ticks) + 6
    top, bottom = legend + 12, 16
    s = Scene(width, height + legend, f"Column chart, {sum(totals):,} {noun} from {buckets[0]['label']} to "
              f"{buckets[-1]['label']}, highest {max(totals):,} in {buckets[totals.index(max(totals))]['label']}"
              if buckets else "")
    if legend:
        _legend(s, [(n, CATEGORY_COLORS.get(n, BLUE)) for n in series], 8)
    plot_h, plot_w = s.h - top - bottom, width - left
    for t in ticks:
        y = top + plot_h * (1 - t / ticks[-1])
        s.line(left, y, width, y, BASE if t == 0 else GRID)
        s.text(left - 4, y + 2.6, compact(t), anchor="end")
    slot = plot_w / max(1, len(buckets))
    bar = max(1.5, min(24, slot - 2))
    last_label_end = -99
    peak = totals.index(max(totals)) if totals else -1
    for i, b in enumerate(buckets):
        x, y = left + slot * i + (slot - bar) / 2, top + plot_h
        shown = [n for n in series if b["values"].get(n)]
        for n in shown:
            h = plot_h * b["values"][n] / ticks[-1]
            seg = max(0.6, h - (1 if n != shown[-1] and h > 2.5 else 0))
            s.rect(x, y - seg, bar, seg, CATEGORY_COLORS.get(n, BLUE), r=min(3, seg) if n == shown[-1] else 0,
                   side="top", tip=f"{b['label']}: {b['values'][n]:,} {n if len(series) > 1 else noun}")
            y -= h
        if i == peak:
            s.text(min(max(x + bar / 2, left + 8), width - 10), y - 3, compact(totals[i]), SMALL, INK, "middle", True)
        w = text_width(b["short"], SMALL)
        cx = left + slot * (i + 0.5)
        if cx - w / 2 > last_label_end + 8 and cx + w / 2 <= width + 1:
            s.text(cx, s.h - 4, b["short"], anchor="middle")
            last_label_end = cx + w / 2
    return s


def bars(width, rows, series=None, noun=""):
    """Horizontal bars. rows: [{label, value, text, values}]; with `series`,
    each row is a stack of values[name] in that order."""
    series = [n for n in series or [] if any(r.get("values", {}).get(n) for r in rows)]
    stacked = bool(series)
    legend = _legend_height(width, series) + 4 if len(series) > 1 else 0
    pitch, thick = 17, 11
    label_w = min(width * 0.42, max([text_width(r["label"], LABEL) for r in rows] or [0]) + 7)
    text_w = max([text_width(r["text"], LABEL) for r in rows] or [0]) + 6
    room = max(20, width - label_w - text_w)
    top = max([r["value"] for r in rows] or [1]) or 1
    s = Scene(width, legend + pitch * len(rows) + 2,
              "Bar chart: " + "; ".join(f"{r['label']} {r['text']}" for r in rows))
    if legend:
        _legend(s, [(n, CATEGORY_COLORS.get(n, BLUE)) for n in series], 8)
    for i, r in enumerate(rows):
        y = legend + pitch * i + 2
        s.text(0, y + 8.6, fit(r["label"], label_w - 6, LABEL), LABEL, INK)
        x, parts = label_w, ([(n, r["values"].get(n) or 0) for n in series] if stacked else [(None, r["value"])])
        parts = [(n, v) for n, v in parts if v > 0]
        for k, (n, v) in enumerate(parts):
            w = room * v / top
            seg = max(0.8, w - (1 if k < len(parts) - 1 and w > 2.5 else 0))
            tip = f"{r['label']}: {v:,} {n}" if n else f"{r['label']}: {r['text']}"
            s.rect(x, y, seg, thick, CATEGORY_COLORS.get(n, BLUE) if n else BLUE,
                   r=3 if k == len(parts) - 1 else 0, side="right", tip=tip)
            x += w
        s.text(x + 5, y + 8.6, r["text"], LABEL, MUTED)
    s.line(label_w, legend, label_w, s.h, BASE)
    return s


WEEKDAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]


def heatmap(width, grid, noun="records"):
    """grid: 7 lists (Monday first) of 24 counts."""
    top = max(max(row) for row in grid) or 1
    left, cell_h, head = 26, 14, 12
    cell_w = (width - left) / 24
    s = Scene(width, head + 7 * cell_h + 20, f"Activity by weekday and hour, up to {top:,} {noun} in one hour of the week")
    every = 3 if cell_w >= 14 else 6
    for hour in range(0, 24, every):
        s.text(left + cell_w * hour + 1, 8, f"{hour:02d}:00")
    steps = len(SEQUENTIAL)
    # Rounded limits that spread the shades over the counts actually present.
    limits = sorted({max(1, round(top * f)) for f in (0.03, 0.1, 0.25, 0.5, 0.75, 1)})
    for d, row in enumerate(grid):
        y = head + cell_h * d
        s.text(0, y + 9.6, WEEKDAYS[d])
        for hour, n in enumerate(row):
            shade = next(i for i, lim in enumerate(limits) if n <= lim) + steps - len(limits) if n else None
            s.rect(left + cell_w * hour, y, cell_w - 1.5, cell_h - 1.5, SEQUENTIAL[shade] if n else "#f4f4f4", r=2,
                   tip=f"{WEEKDAYS[d]} {hour:02d}:00: {n:,} {noun}")
    x, y = left, s.h - 5
    s.rect(x, y - 7, 9, 8, "#f4f4f4", r=2)
    s.text(x + 12, y, "none")
    x += 38
    low = 1
    for i, lim in enumerate(limits):
        label = f"{low:,}" if low == lim else f"{low:,}-{lim:,}"
        s.rect(x, y - 7, 9, 8, SEQUENTIAL[i + steps - len(limits)], r=2)
        s.text(x + 12, y, label)
        x += 12 + text_width(label, SMALL) + 10
        low = lim + 1
    return s


def status_bar(width, parts):
    """One bar of whole items by state. parts: [(name, count, status)]."""
    parts = [p for p in parts if p[1]]
    total = sum(p[1] for p in parts) or 1
    legend = _legend_height(width, [f"{n}: {c}" for n, c, _ in parts])
    s = Scene(width, 16 + legend + 2, "Hash verification: " + "; ".join(f"{n} {c}" for n, c, _ in parts))
    colors = {"good": GOOD, "warn": WARN, "bad": BAD}
    x = 0
    for i, (name, count, status) in enumerate(parts):
        w = width * count / total
        s.rect(x, 0, w - (2 if i < len(parts) - 1 else 0), 10, colors.get(status, BASE), r=3, tip=f"{name}: {count}")
        x += w
    _legend(s, [(f"{n}: {c}", colors.get(st, BASE)) for n, c, st in parts], 24)
    return s


# --- offline map ---------------------------------------------------------
_BASEMAP_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "basemap.json.gz")
_basemap = None


def basemap():
    """Coastlines, borders and towns from Natural Earth (public domain)."""
    global _basemap
    if _basemap is None:
        try:
            with gzip.open(_BASEMAP_PATH, "rt", encoding="utf-8") as f:
                raw = json.load(f)
        except (OSError, ValueError):
            raw = {"scale": 100, "land": [], "admin1": [], "places": []}

        def decode(flat):
            pts, x, y = [], 0, 0
            for i in range(0, len(flat), 2):
                x, y = x + flat[i], y + flat[i + 1]
                pts.append((x / raw["scale"], y / raw["scale"]))
            xs, ys = [p[0] for p in pts], [p[1] for p in pts]
            return (min(xs), min(ys), max(xs), max(ys)), pts
        _basemap = {"land": [decode(r) for r in raw["land"]], "admin1": [decode(r) for r in raw["admin1"]],
                    "places": raw["places"]}
    return _basemap


def distance_km(lat1, lon1, lat2, lon2):
    a, b = math.radians(lat1), math.radians(lat2)
    h = (math.sin((b - a) / 2) ** 2 + math.cos(a) * math.cos(b) * math.sin(math.radians(lon2 - lon1) / 2) ** 2)
    return 12742 * math.asin(min(1, math.sqrt(h)))


def near_place(lat, lon):
    """'6 km NE of Raleigh, North Carolina', or None beyond 150 km."""
    best = None
    for name, region, country, plat, plon, pop in basemap()["places"]:
        if abs(plat - lat) > 1.5 or (abs(plon - lon) > 6 and abs(lat) < 70):
            continue
        d = distance_km(lat, lon, plat, plon)
        # A big town a little further away says more than a hamlet next door.
        score = d - min(8, pop / 100_000)
        if d <= 150 and (best is None or score < best[0]):
            best = (score, d, name, region or country, plat, plon)
    if not best:
        return None
    _, d, name, region, plat, plon = best
    where = f"{name}, {region}" if region and region != name else name
    if d < 5:
        return f"in or near {where}"
    bearing = math.degrees(math.atan2((lon - plon) * math.cos(math.radians(lat)), lat - plat)) % 360
    return f"{d:.0f} km {['N', 'NE', 'E', 'SE', 'S', 'SW', 'W', 'NW'][round(bearing / 45) % 8]} of {where}"


def _merc(lat):
    lat = max(-85, min(85, lat))
    return math.degrees(math.log(math.tan(math.pi / 4 + math.radians(lat) / 2)))


def _clip_poly(pts, x0, y0, x1, y1):
    """Sutherland-Hodgman: a polygon cut to a rectangle."""
    for axis, limit, keep_less in ((0, x0, False), (0, x1, True), (1, y0, False), (1, y1, True)):
        if not pts:
            return pts
        out, prev = [], pts[-1]
        inside = (lambda p: p[axis] <= limit) if keep_less else (lambda p: p[axis] >= limit)
        for p in pts:
            if inside(p) != inside(prev):
                t = (limit - prev[axis]) / (p[axis] - prev[axis])
                out.append((prev[0] + t * (p[0] - prev[0]), prev[1] + t * (p[1] - prev[1])))
            if inside(p):
                out.append(p)
            prev = p
        pts = out
    return pts


def _view(points, w, h, min_span):
    """(west, east, bottom, top) in degrees and Mercator degrees, at one scale."""
    lons, ys = [p["lon"] for p in points], [_merc(p["lat"]) for p in points]
    cx, cy = (min(lons) + max(lons)) / 2, (min(ys) + max(ys)) / 2
    span = max((max(lons) - min(lons)) * 1.25, (max(ys) - min(ys)) * 1.3 * w / h, min_span)
    span = min(span, 360)
    half_w, half_h = span / 2, span * h / w / 2
    return cx - half_w, cx + half_w, cy - half_h, cy + half_h


def _draw_base(s, box, view, borders=True):
    bx, by, bw, bh = box
    west, east, bottom, top = view
    k = bw / (east - west)
    s.rect(bx, by, bw, bh, "#e9f1f8")
    s.clip(bx, by, bw, bh)
    px = lambda lon, my: (bx + (lon - west) * k, by + (top - my) * k)
    base = basemap()
    land, lines = [], []
    for (x0, y0, x1, y1), pts in base["land"]:
        if x1 < west or x0 > east or _merc(y1) < bottom or _merc(y0) > top:
            continue
        ring = _clip_poly([px(x, _merc(y)) for x, y in pts], bx - 4, by - 4, bx + bw + 4, by + bh + 4)
        if len(ring) > 2:
            land.append(ring)
    s.paths(land, fill="#fbfaf6", stroke="#a9b4bd", width=0.5)
    if borders:
        for (x0, y0, x1, y1), pts in base["admin1"]:
            if x1 < west or x0 > east or _merc(y1) < bottom or _merc(y0) > top:
                continue
            run = []
            for a, b in zip(pts, pts[1:]):
                p, q = px(a[0], _merc(a[1])), px(b[0], _merc(b[1]))
                near = (min(p[0], q[0]) <= bx + bw and max(p[0], q[0]) >= bx and min(p[1], q[1]) <= by + bh and max(p[1], q[1]) >= by)
                if near:
                    run = run or [p]
                    run.append(q)
                elif run:
                    lines.append(run)
                    run = []
            if run:
                lines.append(run)
        s.paths(lines, stroke="#ccd3d8", width=0.4)
    return px


def _nice_distance(limit):
    best = 0.05
    for mag in (0.01, 0.1, 1, 10, 100, 1000):
        for m in (1, 2, 5):
            if m * mag <= limit:
                best = max(best, m * mag)
    return best


def location_map(width, points, marks=(), height=None, locator=True, min_span=0.02):
    """Where the points are. points: [{lat, lon, label}]; marks: numbered
    places [{lat, lon, tip}] matching a table's rows. Towns are labelled, a
    scale bar gives the distance, and a small map shows the wider region."""
    height = height or max(190, width * 0.5)
    s = Scene(width, height, f"Map of {len(points):,} recorded location points")
    view = _view(points, width, height, min_span)
    west, east, bottom, top = view
    px = _draw_base(s, (0, 0, width, height), view)
    lat_mid = math.degrees(2 * math.atan(math.exp(math.radians((bottom + top) / 2))) - math.pi / 2)
    km_per_pt = (east - west) / width * 111.32 * math.cos(math.radians(lat_mid))
    # A faint kilometre grid: at street scale there is no coastline to read
    # the distances from.
    step = _nice_distance(km_per_pt * width / 5)
    pitch = step / km_per_pt
    cx, cy = width / 2, height / 2
    for i in range(-int(cx / pitch) - 1, int(cx / pitch) + 2):
        s.line(cx + i * pitch, 0, cx + i * pitch, height, "#dfe5ea", 0.4)
    for i in range(-int(cy / pitch) - 1, int(cy / pitch) + 2):
        s.line(0, cy + i * pitch, width, cy + i * pitch, "#dfe5ea", 0.4)

    inset = (width - 92, 6, 86, 62) if locator and east - west < 60 else None
    taken = [(0, height - 20, pitch + 60, height)]
    if inset:
        taken.append((inset[0] - 4, 0, width, inset[1] + inset[3] + 4))
    spots = [px(m["lon"], _merc(m["lat"])) for m in marks]
    taken += [(x - 8, y - 8, x + 8, y + 8) for x, y in spots]
    seen, dots = set(), []
    for p in points:
        x, y = px(p["lon"], _merc(p["lat"]))
        cell = (round(x), round(y))
        if cell not in seen:
            seen.add(cell)
            dots.append((x, y, p))
    if len(dots) <= 150:
        taken += [(x - 3, y - 3, x + 3, y + 3) for x, y, _ in dots]
    towns = []
    for name, _region, _country, lat, lon, _pop in basemap()["places"]:
        my = _merc(lat)
        if west <= lon <= east and bottom <= my <= top:
            x, y = px(lon, my)
            w = text_width(name, 7)
            for tx, anchor, x0 in ((x + 4, "start", x), (x - 4, "end", x - 4 - w)):
                box = (x0 - 3, y - 6, x0 + w + 7, y + 5)
                if (box[0] >= 1 and box[2] <= width - 1 and box[1] >= 1 and box[3] <= height - 1
                        and not any(box[0] < t[2] and box[2] > t[0] and box[1] < t[3] and box[3] > t[1] for t in taken)):
                    taken.append(box)
                    towns.append((x, y, tx, anchor, name))
                    break
        if len(towns) >= 14:
            break
    for x, y, tx, anchor, name in towns:
        s.circle(x, y, 1.4, "#666666", "#666666")
        s.text(tx, y + 2.4, name, 7, "#555555", anchor, halo=True)
    for x, y, p in dots:
        s.circle(x, y, 3, "#dc3c3d", "#ffffff", tip=p.get("label"), opacity=0.8 if len(dots) < 400 else 0.45)
    for i, ((x, y), m) in reversed(list(enumerate(zip(spots, marks), 1))):
        s.circle(x, y, 7, "#8d1118", "#ffffff", tip=m.get("tip"))
        s.text(x, y + 2.7, m.get("number", i), 7.5, "#ffffff", "middle", True)
    s.unclip()

    label = f"{step:g} km" if step >= 1 else f"{step * 1000:.0f} m"
    s.rect(4, height - 17, pitch + text_width(label, SMALL) + 14, 13, "#ffffff", r=2)
    s.rect(8, height - 9, pitch, 2, INK)
    s.text(pitch + 13, height - 7.5, label, SMALL, INK)
    if inset:
        ix, iy, iw, ih = inset
        wide = _view([{"lat": lat_mid, "lon": (west + east) / 2}], iw, ih, min(140, max(24, (east - west) * 5)))
        ip = _draw_base(s, inset, wide, borders=False)
        a, b = ip(west, top), ip(east, bottom)
        if b[0] - a[0] < 7:
            s.circle((a[0] + b[0]) / 2, (a[1] + b[1]) / 2, 3.2, "#dc3c3d")
        else:
            s.paths([[a, (b[0], a[1]), b, (a[0], b[1]), a]], stroke="#dc3c3d", width=1)
        s.unclip()
        s.paths([[(ix, iy), (ix + iw, iy), (ix + iw, iy + ih), (ix, iy + ih), (ix, iy)]], stroke="#9aa5ae", width=0.7)
    s.paths([[(0, 0), (width, 0), (width, height), (0, height), (0, 0)]], stroke="#9aa5ae", width=0.7)
    return s


# --- time buckets ---------------------------------------------------------
_UNITS = ("hour", "day", "week", "month", "quarter", "year")


def _bucket_start(when, unit):
    day = when.replace(hour=0, minute=0, second=0, microsecond=0)
    if unit == "hour":
        return when.replace(minute=0, second=0, microsecond=0)
    if unit == "day":
        return day
    if unit == "week":
        return day - datetime.timedelta(days=day.weekday())
    if unit == "month":
        return day.replace(day=1)
    if unit == "quarter":
        return day.replace(month=(day.month - 1) // 3 * 3 + 1, day=1)
    return day.replace(month=1, day=1)


def _bucket_next(start, unit):
    if unit in ("hour", "day", "week"):
        return start + datetime.timedelta(**{unit + "s": 1})
    months = {"month": 1, "quarter": 3, "year": 12}[unit]
    total = start.year * 12 + start.month - 1 + months
    return start.replace(year=total // 12, month=total % 12 + 1)


def _bucket_names(start, unit):
    if unit == "hour":
        return start.strftime("%Y-%m-%d %H:00"), start.strftime("%H:00")
    if unit == "day":
        return start.strftime("%Y-%m-%d"), start.strftime("%d %b")
    if unit == "week":
        return "week of " + start.strftime("%Y-%m-%d"), start.strftime("%d %b %y")
    if unit == "month":
        return start.strftime("%B %Y"), start.strftime("%b %y")
    if unit == "quarter":
        q = (start.month - 1) // 3 + 1
        return f"Q{q} {start.year}", f"Q{q} {start.strftime('%y')}"
    return str(start.year), str(start.year)


def time_buckets(entries, unit=None, limit=40):
    """entries: [(local datetime, category, count)]. Returns (unit, buckets)
    with the finest unit that needs no more than `limit` columns; empty
    stretches keep their columns, so the axis stays true to time."""
    if not entries:
        return unit or "day", []
    first, last = min(e[0] for e in entries), max(e[0] for e in entries)
    for candidate in ([unit] if unit else _UNITS):
        starts, at = [], _bucket_start(first, candidate)
        while at <= last and len(starts) <= limit:
            starts.append(at)
            at = _bucket_next(at, candidate)
        if len(starts) <= limit or candidate == "year" or unit:
            break
    unit = candidate
    if len(starts) > limit:
        starts, at = [], _bucket_start(first, unit)
        while at <= last:
            starts.append(at)
            at = _bucket_next(at, unit)
    found = {}
    for when, category, count in entries:
        slot = found.setdefault(_bucket_start(when, unit), {})
        slot[category] = slot.get(category, 0) + count
    out = []
    for start in starts:
        label, short = _bucket_names(start, unit)
        out.append({"label": label, "short": short, "values": found.get(start, {})})
    return unit, out
