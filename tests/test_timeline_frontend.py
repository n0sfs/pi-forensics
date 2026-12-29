"""The Evidence Timeline's own JavaScript, run for real in Node.

The rest of the suite reads main.js as text. These pull single functions out of
it and run them, because the mistakes worth catching here (a bucket that skips
an hour, an axis stretched over a century) only show when the code runs.
Skipped where Node is not installed.
"""
import json
import os
import re
import shutil
import subprocess

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
with open(os.path.join(ROOT, 'static', 'js', 'main.js'), encoding='utf-8') as f:
    MAIN = f.read()
with open(os.path.join(ROOT, 'templates', 'tabs', 'reporting.html'), encoding='utf-8') as f:
    PAGE = f.read()

needs_node = pytest.mark.skipif(not shutil.which('node'), reason="node is not installed")


def _function(name):
    m = re.search(rf"^(?:async )?function {name}\(.*?^}}", MAIN, re.S | re.M)
    assert m, f"{name}() is gone from main.js"
    return m.group(0)


def _const(name):
    m = re.search(rf"^(?:const|let) {name} = .*?;[^\n]*$", MAIN, re.S | re.M)
    assert m, f"{name} is gone from main.js"
    return m.group(0)


def _run(names, script, tz='America/Chicago'):
    code = '\n'.join([*(_const(n) if not re.search(rf'^function {n}\(', MAIN, re.M) else _function(n) for n in names), script])
    out = subprocess.run(['node', '-e', code], capture_output=True, text=True, timeout=30,
                         env={**os.environ, 'TZ': tz})
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


BUCKETS = ['timelineZoneFormats', 'timelineZoneOffsets', 'timelineZoneOffset', 'timelineWallClock', 'timelineFromWallClock',
           'pickTimelineGranularity', 'timelineBucketStart', 'timelineBucketEnd']


@needs_node
@pytest.mark.parametrize("seconds,expected", [
    (1800, 'minute'), (6 * 3600, 'tenmin'), (86400, 'hour'), (30 * 86400, 'day'),
    (300 * 86400, 'week'), (5 * 365 * 86400, 'month'), (40 * 365 * 86400, 'year')])
def test_bar_width_follows_the_period_on_screen(seconds, expected):
    assert _run(BUCKETS, f"console.log(JSON.stringify(pickTimelineGranularity(0, {seconds})))") == expected


@needs_node
@pytest.mark.parametrize("zone", ['', 'America/Chicago', 'America/Sao_Paulo', 'America/Havana', 'Asia/Amman',
                                  'Asia/Katmandu', 'Australia/Lord_Howe', 'Europe/London', 'Pacific/Apia', 'UTC'])
def test_bars_meet_with_no_gap_across_clock_changes(zone):
    """Each bar must end exactly where the next one starts, or events there
    have no bar. These zones skip or repeat an hour at 2 AM, an hour at
    midnight, half an hour, and (Apia, 2011) a whole day. Hour bars cannot line
    up across Lord Howe's half hour; the chart then leaves the empty bars out."""
    script = f"""
    const bad = [];
    for (const [granularity, steps, from] of [['tenmin', 900, [2018, 10, 2]], ['hour', 3000, [2018, 9, 1]], ['hour', 3000, [2026, 9, 1]],
            ['day', 1200, [2017, 0, 1]], ['day', 60, [2011, 11, 1]], ['week', 200, [2010, 0, 1]], ['month', 200, [2010, 0, 1]], ['year', 40, [1995, 0, 1]]]) {{
        if ('{zone}' === 'Australia/Lord_Howe' && granularity === 'hour') continue;
        let t = timelineBucketStart(Date.UTC(...from, 4), granularity, '{zone}');
        for (let i = 0; i < steps; i++) {{
            const end = timelineBucketEnd(t, granularity, '{zone}');
            if (!(end > t) || timelineBucketStart(end.getTime(), granularity, '{zone}').getTime() !== end.getTime()
                || timelineBucketStart(end.getTime() - 1, granularity, '{zone}').getTime() !== t.getTime()) {{
                bad.push([granularity, t.toISOString(), end.toISOString()]); break;
            }}
            t = end;
        }}
    }}
    console.log(JSON.stringify(bad));"""
    assert _run(BUCKETS, script) == []


@needs_node
def test_a_chosen_zone_reads_the_same_on_any_computer():
    script = """const t = Date.UTC(2026, 10, 20, 2, 14, 5) / 1000;
    console.log(JSON.stringify([timelineWallClock(t, 'Asia/Tokyo').toISOString(),
        timelineFromWallClock('Asia/Tokyo', 2026, 10, 20, 11, 14, 5) === t, timelineWallClock(t, 'UTC').getTime() / 1000 === t]));"""
    for tz in ('America/Chicago', 'Europe/Berlin'):
        assert _run(BUCKETS, script, tz=tz) == ["2026-11-20T11:14:05.000Z", True, True]


@needs_node
@pytest.mark.parametrize("text,terms,exclude", [
    ('Invoice 2026', ['invoice', '2026'], []),
    ('"client list" -chrome', ['client list'], ['chrome']),
    ('-"Event Log: Logon" wi-fi -', ['wi-fi'], ['event log: logon']),
    ('', [], []), ('  "" ', [], [])])
def test_search_words_and_words_to_leave_out(text, terms, exclude):
    assert _run(['parseTimelineSearch'], f"console.log(JSON.stringify(parseTimelineSearch({json.dumps(text)})))") == [terms, exclude]


@needs_node
def test_dates_no_evidence_can_have_are_recognised():
    script = """const day = 86400, now = Date.now() / 1000;
    console.log(JSON.stringify([0, Date.UTC(1980, 0, 1) / 1000, now + 400 * day, Date.UTC(1998, 5, 1) / 1000, now, now + day]
        .map((timestamp) => _caseTimelineImpossibleDate({ timestamp }))));"""
    assert _run(['CASE_TIMELINE_EARLIEST', '_caseTimelineImpossibleDate'], script) == [True, True, True, False, False, False]


def test_the_filter_panel_has_a_label_for_every_field():
    panel = PAGE[PAGE.index('id="caseTimelineFilters"'):PAGE.index('case-timeline-chiprow')]
    assert panel.count('<label class="ctl-field') == len(re.findall(r'<(?:select|input) ', panel)) == 8
