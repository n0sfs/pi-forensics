"""Round 12 (2026-12-29): a station that does not answer is said, never shown as
"nothing found", "none saved" or a stale reading. Found by clicking every button
with the API failing; these pin the fixes in main.js."""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as f:
        return f.read()


JS = _read('static', 'js', 'main.js')


def _function(name):
    start = re.search(r'^(?:async )?function ' + name + r'\(', JS, re.M).start()
    return JS[start:JS.index('\n}\n', start)]


def test_error_pages_and_lost_connections_are_worded_once_for_every_call():
    assert 'Response.prototype.json = async function' in JS
    assert "throw new Error('the station did not respond')" in JS
    assert "err.name === 'AbortError') throw err" in JS  # a cancelled request is not an outage


def test_a_failed_list_request_is_never_cached_as_an_empty_list():
    for name in ('fetchHashLists', 'fetchYaraRulesets', 'fetchKeywordLists'):
        body = _function(name)
        assert body.count('failedStationList(') == 2, name
        assert 'Cache = [];' not in body, name


def test_scans_do_not_start_without_the_lists_they_need():
    assert 'Hash Manifest not started' in JS
    assert 'YARA sweep not started' in JS


def test_settings_that_never_loaded_cannot_be_saved_over():
    assert 'if (!caseReportingFormLoaded)' in _function('saveCaseReportingSettings')
    assert 'if (!privacyToolAppsLoaded)' in _function('savePrivacyToolApps')


def test_write_blocker_badge_does_not_outlive_the_connection():
    body = _function('setStationReachable')
    assert "renderWriteBlockBadge(getActiveTargetDrive(), null, 'unknown')" in body
    assert 'id="stationLostBanner" role="alert" hidden' in _read('templates', 'index.html')


def test_failed_detach_is_reported():
    assert 'Detach failed' in _function('ejectTargetDrive')


def test_case_search_says_when_the_evidence_was_not_searched():
    body = _function('runCaseSearch')
    assert 'were NOT searched' in body


def test_audit_log_export_does_not_navigate_the_kiosk_away():
    assert 'window.location' not in _function('exportAuditLogCsv')
