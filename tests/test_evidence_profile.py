"""Which system a folder of evidence came from (core/evidence_profile.py), and
the Auto Analyze steps that follow from it (core/auto_analyze_steps.py)."""
import pytest

from core.evidence_profile import classify_evidence_folder

pytest.importorskip("pytsk3", reason="pytsk3 not installed")
import core.auto_analyze_steps as steps  # noqa: E402


def _tree(root, *paths):
    for p in paths:
        target = root / p
        if p.endswith('/'):
            target.mkdir(parents=True, exist_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text('x')
    return str(root)


@pytest.mark.parametrize("paths, profile", [
    (["C/Windows/System32/config/SYSTEM"], "windows"),
    (["laptop/Users/ann/AppData/Local/"], "windows"),
    (["logs/Security.evtx"], "windows"),
    (["Users/ann/Library/Preferences/"], "macos"),
    (["[root]/etc/passwd"], "linux"),
    (["home/ann/.bash_history"], "linux"),
    (["fs/data/data/com.example/", "fs/etc/passwd"], "android"),
    (["sdcard/Android/data/", "sdcard/DCIM/"], "android"),
    (["private/var/mobile/Library/", "System/Library/CoreServices/"], "ios"),
    (["photos/a.jpg", "notes.txt"], None),
    ([], None),
])
def test_a_folder_says_which_system_it_came_from(tmp_path, paths, profile):
    assert classify_evidence_folder(_tree(tmp_path, *paths)) == profile


def test_links_into_this_station_do_not_count(tmp_path):
    (tmp_path / "etc").symlink_to("/etc")
    assert classify_evidence_folder(str(tmp_path)) is None


def test_every_step_has_a_name_and_a_worker():
    from routes import file_explorer, image_browser
    for defaults, extras in zip(steps.IMAGE_DEFAULT_STEPS.values(), steps.IMAGE_EXTRA_STEPS.values()):
        assert set(defaults + extras) <= set(steps.IMAGE_STEP_LABELS)
    assert set(image_browser._AUTO_ANALYZE_STEP_FUNCTIONS) == set(steps.IMAGE_STEP_LABELS)
    for defaults, extras in steps.FOLDER_STEPS.values():
        assert set(defaults + extras) <= set(steps.FOLDER_STEP_LABELS)
    assert set(file_explorer._AUTO_ANALYZE_MOBILE_STEP_FUNCTIONS) == set(steps.FOLDER_STEP_LABELS)


def test_a_laptop_folder_gets_no_phone_steps(tmp_path):
    item = steps.steps_for_evidence(_tree(tmp_path, "C/Windows/System32/x"), "mobile_or_folder", "logical_acquisition")
    assert item["profile"] == "windows"
    assert "registry" in item["default_steps"]
    assert not {"aleapp_scan", "mvt_scan", "bugreport_parse"} & {*item["default_steps"], *item["optional_steps"]}


def test_a_folder_of_unknown_origin_gets_only_what_suits_any(tmp_path):
    item = steps.steps_for_evidence(_tree(tmp_path, "a.jpg"), "mobile_or_folder", "logical_acquisition")
    assert (item["profile"], item["default_steps"]) == ("unknown", ["hash_manifest", "file_types"])


def test_an_iphone_backup_is_scanned_with_ileapp(tmp_path):
    item = steps.steps_for_evidence(str(tmp_path), "mobile_or_folder", "ios_backup")
    assert item["step_labels"]["aleapp_scan"] == "iLEAPP Artifact Scan"
    assert {"aleapp_scan", "mvt_scan"} <= set(item["default_steps"])


def test_an_image_gets_the_steps_of_its_own_system(tmp_path, monkeypatch):
    image = tmp_path / "a.dd"
    image.write_bytes(b"x")
    opened = []
    monkeypatch.setattr(steps, "classify_image_profile", lambda p: opened.append(p) or {"profile": "linux"})
    for _ in range(2):
        item = steps.steps_for_evidence(str(image), "disk_image")
    assert "linux_artifacts" in item["default_steps"] and "registry" not in item["default_steps"]
    assert len(opened) == 1  # read once, then remembered
