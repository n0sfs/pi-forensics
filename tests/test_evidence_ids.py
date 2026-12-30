"""core/evidence_ids.py: a blank Evidence ID gets the next free number, and the
same source keeps the ID it already has."""
import json
import os

from core.evidence_ids import next_evidence_id, resolve_evidence_id


def _case(tmp_path, events=()):
    folder = tmp_path / "C-1"
    folder.mkdir()
    (folder / "C-1_case.json").write_text(json.dumps({"schema_version": 1, "case_number": "C-1", "events": list(events)}))
    return str(folder)


def test_blank_id_takes_the_next_free_number(evidence_root, tmp_path_factory):
    import pathlib
    folder = _case(pathlib.Path(evidence_root))
    assert next_evidence_id(folder, "C-1") == "ITEM-01"
    open(os.path.join(folder, "C-1_ITEM-01.dd"), "w").close()
    metadata = {"evidence_id": ""}
    assert resolve_evidence_id(metadata, folder, "C-1") == "ITEM-02"
    assert metadata["evidence_id"] == "ITEM-02"  # what the case record will say


def test_the_examiners_own_id_is_kept(evidence_root):
    import pathlib
    folder = _case(pathlib.Path(evidence_root))
    assert resolve_evidence_id({"evidence_id": "PHONE-7"}, folder, "C-1") == "PHONE-7"
