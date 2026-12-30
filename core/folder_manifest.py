"""SHA-256 records for acquisitions that arrive as a folder of files.

A disk image has one hash. A phone copy is thousands of files, and used to be
recorded with none at all, so nothing could later show it was unaltered. The
manifest lists every file with its size and SHA-256; the case records the
manifest's own SHA-256. Checking the item again means checking the manifest,
then every file it lists (this also covers the manifest.json a logical
acquisition or a live collection import writes inside its folder)."""
import hashlib
import json
import os
import stat
import time

MANIFEST_SUFFIX = "_acquired_files_sha256.json"  # also known to core/paths.py's role patterns
MAX_NAMED = 20


def _hash_file(path, algos, should_stop=None):
    hashers = {a: hashlib.new(a) for a in algos}
    with open(path, 'rb') as f:
        while chunk := f.read(4 * 1024 * 1024):
            if should_stop and should_stop():
                return None
            for h in hashers.values():
                h.update(chunk)
    return {a: h.hexdigest() for a, h in hashers.items()}


def sha256_of_file(path):
    return _hash_file(path, ['sha256'])['sha256']


def _regular_files(folder):
    """Every regular file, sorted. A link is not followed: it could point at
    the station's own files."""
    for root, dirs, files in os.walk(folder):
        dirs.sort()
        for name in sorted(files):
            path = os.path.join(root, name)
            try:
                st = os.lstat(path)
            except OSError:
                yield path, None
                continue
            if stat.S_ISREG(st.st_mode):
                yield path, st.st_size


def write_folder_manifest(folder, case_metadata=None, progress=None, should_stop=None):
    """Hashes every file in `folder` into "<folder>_acquired_files_sha256.json".
    Returns {"manifest_path", "manifest_sha256", "file_count", "unreadable"},
    or None when stopped before the end (a partial list is not kept: it would
    later read as the whole acquisition)."""
    folder = folder.rstrip(os.sep)
    entries, unreadable, done = [], [], 0
    for path, size in _regular_files(folder):
        rel = os.path.relpath(path, folder)
        try:
            hashes = _hash_file(path, ['sha256'], should_stop)
        except OSError as e:
            unreadable.append({"relative_output_path": rel, "error": e.strerror or str(e)})
            continue
        if hashes is None or (should_stop and should_stop()):
            return None
        entries.append({"relative_output_path": rel, "size_bytes": size, "hashes": hashes})
        done += 1
        if progress and done % 200 == 0:
            progress(done)
    manifest_path = folder + MANIFEST_SUFFIX
    with open(manifest_path, 'w', encoding='utf-8', errors='surrogateescape') as f:
        json.dump({"case_metadata": case_metadata or {}, "generated_at": time.strftime("%Y-%m-%d %H:%M:%S %z"),
                   "folder": os.path.basename(folder), "file_count": len(entries), "unreadable": unreadable,
                   "entries": entries}, f, indent=1)
        f.flush()
        os.fsync(f.fileno())
    return {"manifest_path": manifest_path, "manifest_sha256": sha256_of_file(manifest_path),
            "file_count": len(entries), "unreadable": len(unreadable)}


def verify_listed_files(manifest_path, progress=None, should_stop=None):
    """Re-hashes every file a manifest lists. Returns {"checked", "altered",
    "missing", "unreadable"} (the last three are lists of names), or None when
    the manifest lists no files this can check, or when stopped."""
    try:
        with open(manifest_path, 'r', encoding='utf-8', errors='surrogateescape') as f:
            entries = json.load(f).get("entries")
    except (OSError, ValueError, AttributeError):
        return None
    if not isinstance(entries, list) or not entries:
        return None
    base = (manifest_path[:-len(MANIFEST_SUFFIX)] if manifest_path.endswith(MANIFEST_SUFFIX)
            else os.path.dirname(manifest_path))
    found = {"checked": 0, "altered": [], "missing": [], "unreadable": []}
    for entry in entries:
        rel = entry.get("relative_output_path") or entry.get("original_relative_path") or ''
        recorded = {a: h for a, h in (entry.get("hashes") or {}).items() if a in ('md5', 'sha1', 'sha256')}
        path = os.path.normpath(os.path.join(base, rel))
        if not rel or not recorded or not path.startswith(base + os.sep):
            continue
        if not os.path.lexists(path):
            found["missing"].append(rel)
            continue
        try:
            current = _hash_file(path, list(recorded), should_stop)
        except OSError:
            found["unreadable"].append(rel)
            continue
        if current is None or (should_stop and should_stop()):
            return None
        found["checked"] += 1
        if current != recorded:
            found["altered"].append(rel)
        if progress and found["checked"] % 200 == 0:
            progress(found["checked"], len(entries))
    return found if (found["checked"] or found["missing"] or found["unreadable"]) else None
