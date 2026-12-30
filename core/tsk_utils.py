"""Low-level pytsk3 (Sleuth Kit) helpers shared by routes/image_browser.py
and routes/reporting.py's _collect_case_timeline() (the MACB timeline some
report templates embed) - the only two routes/*.py modules that walk an
acquired disk image's filesystem directly.

Part of the app.py -> core/ + routes/ split - pure code motion, no
behavior change. See the dated CLAUDE.md entry for this refactor.
"""
import pytsk3

from core.image_io import open_tsk_image

# These five constants must travel with the functions below rather than stay
# behind in routes/image_browser.py: TSK_DEFAULT_SECTOR_SIZE and
# TSK_READ_CHUNK_BYTES are referenced inside _tsk_open_fs/_tsk_stream_file's
# bodies, and TSK_MAX_WALK_DIRS/TSK_MAX_WALK_DEPTH are bound as *default
# argument values* on _tsk_walk() - default args are evaluated once, at
# function-definition time, so they must resolve correctly wherever this
# module itself is imported, not wherever a caller happens to live.
# TSK_MAX_TIMELINE_ENTRIES is also used directly by routes/image_browser.py's
# own /api/image/timeline route, independent of _collect_case_timeline().
TSK_DEFAULT_SECTOR_SIZE = 512  # matches the sector size this app's images have always assumed (mmls/fls/dc3dd never handled 4Kn-native source drives specially either - not a new limitation)
TSK_READ_CHUNK_BYTES = 1024 * 1024
TSK_MAX_TIMELINE_ENTRIES = 5000
# Loops (a reused inode pointing back up the tree) are caught exactly by the
# walk's visited-directory set; these caps are only resource backstops now.
# They were 5000 / 25 while they were also the loop guard - and 5000
# directories is far less than one Windows system volume, so registry/EVTX
# scans of a real Windows disk never reached C:\Windows (2026-10-02).
TSK_MAX_WALK_DIRS = 250_000
TSK_MAX_WALK_DEPTH = 64
TSK_WALK_UNREADABLE_PATHS_KEPT = 10  # how many unreadable directory paths a walk's stats name


class ImageUnreadable(Exception):
    """The image (or device) itself could not be opened by the Sleuth Kit - a
    missing or unreadable file, an I/O error, a format pytsk3 cannot read.

    _tsk_resolve_filesystems() used to return [] for this - the same value as
    "opened fine, no filesystem inside" - so every in-image tool told the
    examiner "No recognized filesystem found in this image" about an image
    that was never read at all. routes/image_browser.py registers the one
    app-wide handler for it; the deliberate aggregate readers (the report
    timeline, Auto Analyze's detection) catch it and say so instead."""


class TskShortRead(Exception):
    """A file inside an image could not be read to its recorded size - the
    read stopped early (a truncated image, an unreadable run). Raised by
    _tsk_stream_file() so a partial file is never hashed, scanned, parsed or
    extracted as if it were the whole file; a caller that can use a partial
    read (a preview) asks for that explicitly."""

def _tsk_parse_inode(raw):
    """Directory/file navigation uses the base inode address only - NTFS's
    optional '-type-id' attribute-selector suffix (for alternate data
    streams) isn't chased here, same scope the old fls-based version had."""
    return int(str(raw).split('-')[0])

def _tsk_open_fs(image_path, offset_sectors):
    """Opens the filesystem at offset_sectors within image_path. pytsk3 is
    tried first (the fast path, and everything it's ever supported keeps
    working exactly as before) - only on failure does this fall back to
    checking whether the bytes at that same offset are a real APFS
    container (core/apfs_utils.py, 2026-09-08), since pytsk3 itself has no
    way to open one at all (a real, confirmed upstream limitation, not a
    bug in this app). If neither succeeds, the ORIGINAL pytsk3 exception is
    re-raised (not the APFS one) so every existing caller's error handling
    for a genuinely unsupported/corrupt filesystem is completely
    unaffected by this fallback ever having been attempted."""
    offset_bytes = int(offset_sectors) * TSK_DEFAULT_SECTOR_SIZE
    img = open_tsk_image(image_path)
    try:
        return pytsk3.FS_Info(img, offset=offset_bytes)
    except Exception as tsk_error:
        from core.apfs_utils import detect_apfs_container, ApfsFsAdapter
        if detect_apfs_container(image_path, offset_bytes):
            return ApfsFsAdapter(image_path, offset_bytes)
        raise tsk_error

_TSK_SPECIAL_NAME_TYPES = (pytsk3.TSK_FS_NAME_TYPE_LNK, pytsk3.TSK_FS_NAME_TYPE_FIFO, pytsk3.TSK_FS_NAME_TYPE_CHR,
                           pytsk3.TSK_FS_NAME_TYPE_BLK, pytsk3.TSK_FS_NAME_TYPE_SOCK)

def _tsk_entry_dict(entry):
    name = entry.info.name.name.decode('utf-8', errors='replace')
    meta = entry.info.meta
    return {
        "name": name,
        "inode": str(entry.info.name.meta_addr),
        "is_dir": entry.info.name.type == pytsk3.TSK_FS_NAME_TYPE_DIR,
        # A symbolic link, device, FIFO or socket. The Sleuth Kit gives a link's
        # target path as its content, which is not the file's data.
        "is_special": entry.info.name.type in _TSK_SPECIAL_NAME_TYPES,
        "deleted": bool(entry.info.name.flags & pytsk3.TSK_FS_NAME_FLAG_UNALLOC),
        # TSK synthesizes its own pseudo-entries for filesystem-metadata regions -
        # $MBR/$FAT1/$FAT2 (TSK_FS_NAME_TYPE_VIRT) and $OrphanFiles (a virtual
        # *directory* of recovered-but-unlinked inodes, TSK_FS_NAME_TYPE_VIRT_DIR).
        # These aren't real evidence files a user created - a hash manifest or
        # similar "here are the files on this evidence" listing that included them
        # unfiltered would misrepresent what's actually on the filesystem.
        # A FAT/exFAT volume label is a directory record, not a file; the Sleuth
        # Kit lists it as a zero-byte regular file with this suffix.
        "is_virtual": (entry.info.name.type in (pytsk3.TSK_FS_NAME_TYPE_VIRT, pytsk3.TSK_FS_NAME_TYPE_VIRT_DIR)
                       or name.endswith(" (Volume Label Entry)")),
        "size": meta.size if meta else None,
        "mtime": meta.mtime if meta else None,
        "atime": meta.atime if meta else None,
        "ctime": meta.ctime if meta else None,
        "crtime": getattr(meta, 'crtime', None) if meta else None,
    }

def _tsk_list_dir(fs, inode_num):
    tsk_dir = fs.open_dir(inode=inode_num) if inode_num is not None else fs.open_dir(path='/')
    entries = []
    for entry in tsk_dir:
        if not entry.info.name or entry.info.name.name in (b'.', b'..'):
            continue
        try:
            entries.append(_tsk_entry_dict(entry))
        except Exception:
            continue  # one corrupt/unreadable directory entry shouldn't fail the whole listing
    return entries

def _tsk_walk(fs, start_inode_num=None, max_dirs=TSK_MAX_WALK_DIRS, max_depth=TSK_MAX_WALK_DEPTH,
              stats=None):
    """Recursively walks a filesystem from start_inode_num (or root),
    yielding (entry_dict, path) for every entry found - shared by search and
    timeline below. Deliberately does not recurse into deleted directories:
    a deleted directory's inode may already have been reallocated to
    something unrelated, and walking it can loop or return garbage on a live
    evidence filesystem. Capped on both directories visited and depth as a
    safety net against reused-inode loops.

    `stats`, if given, is a dict this function WRITES into so a caller can tell
    whether either cap actually bit (added 2026-09-15):

        {"dirs_visited": int, "dirs_capped": bool, "depth_capped": bool,
         "dirs_unreadable": int, "unreadable_paths": [str, ...],
         "max_dirs": int, "max_depth": int}

    A directory whose listing fails is counted in dirs_unreadable (and the
    first few named in unreadable_paths) - it used to be skipped in silence, so
    everything under it was missing with nothing saying so (2026-10-02).
    walk_incomplete_notes() turns these stats into readable sentences.

    Both caps used to stop the walk silently. Depth 25 is the one that bites in
    practice - deeply nested real paths (node_modules trees, mail stores,
    per-user cache hierarchies) simply were not walked, so their files were
    absent from search results and from the timeline with no disclosure
    anywhere. That is a different and worse thing than the per-source budget,
    which at least sets a truncated flag. A caller that passes no `stats` keeps
    exactly the old behaviour.
    """
    visited = [0]
    if stats is not None:
        stats.setdefault("dirs_visited", 0)
        stats.setdefault("dirs_capped", False)
        stats.setdefault("depth_capped", False)
        stats.setdefault("dirs_unreadable", 0)
        stats.setdefault("unreadable_paths", [])
        stats["max_dirs"] = max_dirs
        stats["max_depth"] = max_depth

    seen_dirs = set()

    def _walk(inode_num, path, depth):
        # A directory already walked is a loop (or a reused inode on damaged
        # media), not new ground - walking it again would never end.
        if inode_num in seen_dirs:
            if stats is not None:
                stats["loops_skipped"] = stats.get("loops_skipped", 0) + 1
            return
        seen_dirs.add(inode_num)
        if visited[0] >= max_dirs:
            if stats is not None:
                stats["dirs_capped"] = True
            return
        if depth > max_depth:
            if stats is not None:
                stats["depth_capped"] = True
            return
        try:
            entries = _tsk_list_dir(fs, inode_num)
        except Exception:
            if stats is not None:
                stats["dirs_unreadable"] += 1
                if len(stats["unreadable_paths"]) < TSK_WALK_UNREADABLE_PATHS_KEPT:
                    stats["unreadable_paths"].append(path or '/')
            return
        visited[0] += 1
        if stats is not None:
            stats["dirs_visited"] = visited[0]
        for d in entries:
            entry_path = f"{path}/{d['name']}"
            yield d, entry_path
            if d['is_dir'] and not d['deleted']:
                yield from _walk(int(d['inode']), entry_path, depth + 1)

    yield from _walk(start_inode_num, '', 0)


def walk_incomplete_notes(stats, where=None):
    """Readable reasons a _tsk_walk() did not cover its whole filesystem, from
    the `stats` dict it filled in - [] when it covered everything. `where`
    (a partition label, an evidence ID) prefixes each note for a caller that
    walks more than one filesystem."""
    prefix = f"{where}: " if where else ""
    notes = []
    if stats.get("depth_capped"):
        notes.append(f"{prefix}directories nested deeper than {stats.get('max_depth', TSK_MAX_WALK_DEPTH)} "
                     f"levels were not walked, so nothing below them is included.")
    if stats.get("dirs_capped"):
        notes.append(f"{prefix}the walk stopped after {stats.get('max_dirs', TSK_MAX_WALK_DIRS)} directories "
                     f"(a guard against looping directory structures), so later directories were not reached.")
    unreadable = stats.get("dirs_unreadable") or 0
    if unreadable:
        named = list(stats.get("unreadable_paths") or [])
        more = ", ..." if unreadable > len(named) else ""
        noun = "directory" if unreadable == 1 else "directories"
        verb = "was" if unreadable == 1 else "were"
        notes.append(f"{prefix}{unreadable} {noun} could not be read, so {verb} not walked "
                     f"({', '.join(named)}{more}).")
    return notes


def _tsk_stream_file(tsk_file, write_fn, max_bytes=None, allow_short=False):
    """Feeds a file's content (up to max_bytes) to write_fn in chunks and
    returns the number of bytes delivered. Raises TskShortRead when the read
    stops before that size - unless allow_short, for a caller that shows
    partial content and says so (a preview) rather than treating it as the
    file."""
    size = tsk_file.info.meta.size if tsk_file.info.meta else 0
    if max_bytes is not None:
        size = min(size, max_bytes)
    read_offset = 0
    while read_offset < size:
        chunk = tsk_file.read_random(read_offset, min(TSK_READ_CHUNK_BYTES, size - read_offset))
        if not chunk:
            break
        write_fn(chunk)
        read_offset += len(chunk)
    if read_offset < size and not allow_short:
        raise TskShortRead(f"only {read_offset} of {size} bytes could be read from the image")
    return read_offset

def _tsk_resolve_filesystems(image_path, skipped=None):
    """Returns [{'offset': sectors, 'label': str}, ...] for every ALLOCATED
    partition (or the whole image, if unpartitioned) that opens as a real
    filesystem via pytsk3.

    Raises ImageUnreadable when the image itself cannot be opened - that is
    not the same answer as "no filesystem in it" (2026-10-02). `skipped`, if
    given, is a list this function appends {'offset', 'label', 'error'} to
    for each allocated partition that does NOT open as a filesystem (a
    reserved/swap partition, an encrypted volume, a damaged one), so a caller
    can say which parts of the image it never searched.

    Deliberately does NOT attempt to open every Volume_Info slot -
    Volume_Info lists unallocated/meta placeholder regions alongside real
    partitions (image_mmls() shows all of them for a human-readable
    listing, which is fine there), and a naive "try opening everything, keep
    what succeeds" approach can pick up a stale filesystem signature left in
    what's now unallocated space on media that was previously partitioned
    differently (repartitioned/re-imaged evidence is not unusual) - that
    would inject timeline entries from a filesystem that isn't actually part
    of the evidence's current layout, a real accuracy problem for a
    forensic report, not just noise. Filtering to TSK_VS_PART_FLAG_ALLOC
    entries only avoids that."""
    try:
        img = open_tsk_image(image_path)
    except Exception as e:
        raise ImageUnreadable(f"The image could not be opened: {e}") from e

    try:
        vol = pytsk3.Volume_Info(img)
    except IOError:
        # No partition table - normal for a single-filesystem image (phone/
        # media card dd), same case image_mmls() already documents.
        try:
            _tsk_open_fs(image_path, 0)
            return [{"offset": 0, "label": "Whole Image"}]
        except Exception:
            return []

    filesystems = []
    for part in vol:
        if int(part.flags) != pytsk3.TSK_VS_PART_FLAG_ALLOC:
            continue
        label = part.desc.decode('utf-8', errors='replace')
        try:
            _tsk_open_fs(image_path, part.start)
        except Exception as e:
            if skipped is not None:
                skipped.append({"offset": part.start, "label": label, "error": str(e)})
            continue
        filesystems.append({"offset": part.start, "label": label})
    return filesystems


# Operating system by filesystem type (Auto Analyze, Phase 3,
# 2026-08-25) - reads fs.info.ftype (the REAL, opened filesystem's own
# type), not _tsk_resolve_filesystems()'s 'label' field above (that's the
# PARTITION TABLE's own description string, which can be stale/wrong on
# damaged or reformatted media - the actual opened filesystem is
# authoritative). Verified live against the real installed pytsk3 before
# writing this: there is no pytsk3.TSK_FS_TYPE_ENUM_TO_NAME reverse-lookup
# dict (an incorrect assumption from this feature's own design research,
# caught here rather than shipped) - the individual TSK_FS_TYPE_* integer
# constants are the only real API, confirmed via a direct enumeration
# (fs.info.ftype == 8192 == pytsk3.TSK_FS_TYPE_EXT4 on a real ext4 test
# image). Also confirmed live: this pytsk3 build exposes NO TSK_FS_TYPE_XFS
# or TSK_FS_TYPE_BTRFS constant at all - only EXT2/EXT3/EXT4 are
# Linux-detectable through these bindings, a real, pre-existing limitation
# of this app's whole Sleuth Kit layer (File Explorer's own image browsing
# would already fail to open an XFS/Btrfs image today, independent of
# Auto Analyze), not something newly introduced here.
_FS_TYPE_LABELS = {
    pytsk3.TSK_FS_TYPE_NTFS: "NTFS", pytsk3.TSK_FS_TYPE_FAT12: "FAT12",
    pytsk3.TSK_FS_TYPE_FAT16: "FAT16", pytsk3.TSK_FS_TYPE_FAT32: "FAT32",
    pytsk3.TSK_FS_TYPE_EXFAT: "exFAT", pytsk3.TSK_FS_TYPE_EXT2: "ext2",
    pytsk3.TSK_FS_TYPE_EXT3: "ext3", pytsk3.TSK_FS_TYPE_EXT4: "ext4",
    pytsk3.TSK_FS_TYPE_HFS: "HFS+", pytsk3.TSK_FS_TYPE_APFS: "APFS",
    pytsk3.TSK_FS_TYPE_ISO9660: "ISO9660", pytsk3.TSK_FS_TYPE_YAFFS2: "YAFFS2",
}
_FAT_FS_TYPES = {pytsk3.TSK_FS_TYPE_FAT12, pytsk3.TSK_FS_TYPE_FAT16, pytsk3.TSK_FS_TYPE_FAT32,
                 pytsk3.TSK_FS_TYPE_EXFAT}
# What a file time on FAT means. It has no time zone: TSK reads it in this
# station's, so shown that way it is the clock reading of whichever computer or
# camera wrote the file (2026-12-30).
FAT_TIME_IS = "clock of the device that wrote it, no time zone stored"
FAT_ACCESS_TIME_IS = "last access date only, FAT keeps no time of day"


def fat_volume_type(fs):
    """"FAT32", "exFAT"... for a FAT volume, '' for any other."""
    try:
        ftype = fs.info.ftype
    except Exception:
        return ''
    return _FS_TYPE_LABELS[ftype] if ftype in _FAT_FS_TYPES else ''


_MACOS_FS_TYPES = {pytsk3.TSK_FS_TYPE_HFS, pytsk3.TSK_FS_TYPE_APFS}
_LINUX_FS_TYPES = {pytsk3.TSK_FS_TYPE_EXT2, pytsk3.TSK_FS_TYPE_EXT3, pytsk3.TSK_FS_TYPE_EXT4}


# A root folder (current or deleted) that only a Windows system or boot volume has.
_WINDOWS_ROOT_NAMES = frozenset({"windows", "winnt", "users", "documents and settings", "program files",
                                 "programdata", "efi", "boot", "bootmgr", "pagefile.sys", "hiberfil.sys"})


def _is_plain_storage(fs):
    """True for a FAT/exFAT/NTFS volume that was read and holds no sign of an
    operating system: a USB stick, memory card or external drive."""
    try:
        names = {e["name"].lower() for e in _tsk_list_dir(fs, None)}
    except Exception:
        return False
    return not names & _WINDOWS_ROOT_NAMES


def classify_image_profile(image_path):
    """Returns {"profile": "windows"|"linux"|"macos"|"storage"|"mixed"|"unknown",
    "filesystems": [{"offset", "fs_type", "bucket"}]}. "mixed" is an image
    with the file systems of more than one operating system (dual boot).

    FAT and exFAT say "windows" only when nothing else is on the image: the
    boot partition of a Linux PC, a Mac and a Raspberry Pi card is FAT too, so
    those all read as dual boot before 2026-12-29.

    "storage" is a Windows-readable volume with no Windows on it. The Windows
    steps would all find nothing there and deleted files matter most.

    An image that cannot be opened comes back as "unknown" with "error" set."""
    try:
        resolved = _tsk_resolve_filesystems(image_path)
    except ImageUnreadable as e:
        return {"profile": "unknown", "filesystems": [], "error": str(e)}
    filesystems, systems, saw_fat = [], set(), False
    all_storage = True
    for fsinfo in resolved:
        try:
            fs = _tsk_open_fs(image_path, fsinfo['offset'])
            ftype = fs.info.ftype
        except Exception:
            continue
        if ftype == pytsk3.TSK_FS_TYPE_NTFS or ftype in _FAT_FS_TYPES:
            bucket = "windows"
        elif ftype in _LINUX_FS_TYPES:
            bucket = "linux"
        elif ftype in _MACOS_FS_TYPES:
            bucket = "macos"
        else:
            bucket = "other"
        if bucket != "windows" or not _is_plain_storage(fs):
            all_storage = False
        if ftype in _FAT_FS_TYPES:
            saw_fat = True
        elif bucket != "other":
            systems.add(bucket)
        filesystems.append({
            "offset": fsinfo['offset'], "fs_type": _FS_TYPE_LABELS.get(ftype, f"unknown ({ftype})"),
            "bucket": bucket,
        })
    if len(systems) > 1:
        profile = "mixed"
    elif systems:
        profile = systems.pop()
    else:
        profile = "windows" if saw_fat else "unknown"
    if profile == "windows" and all_storage:
        profile = "storage"
    return {"profile": profile, "filesystems": filesystems}
