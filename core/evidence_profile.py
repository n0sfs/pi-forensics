"""Which operating system a folder of evidence came from, read from the
folders and files it holds.

Auto Analyze and the Analysis Coverage list use it for everything that is not
a disk image: a Logical Acquisition of a laptop, an imported Live Collection,
or a full file-system extraction made with another tool.
"""
import os

_MAX_DEPTH = 5        # a collection usually sits a few folders below its container
_MAX_DIRS = 3_000
_MAX_WILDCARD = 50

# In this order: an Android or iOS file system also holds Linux and macOS paths.
_MARKERS = (
    ('ios', ('private/var/mobile', 'var/mobile/library')),
    ('android', ('data/data', 'data/user/0', 'system/build.prop', 'android/data',
                 'android/media', 'android/obb')),
    ('windows', ('windows/system32', 'users/*/ntuser.dat', 'users/*/appdata', 'appdata/roaming', 'programdata')),
    ('macos', ('system/library/coreservices', 'library/launchdaemons', 'library/launchagents', 'private/var/db',
               'users/*/library')),
    ('linux', ('etc/passwd', 'etc/os-release', 'etc/shadow', 'var/lib/dpkg', 'var/lib/rpm', 'home/*/.config',
               'home/*/.bash_history', 'home/*/.bashrc')),
)
# Files only one system writes, for a collection that keeps no original paths.
_WINDOWS_FILES = ('ntuser.dat', 'usrclass.dat', 'amcache.hve', 'srudb.dat')
_WINDOWS_EXTENSIONS = ('.evtx', '.pf')


def _entries(folder, cache):
    """{lower-case name: (real name, is it a folder)}. Links are left out: in
    copied evidence they point into this station's own file system."""
    if folder not in cache:
        found = {}
        try:
            with os.scandir(folder) as entries:
                for entry in entries:
                    if not entry.is_symlink():
                        found[entry.name.lower()] = (entry.name, entry.is_dir(follow_symlinks=False))
        except OSError:
            pass
        cache[folder] = found
    return cache[folder]


def _holds(folder, parts, cache):
    entries = _entries(folder, cache)
    head, rest = parts[0], parts[1:]
    if head == '*':
        names = [name for name, is_dir in entries.values() if is_dir][:_MAX_WILDCARD]
    else:
        names = [entries[head][0]] if head in entries else []
    if not rest:
        return bool(names)
    return any(_holds(os.path.join(folder, name), rest, cache) for name in names)


def classify_evidence_folder(root):
    """'windows', 'macos', 'linux', 'android', 'ios', or None when nothing in
    the folder says so. The level closest to `root` decides."""
    cache = {}
    level, seen, windows_file = [root], 0, False
    for _depth in range(_MAX_DEPTH):
        below = []
        for folder in level:
            seen += 1
            if seen > _MAX_DIRS:
                return 'windows' if windows_file else None
            for profile, markers in _MARKERS:
                if any(_holds(folder, marker.split('/'), cache) for marker in markers):
                    return profile
            for lower, (name, is_dir) in _entries(folder, cache).items():
                if is_dir:
                    below.append(os.path.join(folder, name))
                elif lower in _WINDOWS_FILES or lower.endswith(_WINDOWS_EXTENSIONS):
                    windows_file = True
        level = below
    return 'windows' if windows_file else None
