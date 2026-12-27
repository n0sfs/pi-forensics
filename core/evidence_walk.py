"""os.walk() for evidence folders: regular files only.

Every folder scanner in core/ finds candidate files by name and then opens
them. With os.walk() that includes symbolic links, and a link in a copied
Linux or macOS filesystem usually has an absolute target: opening
<evidence>/etc/passwd -> /etc/passwd reads this station's own file and
records its content as evidence. A FIFO or device node in the tree is worse,
since opening it can block the request forever.

os.scandir() already knows each entry's type, so leaving those out costs no
extra stat() call per file (which matters on network storage).
"""
import os


def walk_evidence(root_dir, onerror=None):
    """Yields (dirpath, dirnames, filenames) top-down like os.walk(). dirnames
    can be edited in place to prune the walk. Links to directories are never
    followed or listed; filenames holds regular files only."""
    pending = [root_dir]  # a stack, not recursion: evidence can nest deeper than Python's limit
    while pending:
        current = pending.pop()
        dirs, files = [], []
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            dirs.append(entry.name)
                        elif entry.is_file(follow_symlinks=False):
                            files.append(entry.name)
                    except OSError:
                        continue
        except OSError as e:
            if onerror is not None:
                onerror(e)
            continue
        yield current, dirs, files
        pending.extend(os.path.join(current, name) for name in reversed(dirs))
