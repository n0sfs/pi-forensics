"""Opens an acquired image as the media it holds, whatever its container.

pytsk3's own wheels carry no E01 support: handed an .E01 they read the
compressed container as if it were the disk, find no partition table and
answer "no filesystem" - so an E01 this station had just acquired could be
neither browsed nor analyzed, with nothing saying why. libewf-python reads the
container here, and its media bytes go to the Sleuth Kit. AFF has no reader on
this station, and is refused by name instead of being read as a raw disk."""
import os
import subprocess

import pytsk3

try:
    import pyewf
except ImportError:  # an updated station before its Python packages are updated
    pyewf = None

_EWF_MAGIC = (b'EVF\x09\x0d\x0a\xff\x00', b'EVF2\x0d\x0a\x81\x00')
_AFF_MAGIC = (b'AFF10\x0d\x0a', b'AFF31\x0d\x0a')


class UnsupportedImageFormat(OSError):
    """The container format cannot be read here - says what to do about it."""


def _magic(path):
    try:
        with open(path, 'rb') as f:
            return f.read(8)
    except OSError:
        return b''


def is_ewf(path):
    return os.path.isfile(path) and _magic(path) in _EWF_MAGIC


def _refuse_unreadable_container(path):
    if not os.path.isfile(path):
        return
    magic = _magic(path)
    if any(magic.startswith(m) for m in _AFF_MAGIC):
        raise UnsupportedImageFormat("AFF images cannot be browsed or analyzed on this station. Use the raw (.dd) "
                                     "image kept beside it, or convert it with affconvert.")
    if magic in _EWF_MAGIC and pyewf is None:
        raise UnsupportedImageFormat("reading E01 images needs the libewf-python package, which is not installed. "
                                     "Re-run the installer on the station to add it, or right-click the image and convert it to raw.")


class _EwfMedia:
    """The media inside an E01 (all segments), as a read-only binary file."""

    def __init__(self, path):
        self._handle = pyewf.handle()
        self._handle.open(pyewf.glob(path))
        self.size = self._handle.get_media_size()

    def read(self, size=-1):
        remaining = self.size - self._handle.tell()
        wanted = remaining if size is None or size < 0 else min(size, remaining)
        return self._handle.read(wanted) if wanted > 0 else b''

    def seek(self, offset, whence=0):
        self._handle.seek(offset, whence)
        return self._handle.tell()

    def tell(self):
        return self._handle.tell()

    def close(self):
        self._handle.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def open_media(path):
    """A binary file over the imaged media: the container's contents for an
    E01, the file or device itself for anything else."""
    _refuse_unreadable_container(path)
    return _EwfMedia(path) if is_ewf(path) else open(path, 'rb')


class _AffStream:
    """The media inside an AFF, front to back only: enough to hash it."""

    def __init__(self, path):
        self._proc = subprocess.Popen(["affcat", path], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

    def read(self, size):
        chunk = self._proc.stdout.read(size)
        if not chunk and self._proc.wait() != 0:
            raise OSError("affcat could not read the whole image")
        return chunk

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self._proc.stdout.close()
        if self._proc.poll() is None:
            self._proc.kill()
        self._proc.wait()


def open_media_to_hash(path):
    """open_media(), and the contents of an AFF as well. Read it in order."""
    if any(_magic(path).startswith(m) for m in _AFF_MAGIC):
        return _AffStream(path)
    return open_media(path)


def media_size(path):
    with open_media(path) as f:
        return f.size if isinstance(f, _EwfMedia) else f.seek(0, os.SEEK_END)


class _EwfImgInfo(pytsk3.Img_Info):
    def __init__(self, path):
        self._media = _EwfMedia(path)
        super().__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)

    def read(self, offset, size):
        self._media.seek(offset)
        return self._media.read(size)

    def get_size(self):
        return self._media.size

    def close(self):
        self._media.close()


def open_tsk_image(path):
    """pytsk3.Img_Info for an image file or device, E01 included."""
    _refuse_unreadable_container(path)
    return _EwfImgInfo(path) if is_ewf(path) else pytsk3.Img_Info(path)
