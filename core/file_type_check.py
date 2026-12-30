"""Files whose name says one type and whose content is another: a ZIP called
holiday.jpg, a program called notes.txt.

Only the first bytes are read. A file is reported when both sides are certain:
its extension is one this module knows, and its content starts with a
signature this module recognises and that extension never has. Content that is
not recognised (encrypted, damaged, plain text) is not reported, and neither
are mix-ups that ordinary software makes: a PNG called .jpg, an old Word file
that is really RTF, a password-protected .docx (which is an OLE file)."""
import os
import struct
import time

HEADER_BYTES = 4096
ARTIFACT_TYPE = "file_type_mismatch"
MAX_FILES = 200_000
MAX_SECONDS = 600
MAX_FOUND = 5_000

_PICTURE, _MEDIA, _PDF, _ZIP, _ARCHIVE, _OLE, _RTF, _PROGRAM, _DATABASE = (
    "picture", "media", "pdf", "zip", "archive", "ole", "rtf", "program", "database")

_EXPECTED = {}
for _extensions, _allowed, _word in (
    (".jpg .jpeg .jpe .jfif .png .gif .bmp .tif .tiff .webp .heic .heif", {_PICTURE}, "picture"),
    (".mp4 .m4v .m4a .mov .3gp .avi .wav .mkv .webm .mp3 .flac .ogg .wmv .wma", {_MEDIA}, "audio or video file"),
    (".pdf", {_PDF}, "PDF"),
    (".doc .xls .ppt", {_OLE, _ZIP, _RTF}, "Office document"),
    (".docx .xlsx .pptx .docm .xlsm .odt .ods .odp", {_ZIP, _OLE}, "Office document"),
    (".rtf", {_RTF, _OLE, _ZIP}, "text document"),
    (".txt .csv .html .htm .xml .json .ini", {_RTF}, "text file"),
    (".zip .rar .7z .gz .tgz .bz2 .xz", {_ZIP, _ARCHIVE}, "archive"),
    (".exe .dll .sys .scr", {_PROGRAM}, "Windows program"),
):
    _EXPECTED.update({_e: (_allowed, _word) for _e in _extensions.split()})

_AT_START = (
    (b"\xff\xd8\xff", _PICTURE, "JPEG picture"),
    (b"\x89PNG\r\n\x1a\n", _PICTURE, "PNG picture"),
    (b"GIF87a", _PICTURE, "GIF picture"), (b"GIF89a", _PICTURE, "GIF picture"),
    (b"II*\x00", _PICTURE, "TIFF picture"), (b"MM\x00*", _PICTURE, "TIFF picture"),
    (b"%PDF-", _PDF, "PDF document"),
    (b"PK\x03\x04", _ZIP, "ZIP archive"),
    (b"Rar!\x1a\x07", _ARCHIVE, "RAR archive"), (b"7z\xbc\xaf\x27\x1c", _ARCHIVE, "7-Zip archive"),
    (b"\x1f\x8b\x08", _ARCHIVE, "gzip archive"), (b"\xfd7zXZ\x00", _ARCHIVE, "XZ archive"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", _OLE, "old Office or Windows Installer file"),
    (b"{\\rtf", _RTF, "RTF document"),
    (b"\x7fELF", _PROGRAM, "Linux or Android program"),
    (b"SQLite format 3\x00", _DATABASE, "SQLite database"),
    (b"\x1aE\xdf\xa3", _MEDIA, "Matroska or WebM video"),
    (b"ID3", _MEDIA, "MP3 audio"), (b"fLaC", _MEDIA, "FLAC audio"), (b"OggS", _MEDIA, "Ogg audio"),
    (b"0&\xb2u\x8ef\xcf\x11", _MEDIA, "Windows Media file"),
)
_ZIP_MEANINGS = ((b"[Content_Types].xml", "Office document (a ZIP file)"), (b"word/", "Word document (a ZIP file)"),
                 (b"AndroidManifest.xml", "Android app (a ZIP file)"))


def expected_type(name):
    """(content kinds this extension may have, word for it), or None for an
    extension this module makes no claim about."""
    return _EXPECTED.get(os.path.splitext(name)[1].lower())


def recognise_content(header):
    """(kind, plain name) for content recognised beyond doubt, else None."""
    if header[:4] == b"RIFF":
        return {b"WEBP": (_PICTURE, "WebP picture"), b"AVI ": (_MEDIA, "AVI video"),
                b"WAVE": (_MEDIA, "WAV audio")}.get(header[8:12])
    if header[4:8] == b"ftyp":
        if header[8:12] in (b"heic", b"heix", b"hevc", b"mif1", b"msf1", b"avif", b"avis"):
            return _PICTURE, "HEIC or AVIF picture"
        return _MEDIA, "MP4 or QuickTime video"
    if header[:2] == b"MZ" and len(header) >= 64:  # two letters prove nothing; the PE header they point at does
        pe_at = struct.unpack_from("<I", header, 60)[0]
        return (_PROGRAM, "Windows program") if header[pe_at:pe_at + 4] == b"PE\x00\x00" else None
    for signature, kind, name in _AT_START:
        if header.startswith(signature):
            if kind == _ZIP:
                name = next((meaning for mark, meaning in _ZIP_MEANINGS if mark in header[:200]), name)
            return kind, name
    return None


def check_file(name, header, size=None, mtime=None, time_is="file modified time"):
    """The record for a file whose name and content disagree, else None."""
    expected = expected_type(name)
    found = recognise_content(header) if expected else None
    if not found or found[0] in expected[0]:
        return None
    extension = os.path.splitext(name)[1].lower()
    return {"artifact_type": ARTIFACT_TYPE, "title": name, "url": "",
            "value": f"The name says {expected[1]} ({extension}), the content is: {found[1]}",
            "timestamp": mtime,
            "extra": {"extension": extension, "content": found[1], "first_bytes": header[:16].hex(" "),
                      "size": size, "timestamp_is": time_is}}


class Tally:
    """What one run over an image or folder looked at, and where it stopped."""

    def __init__(self):
        self.started, self.checked, self.unreadable, self.found, self.limit = time.monotonic(), 0, 0, 0, ""

    def full(self):
        """True once a limit is reached; `limit` then says which."""
        if self.checked >= MAX_FILES:
            self.limit = f"the file type check stopped after {MAX_FILES:,} files"
        elif self.found >= MAX_FOUND:
            self.limit = f"the file type check stopped after {MAX_FOUND:,} wrongly named files"
        elif time.monotonic() - self.started > MAX_SECONDS:
            self.limit = f"the file type check stopped after {MAX_SECONDS // 60} minutes"
        return bool(self.limit)

    def result(self):
        return {"success": True, "files_checked": self.checked, "files_unreadable": self.unreadable,
                "counts": {ARTIFACT_TYPE: self.found} if self.found else {}}
