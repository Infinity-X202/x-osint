"""File Intelligence: hashes, type detection, metadata, integrity baseline and local YARA."""
from __future__ import annotations

import hashlib
import math
import mimetypes
import os
import stat
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from .. import external, paths
from ..models import HEURISTIC, LOCAL, UNVERIFIED
from . import Plugin, register

# (offset, magic bytes, MIME type, description)
SIGNATURES = (
    (0, b"MZ", "application/x-dosexec", "Windows executable (PE)"),
    (0, b"\x7fELF", "application/x-executable", "ELF executable"),
    (0, b"%PDF-", "application/pdf", "PDF document"),
    (0, b"\x89PNG\r\n\x1a\n", "image/png", "PNG image"),
    (0, b"\xff\xd8\xff", "image/jpeg", "JPEG image"),
    (0, b"GIF87a", "image/gif", "GIF image"), (0, b"GIF89a", "image/gif", "GIF image"),
    (0, b"PK\x03\x04", "application/zip", "ZIP archive or ZIP-based document"),
    (0, b"\x1f\x8b", "application/gzip", "gzip archive"),
    (0, b"BZh", "application/x-bzip2", "bzip2 archive"),
    (0, b"7z\xbc\xaf\x27\x1c", "application/x-7z-compressed", "7-Zip archive"),
    (0, b"Rar!\x1a\x07", "application/vnd.rar", "RAR archive"),
    (0, b"\xfd7zXZ\x00", "application/x-xz", "XZ archive"),
    (0, b"SQLite format 3\x00", "application/vnd.sqlite3", "SQLite database"),
    (0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "application/x-ole-storage", "OLE2 document (legacy Office)"),
    (0, b"\xca\xfe\xba\xbe", "application/java-vm", "Java class or Mach-O universal binary"),
    (0, b"\xcf\xfa\xed\xfe", "application/x-mach-binary", "Mach-O executable"),
    (0, b"ID3", "audio/mpeg", "MP3 audio"), (0, b"OggS", "application/ogg", "Ogg container"),
    (0, b"fLaC", "audio/flac", "FLAC audio"), (4, b"ftyp", "video/mp4", "MP4/ISO media"),
    (0, b"RIFF", "application/x-riff", "RIFF container (WAV, AVI or WebP)"),
    (257, b"ustar", "application/x-tar", "tar archive"),
    (0, b"#!", "text/x-shellscript", "Script with interpreter line"),
    (0, b"<?xml", "application/xml", "XML document"),
)
ZIP_BASED = {".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".jar", ".apk", ".epub", ".zip", ".xpi", ".whl",
             ".docm", ".xlsm", ".pptm", ".ipa", ".war", ".nupkg", ".vsix", ".kmz", ".crx"}
EXECUTABLE = {"application/x-dosexec", "application/x-executable", "application/x-mach-binary"}
# File extensions that are normal for a detected type. A type that is not listed is never flagged.
EXPECTED_EXTENSIONS = {
    "application/x-dosexec": {".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".ocx", ".efi", ".drv", ".mui", ".pyd", ".node"},
    "application/x-executable": {"", ".so", ".elf", ".bin", ".o", ".ko", ".out", ".run", ".appimage", ".node"},
    "application/x-mach-binary": {"", ".dylib", ".bundle", ".o", ".so", ".node"},
    "application/pdf": {".pdf", ".ai"}, "image/png": {".png", ".apng"}, "image/jpeg": {".jpg", ".jpeg", ".jpe", ".jfif"},
    "image/gif": {".gif"}, "application/zip": ZIP_BASED, "application/gzip": {".gz", ".tgz", ".svgz", ".emz"},
    "application/x-7z-compressed": {".7z"}, "application/vnd.rar": {".rar"}, "application/vnd.sqlite3": {".db", ".sqlite", ".sqlite3", ".db3"},
    "application/x-ole-storage": {".doc", ".xls", ".ppt", ".msi", ".msg", ".vsd", ".pub", ".dot", ".xlt", ".pps", ".db"},
}
SCAN_LIMIT = 64 * 1024 * 1024


def detect_type(head: bytes) -> tuple[str, str]:
    for offset, magic, mime, label in SIGNATURES:
        if head[offset:offset + len(magic)] == magic:
            return mime, label
    sample = head[:4096]
    if not sample:
        return "inode/x-empty", "Empty file"
    if b"\x00" not in sample:
        try:
            text = sample.decode("utf-8")
            lowered = text.lstrip().lower()
            if lowered.startswith(("<!doctype html", "<html")):
                return "text/html", "HTML document"
            return "text/plain", "Text"
        except UnicodeDecodeError:
            pass
    return "application/octet-stream", "Unrecognised binary data"


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    size = len(data)
    return round(-sum(c / size * math.log2(c / size) for c in Counter(data).values()), 3)


def yara_scan(data: bytes, rule_files: list[Path]) -> tuple[str | None, list[dict], list[str]]:
    """Scan with yara-x or yara-python, whichever is installed. Returns (engine, matches, errors)."""
    try:
        import yara_x
        engine = "yara-x"
    except ImportError:
        yara_x = None
        try:
            import yara
            engine = "yara-python"
        except ImportError:
            return None, [], []
    matches, errors = [], []
    for path in rule_files:
        try:
            source = path.read_text(encoding="utf-8")
            if yara_x is not None:
                hits = [(r.identifier, dict(r.metadata)) for r in yara_x.compile(source).scan(data).matching_rules]
            else:
                hits = [(m.rule, dict(m.meta)) for m in yara.compile(source=source).match(data=data)]
        except Exception as exc:  # a broken rule file must not stop the other rule files
            errors.append(f"{path.name}: {type(exc).__name__}: {exc}"[:200])
            continue
        matches += [{"rule": name, "file": path.name, "description": str(meta.get("description", "")),
                     "severity": str(meta.get("severity", "low"))} for name, meta in hits]
    return engine, matches, errors


def rule_files(config) -> list[Path]:
    folders = [paths.DATA_FILES / "rules"]
    if config.yara_rules_dir:
        folders.append(Path(config.yara_rules_dir).expanduser())
    return [p for folder in folders if folder.is_dir() for p in sorted(folder.glob("*.yar")) + sorted(folder.glob("*.yara"))]


@register
class FileIntel(Plugin):
    name = "file"
    title = "File Intelligence"
    description = "Hashes, magic-byte type detection, metadata, entropy, integrity baseline, YARA and hash reputation."
    accepts = ("file",)

    def run(self, ctx, target):
        path = Path(target.value)
        info = path.stat()
        digests = {name: hashlib.new(name) for name in ("md5", "sha1", "sha256", "sha512", "blake2b")}
        head, sample, total = b"", bytearray(), 0
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                if not head:
                    head = chunk[:8192]
                if len(sample) < SCAN_LIMIT:
                    sample += chunk[:SCAN_LIMIT - len(sample)]
                total += len(chunk)
                for digest in digests.values():
                    digest.update(chunk)
        data = bytes(sample)
        hashes = {name: digest.hexdigest() for name, digest in digests.items()}

        def f(title, value, **kw):
            kw.setdefault("confidence", LOCAL)
            kw.setdefault("source", "local analysis")
            kw.setdefault("category", "file")
            return self.found(title, value, **kw)

        out = [
            f("Cryptographic hashes", hashes, category="hashes"),
            f("File properties", {
                "name": path.name, "size_bytes": total,
                "modified_utc": datetime.fromtimestamp(info.st_mtime, timezone.utc).isoformat(timespec="seconds"),
                "permissions": stat.filemode(info.st_mode),
                "executable_bit": bool(info.st_mode & 0o111) if os.name != "nt" else None,
            }),
        ]
        mime, label = detect_type(head)
        out.append(f("Detected type", {"mime": mime, "description": label}, evidence={"method": "magic bytes"}))
        suffix = path.suffix.lower()
        expected = EXPECTED_EXTENSIONS.get(mime)
        if expected is not None and suffix and suffix not in expected:
            named = mimetypes.guess_type(path.name)[0] or f"a '{suffix}' file"
            out.append(f("Extension mismatch", f"Named like {named} but the content is {label}", status=UNVERIFIED,
                         confidence=HEURISTIC + 20, severity="high" if mime in EXECUTABLE else "medium",
                         remediation="Treat the file with caution: a misleading extension is a common disguise."))
        level = entropy(data[:8 * 1024 * 1024])
        packed = level > 7.5 and mime not in ("application/zip", "application/gzip", "image/jpeg", "image/png", "video/mp4",
                                              "application/x-7z-compressed", "application/x-xz", "application/x-bzip2",
                                              "application/vnd.rar", "audio/mpeg")
        out.append(f("Entropy", level, status=UNVERIFIED if packed else "confirmed", confidence=HEURISTIC if packed else LOCAL,
                     severity="low" if packed else "info",
                     evidence={"scale": "0-8 bits per byte; above 7.5 suggests compressed or encrypted content"}))

        previous = ctx.db.file_baseline(str(path)) if ctx.db is not None else None
        if previous is None:
            out.append(f("Integrity check", "First analysis of this path; baseline recorded", category="integrity"))
        elif previous["sha256"] == hashes["sha256"]:
            out.append(f("Integrity check", f"Unchanged since {previous['seen_at']}", category="integrity"))
        else:
            out.append(f("Integrity check", f"Content changed since {previous['seen_at']}", category="integrity",
                         severity="medium", evidence={"previous_sha256": previous["sha256"], "previous_size": previous["size"]},
                         remediation="Confirm the change was expected; restore from a trusted copy if it was not."))
        if ctx.db is not None and ctx.config.store_history:
            ctx.db.set_file_baseline(str(path), hashes["sha256"], total)

        out += self._metadata(path, mime)
        files = rule_files(ctx.config)
        engine, matches, errors = yara_scan(data, files)
        if engine is None:
            out.append(self.unavailable("YARA analysis", "No YARA engine installed. Install 'yara-python' or 'yara-x'.",
                                        category="yara"))
        else:
            for match in matches:
                sev = match["severity"] if match["severity"] in ("low", "medium", "high") else "low"
                out.append(f("YARA match", match["rule"], category="yara", source=engine, status=UNVERIFIED,
                             confidence=HEURISTIC + 20, severity=sev, evidence=match,
                             remediation="Review the file in an isolated environment before opening or running it."))
            out.append(f("YARA analysis", {"engine": engine, "rule_files": len(files), "matches": len(matches),
                                           "bytes_scanned": len(data), "truncated": total > len(data)},
                         category="yara", source=engine))
            for error in errors:
                out.append(self.failed("YARA rule file", error, category="yara", source=engine))
        out += ctx.providers.query(self.name, "reputation", "hash", hashes["sha256"])
        return out

    def _metadata(self, path: Path, mime: str) -> list:
        out = []
        if external.available("exiftool"):
            try:
                meta = external.exiftool(str(path))
                keep = {k: v for k, v in meta.items() if k not in ("SourceFile", "Directory", "ExifToolVersion")
                        and not k.startswith("File") and isinstance(v, (str, int, float))}
                out.append(self.found("Embedded metadata", dict(list(keep.items())[:80]), confidence=LOCAL,
                                      category="metadata", source="ExifTool"))
                if any(k.startswith("GPS") for k in keep):
                    out.append(self.found("Location metadata", "The file embeds GPS coordinates", confidence=LOCAL,
                                          category="metadata", source="ExifTool", severity="low",
                                          remediation="Strip metadata before sharing the file publicly."))
                return out
            except external.ToolError as exc:
                out.append(self.failed("Embedded metadata", exc, category="metadata", source="ExifTool"))
        if mime.startswith("image/"):
            try:
                from PIL import ExifTags, Image
                with Image.open(path) as image:
                    exif = image.getexif()
                    meta = {"format": image.format, "width": image.width, "height": image.height, "mode": image.mode}
                    for tag, value in exif.items():
                        name = ExifTags.TAGS.get(tag, str(tag))
                        if isinstance(value, (str, int, float)) and name != "GPSInfo":
                            meta[name] = value if not isinstance(value, str) else value[:200]
                    has_gps = bool(exif.get_ifd(ExifTags.IFD.GPSInfo))
                out.append(self.found("Embedded metadata", meta, confidence=LOCAL, category="metadata", source="Pillow"))
                if has_gps:
                    out.append(self.found("Location metadata", "The image embeds GPS coordinates", confidence=LOCAL,
                                          category="metadata", source="Pillow", severity="low",
                                          remediation="Strip metadata before sharing the image publicly."))
                return out
            except ImportError:
                pass
            except Exception as exc:
                out.append(self.failed("Embedded metadata", f"{type(exc).__name__}: {exc}", category="metadata", source="Pillow"))
                return out
        if not out:
            out.append(self.unavailable("Embedded metadata", "Install ExifTool (apt install libimage-exiftool-perl) to read "
                                        "document and media metadata.", category="metadata"))
        return out
