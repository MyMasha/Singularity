#!/usr/bin/env python3
"""Downloads, SHA-256-verifies, and stages OBS Studio's proprietary-codec-enabled
Pure Chromium (CEF 150 / branch 7871) Windows x64 SDK into CEF_PATH in the exact
flattened directory layout expected by `cef-dll-sys` (`=150.2.1+150.0.14`) and
`scripts/package-windows-cef.py`.

Why OBS's official CEF 150/7871 build instead of Spotify's default CEF CDN?
Spotify's prebuilt binaries compile with `proprietary_codecs=false`, stripping H.264
(`avc1`) and AAC (`mp4a`) decoders so MP4 / MSE videos on TikTok, Instagram, X, and
Twitch fail to play. OBS Studio's official CEF 150/7871 build is pure Chromium with
`proprietary_codecs=true` and `ffmpeg_branding=Chrome`, pinned by exact SHA-256 from
`obsproject/obs-studio` `CMakePresets.json`.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import shutil
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath

OBS_CEF_URL = "https://cdn-fastly.obsproject.com/downloads/cef_binary_7871_windows_x64.zip"
OBS_CEF_SHA256 = "54cd191a3f56bb1f05be22b95e1fa8041061b38bd5fe94e0776fb34dd599f341"
# Pinned deterministic SHA-256 over the ENTIRE staged CEF directory tree (libcef_dll/, include/,
# cmake/, locales/, root binaries/resources) produced from the OBS_CEF_SHA256-verified archive
# (verified identically across v3.0.7 and v3.0.8 Windows CI builds).
OBS_CEF_STAGED_TREE_SHA256 = "eff019bdde05a72dcb605d193c51aca69baad1a6bed78af65e3b35a473eac5ea"
EXPECTED_CEF_MAJOR = 150
# `download-cef` validates `archive <= expected` where `cef-dll-sys = 150.2.1+150.0.14`
# expects `<= 150.0.14`. Keeping `150.0.14` here guarantees `cef-dll-sys` uses our
# staged CEF_PATH directly without ever falling back to Spotify CDN.
ARCHIVE_JSON_NAME = "cef_binary_150.0.14+obs-7871_windows64_minimal.tar.bz2"
STAMP_FILENAME = ".singularity-cef-stamp.json"
STAMP_SCHEMA_VERSION = 3
MAX_ARCHIVE_ENTRIES = 50_000
MAX_EXTRACTED_BYTES = 4 * 1024 * 1024 * 1024  # 4 GiB defense-in-depth cap

REQUIRED_STAGED_FILES = (
    "archive.json",
    "CMakeLists.txt",
    "libcef.dll",
    "chrome_elf.dll",
    "bootstrap.exe",
    "libcef.lib",
    "icudtl.dat",
    "resources.pak",
    "include/cef_version.h",
    "include/cef_api_versions.h",
    "libcef_dll/CMakeLists.txt",
    "cmake/cef_variables.cmake",
    "locales/en-US.pak",
    "locales/fr.pak",
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _is_valid_sha256_hex(val: object) -> bool:
    return isinstance(val, str) and bool(re.fullmatch(r"[0-9a-fA-F]{64}", val))


def compute_staged_tree_sha256(cef_dir: Path) -> str:
    """Computes a canonical SHA-256 digest over ALL files under `cef_dir`
    (`libcef_dll/`, `include/`, `cmake/`, `locales/`, root files), refusing any symlink
    or non-regular file."""
    if cef_dir.is_symlink() or not cef_dir.is_dir():
        raise RuntimeError(f"Invalid or symlinked CEF directory: {cef_dir}")
    entries: list[str] = []
    for root, dirnames, filenames in os.walk(cef_dir, topdown=True, followlinks=False):
        root_path = Path(root)
        dirnames.sort()
        filenames.sort()
        for d in dirnames:
            dp = root_path / d
            if dp.is_symlink():
                raise RuntimeError(f"Refusing symlinked directory in CEF cache: {dp}")
        for fn in filenames:
            if root_path == cef_dir and fn == STAMP_FILENAME:
                continue
            fp = root_path / fn
            if fp.is_symlink() or not fp.is_file():
                raise RuntimeError(f"Refusing symlink or non-regular file in CEF cache: {fp}")
            rel = fp.relative_to(cef_dir).as_posix()
            entries.append(rel)

    tree_hash = hashlib.sha256()
    for rel in sorted(entries):
        file_digest = sha256_file(cef_dir / rel)
        tree_hash.update(f"{rel}\0{file_digest}\n".encode("utf-8"))
    return tree_hash.hexdigest()


def is_already_staged(cef_dir: Path) -> bool:
    if not _is_valid_sha256_hex(OBS_CEF_STAGED_TREE_SHA256):
        return False
    if cef_dir.is_symlink() or not cef_dir.is_dir():
        return False
    # Ensure no versioned Spotify fallback subdirectory lingers inside CEF_PATH
    if (cef_dir / "150.0.14").exists():
        return False
    for req in REQUIRED_STAGED_FILES:
        fp = cef_dir / req
        if fp.is_symlink() or not fp.is_file():
            return False
    try:
        actual_tree_hash = compute_staged_tree_sha256(cef_dir)
    except (OSError, RuntimeError):
        return False
    if not hmac.compare_digest(actual_tree_hash.lower(), OBS_CEF_STAGED_TREE_SHA256.lower()):
        print(
            f"[WARN] Cached CEF tree SHA-256 mismatch (expected {OBS_CEF_STAGED_TREE_SHA256}, got {actual_tree_hash}); re-staging cleanly.",
            file=sys.stderr,
        )
        return False
    return True


def download_with_hashes(url: str, dest: Path) -> tuple[str, str, int]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise RuntimeError(f"Refusing non-HTTPS CEF download URL: {url}")

    last_err: Exception | None = None
    for attempt in range(1, 4):
        try:
            print(f"[INFO] Downloading Pure Chromium CEF 150/7871 SDK (attempt {attempt}/3): {url}")
            req = urllib.request.Request(url, headers={"User-Agent": "Singularity-CI/3.0.1"})
            sha256 = hashlib.sha256()
            sha1 = hashlib.sha1()
            total = 0
            with urllib.request.urlopen(req, timeout=120) as resp, dest.open("wb") as out:
                raw_cl = resp.headers.get("Content-Length")
                try:
                    content_len = int(raw_cl) if raw_cl else 0
                except ValueError:
                    content_len = 0
                last_pct = -10
                while True:
                    chunk = resp.read(1024 * 1024)
                    if not chunk:
                        break
                    out.write(chunk)
                    sha256.update(chunk)
                    sha1.update(chunk)
                    total += len(chunk)
                    if content_len > 0:
                        pct = int(total * 100 / content_len)
                        if pct >= last_pct + 20:
                            last_pct = pct
                            print(
                                f"[INFO]   {pct}% ({total / 1048576:.1f} / {content_len / 1048576:.1f} MB)"
                            )
                if content_len > 0 and total != content_len:
                    raise RuntimeError(
                        f"Truncated download: received {total} bytes, expected {content_len}"
                    )
            return sha256.hexdigest(), sha1.hexdigest(), total
        except (urllib.error.URLError, OSError, TimeoutError, RuntimeError) as exc:
            last_err = exc
            try:
                if dest.exists():
                    dest.unlink()
            except OSError:
                pass
            print(f"[WARN] Download attempt {attempt} failed: {exc}", file=sys.stderr)
            if attempt < 3:
                time.sleep(5 * attempt)
    raise RuntimeError(f"Failed to download {url} after 3 attempts: {last_err}")


def _validate_zip_member_path(filename: str, dest_resolved: Path) -> Path:
    if not filename or "\x00" in filename or "\\" in filename or filename.startswith("/"):
        raise RuntimeError(f"Refusing unsafe path in CEF archive: {filename!r}")
    posix = PurePosixPath(filename)
    parts = posix.parts
    if not parts or any(p in ("", "..") or ":" in p for p in parts):
        raise RuntimeError(f"Refusing Zip Slip or NTFS ADS entry: {filename!r}")
    target = (dest_resolved / Path(*parts)).resolve()
    if target != dest_resolved and dest_resolved not in target.parents:
        raise RuntimeError(f"Refusing Zip Slip entry: {filename!r}")
    return target


def safe_extract_zip(zip_path: Path, dest_dir: Path) -> None:
    dest_resolved = dest_dir.resolve()
    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ARCHIVE_ENTRIES:
            raise RuntimeError(
                f"CEF archive contains too many entries ({len(infos)} > {MAX_ARCHIVE_ENTRIES})"
            )

        validated: list[tuple[zipfile.ZipInfo, Path]] = []
        declared_total = 0
        for info in infos:
            mode = (info.external_attr >> 16) & 0o170000
            if mode not in (0, 0o100000, 0o040000):
                raise RuntimeError(
                    f"Refusing symlink or special file entry in CEF archive: {info.filename}"
                )
            target = _validate_zip_member_path(info.filename, dest_resolved)
            declared_total += max(0, info.file_size)
            if declared_total > MAX_EXTRACTED_BYTES:
                raise RuntimeError(
                    f"CEF archive declared size exceeds {MAX_EXTRACTED_BYTES} bytes safety cap"
                )
            validated.append((info, target))

        extracted_bytes = 0
        for info, target in validated:
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, target.open("wb") as dst:
                while True:
                    chunk = src.read(1024 * 1024)
                    if not chunk:
                        break
                    extracted_bytes += len(chunk)
                    if extracted_bytes > MAX_EXTRACTED_BYTES:
                        raise RuntimeError(
                            f"CEF archive extraction exceeded {MAX_EXTRACTED_BYTES} bytes safety cap"
                        )
                    dst.write(chunk)


def find_sdk_root(extract_dir: Path) -> Path:
    if (extract_dir / "CMakeLists.txt").is_file() and (extract_dir / "include").is_dir():
        return extract_dir
    for child in sorted(extract_dir.iterdir()):
        if child.is_dir() and (child / "CMakeLists.txt").is_file() and (child / "include").is_dir():
            return child
    entries = [p.name for p in sorted(extract_dir.iterdir())]
    raise RuntimeError(f"Could not locate CEF SDK root inside {extract_dir} (entries: {entries})")


def _assert_no_nested_symlinks(root_dir: Path) -> None:
    for walk_root, dirnames, filenames in os.walk(root_dir, topdown=True, followlinks=False):
        rp = Path(walk_root)
        for d in dirnames:
            dp = rp / d
            if dp.is_symlink():
                raise RuntimeError(f"Refusing nested symlinked directory in CEF archive: {dp}")
        for fn in filenames:
            fp = rp / fn
            if fp.is_symlink():
                raise RuntimeError(f"Refusing nested symlink in CEF archive: {fp}")


def copy_tree_flattened(src_dir: Path, dst_dir: Path, *, skip_pdbs: bool = True) -> None:
    if src_dir.is_symlink() or not src_dir.is_dir():
        raise RuntimeError(f"Missing expected directory in CEF archive: {src_dir}")
    for entry in sorted(src_dir.iterdir()):
        if entry.is_symlink():
            raise RuntimeError(f"Refusing symlink in CEF archive directory: {entry}")
        if skip_pdbs and entry.is_file() and entry.suffix.lower() == ".pdb":
            continue
        target = dst_dir / entry.name
        if entry.is_dir():
            _assert_no_nested_symlinks(entry)
            if target.is_symlink():
                target.unlink()
            elif target.exists():
                shutil.rmtree(target)
            shutil.copytree(entry, target, symlinks=False)
        else:
            shutil.copy2(entry, target)


def inspect_cef_headers(cef_dir: Path) -> tuple[str, int, int]:
    ver_header = (cef_dir / "include" / "cef_version.h").read_text(encoding="utf-8", errors="replace")
    api_header = (cef_dir / "include" / "cef_api_versions.h").read_text(encoding="utf-8", errors="replace")

    m_ver = re.search(r'#define\s+CEF_VERSION\s+"([^"]+)"', ver_header)
    m_maj = re.search(r"#define\s+CEF_VERSION_MAJOR\s+(\d+)", ver_header)
    m_api = re.search(r"#define\s+CEF_API_VERSION_LAST\s+(\d+)", api_header)

    cef_ver = m_ver.group(1) if m_ver else "unknown"
    cef_maj = int(m_maj.group(1)) if m_maj else -1
    api_last = int(m_api.group(1)) if m_api else -1
    return cef_ver, cef_maj, api_last


def print_staged_summary(cef_dir: Path) -> None:
    cef_ver, cef_maj, api_last = inspect_cef_headers(cef_dir)
    print(
        f"[OK] Staged CEF SDK at {cef_dir}: CEF_VERSION={cef_ver}, "
        f"CEF_VERSION_MAJOR={cef_maj}, CEF_API_VERSION_LAST={api_last}"
    )
    if cef_maj != EXPECTED_CEF_MAJOR:
        raise RuntimeError(
            f"Unexpected CEF_VERSION_MAJOR={cef_maj} (expected {EXPECTED_CEF_MAJOR})"
        )
    files = sorted(p for p in cef_dir.iterdir() if p.is_file())
    summary = ", ".join(f"{p.name} ({p.stat().st_size / 1048576:.1f} MB)" for p in files)
    print(f"[INFO] Root files ({len(files)}): {summary}")


def _replace_staged_dir(staging: Path, cef_dir: Path, tmp_path: Path) -> None:
    backup = tmp_path / "previous-cef"
    moved_previous = False
    if cef_dir.is_symlink():
        cef_dir.unlink()
    elif cef_dir.exists():
        shutil.move(str(cef_dir), str(backup))
        moved_previous = True

    try:
        shutil.move(str(staging), str(cef_dir))
    except OSError:
        if moved_previous and backup.exists() and not cef_dir.exists():
            try:
                shutil.move(str(backup), str(cef_dir))
            except OSError:
                pass
        raise


def stage_sdk(cef_dir: Path) -> int:
    if cef_dir == cef_dir.parent:
        raise RuntimeError(f"Refusing to stage CEF SDK into filesystem root: {cef_dir}")

    if is_already_staged(cef_dir):
        print(f"[OK] Reusing cached proprietary-codec CEF 150/7871 SDK at {cef_dir}")
        print_staged_summary(cef_dir)
        return 0

    cef_dir.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(
        prefix=".singularity-obs-cef-", dir=str(cef_dir.parent)
    ) as tmp:
        tmp_path = Path(tmp)
        zip_path = tmp_path / "cef_binary_7871_windows_x64.zip"
        got_sha256, got_sha1, total_bytes = download_with_hashes(OBS_CEF_URL, zip_path)
        print(f"[INFO] Downloaded {total_bytes / 1048576:.2f} MB (SHA-256: {got_sha256})")
        if not hmac.compare_digest(got_sha256.lower(), OBS_CEF_SHA256.lower()):
            raise RuntimeError(
                f"SHA-256 mismatch for {OBS_CEF_URL}: expected {OBS_CEF_SHA256}, got {got_sha256}"
            )
        print("[OK] Verified SHA-256 matches OBS Studio CMakePresets.json pin")

        extract_dir = tmp_path / "extracted"
        extract_dir.mkdir(parents=True, exist_ok=True)
        print("[INFO] Extracting CEF archive...")
        safe_extract_zip(zip_path, extract_dir)
        sdk_root = find_sdk_root(extract_dir)
        root_entries = ", ".join(p.name for p in sorted(sdk_root.iterdir()))
        print(f"[INFO] Located CEF SDK root: {sdk_root.name} (entries: {root_entries})")

        staging = tmp_path / "staged"
        staging.mkdir(parents=True, exist_ok=True)

        # Match `download-cef`'s exact flattened layout: Release/* + Resources/* + CMake/headers/wrapper
        copy_tree_flattened(sdk_root / "Release", staging, skip_pdbs=True)
        copy_tree_flattened(sdk_root / "Resources", staging, skip_pdbs=True)

        for req_dir in ("cmake", "include", "libcef_dll"):
            src = sdk_root / req_dir
            if src.is_symlink() or not src.is_dir():
                raise RuntimeError(f"Missing required CEF SDK directory: {src}")
            shutil.copytree(src, staging / req_dir, symlinks=False)

        shutil.copy2(sdk_root / "CMakeLists.txt", staging / "CMakeLists.txt")
        for opt_file in ("CREDITS.html", "LICENSE.txt", "README.txt"):
            opt_src = sdk_root / opt_file
            if not opt_src.is_symlink() and opt_src.is_file():
                shutil.copy2(opt_src, staging / opt_file)

        # Write `archive.json` compatible with `download-cef 2.3.2` (`CefFile`)
        archive_meta = {
            "type": "minimal",
            "name": ARCHIVE_JSON_NAME,
            "sha1": got_sha1,
        }
        (staging / "archive.json").write_text(
            json.dumps(archive_meta, indent=2) + "\n", encoding="utf-8"
        )

        for rel in REQUIRED_STAGED_FILES:
            if not (staging / rel).is_file():
                raise RuntimeError(f"Staged CEF SDK missing required file: {rel}")

        staged_tree_sha256 = compute_staged_tree_sha256(staging)
        if _is_valid_sha256_hex(OBS_CEF_STAGED_TREE_SHA256):
            if not hmac.compare_digest(
                staged_tree_sha256.lower(), OBS_CEF_STAGED_TREE_SHA256.lower()
            ):
                raise RuntimeError(
                    f"Staged CEF tree SHA-256 mismatch: expected {OBS_CEF_STAGED_TREE_SHA256}, "
                    f"got {staged_tree_sha256}"
                )
        else:
            print(
                f"[INFO] Staged CEF tree SHA-256: {staged_tree_sha256} "
                "(OBS_CEF_STAGED_TREE_SHA256 is unset; cache reuse remains fail-closed)."
            )

        stamp = {
            "schema_version": STAMP_SCHEMA_VERSION,
            "url": OBS_CEF_URL,
            "upstream_sha256": got_sha256.lower(),
            "sha256": OBS_CEF_SHA256,
            "sha1": got_sha1,
            "archive_name": ARCHIVE_JSON_NAME,
            "tree_sha256": staged_tree_sha256,
        }
        (staging / STAMP_FILENAME).write_text(
            json.dumps(stamp, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        if _is_valid_sha256_hex(OBS_CEF_STAGED_TREE_SHA256) and not is_already_staged(staging):
            raise RuntimeError("Internal self-check failed: staged CEF tree verification failed.")

        _replace_staged_dir(staging, cef_dir, tmp_path)

    print_staged_summary(cef_dir)
    return 0


def main() -> int:
    if len(sys.argv) == 2 and sys.argv[1] in ("-h", "--help"):
        print("Usage: prepare-cef-win64.py <CEF_PATH>")
        return 0
    if len(sys.argv) > 2:
        print("Usage: prepare-cef-win64.py <CEF_PATH>", file=sys.stderr)
        return 2
    if len(sys.argv) == 2 and sys.argv[1].strip():
        target_dir = Path(os.path.abspath(sys.argv[1].strip()))
    elif os.environ.get("CEF_PATH", "").strip():
        target_dir = Path(os.path.abspath(os.environ["CEF_PATH"].strip()))
    else:
        print("Usage: prepare-cef-win64.py <CEF_PATH>", file=sys.stderr)
        return 2
    try:
        return stage_sdk(target_dir)
    except (RuntimeError, OSError, zipfile.BadZipFile) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
