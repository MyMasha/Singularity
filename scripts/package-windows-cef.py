#!/usr/bin/env python3
"""Stages release singularity.exe (CEF sandbox bootstrap) + singularity.dll + Pure Chromium (CEF) runtime files (EN/FR locales only),
compresses them into dist/singularity-bundle.zip, and attaches the ZIP as an authenticated
SGX1 self-extracting PE overlay onto Singularity-Setup.exe (SHA-256 + optional Ed25519)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import shutil
import struct
import sys
import tempfile
import zipfile
from pathlib import Path, PurePosixPath

# Fixed 116-byte SGX1 SFX trailer synchronized with crates/singularity-installer/src/main.rs:
#   [0..4]    b"SGX1"
#   [4..12]   zip_len (uint64 LE)
#   [12..44]  zip_sha256 (32 bytes)
#   [44]      flags (0x00 = SHA-256 sealed, 0x01 = SHA-256 + Ed25519 signed)
#   [45..48]  reserved (3 zero bytes)
#   [48..112] ed25519_sig over [0..48] (64 bytes, or 64 zero bytes when unsigned)
#   [112..116] b"SGX1"
SFX_TRAILER_MAGIC = b"SGX1"
SFX_FLAG_ED25519_SIGNED = 0x01
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_STAGE_ROOT_SUFFIXES = frozenset({".dll", ".dat", ".bin", ".pak"})
_STAGE_ROOT_EXACT = frozenset({"vk_swiftshader_icd.json"})
# Synchronized with crates/singularity-ui/src/updater.rs::UNINSTALL_ALLOWED_EXACT_FILES
# (including DXC WebGPU/Dawn runtime DLLs `dxcompiler.dll` and `dxil.dll` shipped by OBS CEF 150/7871).
_KNOWN_CEF_ROOT_FILES = frozenset({
    "libcef.dll",
    "chrome_elf.dll",
    "libEGL.dll",
    "libGLESv2.dll",
    "d3dcompiler_47.dll",
    "vk_swiftshader.dll",
    "vulkan-1.dll",
    "vk_swiftshader_icd.json",
    "icudtl.dat",
    "v8_context_snapshot.bin",
    "snapshot_blob.bin",
    "resources.pak",
    "chrome_100_percent.pak",
    "chrome_200_percent.pak",
    "cef.pak",
    "cef_100_percent.pak",
    "cef_200_percent.pak",
    "cef_extensions.pak",
    "devtools_resources.pak",
    "dxcompiler.dll",
    "dxil.dll",
})

# RFC 8032 Ed25519 curve constants (zero third-party dependencies)
_ED_P = 2**255 - 19
_ED_L = 2**252 + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)


def _ed_xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_P - 2, _ED_P) % _ED_P
    x = pow(xx, (_ED_P + 3) // 8, _ED_P)
    if (x * x - xx) % _ED_P != 0:
        x = (x * _ED_I) % _ED_P
    if (x * x - xx) % _ED_P != 0:
        raise ValueError("Ed25519 base point recovery failed")
    if x % 2 != 0:
        x = _ED_P - x
    return x


_ED_BY = (4 * pow(5, _ED_P - 2, _ED_P)) % _ED_P
_ED_BX = _ed_xrecover(_ED_BY)
_ED_B = (_ED_BX % _ED_P, _ED_BY % _ED_P, 1, (_ED_BX * _ED_BY) % _ED_P)


def _ed_point_add(
    p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED_P
    b = ((y1 + x1) * (y2 + x2)) % _ED_P
    c = (2 * _ED_D * t1 * t2) % _ED_P
    d = (2 * z1 * z2) % _ED_P
    e = (b - a) % _ED_P
    f = (d - c) % _ED_P
    g = (d + c) % _ED_P
    h = (b + a) % _ED_P
    return ((e * f) % _ED_P, (g * h) % _ED_P, (f * g) % _ED_P, (e * h) % _ED_P)


def _ed_scalarmult(pt: tuple[int, int, int, int], e: int) -> tuple[int, int, int, int]:
    q = (0, 1, 1, 0)
    while e > 0:
        if e & 1:
            q = _ed_point_add(q, pt)
        pt = _ed_point_add(pt, pt)
        e >>= 1
    return q


def _ed_encodepoint(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, _ED_P - 2, _ED_P)
    ax = (x * zi) % _ED_P
    ay = (y * zi) % _ED_P
    enc = bytearray(ay.to_bytes(32, "little"))
    enc[31] |= (ax & 1) << 7
    return bytes(enc)


def _parse_asn1_tlv(buf: bytes, offset: int) -> tuple[int, bytes, int]:
    if offset + 2 > len(buf):
        raise ValueError("Truncated ASN.1 DER object")
    tag = buf[offset]
    length = buf[offset + 1]
    pos = offset + 2
    if length & 0x80:
        nbytes = length & 0x7F
        if nbytes == 0 or nbytes > 4 or pos + nbytes > len(buf):
            raise ValueError("Invalid ASN.1 DER length encoding")
        if buf[pos] == 0:
            raise ValueError("Non-canonical ASN.1 DER length encoding")
        length = int.from_bytes(buf[pos : pos + nbytes], "big")
        if length < 0x80:
            raise ValueError("Non-minimal ASN.1 DER length encoding")
        pos += nbytes
    if pos + length > len(buf):
        raise ValueError("ASN.1 DER value exceeds buffer")
    return tag, buf[pos : pos + length], pos + length


def parse_ed25519_pkcs8_pem(pem_text: str) -> bytes:
    """Extracts the 32-byte raw Ed25519 seed from a PKCS#8 PEM private key (RFC 8410)."""
    lines = [
        line.strip()
        for line in pem_text.strip().splitlines()
        if line.strip() and not line.strip().startswith("-----")
    ]
    if not lines:
        raise ValueError("Empty Ed25519 PEM private key")
    der = base64.b64decode("".join(lines), validate=True)

    tag, seq, end = _parse_asn1_tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise ValueError("PKCS#8 private key must be an ASN.1 SEQUENCE")

    # version INTEGER (0 or 1)
    v_tag, v_val, pos = _parse_asn1_tlv(seq, 0)
    if v_tag != 0x02 or v_val not in (b"\x00", b"\x01"):
        raise ValueError("Unsupported PKCS#8 version for Ed25519 private key")

    # privateKeyAlgorithm AlgorithmIdentifier SEQUENCE { OID 1.3.101.112 }
    alg_tag, alg_val, pos = _parse_asn1_tlv(seq, pos)
    if alg_tag != 0x30 or alg_val != bytes.fromhex("06032b6570"):
        raise ValueError("PKCS#8 private key algorithm is not Ed25519 (OID 1.3.101.112)")

    # privateKey OCTET STRING wrapping CurvePrivateKey OCTET STRING (32-byte seed)
    pk_tag, pk_val, _ = _parse_asn1_tlv(seq, pos)
    if pk_tag != 0x04:
        raise ValueError("Missing PKCS#8 privateKey OCTET STRING")
    inner_tag, seed, inner_end = _parse_asn1_tlv(pk_val, 0)
    if inner_tag != 0x04 or inner_end != len(pk_val) or len(seed) != 32:
        raise ValueError("Invalid Ed25519 CurvePrivateKey seed length")
    return seed


def _ed25519_expand_seed(seed32: bytes) -> tuple[int, bytes, bytes]:
    if len(seed32) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes")
    h = hashlib.sha512(seed32).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    prefix = h[32:]
    pub = _ed_encodepoint(_ed_scalarmult(_ED_B, a))
    return a, prefix, pub


def ed25519_derive_pubkey(seed32: bytes) -> bytes:
    """Returns the 32-byte RFC 8032 Ed25519 public key for `seed32`."""
    _, _, pub = _ed25519_expand_seed(seed32)
    return pub


def ed25519_derive_pubkey_and_sign(seed32: bytes, msg: bytes) -> tuple[bytes, bytes]:
    """Returns (32-byte public key, 64-byte RFC 8032 Ed25519 signature over msg)."""
    a, prefix, pub = _ed25519_expand_seed(seed32)
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % _ED_L
    r_enc = _ed_encodepoint(_ed_scalarmult(_ED_B, r))
    k = int.from_bytes(hashlib.sha512(r_enc + pub + msg).digest(), "little") % _ED_L
    s = (r + k * a) % _ED_L
    return pub, r_enc + s.to_bytes(32, "little")


def _is_debug_target_path(path_str: str) -> bool:
    parts = [p.lower() for p in Path(path_str).parts]
    for idx in range(len(parts) - 1):
        if parts[idx] == "target" and parts[idx + 1] == "debug":
            return True
    return False


def find_cef_runtime_dir() -> str | None:
    """Locate the release directory containing libcef.dll and icudtl.dat (never target/debug)."""
    candidates: list[str] = []
    cef_env = os.environ.get("CEF_PATH", "").strip()
    if cef_env and os.path.isdir(cef_env):
        candidates.append(cef_env)
    candidates.extend([
        os.path.join("target", "release"),
        os.path.join("target", "release", "build"),
    ])

    for root in candidates:
        if not os.path.isdir(root):
            continue
        if (
            not _is_debug_target_path(root)
            and os.path.isfile(os.path.join(root, "libcef.dll"))
            and os.path.isfile(os.path.join(root, "icudtl.dat"))
        ):
            return root
        for dp, dns, fns in os.walk(root, followlinks=False):
            dns[:] = sorted(
                d
                for d in dns
                if d not in ("include", "libcef_dll", "cmake", "out", "CMakeFiles")
                and not _is_debug_target_path(os.path.join(dp, d))
            )
            if not _is_debug_target_path(dp) and "libcef.dll" in fns and "icudtl.dat" in fns:
                return dp
    return None


def validate_bundle_zip(bundle_zip: str) -> None:
    """Verifies that `bundle_zip` is a safe, well-formed CEF runtime archive with zero
    path-traversal, NTFS ADS, duplicate/case-colliding, or symlink entries before sealing
    it into Singularity-Setup.exe."""
    entries: set[str] = set()
    seen_lower: set[str] = set()
    try:
        with zipfile.ZipFile(bundle_zip, "r") as zf:
            infos = zf.infolist()
            if not infos:
                raise ValueError("CEF bundle ZIP archive is empty")
            for info in infos:
                name = info.filename
                if not name or "\x00" in name or "\\" in name or name.startswith("/"):
                    raise ValueError(f"Unsafe ZIP entry name: {name!r}")
                parts = PurePosixPath(name).parts
                if not parts or any(p in ("", "..") or ":" in p for p in parts):
                    raise ValueError(f"Refusing path-traversal or NTFS ADS ZIP entry: {name!r}")
                mode = (info.external_attr >> 16) & 0o170000
                if mode not in (0, 0o100000, 0o040000):
                    raise ValueError(f"Refusing symlink or special file in ZIP: {name!r}")
                norm_key = "/".join(parts).lower()
                if norm_key in seen_lower:
                    raise ValueError(f"Refusing duplicate or case-colliding ZIP entry: {name!r}")
                seen_lower.add(norm_key)
                if not info.is_dir():
                    entries.add(name)
    except zipfile.BadZipFile as exc:
        raise ValueError(f"Corrupt or invalid ZIP archive: {exc}") from exc

    # chrome_elf.dll is a static import of the bootstrap executable.
    for required in ("singularity.exe", "singularity.dll", "chrome_elf.dll", "libcef.dll"):
        if required not in entries:
            raise ValueError(f"CEF bundle ZIP is missing required entry '{required}'")


def attach_sfx(
    stub_exe: str,
    bundle_zip: str,
    output_exe: str,
    signing_key_file: str | None = None,
) -> int:
    if not os.path.isfile(stub_exe):
        print(f"ERROR: Missing release installer stub: {stub_exe}", file=sys.stderr)
        return 1
    if _is_debug_target_path(stub_exe):
        print(
            f"ERROR: Refusing debug installer stub '{stub_exe}'. Build with `cargo build --release --bin Singularity-Setup`.",
            file=sys.stderr,
        )
        return 1
    if not os.path.isfile(bundle_zip):
        print(f"ERROR: Missing CEF bundle archive: {bundle_zip}", file=sys.stderr)
        return 1

    try:
        validate_bundle_zip(bundle_zip)
    except (ValueError, OSError) as exc:
        print(f"ERROR: Invalid CEF bundle archive '{bundle_zip}': {exc}", file=sys.stderr)
        return 1

    signing_pem = ""
    if signing_key_file is not None:
        key_path = Path(signing_key_file)
        if not key_path.is_file():
            print(f"ERROR: Signing key file not found: {signing_key_file}", file=sys.stderr)
            return 1
        try:
            signing_pem = key_path.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeDecodeError) as exc:
            print(f"ERROR: Failed to read signing key file '{signing_key_file}': {exc}", file=sys.stderr)
            return 1
        if not signing_pem:
            print(f"ERROR: Signing key file is empty: {signing_key_file}", file=sys.stderr)
            return 1
    else:
        signing_pem = os.environ.get("SINGULARITY_RELEASE_SIGNING_KEY", "").strip()

    expected_pub_hex = os.environ.get("SINGULARITY_RELEASE_SIGNING_PUBKEY_HEX", "").strip().lower()
    if expected_pub_hex and not _HEX64_RE.fullmatch(expected_pub_hex):
        print(
            "ERROR: SINGULARITY_RELEASE_SIGNING_PUBKEY_HEX must be 64 lowercase/uppercase hex characters.",
            file=sys.stderr,
        )
        return 1
    if expected_pub_hex and not signing_pem:
        print(
            "ERROR: SINGULARITY_RELEASE_SIGNING_PUBKEY_HEX is set (installer requires Ed25519 signature), "
            "but neither --signing-key-file nor SINGULARITY_RELEASE_SIGNING_KEY was provided.",
            file=sys.stderr,
        )
        return 1

    seed32: bytes | None = None
    if signing_pem:
        try:
            seed32 = parse_ed25519_pkcs8_pem(signing_pem)
            pub32 = ed25519_derive_pubkey(seed32)
        except ValueError as exc:
            print(f"ERROR: Invalid Ed25519 signing key: {exc}", file=sys.stderr)
            return 1
        derived_hex = pub32.hex()
        if expected_pub_hex and not hmac.compare_digest(derived_hex, expected_pub_hex):
            print(
                f"ERROR: Ed25519 signing key public key mismatch! derived={derived_hex} expected={expected_pub_hex}",
                file=sys.stderr,
            )
            return 1

    out_dir = os.path.dirname(os.path.abspath(output_exe)) or "."
    os.makedirs(out_dir, exist_ok=True)

    zip_hasher = hashlib.sha256()
    zip_len = 0
    tmp_out_path: str | None = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=out_dir,
            prefix=f".{os.path.basename(output_exe)}.",
            suffix=".tmp",
            delete=False,
        ) as out_f:
            tmp_out_path = out_f.name
            with open(stub_exe, "rb") as stub_f:
                shutil.copyfileobj(stub_f, out_f, 1024 * 1024)
            with open(bundle_zip, "rb") as zip_f:
                while True:
                    chunk = zip_f.read(1024 * 1024)
                    if not chunk:
                        break
                    out_f.write(chunk)
                    zip_hasher.update(chunk)
                    zip_len += len(chunk)

            if zip_len == 0:
                raise RuntimeError("CEF bundle archive is empty")

            zip_sha256 = zip_hasher.digest()
            flags = SFX_FLAG_ED25519_SIGNED if seed32 is not None else 0x00
            signed_header = (
                SFX_TRAILER_MAGIC
                + struct.pack("<Q", zip_len)
                + zip_sha256
                + bytes([flags, 0, 0, 0])
            )
            if len(signed_header) != 48:
                raise RuntimeError(f"Internal error: SGX1 header length {len(signed_header)} != 48")

            if seed32 is not None:
                pub32, sig64 = ed25519_derive_pubkey_and_sign(seed32, signed_header)
                derived_hex = pub32.hex()
                auth_desc = f"SGX1 SHA-256 + Ed25519 (pubkey {derived_hex[:12]}...)"
            else:
                sig64 = b"\x00" * 64
                auth_desc = "SGX1 SHA-256 sealed (unsigned dev/dry-run build)"

            trailer = signed_header + sig64 + SFX_TRAILER_MAGIC
            if len(trailer) != 116:
                raise RuntimeError(f"Internal error: SGX1 trailer length {len(trailer)} != 116")
            out_f.write(trailer)

        os.replace(tmp_out_path, output_exe)
        tmp_out_path = None
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"ERROR: Failed to build self-extracting installer '{output_exe}': {exc}", file=sys.stderr)
        return 1
    finally:
        if tmp_out_path and os.path.exists(tmp_out_path):
            try:
                os.remove(tmp_out_path)
            except OSError:
                pass

    total_mb = os.path.getsize(output_exe) / 1048576.0
    print(
        f"[OK] Built self-extracting Windows installer {output_exe}: {total_mb:.2f} MB "
        f"[{auth_desc}, zip_sha256={zip_hasher.hexdigest()}]"
    )
    return 0


_PE_STACK_RESERVE = 0x800000
# RT_ICON, RT_GROUP_ICON, RT_VERSION, RT_MANIFEST
_BRANDING_RESOURCE_TYPES = (3, 14, 16, 24)


def _patch_pe_stack_reserve(exe: Path, reserve: int) -> None:
    """Sets SizeOfStackReserve: the main thread of every process is created from this header, and
    renderers overflow the 1 MiB default on deep DOM/V8 recursion (Chrome also reserves 8 MiB)."""
    with open(exe, "r+b") as fh:
        head = fh.read(4096)
        if head[:2] != b"MZ":
            raise RuntimeError(f"Not a PE executable: {exe}")
        opt = struct.unpack_from("<I", head, 0x3C)[0] + 24
        if head[opt - 24 : opt - 20] != b"PE\x00\x00" or struct.unpack_from("<H", head, opt)[0] != 0x20B:
            raise RuntimeError(f"Not a PE32+ executable: {exe}")
        fh.seek(opt + 72)
        fh.write(struct.pack("<Q", reserve))


def _copy_branding_resources(src_dll: Path, dst_exe: Path) -> None:
    """Replaces the resources of `dst_exe` with the icon, version and manifest of `src_dll`."""
    import ctypes
    from ctypes import wintypes

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    ptr = ctypes.c_void_p
    enum_name = ctypes.WINFUNCTYPE(wintypes.BOOL, ptr, ptr, ptr, ptr)
    enum_lang = ctypes.WINFUNCTYPE(wintypes.BOOL, ptr, ptr, ptr, wintypes.WORD, ptr)
    for name, restype, argtypes in (
        ("LoadLibraryExW", ptr, (wintypes.LPCWSTR, ptr, wintypes.DWORD)),
        ("FreeLibrary", wintypes.BOOL, (ptr,)),
        ("EnumResourceNamesW", wintypes.BOOL, (ptr, ptr, enum_name, ptr)),
        ("EnumResourceLanguagesW", wintypes.BOOL, (ptr, ptr, ptr, enum_lang, ptr)),
        ("FindResourceExW", ptr, (ptr, ptr, ptr, wintypes.WORD)),
        ("SizeofResource", wintypes.DWORD, (ptr, ptr)),
        ("LoadResource", ptr, (ptr, ptr)),
        ("LockResource", ptr, (ptr,)),
        ("BeginUpdateResourceW", ptr, (wintypes.LPCWSTR, wintypes.BOOL)),
        ("UpdateResourceW", wintypes.BOOL, (ptr, ptr, ptr, wintypes.WORD, ptr, wintypes.DWORD)),
        ("EndUpdateResourceW", wintypes.BOOL, (ptr, wintypes.BOOL)),
    ):
        fn = getattr(k32, name)
        fn.restype = restype
        fn.argtypes = argtypes

    def fail(what: str) -> RuntimeError:
        return RuntimeError(f"{what} failed: {ctypes.WinError(ctypes.get_last_error())}")

    # LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE: never executes the DLL.
    module = k32.LoadLibraryExW(str(src_dll.resolve()), None, 0x22)
    if not module:
        raise fail(f"Loading resources of {src_dll}")
    found: list[tuple[int, int, int, bytes]] = []
    try:
        for rtype in _BRANDING_RESOURCE_TYPES:
            keys: list[tuple[int, int]] = []

            def on_lang(_mod, _type, name, lang, _param):
                keys.append((name, lang))
                return True

            on_lang_cb = enum_lang(on_lang)

            def on_name(_mod, _type, name, _param):
                # Integer resource IDs only (all of ours); string names are pointers.
                if name and name <= 0xFFFF:
                    k32.EnumResourceLanguagesW(module, rtype, name, on_lang_cb, None)
                return True

            k32.EnumResourceNamesW(module, rtype, enum_name(on_name), None)
            if not keys:
                raise RuntimeError(f"{src_dll} has no resource of type {rtype}")
            for name, lang in keys:
                info = k32.FindResourceExW(module, rtype, name, lang)
                size = k32.SizeofResource(module, info) if info else 0
                data = k32.LockResource(k32.LoadResource(module, info)) if info else None
                if not data or not size:
                    raise fail(f"Reading resource {rtype}/{name}")
                found.append((rtype, name, lang, ctypes.string_at(data, size)))
    finally:
        k32.FreeLibrary(module)

    update = k32.BeginUpdateResourceW(str(dst_exe.resolve()), True)
    if not update:
        raise fail(f"Opening {dst_exe} for resource update")
    for rtype, name, lang, blob in found:
        if not k32.UpdateResourceW(update, rtype, name, lang, blob, len(blob)):
            err = fail(f"Updating resource {rtype}/{name}")
            k32.EndUpdateResourceW(update, True)
            raise err
    if not k32.EndUpdateResourceW(update, False):
        raise fail(f"Writing resources of {dst_exe}")


def stage_sandbox_bootstrap(cef_dir: Path, app_dll: Path, out_dir: Path) -> None:
    """Writes `singularity.exe` (CEF's bootstrap.exe, which owns the Chromium sandbox) and
    `singularity.dll` (the browser) into `out_dir`. The names must match: the bootstrap loads the
    DLL named after itself."""
    bootstrap = cef_dir / "bootstrap.exe"
    for src in (bootstrap, app_dll):
        if src.is_symlink() or not src.is_file():
            raise RuntimeError(f"Missing required file '{src}'")
    exe = out_dir / "singularity.exe"
    # Patch under a temporary name so a failure never leaves an unbranded executable behind.
    tmp = out_dir / "singularity.exe.tmp"
    shutil.copyfile(bootstrap, tmp)
    try:
        _copy_branding_resources(app_dll, tmp)
        _patch_pe_stack_reserve(tmp, _PE_STACK_RESERVE)
        os.replace(tmp, exe)
    finally:
        tmp.unlink(missing_ok=True)
    shutil.copyfile(app_dll, out_dir / "singularity.dll")


def _stage_and_bundle(compress_level: int) -> int:
    release_dir = Path("target") / "release"
    dist_dir = Path("dist")
    stage_dir = dist_dir / "stage"
    locales_dst = stage_dir / "locales"
    bundle_zip = dist_dir / "singularity-bundle.zip"

    if stage_dir.is_symlink():
        stage_dir.unlink()
    elif stage_dir.is_dir():
        shutil.rmtree(stage_dir)
    if bundle_zip.is_symlink() or bundle_zip.is_file():
        bundle_zip.unlink()
    locales_dst.mkdir(parents=True, exist_ok=True)

    app_dll = release_dir / "singularity_app.dll"
    if app_dll.is_symlink() or not app_dll.is_file():
        print(
            f"ERROR: Missing required release binary '{app_dll}'. "
            "Silent fallback to target/debug is disabled; build with `cargo build --release -p singularity-app`.",
            file=sys.stderr,
        )
        return 1

    cef_dir = find_cef_runtime_dir()
    if not cef_dir:
        print(
            f"ERROR: Could not locate release Pure Chromium CEF runtime directory "
            f"(CEF_PATH={os.environ.get('CEF_PATH', '')}; target/debug fallback is disabled)",
            file=sys.stderr,
        )
        return 1
    cef_path = Path(cef_dir)
    print(f"[INFO] Staging Pure Chromium (CEF) runtime from: {cef_path}")
    try:
        stage_sandbox_bootstrap(cef_path, app_dll, stage_dir)
    except (OSError, RuntimeError) as exc:
        print(f"ERROR: Failed to stage the sandbox bootstrap: {exc}", file=sys.stderr)
        return 1

    staged_names: set[str] = set()
    skipped: list[str] = []
    for entry in sorted(cef_path.iterdir(), key=lambda p: p.name):
        name = entry.name
        # `singularity_app.dll` is our own DLL, already staged as `singularity.dll`.
        if name in ("locales", "singularity_app.dll"):
            continue
        if (
            not entry.is_symlink()
            and entry.is_file()
            and (
                entry.suffix.lower() in _STAGE_ROOT_SUFFIXES
                or name.lower() in _STAGE_ROOT_EXACT
            )
        ):
            shutil.copy2(entry, stage_dir / name)
            staged_names.add(name)
        else:
            skipped.append(name)

    print(f"[INFO] Staged CEF root files ({len(staged_names)}): {', '.join(sorted(staged_names))}")
    unlisted_staged = sorted(
        name for name in staged_names if name.lower() not in {f.lower() for f in _KNOWN_CEF_ROOT_FILES}
    )
    if unlisted_staged:
        print(
            "[WARN] Staged CEF root file(s) outside known uninstall allowlist sync table: "
            f"{', '.join(unlisted_staged)}",
            file=sys.stderr,
        )
    if skipped:
        print(f"[INFO] Unstaged entries in CEF dir: {', '.join(skipped[:20])}")

    locales_src = cef_path / "locales"
    for loc in ("en-US.pak", "fr.pak"):
        src = locales_src / loc
        if not src.is_symlink() and src.is_file():
            shutil.copy2(src, locales_dst / loc)

    for required in (
        "singularity.exe",
        "singularity.dll",
        "chrome_elf.dll",
        "libcef.dll",
        "icudtl.dat",
        "resources.pak",
        os.path.join("locales", "en-US.pak"),
        os.path.join("locales", "fr.pak"),
    ):
        req_path = stage_dir / required
        if not req_path.is_file():
            print(f"ERROR: Missing required Pure Chromium runtime file: {req_path}", file=sys.stderr)
            return 1

    raw_bytes = 0
    file_count = 0
    zip_compression = zipfile.ZIP_STORED if compress_level == 0 else zipfile.ZIP_DEFLATED
    zip_compresslevel = None if compress_level == 0 else compress_level
    tmp_zip_path: str | None = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=str(dist_dir),
            prefix=".singularity-bundle.",
            suffix=".zip.tmp",
            delete=False,
        ) as tmp_fh:
            tmp_zip_path = tmp_fh.name

        with zipfile.ZipFile(
            tmp_zip_path,
            "w",
            compression=zip_compression,
            compresslevel=zip_compresslevel,
        ) as zf:
            for dp, dns, fns in os.walk(stage_dir, followlinks=False):
                dns.sort()
                for fn in sorted(fns):
                    full = Path(dp) / fn
                    if full.is_symlink() or not full.is_file():
                        raise RuntimeError(f"Refusing symlink or non-regular file in stage dir: {full}")
                    rel = full.relative_to(stage_dir).as_posix()
                    raw_bytes += full.stat().st_size
                    file_count += 1
                    zf.write(full, rel)

        os.replace(tmp_zip_path, bundle_zip)
        tmp_zip_path = None
    except (OSError, RuntimeError) as exc:
        print(f"ERROR: Failed to create CEF bundle archive '{bundle_zip}': {exc}", file=sys.stderr)
        return 1
    finally:
        if tmp_zip_path and os.path.exists(tmp_zip_path):
            try:
                os.remove(tmp_zip_path)
            except OSError:
                pass

    zip_bytes = bundle_zip.stat().st_size
    print(
        f"[OK] Packaged {file_count} Pure Chromium CEF runtime files into {bundle_zip}: "
        f"{zip_bytes / 1048576:.2f} MB compressed ({raw_bytes / 1048576:.2f} MB uncompressed)"
    )
    return 0


def main() -> int:
    if len(sys.argv) >= 2 and sys.argv[1] == "--attach-sfx":
        signing_key_file: str | None = None
        if len(sys.argv) == 7 and sys.argv[5] == "--signing-key-file":
            signing_key_file = sys.argv[6]
        elif len(sys.argv) != 5:
            print(
                "Usage: package-windows-cef.py --attach-sfx <stub_exe> <bundle_zip> <output_exe> [--signing-key-file <pem>]",
                file=sys.stderr,
            )
            return 2
        return attach_sfx(sys.argv[2], sys.argv[3], sys.argv[4], signing_key_file)

    if len(sys.argv) >= 2 and sys.argv[1] == "--stage-bootstrap":
        if len(sys.argv) != 5:
            print(
                "Usage: package-windows-cef.py --stage-bootstrap <cef_dir> <singularity_app.dll> <out_dir>",
                file=sys.stderr,
            )
            return 2
        try:
            stage_sandbox_bootstrap(Path(sys.argv[2]), Path(sys.argv[3]), Path(sys.argv[4]))
        except (OSError, RuntimeError) as exc:
            print(f"ERROR: Failed to stage the sandbox bootstrap: {exc}", file=sys.stderr)
            return 1
        return 0

    compress_level = 9
    args = sys.argv[1:]
    idx = 0
    while idx < len(args):
        arg = args[idx]
        if arg == "--fast":
            compress_level = 1
            idx += 1
        elif arg == "--compress-level" and idx + 1 < len(args):
            try:
                compress_level = int(args[idx + 1])
            except ValueError:
                print(f"ERROR: Invalid --compress-level value: {args[idx + 1]}", file=sys.stderr)
                return 2
            if not (0 <= compress_level <= 9):
                print("ERROR: --compress-level must be between 0 and 9", file=sys.stderr)
                return 2
            idx += 2
        else:
            print(
                "Usage: package-windows-cef.py [--fast | --compress-level <0-9>] | "
                "--attach-sfx <stub_exe> <bundle_zip> <output_exe> [--signing-key-file <pem>]",
                file=sys.stderr,
            )
            return 2

    return _stage_and_bundle(compress_level)


if __name__ == "__main__":
    raise SystemExit(main())
