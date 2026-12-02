from __future__ import annotations

import datetime
import hashlib
import importlib.util
import os
import random
import re
import shutil
import struct
import zlib
from dataclasses import dataclass, field
from pathlib import Path


APP_VERSION = "1.1.1"

VALID_FLASH_SIZES = {
    4 * 1024 * 1024,
    8 * 1024 * 1024,
    16 * 1024 * 1024,
    32 * 1024 * 1024,
}

MAC_REGEX = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")
RAW_ETHADDR_REGEX = re.compile(rb"ethaddr=([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})")

UIMAGE_OS = {0: "Invalid", 5: "Linux", 17: "U-Boot"}
UIMAGE_ARCH = {2: "ARM", 5: "MIPS", 7: "PowerPC", 22: "ARM64", 26: "RISC-V"}
UIMAGE_TYPE = {1: "Standalone", 2: "Kernel", 3: "RAMDisk", 4: "Multi-File", 5: "Firmware", 6: "Script"}
UIMAGE_COMP = {0: "None", 1: "gzip", 2: "bzip2", 3: "lzma", 4: "lzo", 5: "xz", 6: "lz4"}
SQFS_COMP = {1: "gzip", 2: "lzma", 3: "lzo", 4: "xz", 5: "lz4", 6: "zstd"}

REGION_COLORS = {
    "bootloader": "#6366f1",
    "env": "#8b5cf6",
    "kernel": "#0ea5e9",
    "squashfs": "#10b981",
    "unknown": "#f59e0b",
    "jffs2": "#ef4444",
    "free": "#e5e7eb",
}


class PostPatchValidationError(RuntimeError):
    """Raised when the generated flash buffer fails post-patch integrity checks."""


def fmt_size(num_bytes: int) -> str:
    if num_bytes >= 1024 * 1024:
        return f"{num_bytes / (1024 * 1024):.2f} MB"
    if num_bytes >= 1024:
        return f"{num_bytes / 1024:.1f} KB"
    return f"{num_bytes} B"


def fmt_ts(ts: int) -> str:
    if ts <= 0:
        return "N/A"
    try:
        return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        return hex(ts)


def align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def find_all(data: bytes, magic: bytes):
    pos = 0
    while True:
        idx = data.find(magic, pos)
        if idx == -1:
            break
        yield idx
        pos = idx + 1


def extract_soc_tag(name: str) -> str:
    m = re.search(r"MVX\d+#+([A-Za-z0-9]+)#", name)
    return m.group(1).upper() if m else ""


def generate_safe_mac() -> str:
    first = (random.randint(0, 255) & 0xFE) | 0x02
    rest = [random.randint(0, 255) for _ in range(5)]
    return ":".join(f"{b:02X}" for b in [first, *rest])


def validate_mac(mac: str) -> tuple[bool, str]:
    mac = mac.strip()
    if not MAC_REGEX.fullmatch(mac):
        return False, "Format must be XX:XX:XX:XX:XX:XX (hex digits 0-9, A-F)."
    if int(mac.split(":")[0], 16) & 1:
        return False, "Invalid Multicast MAC! First pair must be even (e.g. 02, 00, 1A)."
    if mac.upper() in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
        return False, "Cannot use all-zero or broadcast MAC address."
    return True, "Valid Unicast MAC."


def detect_squashfs_unpacker() -> tuple[str, str]:
    unsquash = shutil.which("unsquashfs")
    if unsquash:
        return "unsquashfs", unsquash

    seven_z = shutil.which("7z")
    if not seven_z and os.name == "nt":
        for candidate in (r"C:\Program Files\7-Zip\7z.exe", r"C:\Program Files (x86)\7-Zip\7z.exe"):
            if os.path.isfile(candidate):
                seven_z = candidate
                break
    if seven_z:
        return "7z", seven_z

    if importlib.util.find_spec("PySquashfsImage") is not None:
        return "pysquashfs", "PySquashfsImage"

    return "raw", ""


def format_hexdump(data: bytes, base_offset: int, max_len: int = 512) -> str:
    chunk = data[:max_len]
    lines = []
    for i in range(0, len(chunk), 16):
        row = chunk[i : i + 16]
        hex_part = " ".join(f"{b:02X}" for b in row).ljust(47)
        asc_part = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
        lines.append(f"{base_offset + i:08X}  {hex_part}  |{asc_part}|")
    return "\n".join(lines)


@dataclass
class UImageInfo:
    offset: int
    timestamp: int
    data_size: int
    total_size: int
    load_addr: int
    entry_point: int
    os_type: int
    arch: int
    img_type: int
    comp: int
    name: str
    hcrc_ok: bool
    dcrc_ok: bool
    soc_tag: str
    sha256: str


@dataclass
class SquashFSInfo:
    offset: int
    inodes: int
    mkfs_time: int
    block_size: int
    compression: int
    flags: int
    bytes_used: int
    aligned_size: int
    sha256: str


@dataclass
class JFFS2Info:
    start: int
    end: int
    block_count: int


@dataclass
class MacLocation:
    mode: str  # "uboot_env" | "raw" | "none"
    current_mac: str
    offset: int = 0
    size: int = 0
    offsets: tuple[int, ...] = ()
    env_pairs: dict[str, str] | None = None
    note: str = ""


@dataclass
class FlashRegion:
    name: str
    kind: str  # bootloader | env | kernel | squashfs | unknown | jffs2 | free
    start: int
    end: int
    max_cap: int
    info: str


@dataclass
class ScanResult:
    path: str
    size: int
    is_anjoy_update: bool
    has_ipl: bool
    bootargs: str
    boot_uimages: list[UImageInfo]
    kernel: UImageInfo | None
    squashfs_list: list[SquashFSInfo]
    jffs2: JFFS2Info | None
    mac_info: MacLocation
    unknown_regions: list[tuple[int, int, str]]


@dataclass
class CompatibilityReport:
    level: str  # "incompatible" | "backup_only" | "structurally_compatible_new" | "structurally_compatible_same"
    can_build: bool
    has_update: bool
    any_fw_change: bool
    boot_limit: int
    kernel_plan: dict | None
    squashfs_plans: list[dict]
    jffs2: JFFS2Info | None
    simple_rows: list[tuple[str, str, str, dict]]
    nerd_regions: list[FlashRegion]
    errors: list[str]
    warnings: list[str]
    logs: list[str]
    nerd_detail: str


@dataclass
class DiffRow:
    region: str
    kind: str
    start: int
    end: int
    old_sha256: str
    new_sha256: str
    changed_bytes: int
    status: str


@dataclass
class PatchOutcome:
    output_bytes: bytes
    validation_checks: list[tuple[str, bool, str]]
    diff_rows: list[DiffRow]
    total_changed_bytes: int
    allowed_write_spans: list[tuple[int, int]]
    applied_changes: list[str] = field(default_factory=list)


def parse_uimages(data: bytes) -> list[UImageInfo]:
    results = []
    for i in find_all(data, b"\x27\x05\x19\x56"):
        if i + 64 > len(data):
            continue
        hdr = bytearray(data[i : i + 64])
        stored_hcrc = struct.unpack(">I", hdr[4:8])[0]
        timestamp = struct.unpack(">I", hdr[8:12])[0]
        data_size = struct.unpack(">I", hdr[12:16])[0]
        load_addr = struct.unpack(">I", hdr[16:20])[0]
        entry_point = struct.unpack(">I", hdr[20:24])[0]
        stored_dcrc = struct.unpack(">I", hdr[24:28])[0]
        os_type, arch, img_type, comp = hdr[28], hdr[29], hdr[30], hdr[31]
        name = bytes(hdr[32:64]).split(b"\x00")[0].decode(errors="ignore")

        if data_size < 0x1000 or i + 64 + data_size > len(data):
            continue

        hdr[4:8] = b"\x00\x00\x00\x00"
        hcrc_ok = (zlib.crc32(hdr) & 0xFFFFFFFF) == stored_hcrc
        if not hcrc_ok and not name.startswith("MVX"):
            continue

        payload = data[i + 64 : i + 64 + data_size]
        dcrc_ok = (zlib.crc32(payload) & 0xFFFFFFFF) == stored_dcrc
        total_size = 64 + data_size

        results.append(
            UImageInfo(
                offset=i,
                timestamp=timestamp,
                data_size=data_size,
                total_size=total_size,
                load_addr=load_addr,
                entry_point=entry_point,
                os_type=os_type,
                arch=arch,
                img_type=img_type,
                comp=comp,
                name=name,
                hcrc_ok=hcrc_ok,
                dcrc_ok=dcrc_ok,
                soc_tag=extract_soc_tag(name),
                sha256=hashlib.sha256(data[i : i + total_size]).hexdigest(),
            )
        )
    return results


def parse_squashfs(data: bytes) -> list[SquashFSInfo]:
    results = []
    for i in find_all(data, b"hsqs"):
        if i + 64 > len(data):
            continue
        inodes, mkfs_time, block_size = struct.unpack("<III", data[i + 4 : i + 16])
        compression, _blk_log, flags = struct.unpack("<HHH", data[i + 20 : i + 26])
        major, minor = struct.unpack("<HH", data[i + 28 : i + 32])
        if major != 4 or minor != 0:
            continue
        bytes_used = struct.unpack("<Q", data[i + 40 : i + 48])[0]
        if bytes_used < 0x1000 or i + bytes_used > len(data):
            continue

        aligned = align_up(bytes_used, 0x1000)
        if i + aligned > len(data):
            aligned = bytes_used

        results.append(
            SquashFSInfo(
                offset=i,
                inodes=inodes,
                mkfs_time=mkfs_time,
                block_size=block_size,
                compression=compression,
                flags=flags,
                bytes_used=bytes_used,
                aligned_size=aligned,
                sha256=hashlib.sha256(data[i : i + bytes_used]).hexdigest(),
            )
        )
    return results


VALID_JFFS2_NODETYPES = {
    0x2003,  # JFFS2_NODETYPE_CLEANMARKER
    0x2004,  # JFFS2_NODETYPE_PADDING
    0xE001,  # JFFS2_NODETYPE_DIRENT
    0xE002,  # JFFS2_NODETYPE_INODE
    0xE006,  # JFFS2_NODETYPE_SUMMARY
    0xE008,  # JFFS2_NODETYPE_XATTR
    0xE009,  # JFFS2_NODETYPE_XREF
}


def jffs2_crc32(data: bytes) -> int:
    """Linux JFFS2 CRC32 (IEEE 802.3 poly 0xedb88320, init=0, no final XOR)."""
    if not data:
        return 0
    return (zlib.crc32(data, 0xFFFFFFFF) ^ 0xFFFFFFFF) & 0xFFFFFFFF


def is_valid_jffs2_node(chunk: bytes, max_len: int = 0x10000) -> bool:
    if len(chunk) < 12:
        return False
    magic_bytes = chunk[:2]
    if magic_bytes == b"\x85\x19":
        endian = "<"
    elif magic_bytes == b"\x19\x85":
        endian = ">"
    else:
        return False

    _magic, nodetype, totlen, stored_crc = struct.unpack(f"{endian}HHII", chunk[:12])
    if nodetype not in VALID_JFFS2_NODETYPES:
        return False
    if totlen < 12 or totlen > max_len:
        return False
    return jffs2_crc32(chunk[:8]) == stored_crc


def parse_jffs2(data: bytes, min_offset: int) -> JFFS2Info | None:
    block_size = 0x10000
    start_scan = align_up(min_offset, block_size)
    valid_blocks = [
        blk
        for blk in range(start_scan, len(data), block_size)
        if is_valid_jffs2_node(data[blk : blk + 12], block_size)
    ]
    if not valid_blocks:
        return None

    # Only include the contiguous tail-most JFFS2 run (intervening blocks must be erased 0xFF)
    last_blk = valid_blocks[-1]
    first_blk = last_blk
    for blk in reversed(valid_blocks[:-1]):
        gap_is_erased = all(
            all(b == 0xFF for b in data[g : g + block_size])
            for g in range(blk + block_size, first_blk, block_size)
        )
        if gap_is_erased:
            first_blk = blk
        else:
            break

    last_end = last_blk + block_size
    end = len(data) if all(b == 0xFF for b in data[last_end:]) else last_end
    return JFFS2Info(start=first_blk, end=end, block_count=(end - first_blk) // block_size)

def _parse_env_pairs(body: bytes) -> dict[str, str]:
    pairs: dict[str, str] = {}
    for raw in body.split(b"\x00"):
        if not raw:
            break
        s = raw.decode(errors="ignore")
        if "=" in s:
            k, v = s.split("=", 1)
            pairs[k] = v
    return pairs


def detect_mac_location(data: bytes, search_limit: int) -> MacLocation:
    limit = min(len(data), max(search_limit, 0x80000))
    found_envs: list[tuple[int, int, dict[str, str]]] = []
    off = 0
    while off < limit:
        matched = False
        for env_size in (0x1000, 0x2000, 0x4000, 0x8000, 0x10000):
            if off + env_size > len(data):
                continue
            stored_crc = struct.unpack("<I", data[off : off + 4])[0]
            body = data[off + 4 : off + env_size]
            if (zlib.crc32(body) & 0xFFFFFFFF) != stored_crc:
                continue
            head = body[:512]
            if any(k in head for k in (b"bootargs=", b"bootcmd=", b"ethaddr=", b"baudrate=")):
                pairs = _parse_env_pairs(body)
                found_envs.append((off, env_size, pairs))
                off += env_size
                matched = True
                break
        if not matched:
            off += 0x1000

    if found_envs:
        primary_off, primary_size, primary_pairs = found_envs[0]
        same_size_offsets = tuple(o for o, sz, _ in found_envs if sz == primary_size)
        cur = primary_pairs.get("ethaddr", "(Not set in Env)").upper()
        extra = f" (+{len(same_size_offsets) - 1} redundant copy)" if len(same_size_offsets) > 1 else ""
        return MacLocation(
            mode="uboot_env",
            current_mac=cur,
            offset=primary_off,
            size=primary_size,
            offsets=same_size_offsets,
            env_pairs=primary_pairs,
            note=f"Verified U-Boot Env @ {hex(primary_off)} ({fmt_size(primary_size)}){extra} — CRC32 auto-recalculated.",
        )

    m = RAW_ETHADDR_REGEX.search(data[:limit]) or RAW_ETHADDR_REGEX.search(data)
    if m:
        return MacLocation(
            mode="raw",
            current_mac=m.group(1).decode().upper(),
            offset=m.start(1),
            size=17,
            offsets=(m.start(1),),
            note=f"Plaintext MAC @ {hex(m.start(1))} (outside U-Boot CRC block).",
        )

    return MacLocation(
        mode="none",
        current_mac="Not found (encrypted / runtime generated)",
        note="MAC is not stored in plaintext — editing disabled for safety.",
    )


def scan_unknown_regions(data: bytes, known_spans: list[tuple[int, int]]) -> list[tuple[int, int, str]]:
    spans = sorted(known_spans)
    gaps: list[tuple[int, int]] = []
    cur = 0
    for s, e in spans:
        if s > cur:
            gaps.append((cur, s))
        cur = max(cur, e)
    if cur < len(data):
        gaps.append((cur, len(data)))

    unknowns: list[tuple[int, int, str]] = []
    step = 0x1000
    for gs, ge in gaps:
        p = align_up(gs, step)
        active_start = None
        while p < ge:
            nxt = min(p + step, ge)
            chunk = data[p:nxt]
            non_ff = any(b != 0xFF for b in chunk)
            if non_ff and active_start is None:
                active_start = p
            elif not non_ff and active_start is not None:
                sig = data[active_start : active_start + 8].hex(" ").upper()
                unknowns.append((active_start, p, f"Non-FF data (first 8B: {sig})"))
                active_start = None
            p = nxt
        if active_start is not None:
            sig = data[active_start : active_start + 8].hex(" ").upper()
            unknowns.append((active_start, ge, f"Non-FF data (first 8B: {sig})"))
    return unknowns


def apply_mac_patch(flash: bytearray, mac_info: MacLocation, new_mac: str) -> list[tuple[int, int]]:
    ok, msg = validate_mac(new_mac)
    if not ok:
        raise ValueError(msg)

    mac_bytes = new_mac.strip().lower().encode("ascii")
    modified_spans: list[tuple[int, int]] = []

    if mac_info.mode == "uboot_env":
        target_offsets = mac_info.offsets or (mac_info.offset,)
        env_size = mac_info.size
        for off in target_offsets:
            body = bytes(flash[off + 4 : off + env_size])
            entries = []
            for item in body.split(b"\x00"):
                if not item:
                    break
                entries.append(item)

            replaced = False
            for i, item in enumerate(entries):
                if item.startswith(b"ethaddr="):
                    entries[i] = b"ethaddr=" + mac_bytes
                    replaced = True
                    break
            if not replaced:
                entries.append(b"ethaddr=" + mac_bytes)

            new_body = b"\x00".join(entries) + b"\x00\x00"
            max_body = env_size - 4
            if len(new_body) > max_body:
                raise ValueError("U-Boot environment block is full; cannot insert MAC.")
            new_body = new_body.ljust(max_body, b"\x00")
            new_crc = zlib.crc32(new_body) & 0xFFFFFFFF
            flash[off : off + env_size] = struct.pack("<I", new_crc) + new_body
            modified_spans.append((off, off + env_size))

    elif mac_info.mode == "raw":
        assert len(mac_bytes) == 17
        flash[mac_info.offset : mac_info.offset + 17] = mac_bytes
        modified_spans.append((mac_info.offset, mac_info.offset + 17))
    else:
        raise ValueError("MAC editing is not supported for this dump.")

    return modified_spans


def scan_bytes(data: bytes, path_label: str, is_dump: bool) -> ScanResult:
    is_anjoy = data[:8] == b"ANJOY888"
    has_ipl = b"IPL_" in data[:0x1000]

    bootargs_match = re.search(b"bootargs=[^\x00]+", data)
    bootargs = bootargs_match.group(0).decode(errors="ignore") if bootargs_match else ""

    uimages = parse_uimages(data)
    boot_uimages: list[UImageInfo] = []
    kernel: UImageInfo | None = None
    for u in uimages:
        if "UBT" in u.name.upper() or (is_dump and u.offset < 0x30000 and len(uimages) > 1):
            boot_uimages.append(u)
        elif kernel is None:
            kernel = u

    sqfs_list = parse_squashfs(data)
    min_jffs = sqfs_list[-1].offset + sqfs_list[-1].aligned_size if sqfs_list else 0x40000
    jffs2 = parse_jffs2(data, min_jffs) if is_dump else None
    mac_info = (
        detect_mac_location(data, kernel.offset if kernel else 0x60000)
        if is_dump
        else MacLocation(mode="none", current_mac="")
    )

    unknowns: list[tuple[int, int, str]] = []
    if is_dump:
        known: list[tuple[int, int]] = []
        if kernel:
            known.append((0, kernel.offset))
            known.append((kernel.offset, align_up(kernel.offset + kernel.total_size, 0x1000)))
        for s in sqfs_list:
            known.append((s.offset, align_up(s.offset + s.aligned_size, 0x1000)))
        if jffs2:
            known.append((jffs2.start, jffs2.end))
        unknowns = scan_unknown_regions(data, known)

    return ScanResult(
        path=path_label,
        size=len(data),
        is_anjoy_update=is_anjoy,
        has_ipl=has_ipl,
        bootargs=bootargs,
        boot_uimages=boot_uimages,
        kernel=kernel,
        squashfs_list=sqfs_list,
        jffs2=jffs2,
        mac_info=mac_info,
        unknown_regions=unknowns,
    )


def scan_binary(path: str, is_dump: bool) -> tuple[ScanResult, bytes]:
    data = Path(path).read_bytes()
    return scan_bytes(data, path, is_dump=is_dump), data


def compute_safe_limit(data: bytes, part_start: int, old_end: int, hard_limit: int) -> int:
    scan_pos = align_up(old_end, 0x1000)
    limit = hard_limit
    while scan_pos < hard_limit:
        chunk = data[scan_pos : min(scan_pos + 0x1000, hard_limit)]
        if any(b != 0xFF for b in chunk):
            limit = scan_pos
            break
        scan_pos += 0x1000
    return max(old_end - part_start, limit - part_start)


def analyze_compatibility(
    dump_scan: ScanResult,
    dump_bytes: bytes,
    upd_scan: ScanResult | None = None,
    upd_bytes: bytes | None = None,
) -> CompatibilityReport:
    d = dump_scan
    u = upd_scan
    has_update = bool(u is not None and upd_bytes is not None)

    errors: list[str] = []
    warnings: list[str] = []
    logs: list[str] = []
    nerd_regions: list[FlashRegion] = []
    simple_rows: list[tuple[str, str, str, dict]] = []

    logs.append(f"[Backup] {os.path.basename(d.path)} | {d.size:,} bytes ({hex(d.size)})")
    if has_update and u:
        logs.append(f"[Update] {os.path.basename(u.path)} | {u.size:,} bytes ({hex(u.size)})")
    if d.bootargs:
        logs.append(f"[Bootargs] {d.bootargs}")
    logs.append("-" * 78)

    if d.size not in VALID_FLASH_SIZES:
        errors.append(f"Backup size ({fmt_size(d.size)}) is not a valid 4/8/16/32 MB SPI NOR dump.")
    if d.kernel is None:
        errors.append("No Linux Kernel uImage found in backup dump.")
    if not d.squashfs_list:
        errors.append("No SquashFS partition found in backup dump.")

    if d.kernel:
        nerd_regions.append(
            FlashRegion(
                name="Bootloader / IPL",
                kind="bootloader",
                start=0,
                end=d.kernel.offset,
                max_cap=d.kernel.offset,
                info=f"IPL={'Yes' if d.has_ipl else 'No'}, U-Boot uImages={len(d.boot_uimages)}",
            )
        )
        if d.mac_info.mode == "uboot_env":
            for env_idx, env_off in enumerate(d.mac_info.offsets or (d.mac_info.offset,)):
                label = "U-Boot Env (CRC32)" if env_idx == 0 else f"U-Boot Env Redundant #{env_idx}"
                nerd_regions.append(
                    FlashRegion(
                        name=label,
                        kind="env",
                        start=env_off,
                        end=env_off + d.mac_info.size,
                        max_cap=d.mac_info.size,
                        info=f"ethaddr={d.mac_info.current_mac} ({len(d.mac_info.env_pairs or {})} vars)",
                    )
                )
        simple_rows.append(("boot", fmt_size(d.kernel.offset), "a_boot", {}))

    kernel_plan: dict | None = None
    sqfs_plans: list[dict] = []
    any_fw_change = False

    if not has_update:
        if d.kernel:
            k_hard = d.squashfs_list[0].offset if d.squashfs_list else d.size
            k_max = compute_safe_limit(dump_bytes, d.kernel.offset, d.kernel.offset + d.kernel.total_size, k_hard)
            simple_rows.append(("kern", fmt_size(d.kernel.total_size), "a_keep", {}))
            nerd_regions.append(
                FlashRegion(
                    name="Kernel (uImage)",
                    kind="kernel",
                    start=d.kernel.offset,
                    end=d.kernel.offset + d.kernel.total_size,
                    max_cap=k_max,
                    info=f"SoC={d.kernel.soc_tag or '?'} | CRC={'OK' if (d.kernel.hcrc_ok and d.kernel.dcrc_ok) else 'BAD'}",
                )
            )
            logs.append(f"Kernel Backup: off={hex(d.kernel.offset)} sz={hex(d.kernel.total_size)} sha={d.kernel.sha256[:16]}")

        for idx, ds in enumerate(d.squashfs_list):
            hard_lim = (
                d.squashfs_list[idx + 1].offset
                if idx + 1 < len(d.squashfs_list)
                else (d.jffs2.start if d.jffs2 else d.size)
            )
            s_max = compute_safe_limit(dump_bytes, ds.offset, ds.offset + max(ds.aligned_size, ds.bytes_used), hard_lim)
            simple_rows.append(("sqfs", fmt_size(ds.bytes_used), "a_keep", {"idx": idx}))
            nerd_regions.append(
                FlashRegion(
                    name=f"SquashFS #{idx}",
                    kind="squashfs",
                    start=ds.offset,
                    end=ds.offset + ds.bytes_used,
                    max_cap=s_max,
                    info=f"comp={SQFS_COMP.get(ds.compression, str(ds.compression))}, inodes={ds.inodes}, blk={ds.block_size // 1024}K",
                )
            )
            logs.append(f"SquashFS #{idx}: off={hex(ds.offset)} sz={hex(ds.bytes_used)} sha={ds.sha256[:16]}")

    elif u is not None and upd_bytes is not None:
        if not u.is_anjoy_update:
            warnings.append("Update file does not start with 'ANJOY888' signature.")
        if u.kernel is None:
            errors.append("No Linux Kernel uImage found in update file.")
        if not u.squashfs_list:
            errors.append("No SquashFS partition found in update file.")
        if d.squashfs_list and u.squashfs_list and len(d.squashfs_list) != len(u.squashfs_list):
            errors.append("SquashFS partition count mismatch between backup and update.")

        if d.kernel and u.kernel and d.squashfs_list:
            dk, uk = d.kernel, u.kernel
            k_max = compute_safe_limit(dump_bytes, dk.offset, dk.offset + dk.total_size, d.squashfs_list[0].offset)
            k_changed = dk.sha256 != uk.sha256
            any_fw_change = any_fw_change or k_changed

            logs.append(f"Kernel Backup: off={hex(dk.offset)} sz={hex(dk.total_size)} tag={dk.soc_tag} sha={dk.sha256[:16]}")
            logs.append(f"Kernel Update: off={hex(uk.offset)} sz={hex(uk.total_size)} tag={uk.soc_tag} sha={uk.sha256[:16]}")
            logs.append(f"Kernel CRC32:  hdr={'OK' if uk.hcrc_ok else 'FAIL'} | data={'OK' if uk.dcrc_ok else 'FAIL'}")

            act_key, act_kw = ("a_upgrade" if k_changed else "a_same"), {}
            if not uk.hcrc_ok or not uk.dcrc_ok:
                errors.append("Update Kernel CRC32 failed (file may be corrupted).")
                act_key = "a_corrupt"
            if dk.arch != uk.arch or dk.os_type != uk.os_type:
                errors.append("Update Kernel is for a different CPU architecture.")
                act_key = "a_wrong_cpu"
            if dk.soc_tag and uk.soc_tag and dk.soc_tag != uk.soc_tag:
                errors.append(f"SoC mismatch: Backup '{dk.soc_tag}' vs Update '{uk.soc_tag}'.")
                act_key, act_kw = "a_wrong_soc", {"soc": uk.soc_tag}
            if uk.total_size > k_max:
                errors.append(f"Update Kernel ({fmt_size(uk.total_size)}) exceeds safe capacity ({fmt_size(k_max)}).")
                act_key = "a_too_big"

            simple_rows.append(("kern", f"{fmt_size(uk.total_size)} / {fmt_size(k_max)}", act_key, act_kw))
            nerd_regions.append(
                FlashRegion(
                    name="Kernel (uImage)",
                    kind="kernel",
                    start=dk.offset,
                    end=dk.offset + max(dk.total_size, uk.total_size),
                    max_cap=k_max,
                    info=f"{'NEW' if k_changed else 'SAME'} | SoC={uk.soc_tag or '?'} | CRC={'OK' if (uk.hcrc_ok and uk.dcrc_ok) else 'FAIL'}",
                )
            )
            kernel_plan = {
                "offset": dk.offset,
                "old_len": dk.total_size,
                "new_offset_in_upd": uk.offset,
                "new_len": uk.total_size,
                "changed": k_changed,
                "expected_sha256": uk.sha256 if k_changed else dk.sha256,
            }

        if d.squashfs_list and u.squashfs_list and len(d.squashfs_list) == len(u.squashfs_list):
            for idx, (ds, us) in enumerate(zip(d.squashfs_list, u.squashfs_list)):
                hard_lim = (
                    d.squashfs_list[idx + 1].offset
                    if idx + 1 < len(d.squashfs_list)
                    else (d.jffs2.start if d.jffs2 else d.size)
                )
                old_span = max(ds.aligned_size, ds.bytes_used)
                s_max = compute_safe_limit(dump_bytes, ds.offset, ds.offset + old_span, hard_lim)
                w_len = (
                    us.aligned_size
                    if (us.offset + us.aligned_size <= u.size and us.aligned_size <= s_max)
                    else us.bytes_used
                )
                s_changed = ds.sha256 != us.sha256
                any_fw_change = any_fw_change or s_changed

                logs.append(f"SquashFS #{idx} Bak: off={hex(ds.offset)} sz={hex(ds.bytes_used)} sha={ds.sha256[:16]}")
                logs.append(f"SquashFS #{idx} Upd: off={hex(us.offset)} sz={hex(us.bytes_used)} sha={us.sha256[:16]}")

                act_key = "a_upgrade" if s_changed else "a_same"
                if w_len > s_max:
                    errors.append(f"Update SquashFS #{idx} ({fmt_size(w_len)}) exceeds safe capacity ({fmt_size(s_max)}).")
                    act_key = "a_too_big"

                simple_rows.append(("sqfs", f"{fmt_size(us.bytes_used)} / {fmt_size(s_max)}", act_key, {"idx": idx}))
                nerd_regions.append(
                    FlashRegion(
                        name=f"SquashFS #{idx}",
                        kind="squashfs",
                        start=ds.offset,
                        end=ds.offset + max(ds.bytes_used, us.bytes_used),
                        max_cap=s_max,
                        info=f"{'NEW' if s_changed else 'SAME'} | {SQFS_COMP.get(us.compression, '?')} | inodes={us.inodes}",
                    )
                )
                sqfs_plans.append(
                    {
                        "offset": ds.offset,
                        "old_len": old_span,
                        "new_offset_in_upd": us.offset,
                        "new_len": w_len,
                        "changed": s_changed,
                        "expected_sha256": us.sha256 if s_changed else ds.sha256,
                    }
                )

    for idx, (us, ue, desc) in enumerate(d.unknown_regions):
        nerd_regions.append(
            FlashRegion(
                name=f"Unknown/Crypto #{idx}",
                kind="unknown",
                start=us,
                end=ue,
                max_cap=ue - us,
                info=desc,
            )
        )
        logs.append(f"[Unknown/Non-FF #{idx}] {hex(us)} -> {hex(ue)} ({fmt_size(ue - us)}) | {desc}")

    if d.jffs2:
        j_sz = d.jffs2.end - d.jffs2.start
        simple_rows.append(("jffs", fmt_size(j_sz), "jffs_dynamic", {}))
        nerd_regions.append(
            FlashRegion(
                name="Config (JFFS2)",
                kind="jffs2",
                start=d.jffs2.start,
                end=d.jffs2.end,
                max_cap=j_sz,
                info=f"{d.jffs2.block_count} x 64KB blocks",
            )
        )
        logs.append(f"JFFS2 Config: {hex(d.jffs2.start)} -> {hex(d.jffs2.end)} ({d.jffs2.block_count} blocks)")

    nerd_regions.sort(key=lambda r: (r.start, 0 if r.kind == "bootloader" else 1))

    # Deep Nerd Header Text
    nd: list[str] = []
    nd.append(f"=== BACKUP: {os.path.basename(d.path)} ({d.size:,} bytes / {hex(d.size)}) ===")
    if d.bootargs:
        nd.append(f"bootargs: {d.bootargs}")
    for bi, bu in enumerate(d.boot_uimages):
        nd.append(
            f"[Boot uImage #{bi}] @ {hex(bu.offset)} | size={hex(bu.total_size)} | "
            f"load={hex(bu.load_addr)} ep={hex(bu.entry_point)} | name='{bu.name}'"
        )
    if d.kernel:
        k = d.kernel
        nd.append(
            f"[Backup Kernel] @ {hex(k.offset)} | size={hex(k.total_size)} ({k.total_size:,} B) | SoC='{k.soc_tag or '?'}'\n"
            f"  OS={UIMAGE_OS.get(k.os_type, k.os_type)} | Arch={UIMAGE_ARCH.get(k.arch, k.arch)} | "
            f"Type={UIMAGE_TYPE.get(k.img_type, k.img_type)} | Comp={UIMAGE_COMP.get(k.comp, k.comp)}\n"
            f"  Load={hex(k.load_addr)} | Entry={hex(k.entry_point)} | Built={fmt_ts(k.timestamp)}\n"
            f"  CRC32(hdr/data)={'OK' if k.hcrc_ok else 'FAIL'}/{'OK' if k.dcrc_ok else 'FAIL'} | SHA256={k.sha256}"
        )
    for idx, s in enumerate(d.squashfs_list):
        nd.append(
            f"[Backup SquashFS #{idx}] @ {hex(s.offset)} | used={hex(s.bytes_used)} ({s.bytes_used:,} B) | aligned={hex(s.aligned_size)}\n"
            f"  Comp={SQFS_COMP.get(s.compression, s.compression)} | Block={s.block_size // 1024} KB | "
            f"Inodes={s.inodes} | Flags={hex(s.flags)} | Built={fmt_ts(s.mkfs_time)}\n"
            f"  SHA256={s.sha256}"
        )
    if has_update and u:
        nd.append(f"\n=== UPDATE: {os.path.basename(u.path)} ({u.size:,} bytes / {hex(u.size)}) ===")
        if u.kernel:
            uk = u.kernel
            nd.append(
                f"[Update Kernel] @ {hex(uk.offset)} | size={hex(uk.total_size)} | Built={fmt_ts(uk.timestamp)} | "
                f"Comp={UIMAGE_COMP.get(uk.comp, uk.comp)} | CRC={'OK' if (uk.hcrc_ok and uk.dcrc_ok) else 'FAIL'}\n"
                f"  SHA256={uk.sha256}"
            )
        for idx, us in enumerate(u.squashfs_list):
            nd.append(
                f"[Update SquashFS #{idx}] @ {hex(us.offset)} | used={hex(us.bytes_used)} | "
                f"Comp={SQFS_COMP.get(us.compression, us.compression)} | Built={fmt_ts(us.mkfs_time)}\n"
                f"  SHA256={us.sha256}"
            )
    if d.mac_info.env_pairs:
        nd.append(f"\n=== U-BOOT ENV ({hex(d.mac_info.offset)}, {len(d.mac_info.env_pairs)} vars) ===")
        for k_env, v_env in d.mac_info.env_pairs.items():
            nd.append(f"  {k_env}={v_env}")

    logs.append("=" * 78)
    for w in warnings:
        logs.append(f"[WARNING] {w}")
    for err in errors:
        logs.append(f"[ERROR]   {err}")

    if errors:
        level = "incompatible"
    elif not has_update:
        level = "backup_only"
    elif any_fw_change:
        level = "structurally_compatible_new"
    else:
        level = "structurally_compatible_same"

    return CompatibilityReport(
        level=level,
        can_build=(not errors),
        has_update=has_update,
        any_fw_change=any_fw_change,
        boot_limit=d.kernel.offset if d.kernel else 0,
        kernel_plan=kernel_plan,
        squashfs_plans=sqfs_plans,
        jffs2=d.jffs2,
        simple_rows=simple_rows,
        nerd_regions=nerd_regions,
        errors=errors,
        warnings=warnings,
        logs=logs,
        nerd_detail="\n".join(nd),
    )


def _merge_spans(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if not spans:
        return []
    ordered = sorted(spans)
    merged = [ordered[0]]
    for s, e in ordered[1:]:
        ps, pe = merged[-1]
        if s <= pe:
            merged[-1] = (ps, max(pe, e))
        else:
            merged.append((s, e))
    return merged


def _complement_spans(total_size: int, allowed: list[tuple[int, int]]) -> list[tuple[int, int]]:
    merged = _merge_spans(allowed)
    protected: list[tuple[int, int]] = []
    cur = 0
    for s, e in merged:
        if s > cur:
            protected.append((cur, s))
        cur = max(cur, e)
    if cur < total_size:
        protected.append((cur, total_size))
    return protected


def _count_diff_bytes(a: bytes, b: bytes) -> int:
    if a == b:
        return 0
    return sum(1 for x, y in zip(a, b) if x != y)


def validate_patched_image(
    orig_scan: ScanResult,
    orig_bytes: bytes,
    out_bytes: bytes,
    report: CompatibilityReport,
    allowed_write_spans: list[tuple[int, int]],
    wipe_jffs2: bool,
    new_mac: str | None,
) -> list[tuple[str, bool, str]]:
    """
    Independent post-patch verification on the generated flash buffer.
    Re-scans the output binary and ensures every protected byte remained untouched.
    """
    checks: list[tuple[str, bool, str]] = []

    def record(name: str, ok: bool, detail: str):
        checks.append((name, ok, detail))
        if not ok:
            raise PostPatchValidationError(f"Post-patch validation failed [{name}]: {detail}")

    # 1. Exact size match
    record(
        "Output Size",
        len(out_bytes) == len(orig_bytes),
        f"{len(out_bytes):,} bytes (matches original {len(orig_bytes):,} bytes)",
    )

    # 2. Strict byte-level guard outside allowed write spans
    protected_spans = _complement_spans(len(orig_bytes), allowed_write_spans)
    for ps, pe in protected_spans:
        if orig_bytes[ps:pe] != out_bytes[ps:pe]:
            # Locate first unexpected differing offset for clear diagnostics
            first_diff = ps + next(i for i, (x, y) in enumerate(zip(orig_bytes[ps:pe], out_bytes[ps:pe])) if x != y)
            record(
                "Protected Regions Guard",
                False,
                f"Unexpected modification outside allowed spans at offset {hex(first_diff)}!",
            )
    record(
        "Protected Regions Guard",
        True,
        f"0 unexpected bytes modified across {len(protected_spans)} protected span(s) (Bootloader/IPL/Crypto intact)",
    )

    # 3. Full re-scan of generated image
    re_scan = scan_bytes(out_bytes, "<output>", is_dump=True)

    # 4. Kernel integrity check
    exp_k_off = report.kernel_plan["offset"] if report.kernel_plan else (orig_scan.kernel.offset if orig_scan.kernel else None)
    exp_k_sha = report.kernel_plan["expected_sha256"] if report.kernel_plan else (orig_scan.kernel.sha256 if orig_scan.kernel else None)
    if exp_k_off is not None and exp_k_sha is not None:
        k_ok = (
            re_scan.kernel is not None
            and re_scan.kernel.offset == exp_k_off
            and re_scan.kernel.hcrc_ok
            and re_scan.kernel.dcrc_ok
            and re_scan.kernel.sha256 == exp_k_sha
        )
        record(
            "Kernel uImage Re-Scan",
            k_ok,
            f"@ {hex(exp_k_off)} | CRC32 OK | SHA256={exp_k_sha[:16]}...",
        )

    # 5. SquashFS integrity check
    if report.squashfs_plans:
        exp_sqfs = [(sp["offset"], sp["expected_sha256"]) for sp in report.squashfs_plans]
    else:
        exp_sqfs = [(s.offset, s.sha256) for s in orig_scan.squashfs_list]

    sq_ok = len(re_scan.squashfs_list) == len(exp_sqfs)
    if sq_ok:
        for got, (e_off, e_sha) in zip(re_scan.squashfs_list, exp_sqfs):
            if got.offset != e_off or got.sha256 != e_sha:
                sq_ok = False
                break
    record(
        "SquashFS Re-Scan",
        sq_ok,
        f"{len(exp_sqfs)} partition(s) verified at exact offsets with valid v4.0 headers & SHA256",
    )

    # 6. JFFS2 wipe check
    if wipe_jffs2 and report.jffs2:
        j = report.jffs2
        wiped_ok = all(b == 0xFF for b in out_bytes[j.start : j.end]) and (re_scan.jffs2 is None)
        record(
            "JFFS2 Config Wipe",
            wiped_ok,
            f"{hex(j.start)}..{hex(j.end)} verified 100% 0xFF",
        )

    # 7. MAC & U-Boot Env CRC32 check
    if new_mac:
        target_mac = new_mac.strip().upper()
        mac_ok = re_scan.mac_info.current_mac == target_mac
        if orig_scan.mac_info.mode == "uboot_env":
            env_size = orig_scan.mac_info.size
            for off in orig_scan.mac_info.offsets or (orig_scan.mac_info.offset,):
                stored_crc = struct.unpack("<I", out_bytes[off : off + 4])[0]
                body = out_bytes[off + 4 : off + env_size]
                if (zlib.crc32(body) & 0xFFFFFFFF) != stored_crc:
                    mac_ok = False
                if _parse_env_pairs(body).get("ethaddr", "").upper() != target_mac:
                    mac_ok = False
        record(
            "MAC & U-Boot Env CRC32",
            mac_ok,
            f"ethaddr={target_mac} verified on re-scan",
        )

    return checks


def compute_partition_diff(
    orig_bytes: bytes,
    out_bytes: bytes,
    regions: list[FlashRegion],
) -> tuple[list[DiffRow], int]:
    rows: list[DiffRow] = []
    for r in regions:
        old_slice = orig_bytes[r.start : r.end]
        new_slice = out_bytes[r.start : r.end]
        old_sha = hashlib.sha256(old_slice).hexdigest()
        new_sha = hashlib.sha256(new_slice).hexdigest()
        diff_cnt = _count_diff_bytes(old_slice, new_slice)
        if diff_cnt == 0:
            status = "UNTOUCHED"
        elif r.kind == "jffs2" and all(b == 0xFF for b in new_slice):
            status = "WIPED (0xFF)"
        elif r.kind == "env":
            status = "UPDATED (CRC32 OK)"
        else:
            status = "PATCHED"
        rows.append(
            DiffRow(
                region=r.name,
                kind=r.kind,
                start=r.start,
                end=r.end,
                old_sha256=old_sha,
                new_sha256=new_sha,
                changed_bytes=diff_cnt,
                status=status,
            )
        )
    total_changed = _count_diff_bytes(orig_bytes, out_bytes)
    return rows, total_changed


def build_patched_image(
    dump_scan: ScanResult,
    dump_bytes: bytes,
    report: CompatibilityReport,
    upd_bytes: bytes | None = None,
    wipe_jffs2: bool = False,
    new_mac: str | None = None,
) -> PatchOutcome:
    if not report.can_build:
        raise ValueError("Cannot build from an incompatible compatibility report.")

    flash = bytearray(dump_bytes)
    allowed_spans: list[tuple[int, int]] = []
    applied_changes: list[str] = []

    # 1. Patch Kernel (only if update actually changed it)
    if report.has_update and upd_bytes is not None and report.kernel_plan and report.kernel_plan["changed"]:
        kp = report.kernel_plan
        new_k = upd_bytes[kp["new_offset_in_upd"] : kp["new_offset_in_upd"] + kp["new_len"]]
        clear_end = kp["offset"] + max(kp["old_len"], kp["new_len"])
        flash[kp["offset"] : clear_end] = b"\xff" * (clear_end - kp["offset"])
        flash[kp["offset"] : kp["offset"] + kp["new_len"]] = new_k
        allowed_spans.append((kp["offset"], clear_end))
        applied_changes.append(f"Kernel patched @ {hex(kp['offset'])} ({fmt_size(kp['new_len'])})")

    # 2. Patch SquashFS partition(s) (only those that changed)
    if report.has_update and upd_bytes is not None:
        for idx, sp in enumerate(report.squashfs_plans):
            if not sp["changed"]:
                continue
            new_s = upd_bytes[sp["new_offset_in_upd"] : sp["new_offset_in_upd"] + sp["new_len"]]
            clear_end = sp["offset"] + max(sp["old_len"], sp["new_len"])
            flash[sp["offset"] : clear_end] = b"\xff" * (clear_end - sp["offset"])
            flash[sp["offset"] : sp["offset"] + sp["new_len"]] = new_s
            allowed_spans.append((sp["offset"], clear_end))
            applied_changes.append(f"SquashFS #{idx} patched @ {hex(sp['offset'])} ({fmt_size(sp['new_len'])})")

    # 3. Optional JFFS2 wipe
    if wipe_jffs2 and report.jffs2:
        j = report.jffs2
        flash[j.start : j.end] = b"\xff" * (j.end - j.start)
        allowed_spans.append((j.start, j.end))
        applied_changes.append(f"JFFS2 Config wiped @ {hex(j.start)}..{hex(j.end)} ({fmt_size(j.end - j.start)})")

    # 4. Optional MAC edit
    if new_mac:
        mac_spans = apply_mac_patch(flash, dump_scan.mac_info, new_mac)
        allowed_spans.extend(mac_spans)
        applied_changes.append(f"MAC Address updated to {new_mac.strip().upper()}")

    out_bytes = bytes(flash)

    # 5. Mandatory Post-Patch Validation (raises PostPatchValidationError if anything is off)
    checks = validate_patched_image(
        orig_scan=dump_scan,
        orig_bytes=dump_bytes,
        out_bytes=out_bytes,
        report=report,
        allowed_write_spans=allowed_spans,
        wipe_jffs2=wipe_jffs2,
        new_mac=new_mac,
    )

    # 6. Partition-level Diff Report
    diff_rows, total_changed = compute_partition_diff(dump_bytes, out_bytes, report.nerd_regions)

    return PatchOutcome(
        output_bytes=out_bytes,
        validation_checks=checks,
        diff_rows=diff_rows,
        total_changed_bytes=total_changed,
        allowed_write_spans=_merge_spans(allowed_spans),
        applied_changes=applied_changes,
    )


def format_diff_report_text(outcome: PatchOutcome, out_path: str) -> str:
    lines = [
        f"Anjoy SPI Flash Tool v{APP_VERSION} — Post-Patch Validation & Diff Report",
        f"Output File: {out_path}",
        f"Total Size:  {len(outcome.output_bytes):,} bytes ({fmt_size(len(outcome.output_bytes))})",
        f"Modified:    {outcome.total_changed_bytes:,} bytes total across {len(outcome.allowed_write_spans)} allowed span(s)",
        "",
        "=== POST-PATCH VALIDATION CHECKS ===",
    ]
    for name, ok, detail in outcome.validation_checks:
        lines.append(f"  [{'PASS' if ok else 'FAIL'}] {name}: {detail}")

    lines.append("")
    lines.append("=== PARTITION-LEVEL DIFF (BEFORE -> AFTER) ===")
    lines.append(f"{'Region':<24} {'Range':<21} {'Changed':>12}  {'Status':<18} {'SHA256 (Old -> New)'}")
    lines.append("-" * 105)
    for r in outcome.diff_rows:
        rng = f"0x{r.start:06X}..0x{r.end:06X}"
        sha_pair = (
            f"{r.old_sha256[:10]} (unchanged)"
            if r.changed_bytes == 0
            else f"{r.old_sha256[:10]} -> {r.new_sha256[:10]}"
        )
        lines.append(f"{r.region:<24} {rng:<21} {r.changed_bytes:>10,} B  {r.status:<18} {sha_pair}")
    return "\n".join(lines)