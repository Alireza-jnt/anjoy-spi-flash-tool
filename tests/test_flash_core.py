from __future__ import annotations

import struct
import sys
import zlib
from pathlib import Path

import pytest

# Ensure repo root is importable regardless of how pytest is invoked
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from flash_core import (  # noqa: E402
    PostPatchValidationError,
    analyze_compatibility,
    build_patched_image,
    jffs2_crc32,
    scan_bytes,
    validate_mac,
    validate_patched_image,
)


# ---------------------------------------------------------------------------
# Realistic Synthetic Binary Builders (Real Headers & Real CRC32)
# ---------------------------------------------------------------------------
def make_uimage(
    payload: bytes,
    name: str = "MVX4##I6E#g#######KL_LX409##[BR:",
    os_type: int = 5,
    arch: int = 2,
    img_type: int = 2,
    comp: int = 0,
    corrupt_hcrc: bool = False,
    corrupt_dcrc: bool = False,
) -> bytes:
    dcrc = zlib.crc32(payload) & 0xFFFFFFFF
    if corrupt_dcrc:
        dcrc ^= 0xDEADBEEF
    name_bytes = name.encode("ascii")[:32].ljust(32, b"\x00")
    hdr = bytearray(
        struct.pack(
            ">IIIIIIIBBBB",
            0x27051956,  # magic
            0,  # placeholder hcrc
            1700000000,  # timestamp
            len(payload),
            0x20008000,  # load addr
            0x20008000,  # entry point
            dcrc,
            os_type,
            arch,
            img_type,
            comp,
        )
        + name_bytes
    )
    hcrc = zlib.crc32(hdr) & 0xFFFFFFFF
    if corrupt_hcrc:
        hcrc ^= 0x12345678
    struct.pack_into(">I", hdr, 4, hcrc)
    return bytes(hdr) + payload


def make_squashfs(total_size: int = 0x20000, fill_byte: int = 0x5A, comp: int = 4, inodes: int = 321) -> bytes:
    assert total_size >= 0x1000
    superblock = bytearray(96)
    superblock[0:4] = b"hsqs"
    struct.pack_into("<III", superblock, 4, inodes, 1700000100, 131072)
    struct.pack_into("<HHH", superblock, 20, comp, 17, 0)
    struct.pack_into("<HH", superblock, 28, 4, 0)  # SquashFS v4.0
    struct.pack_into("<Q", superblock, 40, total_size)
    return bytes(superblock) + bytes([fill_byte]) * (total_size - len(superblock))


def make_uboot_env(vars_dict: dict[str, str], env_size: int = 0x1000) -> bytes:
    raw = b"\x00".join(f"{k}={v}".encode("ascii") for k, v in vars_dict.items()) + b"\x00\x00"
    body = raw.ljust(env_size - 4, b"\x00")
    crc = zlib.crc32(body) & 0xFFFFFFFF
    return struct.pack("<I", crc) + body

def make_jffs2_cleanmarker(endian: str = "<") -> bytes:
    hdr8 = struct.pack(f"{endian}HHI", 0x1985, 0x2003, 12)
    return hdr8 + struct.pack(f"{endian}I", jffs2_crc32(hdr8))

def build_synthetic_dump(
    *,
    flash_size: int = 4 * 1024 * 1024,
    kernel_blob: bytes | None = None,
    sqfs_blob: bytes | None = None,
    mac: str = "F0:00:06:14:2B:AE",
    include_crypto: bool = True,
    redundant_env: bool = False,
) -> bytes:
    
    buf = bytearray(b"\xff" * flash_size)

    # 1. IPL + Boot U-Boot uImage
    buf[0x000000:0x000010] = b"\x06\x00\x00\xeaIPL_\x90\x5a\x00\x00\x6f\xae\x0f\x23"
    uboot_img = make_uimage(b"\x11" * 0x4000, name="MVX4##I6E#g#######CM_UBT1501#XVM", img_type=5)
    buf[0x020000 : 0x020000 + len(uboot_img)] = uboot_img

    # 2. U-Boot Env (and optional redundant copy)
    env_vars = {
        "bootargs": "console=ttyS0,115200 root=/dev/mtdblock2 rootfstype=squashfs ro",
        "bootcmd": "sf probe 0; sf read 0x21000000 0x40000 0x100000; bootm 0x21000000",
        "ethaddr": mac,
        "baudrate": "115200",
    }
    env_block = make_uboot_env(env_vars, env_size=0x1000)
    buf[0x03F000:0x040000] = env_block
    if redundant_env:
        buf[0x03E000:0x03F000] = env_block

    # 3. Kernel @ 0x040000
    k = kernel_blob if kernel_blob is not None else make_uimage(b"\x22" * 0x18000)
    buf[0x040000 : 0x040000 + len(k)] = k

    # 4. SquashFS @ 0x100000
    sq = sqfs_blob if sqfs_blob is not None else make_squashfs(0x40000, fill_byte=0x33)
    buf[0x100000 : 0x100000 + len(sq)] = sq

    # 5. Unknown / Factory Crypto blob @ 0x380000 (4KB non-FF)
    if include_crypto:
        buf[0x380000:0x381000] = b"FACTKEY!" * (0x1000 // 8)

    # 6. JFFS2 Config @ 0x3C0000 .. 0x400000 (4 x 64KB blocks with valid CRC32 cleanmarkers)
    cm = make_jffs2_cleanmarker("<")
    for blk in range(0x3C0000, 0x400000, 0x10000):
        buf[blk : blk + 12] = cm

    return bytes(buf)


def build_synthetic_update(kernel_blob: bytes, sqfs_blob: bytes, anjoy_magic: bool = True) -> bytes:
    hdr = bytearray(0x614)
    if anjoy_magic:
        hdr[0:8] = b"ANJOY888"
    return bytes(hdr) + kernel_blob + sqfs_blob + (b"\x00" * 0x100)


# ---------------------------------------------------------------------------
# Test Suite
# ---------------------------------------------------------------------------
def test_valid_upgrade_and_jffs2_wipe_preserves_bootloader_and_crypto():
    dump = build_synthetic_dump()
    new_k = make_uimage(b"\x44" * 0x1A000)
    new_sq = make_squashfs(0x45000, fill_byte=0x77)
    upd = build_synthetic_update(new_k, new_sq)

    d_scan = scan_bytes(dump, "orig.bin", is_dump=True)
    u_scan = scan_bytes(upd, "upd.sw", is_dump=False)
    rep = analyze_compatibility(d_scan, dump, u_scan, upd)

    assert rep.can_build is True
    assert rep.level == "structurally_compatible_new"
    assert rep.any_fw_change is True

    outcome = build_patched_image(d_scan, dump, rep, upd_bytes=upd, wipe_jffs2=True)
    out = outcome.output_bytes

    assert len(out) == len(dump)
    assert out[:0x040000] == dump[:0x040000]  # Bootloader & Env untouched
    assert out[0x380000:0x381000] == dump[0x380000:0x381000]  # Factory crypto untouched
    assert all(b == 0xFF for b in out[0x3C0000:0x400000])  # JFFS2 wiped
    assert all(ok for _, ok, _ in outcome.validation_checks)

    diff_by_kind = {r.kind: r for r in outcome.diff_rows}
    assert diff_by_kind["bootloader"].changed_bytes == 0
    assert diff_by_kind["unknown"].changed_bytes == 0
    assert diff_by_kind["kernel"].status == "PATCHED"
    assert diff_by_kind["squashfs"].status == "PATCHED"
    assert diff_by_kind["jffs2"].status == "WIPED (0xFF)"


def test_identical_firmware_detected_and_surgical_wipe():
    k = make_uimage(b"\x22" * 0x18000)
    sq = make_squashfs(0x40000, fill_byte=0x33)
    dump = build_synthetic_dump(kernel_blob=k, sqfs_blob=sq)
    upd = build_synthetic_update(k, sq)

    d_scan = scan_bytes(dump, "orig.bin", is_dump=True)
    u_scan = scan_bytes(upd, "upd.sw", is_dump=False)
    rep = analyze_compatibility(d_scan, dump, u_scan, upd)

    assert rep.can_build is True
    assert rep.level == "structurally_compatible_same"
    assert rep.any_fw_change is False

    # Wiping only JFFS2 must not touch Kernel or SquashFS at all
    outcome = build_patched_image(d_scan, dump, rep, upd_bytes=upd, wipe_jffs2=True)
    assert outcome.allowed_write_spans == [(0x3C0000, 0x400000)]
    assert outcome.output_bytes[:0x3C0000] == dump[:0x3C0000]


def test_corrupt_kernel_crc_is_blocked():
    dump = build_synthetic_dump()
    bad_k = make_uimage(b"\x44" * 0x18000, corrupt_dcrc=True)
    upd = build_synthetic_update(bad_k, make_squashfs(0x40000, fill_byte=0x77))

    rep = analyze_compatibility(
        scan_bytes(dump, "orig.bin", is_dump=True),
        dump,
        scan_bytes(upd, "upd.sw", is_dump=False),
        upd,
    )
    assert rep.can_build is False
    assert rep.level == "incompatible"
    assert any("CRC32" in e for e in rep.errors)


def test_soc_tag_mismatch_is_blocked():
    dump = build_synthetic_dump()
    wrong_soc_k = make_uimage(b"\x44" * 0x18000, name="MVX4##I6B0#g######KL_LX409##[BR:")
    upd = build_synthetic_update(wrong_soc_k, make_squashfs(0x40000, fill_byte=0x77))

    rep = analyze_compatibility(
        scan_bytes(dump, "orig.bin", is_dump=True),
        dump,
        scan_bytes(upd, "upd.sw", is_dump=False),
        upd,
    )
    assert rep.can_build is False
    assert any("SoC mismatch" in e for e in rep.errors)


def test_cpu_arch_mismatch_is_blocked():
    dump = build_synthetic_dump()
    mips_k = make_uimage(b"\x44" * 0x18000, arch=5)  # MIPS instead of ARM
    upd = build_synthetic_update(mips_k, make_squashfs(0x40000, fill_byte=0x77))

    rep = analyze_compatibility(
        scan_bytes(dump, "orig.bin", is_dump=True),
        dump,
        scan_bytes(upd, "upd.sw", is_dump=False),
        upd,
    )
    assert rep.can_build is False
    assert any("architecture" in e.lower() for e in rep.errors)


def test_oversized_kernel_is_blocked():
    dump = build_synthetic_dump()
    # Kernel starts at 0x040000 and SquashFS at 0x100000 -> max 0xC0000 bytes
    huge_k = make_uimage(b"\x44" * 0xC1000)
    upd = build_synthetic_update(huge_k, make_squashfs(0x40000, fill_byte=0x77))

    rep = analyze_compatibility(
        scan_bytes(dump, "orig.bin", is_dump=True),
        dump,
        scan_bytes(upd, "upd.sw", is_dump=False),
        upd,
    )
    assert rep.can_build is False
    assert any("exceeds safe capacity" in e for e in rep.errors)


def test_oversized_squashfs_stops_before_unknown_crypto_region():
    dump = build_synthetic_dump(include_crypto=True)
    # SquashFS @ 0x100000, Crypto @ 0x380000 -> max safe cap is 0x280000
    huge_sq = make_squashfs(0x281000, fill_byte=0x88)
    upd = build_synthetic_update(make_uimage(b"\x22" * 0x18000), huge_sq)

    rep = analyze_compatibility(
        scan_bytes(dump, "orig.bin", is_dump=True),
        dump,
        scan_bytes(upd, "upd.sw", is_dump=False),
        upd,
    )
    assert rep.can_build is False
    assert any("SquashFS #0" in e and "exceeds safe capacity" in e for e in rep.errors)


def test_mac_patch_recalculates_crc32_and_preserves_other_bytes():
    dump = build_synthetic_dump(mac="F0:00:06:14:2B:AE")
    d_scan = scan_bytes(dump, "orig.bin", is_dump=True)
    rep = analyze_compatibility(d_scan, dump)

    new_mac = "02:AA:BB:CC:DD:EE"
    outcome = build_patched_image(d_scan, dump, rep, wipe_jffs2=False, new_mac=new_mac)

    assert outcome.allowed_write_spans == [(0x03F000, 0x040000)]
    assert outcome.output_bytes[:0x03F000] == dump[:0x03F000]
    assert outcome.output_bytes[0x040000:] == dump[0x040000:]

    re_scan = scan_bytes(outcome.output_bytes, "out.bin", is_dump=True)
    assert re_scan.mac_info.mode == "uboot_env"
    assert re_scan.mac_info.current_mac == new_mac
    assert re_scan.mac_info.env_pairs is not None
    assert re_scan.mac_info.env_pairs["baudrate"] == "115200"


def test_redundant_uboot_env_updates_both_copies_consistently():
    dump = build_synthetic_dump(mac="F0:00:06:14:2B:AE", redundant_env=True)
    d_scan = scan_bytes(dump, "orig.bin", is_dump=True)
    assert len(d_scan.mac_info.offsets) == 2

    rep = analyze_compatibility(d_scan, dump)
    new_mac = "02:11:22:33:44:55"
    outcome = build_patched_image(d_scan, dump, rep, wipe_jffs2=False, new_mac=new_mac)

    for env_off in d_scan.mac_info.offsets:
        chunk = outcome.output_bytes[env_off : env_off + 0x1000]
        crc = struct.unpack("<I", chunk[:4])[0]
        assert (zlib.crc32(chunk[4:]) & 0xFFFFFFFF) == crc
        assert b"ethaddr=02:11:22:33:44:55\x00" in chunk[4:]


@pytest.mark.parametrize(
    "bad_mac",
    [
        "01:22:33:44:55:66",  # multicast
        "00:00:00:00:00:00",  # all-zero
        "FF:FF:FF:FF:FF:FF",  # broadcast
        "ZZ:11:22:33:44:55",  # non-hex
        "02:11:22:33:44",  # too short
    ],
)
def test_invalid_mac_addresses_rejected(bad_mac: str):
    ok, _ = validate_mac(bad_mac)
    assert ok is False


def test_nonstandard_flash_size_rejected():
    bad_dump = build_synthetic_dump()[: 3 * 1024 * 1024]  # 3 MB truncated dump
    d_scan = scan_bytes(bad_dump, "trunc.bin", is_dump=True)
    rep = analyze_compatibility(d_scan, bad_dump)

    assert rep.can_build is False
    assert any("SPI NOR" in e for e in rep.errors)


def test_post_patch_validator_catches_unexpected_protected_byte_flip():
    dump = build_synthetic_dump()
    d_scan = scan_bytes(dump, "orig.bin", is_dump=True)
    rep = analyze_compatibility(d_scan, dump)

    tampered = bytearray(dump)
    tampered[0x000005] ^= 0xFF  # Flip a byte inside protected IPL/Bootloader!

    with pytest.raises(PostPatchValidationError, match="Protected Regions Guard"):
        validate_patched_image(
            orig_scan=d_scan,
            orig_bytes=dump,
            out_bytes=bytes(tampered),
            report=rep,
            allowed_write_spans=[(0x3C0000, 0x400000)],
            wipe_jffs2=False,
            new_mac=None,
        )

def test_fake_jffs2_magic_in_crypto_block_is_not_wiped():
    buf = bytearray(build_synthetic_dump(include_crypto=False))
    # Plant a 64KB-aligned factory/crypto block that starts with JFFS2 magic + nodetype
    # but has an INVALID header CRC32 — must NOT be mistaken for JFFS2!
    fake_crypto = b"\x85\x19\x03\x20\x0c\x00\x00\x00\xde\xad\xbe\xef" + (b"FACTKEY!" * 500)
    buf[0x380000 : 0x380000 + len(fake_crypto)] = fake_crypto
    dump = bytes(buf)

    d_scan = scan_bytes(dump, "orig.bin", is_dump=True)
    assert d_scan.jffs2 is not None
    assert d_scan.jffs2.start == 0x3C0000  # Real JFFS2 only, never starts at 0x380000
    assert any(s == 0x380000 for s, _, _ in d_scan.unknown_regions)

    rep = analyze_compatibility(d_scan, dump)
    outcome = build_patched_image(d_scan, dump, rep, wipe_jffs2=True)
    assert outcome.output_bytes[0x380000 : 0x380000 + len(fake_crypto)] == fake_crypto
    assert all(b == 0xFF for b in outcome.output_bytes[0x3C0000:0x400000])


def test_real_16mb_mcl12b_layout_upgrade_mac_and_wipe():
    """Full 16 MB layout mirroring Anjoy MC-L12B (Boot@0x0, Env@0x3F000, Kernel@0x40000, SquashFS@0x240000, JFFS2@0xF60000)."""
    flash_size = 16 * 1024 * 1024
    buf = bytearray(b"\xff" * flash_size)

    buf[0x000000:0x000010] = b"\x06\x00\x00\xeaIPL_\x90\x5a\x00\x00\x6f\xae\x0f\x23"
    uboot_img = make_uimage(b"\x11" * 0x4000, name="MVX4##I6E#g#######CM_UBT1501#XVM", img_type=5)
    buf[0x020000 : 0x020000 + len(uboot_img)] = uboot_img

    env_block = make_uboot_env(
        {
            "bootargs": "console=ttyS0,115200 root=/dev/mtdblock2 rootfstype=squashfs ro init=/linuxrc",
            "ethaddr": "F0:00:06:14:2B:AE",
            "baudrate": "115200",
        },
        env_size=0x1000,
    )
    buf[0x03F000:0x040000] = env_block

    old_k = make_uimage(b"\x22" * 0x1F0000)  # ~1.94 MB @ 0x040000 (max 2.00 MB)
    buf[0x040000 : 0x040000 + len(old_k)] = old_k

    old_sq = make_squashfs(0xB70000, fill_byte=0x33)  # ~11.44 MB @ 0x240000
    buf[0x240000 : 0x240000 + len(old_sq)] = old_sq

    cm = make_jffs2_cleanmarker("<")
    for blk in range(0xF60000, 0x1000000, 0x10000):  # 10 x 64KB blocks = 640 KB
        buf[blk : blk + 12] = cm

    dump = bytes(buf)
    new_k = make_uimage(b"\x44" * 0x1F8000)
    new_sq = make_squashfs(0xB80000, fill_byte=0x55)
    upd = build_synthetic_update(new_k, new_sq)

    d_scan = scan_bytes(dump, "MC-L12.bin", is_dump=True)
    u_scan = scan_bytes(upd, "update.sw", is_dump=False)
    rep = analyze_compatibility(d_scan, dump, u_scan, upd)

    assert d_scan.jffs2 is not None and d_scan.jffs2.block_count == 10
    assert rep.can_build is True and rep.level == "structurally_compatible_new"

    outcome = build_patched_image(d_scan, dump, rep, upd_bytes=upd, wipe_jffs2=True, new_mac="02:11:22:33:44:55")
    assert len(outcome.output_bytes) == flash_size
    assert outcome.output_bytes[:0x03F000] == dump[:0x03F000]  # IPL + U-Boot byte-identical
    assert all(b == 0xFF for b in outcome.output_bytes[0xF60000:0x1000000])
    assert all(ok for _, ok, _ in outcome.validation_checks)