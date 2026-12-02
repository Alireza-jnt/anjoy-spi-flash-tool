from __future__ import annotations

import datetime
import hashlib
import importlib.util
import json
import os
import random
import re
import shutil
import struct
import subprocess
import tempfile
import threading
import zlib
from dataclasses import dataclass
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk


try:
    import arabic_reshaper  # type: ignore
    from bidi.algorithm import get_display  # type: ignore

    HAS_BIDI = True
except Exception:
    HAS_BIDI = False


APP_VERSION = "1.0.0"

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


# ---------------------------------------------------------------------------
# Localization (English & Persian)
# ---------------------------------------------------------------------------
I18N: dict[str, dict[str, str]] = {
    "en": {
        "app_title": f"Anjoy SPI Flash Tool v{APP_VERSION}",
        "nerd_toggle": "Nerd Mode (Embedded Inspector)",
        "lang_btn": "فارسی",
        "step1_frame": " Step 1 — Select Input Files ",
        "lbl_backup": "Camera Backup (.bin):",
        "lbl_update": "Website Update (Optional):",
        "btn_choose_bak": "Choose Backup...",
        "btn_choose_upd": "Choose Update...",
        "btn_clear": "Clear",
        "tab_main": "  Build & Reset  ",
        "tab_extras": "  MAC & Extract Files  ",
        "tab_nerd": "  Nerd Inspector  ",
        "tab_log": "  Raw Log  ",
        "col_part": "Camera Component",
        "col_desc": "What It Does",
        "col_size": "Size",
        "col_action": "What Will Happen",
        "opts_frame": " Options Before Saving ",
        "chk_wipe": "Factory-Reset Camera Settings (Wipe JFFS2 with 0xFF — fixes stuck NTP / clock bugs)",
        "mac_keep_note": "MAC Address: Keeping original (change anytime in 'MAC & Extract Files' tab).",
        "mac_change_note": "MAC Address: Will be updated to {mac}",
        "safe_footer": "Your original backup is NEVER overwritten. A new ready-to-flash file is created.",
        "btn_build": "Save Ready-to-Flash .bin",
        "mac_card": " 1. Change Camera MAC Address (Network ID) ",
        "mac_help": "MAC is the camera's unique network ID on your router. Change it only if cloning one dump onto multiple boards.",
        "lbl_det_mac": "Detected MAC in Backup:",
        "chk_enable_mac": "Enable Custom MAC Address when saving output .bin",
        "lbl_new_mac": "New MAC:",
        "btn_rand_mac": "Generate Safe Random MAC",
        "sq_card": " 2. Extract Camera Internal Files (SquashFS) ",
        "sq_help": "SquashFS is the compressed Linux root filesystem containing web UI, scripts, and binaries.",
        "lbl_extract_src": "Extract from:",
        "rad_bak": "Original Backup",
        "rad_upd": "Website Update File",
        "btn_extract": "Extract Files to Folder...",
        "tool_unsquashfs": "Unpacker ready: unsquashfs (extracts full folders)",
        "tool_7z": "Unpacker ready: 7-Zip detected (extracts full folders)",
        "tool_pysquashfs": "Unpacker ready: PySquashfsImage (extracts full folders)",
        "tool_raw": "7-Zip / PySquashfsImage not found — will export raw .sqsh file",
        "nerd_map_frame": " Visual SPI NOR Flash Memory Map ",
        "nerd_part_frame": " Hex Partition Table & Unknown/Crypto Regions ",
        "nerd_detail_frame": " Deep Header Decode (uImage / SquashFS / U-Boot Env) ",
        "ncol_name": "Region / Partition",
        "ncol_start": "Start (Hex)",
        "ncol_end": "End (Hex)",
        "ncol_size": "Size (Hex / Bytes)",
        "ncol_cap": "Max Safe Cap",
        "ncol_align": "64K Aligned",
        "ncol_info": "Details / Flags",
        "btn_dump_part": "Dump Selected Region (.bin)",
        "btn_hex_peek": "Hex Peek (512 B)",
        "btn_export_json": "Export JSON Report",
        "btn_copy_log": "Copy Log",
        "lbl_log_hint": "Verification log, CRC32 & SHA-256 digests:",
        "banner_idle_t": "Start by choosing your 16 MB Camera Backup (.bin) file above.",
        "banner_idle_s": "Select an Anjoy update file to upgrade, or leave Update empty to reset settings, edit MAC, or inspect flash.",
        "banner_err_t": "STOP — Incompatible File! Patching blocked to prevent bricking your camera.",
        "banner_bak_t": "Backup Loaded ({size}) — Ready for Reset, MAC Edit, or Inspection.",
        "banner_bak_s": "No update file selected. You can factory-reset settings, edit MAC, extract SquashFS, or inspect flash.",
        "banner_new_t": "100% Compatible — Newer Firmware Verified & Safe to Flash!",
        "banner_new_s": "Click 'Save Ready-to-Flash .bin', then program the output file with AsProgrammer / CH341B.",
        "banner_same_t": "Compatible, but Same Firmware Version as Your Backup.",
        "banner_same_s": "Kernel & OS are identical to your backup — still useful to wipe JFFS2 config or change MAC.",
        "p_boot": "1. Bootloader & License",
        "d_boot": "IPL / U-Boot & factory key",
        "a_boot": "Protected (Untouched)",
        "p_kern": "2. System Core (Kernel)",
        "d_kern": "Linux kernel uImage",
        "p_sqfs": "3. Camera OS (SquashFS #{idx})",
        "d_sqfs": "Web panel & camera software",
        "p_jffs": "4. Saved Settings (JFFS2)",
        "d_jffs": "Passwords, NTP & saved config",
        "a_keep": "Keep Current",
        "a_upgrade": "Will Upgrade (New)",
        "a_same": "Same Version",
        "a_wipe": "Will Factory-Reset (0xFF)",
        "a_keep_cfg": "Keep Current Settings",
        "a_corrupt": "Corrupted CRC32!",
        "a_wrong_cpu": "Wrong CPU Arch!",
        "a_wrong_soc": "Wrong SoC ({soc})!",
        "a_too_big": "Too Large!",
        "msg_no_change": "No changes selected (firmware is identical, Factory-Reset is off, and MAC edit is off).",
        "msg_saved": "Ready-to-flash image saved successfully!\n\nFile: {path}\nSize: {size}\n\nNow write it with AsProgrammer (Erase + Program + Verify).",
        "msg_select_row": "Select a partition or region row from the table first.",
        "legend_boot": "Boot/IPL",
        "legend_env": "U-Boot Env",
        "legend_kern": "Kernel",
        "legend_sqfs": "SquashFS",
        "legend_unk": "Unknown/Crypto",
        "legend_jffs": "JFFS2 Config",
        "legend_free": "Free (0xFF)",
    },
    "fa": {
        "app_title": f"ابزار فلش و آنالیز دوربین Anjoy — نسخه {APP_VERSION}",
        "nerd_toggle": "حالت حرفه‌ای (Nerd Mode)",
        "lang_btn": "English",
        "step1_frame": " مرحله ۱ — انتخاب فایل‌ها ",
        "lbl_backup": "فایل بکاپ دوربین (.bin):",
        "lbl_update": "فایل آپدیت سایت (اختیاری):",
        "btn_choose_bak": "انتخاب بکاپ...",
        "btn_choose_upd": "انتخاب آپدیت...",
        "btn_clear": "پاک کردن",
        "tab_main": "  ساخت و ریست  ",
        "tab_extras": "  مک‌آدرس و استخراج فایل  ",
        "tab_nerd": "  آنالیز حرفه‌ای (Nerd)  ",
        "tab_log": "  لاگ خام  ",
        "col_part": "بخش دوربین",
        "col_desc": "کاربرد",
        "col_size": "حجم",
        "col_action": "وضعیت و عملیات",
        "opts_frame": " تنظیمات قبل از ذخیره ",
        "chk_wipe": "ریست کارخانه‌ای تنظیمات (پاک کردن JFFS2 با 0xFF — رفع باگ قفل شدن NTP و ساعت)",
        "mac_keep_note": "مک‌آدرس: بدون تغییر (در صورت نیاز از تب «مک‌آدرس و استخراج فایل» تغییر دهید).",
        "mac_change_note": "مک‌آدرس تغییر خواهد کرد به: {mac}",
        "safe_footer": "فایل بکاپ اصلی شما هرگز دستکاری نمی‌شود و یک فایل جدید آماده رایت ساخته می‌شود.",
        "btn_build": "ذخیره فایل آماده رایت (.bin)",
        "mac_card": " ۱. تغییر دستی مک‌آدرس دوربین (MAC Address) ",
        "mac_help": "مک‌آدرس مثل پلاک شبکه دوربین در مودم است. فقط وقتی بکاپ یک دوربین را روی برد دوم می‌ریزید تغییرش دهید.",
        "lbl_det_mac": "مک‌آدرس فعلی در بکاپ:",
        "chk_enable_mac": "فعال‌سازی تغییر مک‌آدرس در فایل خروجی",
        "lbl_new_mac": "مک جدید:",
        "btn_rand_mac": "ساخت مک تصادفی و ایمن",
        "sq_card": " ۲. استخراج فایل‌های داخلی دوربین (SquashFS) ",
        "sq_help": "بخش SquashFS پوشه فشرده سیستم‌عامل لینوکس، پنل وب و اسکریپت‌های داخل دوربین است.",
        "lbl_extract_src": "استخراج از:",
        "rad_bak": "فایل بکاپ اصلی",
        "rad_upd": "فایل آپدیت سایت",
        "btn_extract": "استخراج فایل‌ها در پوشه...",
        "tool_unsquashfs": "ابزار استخراج آماده است: unsquashfs (استخراج کامل پوشه‌ها)",
        "tool_7z": "ابزار استخراج آماده است: 7-Zip شناسایی شد (استخراج کامل پوشه‌ها)",
        "tool_pysquashfs": "ابزار استخراج آماده است: PySquashfsImage (استخراج کامل پوشه‌ها)",
        "tool_raw": "برنامه 7-Zip پیدا نشد — فایل خام .sqsh ذخیره می‌شود",
        "nerd_map_frame": " نقشه گرافیکی حافظه فلش (SPI NOR Layout) ",
        "nerd_part_frame": " جدول هگز پارتیشن‌ها و نواحی ناشناس / Crypto ",
        "nerd_detail_frame": " دیکد عمیق هدرها (uImage / SquashFS / U-Boot Env) ",
        "ncol_name": "پارتیشن / ناحیه",
        "ncol_start": "شروع (Hex)",
        "ncol_end": "پایان (Hex)",
        "ncol_size": "حجم (Hex / Byte)",
        "ncol_cap": "حداکثر ظرفیت امن",
        "ncol_align": "تراز 64KB",
        "ncol_info": "جزئیات / وضعیت",
        "btn_dump_part": "ذخیره جداگانه این بخش (.bin)",
        "btn_hex_peek": "مشاهده هگز (512B)",
        "btn_export_json": "خروجی گزارش JSON",
        "btn_copy_log": "کپی لاگ",
        "lbl_log_hint": "لاگ کامل بررسی، CRC32 و هش‌های SHA-256:",
        "banner_idle_t": "ابتدا فایل بکاپ ۱۶ مگابایتی دوربین (.bin) را در بالا انتخاب کنید.",
        "banner_idle_s": "فایل آپدیت را برای ارتقا انتخاب کنید، یا خالی بگذارید تا تنظیمات را ریست، مک را عوض یا فلش را آنالیز کنید.",
        "banner_err_t": "توقف — فایل ناسازگار است! برای جلوگیری از بریک شدن دوربین ساخت فایل قفل شد.",
        "banner_bak_t": "بکاپ بارگذاری شد ({size}) — آماده برای ریست تنظیمات، تغییر مک یا آنالیز.",
        "banner_bak_s": "فایل آپدیتی انتخاب نشده؛ می‌توانید تنظیمات را ریست کنید، مک را تغییر دهید یا فایل‌ها را استخراج کنید.",
        "banner_new_t": "کاملاً سازگار — نسخه فریمور جدیدتر تایید شد و آماده رایت است!",
        "banner_new_s": "دکمه ذخیره فایل آماده رایت را بزنید و خروجی را با AsProgrammer روی آی‌سی رایت کنید.",
        "banner_same_t": "سازگار است، ولی نسخه فریمور دقیقاً مشابه بکاپ فعلی شماست.",
        "banner_same_s": "کرنل و سیستم‌عامل تغییری نکرده‌اند؛ اما همچنان می‌توانید برای ریست تنظیمات (NTP) یا تغییر مک خروجی بگیرید.",
        "p_boot": "۱. بوت‌لودر و لایسنس",
        "d_boot": "راه‌انداز اصلی و کلید کارخانه",
        "a_boot": "محافظت‌شده (دست‌نخورده)",
        "p_kern": "۲. هسته سیستم (Kernel)",
        "d_kern": "کرنل لینوکس دوربین",
        "p_sqfs": "۳. سیستم‌عامل (SquashFS #{idx})",
        "d_sqfs": "پنل وب و برنامه دوربین",
        "p_jffs": "۴. تنظیمات ذخیره‌شده (JFFS2)",
        "d_jffs": "رمزها، NTP و تنظیمات کاربر",
        "a_keep": "حفظ نسخه فعلی",
        "a_upgrade": "ارتقا به نسخه جدید",
        "a_same": "نسخه یکسان",
        "a_wipe": "ریست کارخانه‌ای (0xFF)",
        "a_keep_cfg": "حفظ تنظیمات فعلی",
        "a_corrupt": "خرابی CRC32!",
        "a_wrong_cpu": "معماری پردازنده متفاوت!",
        "a_wrong_soc": "تراشه ناسازگار ({soc})!",
        "a_too_big": "حجم بیش از حد مجاز!",
        "msg_no_change": "هیچ تغییری انتخاب نشده است (فریمور یکسان، ریست تنظیمات خاموش و تغییر مک خاموش است).",
        "msg_saved": "فایل آماده رایت با موفقیت ذخیره شد!\n\nمسیر: {path}\nحجم: {size}\n\nاکنون فایل را در AsProgrammer با گزینه Erase + Program + Verify رایت کنید.",
        "msg_select_row": "ابتدا یکی از ردیف‌های جدول پارتیشن‌ها را انتخاب کنید.",
        "legend_boot": "بوت‌لودر",
        "legend_env": "محیط U-Boot",
        "legend_kern": "کرنل",
        "legend_sqfs": "SquashFS",
        "legend_unk": "ناشناس/Crypto",
        "legend_jffs": "تنظیمات JFFS2",
        "legend_free": "خالی (0xFF)",
    },
}


def shape_text(text: str, lang: str) -> str:
    # Windows Tk 8.6 handles Persian shaping/BiDi natively via Uniscribe.
    # Linux Tk needs arabic-reshaper + python-bidi to connect & reverse Persian glyphs.
    if lang == "fa" and os.name != "nt" and HAS_BIDI:
        return "\n".join(get_display(arabic_reshaper.reshape(line)) for line in text.split("\n"))
    return text


# ---------------------------------------------------------------------------
# Binary Parsing & Embedded Analysis Engine
# ---------------------------------------------------------------------------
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


def open_folder_in_os(folder: str):
    try:
        if os.name == "nt":
            os.startfile(folder)  # type: ignore[attr-defined]
        elif shutil.which("xdg-open"):
            subprocess.Popen(["xdg-open", folder])
        elif shutil.which("open"):
            subprocess.Popen(["open", folder])
    except Exception:
        pass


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


def parse_jffs2(data: bytes, min_offset: int) -> JFFS2Info | None:
    block_size = 0x10000
    start_scan = align_up(min_offset, block_size)
    blocks = [
        blk
        for blk in range(start_scan, len(data), block_size)
        if data[blk : blk + 2] in (b"\x85\x19", b"\x19\x85")
    ]
    if not blocks:
        return None
    first = blocks[0]
    last_end = blocks[-1] + block_size
    end = len(data) if all(b == 0xFF for b in data[last_end:]) else last_end
    return JFFS2Info(start=first, end=end, block_count=(end - first) // block_size)


def detect_mac_location(data: bytes, search_limit: int) -> MacLocation:
    limit = min(len(data), max(search_limit, 0x80000))
    for off in range(0, limit, 0x1000):
        for env_size in (0x1000, 0x2000, 0x4000, 0x8000, 0x10000):
            if off + env_size > len(data):
                continue
            stored_crc = struct.unpack("<I", data[off : off + 4])[0]
            body = data[off + 4 : off + env_size]
            if (zlib.crc32(body) & 0xFFFFFFFF) != stored_crc:
                continue
            head = body[:512]
            if any(k in head for k in (b"bootargs=", b"bootcmd=", b"ethaddr=", b"baudrate=")):
                pairs: dict[str, str] = {}
                for raw in body.split(b"\x00"):
                    if not raw:
                        break
                    s = raw.decode(errors="ignore")
                    if "=" in s:
                        k, v = s.split("=", 1)
                        pairs[k] = v
                cur = pairs.get("ethaddr", "(Not set in Env)").upper()
                return MacLocation(
                    mode="uboot_env",
                    current_mac=cur,
                    offset=off,
                    size=env_size,
                    env_pairs=pairs,
                    note=f"Verified U-Boot Env @ {hex(off)} ({fmt_size(env_size)}) — CRC32 auto-recalculated.",
                )

    m = RAW_ETHADDR_REGEX.search(data[:limit]) or RAW_ETHADDR_REGEX.search(data)
    if m:
        return MacLocation(
            mode="raw",
            current_mac=m.group(1).decode().upper(),
            offset=m.start(1),
            size=17,
            note=f"Plaintext MAC @ {hex(m.start(1))} (outside U-Boot CRC block).",
        )

    return MacLocation(
        mode="none",
        current_mac="Not found (encrypted / runtime generated)",
        note="MAC is not stored in plaintext — editing disabled for safety.",
    )


def scan_unknown_regions(data: bytes, known_spans: list[tuple[int, int]]) -> list[tuple[int, int, str]]:
    """Find non-0xFF blocks outside known partitions (e.g. factory crypto/calibration blobs)."""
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


def apply_mac_patch(flash: bytearray, mac_info: MacLocation, new_mac: str):
    mac_bytes = new_mac.strip().lower().encode("ascii")
    if mac_info.mode == "uboot_env":
        off, env_size = mac_info.offset, mac_info.size
        body = bytes(flash[off + 4 : off + env_size])
        entries = [item for item in body.split(b"\x00") if item]
        # Stop at double-null terminator properly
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

    elif mac_info.mode == "raw":
        assert len(mac_bytes) == 17
        flash[mac_info.offset : mac_info.offset + 17] = mac_bytes
    else:
        raise ValueError("MAC editing is not supported for this dump.")


def scan_binary(path: str, is_dump: bool) -> tuple[ScanResult, bytes]:
    data = Path(path).read_bytes()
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

    return (
        ScanResult(
            path=path,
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
        ),
        data,
    )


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


# ---------------------------------------------------------------------------
# GUI Application
# ---------------------------------------------------------------------------
class AnjoyToolGUI:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.geometry("920x700")
        self.root.minsize(820, 620)
        self.root.configure(bg="#f4f6f9")

        self.style = ttk.Style()
        for theme in ("vista", "clam", "default"):
            if theme in self.style.theme_names():
                self.style.theme_use(theme)
                break
        self.style.configure("Primary.TButton", font=("Segoe UI", 10, "bold"), padding=(14, 8))

        self.lang = "en"
        self.nerd_mode = tk.BooleanVar(value=False)

        self.dump_path = tk.StringVar()
        self.upd_path = tk.StringVar()
        self.wipe_jffs2_var = tk.BooleanVar(value=True)
        self.change_mac_var = tk.BooleanVar(value=False)
        self.mac_input_var = tk.StringVar()
        self.extract_source_var = tk.StringVar(value="backup")

        self.dump_scan: ScanResult | None = None
        self.dump_bytes: bytes | None = None
        self.upd_scan: ScanResult | None = None
        self.upd_bytes: bytes | None = None

        self.plan: dict | None = None
        self.can_build = False
        self.nerd_regions: list[FlashRegion] = []
        self.last_logs: list[str] = []
        self.last_nerd_detail: str = ""
        self.last_errors: list[str] = []
        self.last_warnings: list[str] = []
        self.unpacker_kind, self.unpacker_bin = detect_squashfs_unpacker()

        self._build_ui()
        self._apply_language()
        self._apply_mode_visibility()

    def t(self, key: str, **kwargs) -> str:
        raw = I18N[self.lang].get(key, key)
        if kwargs:
            raw = raw.format(**kwargs)
        return shape_text(raw, self.lang)

    def _build_ui(self):
        outer = ttk.Frame(self.root, padding=12)
        outer.pack(fill="both", expand=True)

        # --- Top Utility Bar (Mode & Language Switches) ---
        topbar = ttk.Frame(outer)
        topbar.pack(fill="x", pady=(0, 8))

        self.title_lbl = ttk.Label(topbar, text="", font=("Segoe UI", 12, "bold"), foreground="#111827")
        self.title_lbl.pack(side="left")

        self.lang_btn = ttk.Button(topbar, text="", width=10, command=self._toggle_language)
        self.lang_btn.pack(side="right", padx=(8, 0))

        self.nerd_chk = ttk.Checkbutton(
            topbar,
            text="",
            variable=self.nerd_mode,
            command=self._apply_mode_visibility,
        )
        self.nerd_chk.pack(side="right", padx=(8, 4))

        # --- File Selection ---
        self.files_box = ttk.LabelFrame(outer, text="", padding=10)
        self.files_box.pack(fill="x", pady=(0, 8))
        self.files_box.columnconfigure(1, weight=1)

        self.lbl_backup = ttk.Label(self.files_box, text="", font=("Segoe UI", 9, "bold"))
        self.lbl_backup.grid(row=0, column=0, sticky="w", padx=(0, 8), pady=4)
        ttk.Entry(self.files_box, textvariable=self.dump_path).grid(row=0, column=1, sticky="ew", pady=4)
        self.btn_choose_bak = ttk.Button(self.files_box, text="", command=self._browse_dump)
        self.btn_choose_bak.grid(row=0, column=2, padx=(8, 0), pady=4)

        self.lbl_update = ttk.Label(self.files_box, text="")
        self.lbl_update.grid(row=1, column=0, sticky="w", padx=(0, 8), pady=4)
        ttk.Entry(self.files_box, textvariable=self.upd_path).grid(row=1, column=1, sticky="ew", pady=4)
        upd_btns = ttk.Frame(self.files_box)
        upd_btns.grid(row=1, column=2, padx=(8, 0), pady=4, sticky="e")
        self.btn_choose_upd = ttk.Button(upd_btns, text="", command=self._browse_update)
        self.btn_choose_upd.pack(side="left")
        self.btn_clear = ttk.Button(upd_btns, text="", width=8, command=self._clear_update)
        self.btn_clear.pack(side="left", padx=(4, 0))

        # --- Status Banner ---
        self.banner_frame = tk.Frame(outer, bg="#e9ecef", bd=1, relief="solid", padx=12, pady=8)
        self.banner_frame.pack(fill="x", pady=(0, 8))

        self.banner_title = tk.Label(
            self.banner_frame, text="", bg="#e9ecef", fg="#1f2937", font=("Segoe UI", 10, "bold"), anchor="w"
        )
        self.banner_title.pack(fill="x")
        self.banner_sub = tk.Label(
            self.banner_frame, text="", bg="#e9ecef", fg="#4b5563", font=("Segoe UI", 9), anchor="w"
        )
        self.banner_sub.pack(fill="x", pady=(2, 0))

        # --- Tabs ---
        self.tabs = ttk.Notebook(outer)
        self.tabs.pack(fill="both", expand=True)

        self.tab_main = ttk.Frame(self.tabs, padding=10)
        self.tab_extras = ttk.Frame(self.tabs, padding=10)
        self.tab_nerd = ttk.Frame(self.tabs, padding=10)
        self.tab_log = ttk.Frame(self.tabs, padding=10)

        self.tabs.add(self.tab_main, text="Main")
        self.tabs.add(self.tab_extras, text="Extras")
        self.tabs.add(self.tab_nerd, text="Nerd")
        self.tabs.add(self.tab_log, text="Log")

        self._build_main_tab()
        self._build_extras_tab()
        self._build_nerd_tab()
        self._build_log_tab()

    def _build_main_tab(self):
        cols = ("part", "desc", "size", "action")
        self.simple_tree = ttk.Treeview(self.tab_main, columns=cols, show="headings", height=6)
        self.simple_tree.column("part", width=180, anchor="w")
        self.simple_tree.column("desc", width=260, anchor="w")
        self.simple_tree.column("size", width=140, anchor="center")
        self.simple_tree.column("action", width=220, anchor="center")
        self.simple_tree.pack(fill="x", pady=(0, 10))

        self.opts_box = ttk.LabelFrame(self.tab_main, text="", padding=10)
        self.opts_box.pack(fill="x", pady=(0, 10))

        self.chk_wipe = ttk.Checkbutton(
            self.opts_box, text="", variable=self.wipe_jffs2_var, command=self._refresh_main_summary
        )
        self.chk_wipe.pack(anchor="w", pady=2)

        self.mac_summary_lbl = ttk.Label(self.opts_box, text="", foreground="#4b5563")
        self.mac_summary_lbl.pack(anchor="w", pady=(4, 0))

        action_bar = ttk.Frame(self.tab_main)
        action_bar.pack(fill="x", side="bottom", pady=(6, 0))

        self.safe_footer_lbl = ttk.Label(action_bar, text="", foreground="#0f5132", font=("Segoe UI", 9))
        self.safe_footer_lbl.pack(side="left")

        self.build_btn = ttk.Button(
            action_bar, text="", style="Primary.TButton", command=self.build_output, state="disabled"
        )
        self.build_btn.pack(side="right")

    def _build_extras_tab(self):
        # Card 1: MAC Address
        self.mac_card = ttk.LabelFrame(self.tab_extras, text="", padding=10)
        self.mac_card.pack(fill="x", pady=(0, 10))

        self.mac_help_lbl = ttk.Label(self.mac_card, text="", foreground="#4b5563", wraplength=800)
        self.mac_help_lbl.pack(anchor="w", pady=(0, 6))

        info_row = ttk.Frame(self.mac_card)
        info_row.pack(fill="x", pady=(0, 6))
        self.lbl_det_mac = ttk.Label(info_row, text="", font=("Segoe UI", 9, "bold"))
        self.lbl_det_mac.pack(side="left")
        self.detected_mac_lbl = ttk.Label(info_row, text="—", foreground="#1d4ed8")
        self.detected_mac_lbl.pack(side="left", padx=(8, 0))

        self.mac_chk = ttk.Checkbutton(
            self.mac_card, text="", variable=self.change_mac_var, command=self._on_mac_toggle, state="disabled"
        )
        self.mac_chk.pack(anchor="w", pady=(2, 6))

        edit_row = ttk.Frame(self.mac_card)
        edit_row.pack(fill="x")
        self.lbl_new_mac = ttk.Label(edit_row, text="")
        self.lbl_new_mac.pack(side="left", padx=(0, 8))
        self.mac_entry = ttk.Entry(edit_row, textvariable=self.mac_input_var, width=22, font=("Consolas", 10), state="disabled")
        self.mac_entry.pack(side="left")
        self.mac_rand_btn = ttk.Button(edit_row, text="", command=self._fill_random_mac, state="disabled")
        self.mac_rand_btn.pack(side="left", padx=(8, 0))

        self.mac_note_lbl = ttk.Label(self.mac_card, text="", foreground="#6b7280", font=("Segoe UI", 8))
        self.mac_note_lbl.pack(anchor="w", pady=(6, 0))

        # Card 2: SquashFS Extractor
        self.sq_card = ttk.LabelFrame(self.tab_extras, text="", padding=10)
        self.sq_card.pack(fill="x")

        self.sq_help_lbl = ttk.Label(self.sq_card, text="", foreground="#4b5563", wraplength=800)
        self.sq_help_lbl.pack(anchor="w", pady=(0, 6))

        src_row = ttk.Frame(self.sq_card)
        src_row.pack(fill="x", pady=(0, 6))
        self.lbl_extract_src = ttk.Label(src_row, text="", font=("Segoe UI", 9, "bold"))
        self.lbl_extract_src.pack(side="left", padx=(0, 10))
        self.rad_bak = ttk.Radiobutton(src_row, text="", variable=self.extract_source_var, value="backup")
        self.rad_bak.pack(side="left", padx=(0, 12))
        self.rad_upd = ttk.Radiobutton(src_row, text="", variable=self.extract_source_var, value="update")
        self.rad_upd.pack(side="left")

        self.tool_status_lbl = ttk.Label(
            self.sq_card, text="", foreground="#0f5132" if self.unpacker_kind != "raw" else "#92400e"
        )
        self.tool_status_lbl.pack(anchor="w", pady=(0, 8))

        btn_row = ttk.Frame(self.sq_card)
        btn_row.pack(fill="x")
        self.extract_btn = ttk.Button(btn_row, text="", command=self.start_extract_squashfs, state="disabled")
        self.extract_btn.pack(side="left")
        self.extract_status_lbl = ttk.Label(btn_row, text="", foreground="#1d4ed8")
        self.extract_status_lbl.pack(side="left", padx=(12, 0))

    def _build_nerd_tab(self):
        # 1. Visual Flash Map Canvas
        self.nerd_map_frame = ttk.LabelFrame(self.tab_nerd, text="", padding=8)
        self.nerd_map_frame.pack(fill="x", pady=(0, 8))

        self.map_canvas = tk.Canvas(self.nerd_map_frame, height=42, bg="#ffffff", highlightthickness=1, highlightbackground="#cbd5e1")
        self.map_canvas.pack(fill="x")
        self.map_canvas.bind("<Configure>", lambda _e: self._draw_flash_map())

        self.legend_frame = ttk.Frame(self.nerd_map_frame)
        self.legend_frame.pack(fill="x", pady=(6, 0))
        self.legend_labels: dict[str, ttk.Label] = {}
        for kind, key in (
            ("bootloader", "legend_boot"),
            ("env", "legend_env"),
            ("kernel", "legend_kern"),
            ("squashfs", "legend_sqfs"),
            ("unknown", "legend_unk"),
            ("jffs2", "legend_jffs"),
            ("free", "legend_free"),
        ):
            item = ttk.Frame(self.legend_frame)
            item.pack(side="left", padx=(0, 10))
            tk.Label(item, bg=REGION_COLORS[kind], width=2, height=1, relief="solid", bd=1).pack(side="left", padx=(0, 4))
            lbl = ttk.Label(item, text="", font=("Segoe UI", 8))
            lbl.pack(side="left")
            self.legend_labels[key] = lbl

        # 2. Hex Partition Table
        self.nerd_part_frame = ttk.LabelFrame(self.tab_nerd, text="", padding=8)
        self.nerd_part_frame.pack(fill="x", pady=(0, 8))

        ncols = ("name", "start", "end", "size", "cap", "align", "info")
        self.nerd_tree = ttk.Treeview(self.nerd_part_frame, columns=ncols, show="headings", height=6)
        widths = {"name": 150, "start": 88, "end": 88, "size": 150, "cap": 95, "align": 75, "info": 200}
        for c, w in widths.items():
            self.nerd_tree.column(c, width=w, anchor="w" if c in ("name", "info") else "center")
        self.nerd_tree.pack(fill="x")

        nerd_btns = ttk.Frame(self.nerd_part_frame)
        nerd_btns.pack(fill="x", pady=(6, 0))
        self.btn_dump_part = ttk.Button(nerd_btns, text="", command=self._dump_selected_region, state="disabled")
        self.btn_dump_part.pack(side="left")
        self.btn_hex_peek = ttk.Button(nerd_btns, text="", command=self._hex_peek_selected, state="disabled")
        self.btn_hex_peek.pack(side="left", padx=(6, 0))
        self.btn_export_json = ttk.Button(nerd_btns, text="", command=self._export_json_report, state="disabled")
        self.btn_export_json.pack(side="right")

        # 3. Deep Header & Env Decode Box
        self.nerd_detail_frame = ttk.LabelFrame(self.tab_nerd, text="", padding=6)
        self.nerd_detail_frame.pack(fill="both", expand=True)

        self.nerd_text = tk.Text(self.nerd_detail_frame, height=8, font=("Consolas", 9), state="disabled", bg="#0f172a", fg="#e2e8f0")
        nscroll = ttk.Scrollbar(self.nerd_detail_frame, orient="vertical", command=self.nerd_text.yview)
        self.nerd_text.configure(yscrollcommand=nscroll.set)
        self.nerd_text.pack(side="left", fill="both", expand=True)
        nscroll.pack(side="right", fill="y")

    def _build_log_tab(self):
        top = ttk.Frame(self.tab_log)
        top.pack(fill="x", pady=(0, 6))
        self.lbl_log_hint = ttk.Label(top, text="")
        self.lbl_log_hint.pack(side="left")
        self.btn_copy_log = ttk.Button(top, text="", command=self._copy_log)
        self.btn_copy_log.pack(side="right")

        self.log_text = tk.Text(self.tab_log, font=("Consolas", 9), state="disabled", bg="#fafafa")
        scroll = ttk.Scrollbar(self.tab_log, orient="vertical", command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=scroll.set)
        self.log_text.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

    # --- Language & Mode Switching ---
    def _toggle_language(self):
        self.lang = "fa" if self.lang == "en" else "en"
        self._apply_language()
        self._render_results()

    def _apply_language(self):
        self.root.title(self.t("app_title"))
        self.title_lbl.configure(text=self.t("app_title"))
        self.nerd_chk.configure(text=self.t("nerd_toggle"))
        self.lang_btn.configure(text=self.t("lang_btn"))

        self.files_box.configure(text=self.t("step1_frame"))
        self.lbl_backup.configure(text=self.t("lbl_backup"))
        self.lbl_update.configure(text=self.t("lbl_update"))
        self.btn_choose_bak.configure(text=self.t("btn_choose_bak"))
        self.btn_choose_upd.configure(text=self.t("btn_choose_upd"))
        self.btn_clear.configure(text=self.t("btn_clear"))

        self.tabs.tab(self.tab_main, text=self.t("tab_main"))
        self.tabs.tab(self.tab_extras, text=self.t("tab_extras"))
        self.tabs.tab(self.tab_nerd, text=self.t("tab_nerd"))
        self.tabs.tab(self.tab_log, text=self.t("tab_log"))

        for col, key in (("part", "col_part"), ("desc", "col_desc"), ("size", "col_size"), ("action", "col_action")):
            self.simple_tree.heading(col, text=self.t(key))

        self.opts_box.configure(text=self.t("opts_frame"))
        self.chk_wipe.configure(text=self.t("chk_wipe"))
        self.safe_footer_lbl.configure(text=self.t("safe_footer"))
        self.build_btn.configure(text=self.t("btn_build"))

        self.mac_card.configure(text=self.t("mac_card"))
        self.mac_help_lbl.configure(text=self.t("mac_help"))
        self.lbl_det_mac.configure(text=self.t("lbl_det_mac"))
        self.mac_chk.configure(text=self.t("chk_enable_mac"))
        self.lbl_new_mac.configure(text=self.t("lbl_new_mac"))
        self.mac_rand_btn.configure(text=self.t("btn_rand_mac"))

        self.sq_card.configure(text=self.t("sq_card"))
        self.sq_help_lbl.configure(text=self.t("sq_help"))
        self.lbl_extract_src.configure(text=self.t("lbl_extract_src"))
        self.rad_bak.configure(text=self.t("rad_bak"))
        self.rad_upd.configure(text=self.t("rad_upd"))
        self.tool_status_lbl.configure(text=self.t(f"tool_{self.unpacker_kind}"))
        self.extract_btn.configure(text=self.t("btn_extract"))

        self.nerd_map_frame.configure(text=self.t("nerd_map_frame"))
        self.nerd_part_frame.configure(text=self.t("nerd_part_frame"))
        self.nerd_detail_frame.configure(text=self.t("nerd_detail_frame"))
        for col, key in (
            ("name", "ncol_name"),
            ("start", "ncol_start"),
            ("end", "ncol_end"),
            ("size", "ncol_size"),
            ("cap", "ncol_cap"),
            ("align", "ncol_align"),
            ("info", "ncol_info"),
        ):
            self.nerd_tree.heading(col, text=self.t(key))
        for key, lbl in self.legend_labels.items():
            lbl.configure(text=self.t(key))

        self.btn_dump_part.configure(text=self.t("btn_dump_part"))
        self.btn_hex_peek.configure(text=self.t("btn_hex_peek"))
        self.btn_export_json.configure(text=self.t("btn_export_json"))
        self.lbl_log_hint.configure(text=self.t("lbl_log_hint"))
        self.btn_copy_log.configure(text=self.t("btn_copy_log"))

        if not self.dump_scan:
            self._set_banner(self.t("banner_idle_t"), self.t("banner_idle_s"), "neutral")
        self._refresh_main_summary()

    def _apply_mode_visibility(self):
        if self.nerd_mode.get():
            self.tabs.add(self.tab_nerd, text=self.t("tab_nerd"))
            self.tabs.add(self.tab_log, text=self.t("tab_log"))
            if self.dump_scan:
                self.tabs.select(self.tab_nerd)
                self.root.after(40, self._draw_flash_map)
        else:
            self.tabs.hide(self.tab_nerd)
            self.tabs.hide(self.tab_log)

    # --- UI Helpers ---
    def _set_banner(self, title: str, subtitle: str, kind: str = "neutral"):
        palette = {
            "neutral": ("#e9ecef", "#1f2937", "#4b5563"),
            "info": ("#dbeafe", "#1e3a8a", "#1e40af"),
            "ok": ("#d1fae5", "#065f46", "#047857"),
            "warn": ("#fef3c7", "#92400e", "#b45309"),
            "error": ("#fee2e2", "#991b1b", "#b91c1c"),
        }
        bg, fg_t, fg_s = palette.get(kind, palette["neutral"])
        self.banner_frame.configure(bg=bg)
        self.banner_title.configure(text=title, bg=bg, fg=fg_t)
        self.banner_sub.configure(text=subtitle, bg=bg, fg=fg_s)

    def _set_text(self, widget: tk.Text, content: str):
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("end", content)
        widget.configure(state="disabled")

    def _copy_log(self):
        txt = self.log_text.get("1.0", "end").strip()
        if txt:
            self.root.clipboard_clear()
            self.root.clipboard_append(txt)
            messagebox.showinfo("Copied", "Log copied to clipboard.")

    def _browse_dump(self):
        p = filedialog.askopenfilename(title="Select Original Flash Dump (.bin)", filetypes=[("Binary Dump", "*.bin"), ("All Files", "*.*")])
        if p:
            self.dump_path.set(p)
            self.analyze()

    def _browse_update(self):
        p = filedialog.askopenfilename(title="Select Anjoy Update File", filetypes=[("Firmware Update", "*.bin *.sw *.img"), ("All Files", "*.*")])
        if p:
            self.upd_path.set(p)
            self.analyze()

    def _clear_update(self):
        self.upd_path.set("")
        self.upd_scan = None
        self.upd_bytes = None
        if self.dump_path.get().strip():
            self.analyze()

    def _fill_random_mac(self):
        self.mac_input_var.set(generate_safe_mac())
        self._refresh_main_summary()

    def _on_mac_toggle(self):
        enabled = self.change_mac_var.get()
        state = "normal" if enabled else "disabled"
        self.mac_entry.configure(state=state)
        self.mac_rand_btn.configure(state=state)
        if enabled and not self.mac_input_var.get().strip():
            if self.dump_scan and MAC_REGEX.fullmatch(self.dump_scan.mac_info.current_mac):
                self.mac_input_var.set(self.dump_scan.mac_info.current_mac)
            else:
                self.mac_input_var.set(generate_safe_mac())
        self._refresh_main_summary()

    def _refresh_main_summary(self):
        if self.change_mac_var.get():
            mac_val = self.mac_input_var.get().strip() or "..."
            self.mac_summary_lbl.configure(text=self.t("mac_change_note", mac=mac_val), foreground="#1d4ed8")
        else:
            self.mac_summary_lbl.configure(text=self.t("mac_keep_note"), foreground="#4b5563")

        for item in self.simple_tree.get_children():
            vals = list(self.simple_tree.item(item, "values"))
            if vals and ("JFFS2" in vals[0]):
                vals[3] = self.t("a_wipe") if self.wipe_jffs2_var.get() else self.t("a_keep_cfg")
                self.simple_tree.item(item, values=vals)

    # --- Core Analysis ---
    def analyze(self):
        d_path = self.dump_path.get().strip()
        u_path = self.upd_path.get().strip()

        if not d_path or not os.path.isfile(d_path):
            self.dump_scan, self.dump_bytes = None, None
            self._render_results()
            return

        try:
            self.dump_scan, self.dump_bytes = scan_binary(d_path, is_dump=True)
        except Exception as e:
            messagebox.showerror("Read Error", f"Failed to read backup file:\n{e}")
            return

        if u_path and os.path.isfile(u_path):
            try:
                self.upd_scan, self.upd_bytes = scan_binary(u_path, is_dump=False)
            except Exception as e:
                messagebox.showerror("Read Error", f"Failed to read update file:\n{e}")
                return
        else:
            self.upd_scan, self.upd_bytes = None, None

        self._compute_plan()
        self._render_results()

    def _compute_plan(self):
        self.plan = None
        self.can_build = False
        self.nerd_regions = []
        self.last_errors = []
        self.last_warnings = []
        self.last_logs = []
        self.last_nerd_detail = ""

        d = self.dump_scan
        u = self.upd_scan
        if not d or not self.dump_bytes:
            return

        has_update = bool(u and self.upd_bytes)
        errors: list[str] = []
        warnings: list[str] = []
        logs: list[str] = []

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

        # Build Nerd Regions List
        if d.kernel:
            self.nerd_regions.append(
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
                self.nerd_regions.append(
                    FlashRegion(
                        name="U-Boot Env (CRC32)",
                        kind="env",
                        start=d.mac_info.offset,
                        end=d.mac_info.offset + d.mac_info.size,
                        max_cap=d.mac_info.size,
                        info=f"ethaddr={d.mac_info.current_mac} ({len(d.mac_info.env_pairs or {})} vars)",
                    )
                )

        kernel_plan = None
        sqfs_plans = []
        any_fw_change = False
        simple_rows = []

        if d.kernel:
            simple_rows.append(("boot", fmt_size(d.kernel.offset), "a_boot", {}))

        if not has_update:
            if d.kernel:
                k_hard = d.squashfs_list[0].offset if d.squashfs_list else d.size
                k_max = compute_safe_limit(self.dump_bytes, d.kernel.offset, d.kernel.offset + d.kernel.total_size, k_hard)
                simple_rows.append(("kern", fmt_size(d.kernel.total_size), "a_keep", {}))
                self.nerd_regions.append(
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
                s_max = compute_safe_limit(self.dump_bytes, ds.offset, ds.offset + max(ds.aligned_size, ds.bytes_used), hard_lim)
                simple_rows.append(("sqfs", fmt_size(ds.bytes_used), "a_keep", {"idx": idx}))
                self.nerd_regions.append(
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

        elif u and self.upd_bytes:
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
                k_max = compute_safe_limit(self.dump_bytes, dk.offset, dk.offset + dk.total_size, d.squashfs_list[0].offset)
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
                self.nerd_regions.append(
                    FlashRegion(
                        name="Kernel (uImage)",
                        kind="kernel",
                        start=dk.offset,
                        end=dk.offset + uk.total_size,
                        max_cap=k_max,
                        info=f"{'NEW' if k_changed else 'SAME'} | SoC={uk.soc_tag or '?'} | CRC={'OK' if (uk.hcrc_ok and uk.dcrc_ok) else 'FAIL'}",
                    )
                )
                kernel_plan = {
                    "offset": dk.offset,
                    "old_len": dk.total_size,
                    "new_offset_in_upd": uk.offset,
                    "new_len": uk.total_size,
                }

            if d.squashfs_list and u.squashfs_list and len(d.squashfs_list) == len(u.squashfs_list):
                for idx, (ds, us) in enumerate(zip(d.squashfs_list, u.squashfs_list)):
                    hard_lim = (
                        d.squashfs_list[idx + 1].offset
                        if idx + 1 < len(d.squashfs_list)
                        else (d.jffs2.start if d.jffs2 else d.size)
                    )
                    old_span = max(ds.aligned_size, ds.bytes_used)
                    s_max = compute_safe_limit(self.dump_bytes, ds.offset, ds.offset + old_span, hard_lim)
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
                    self.nerd_regions.append(
                        FlashRegion(
                            name=f"SquashFS #{idx}",
                            kind="squashfs",
                            start=ds.offset,
                            end=ds.offset + us.bytes_used,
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
                        }
                    )

        # Add Unknown / Crypto regions discovered in backup
        for idx, (us, ue, desc) in enumerate(d.unknown_regions):
            self.nerd_regions.append(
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

        # JFFS2 Config
        if d.jffs2:
            j_sz = d.jffs2.end - d.jffs2.start
            simple_rows.append(("jffs", fmt_size(j_sz), "jffs_dynamic", {}))
            self.nerd_regions.append(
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

        self.nerd_regions.sort(key=lambda r: (r.start, 0 if r.kind == "bootloader" else 1))

        # Deep Nerd Header Text
        nd: list[str] = []
        nd.append(f"=== BACKUP: {os.path.basename(d.path)} ({d.size:,} bytes / {hex(d.size)}) ===")
        if d.bootargs:
            nd.append(f"bootargs: {d.bootargs}")
        if d.boot_uimages:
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

        self.last_errors = errors
        self.last_warnings = warnings
        self.last_logs = logs
        self.last_nerd_detail = "\n".join(nd)

        if not errors:
            self.can_build = True
            self.plan = {
                "has_update": has_update,
                "kernel": kernel_plan,
                "squashfs": sqfs_plans,
                "jffs2": d.jffs2,
                "any_fw_change": any_fw_change,
                "boot_limit": d.kernel.offset if d.kernel else 0,
                "simple_rows": simple_rows,
            }
        else:
            self.can_build = False
            self.plan = {"simple_rows": simple_rows}

    def _render_results(self):
        for tree in (self.simple_tree, self.nerd_tree):
            for item in tree.get_children():
                tree.delete(item)

        d = self.dump_scan
        u = self.upd_scan
        if not d:
            self.build_btn.configure(state="disabled")
            self.extract_btn.configure(state="disabled")
            self.btn_dump_part.configure(state="disabled")
            self.btn_hex_peek.configure(state="disabled")
            self.btn_export_json.configure(state="disabled")
            self._set_banner(self.t("banner_idle_t"), self.t("banner_idle_s"), "neutral")
            self._set_text(self.log_text, "")
            self._set_text(self.nerd_text, "")
            self.map_canvas.delete("all")
            return

        # MAC Controls
        self.detected_mac_lbl.configure(text=d.mac_info.current_mac)
        self.mac_note_lbl.configure(text=d.mac_info.note)
        if d.mac_info.mode in ("uboot_env", "raw"):
            self.mac_chk.configure(state="normal")
        else:
            self.change_mac_var.set(False)
            self.mac_chk.configure(state="disabled")
            self.mac_entry.configure(state="disabled")
            self.mac_rand_btn.configure(state="disabled")

        # Extractor Controls
        has_sq = bool(d.squashfs_list or (u and u.squashfs_list))
        self.extract_btn.configure(state="normal" if has_sq else "disabled")
        self.rad_upd.configure(state="normal" if (u and u.squashfs_list) else "disabled")
        if not (u and u.squashfs_list):
            self.extract_source_var.set("backup")

        # Simple Tree
        for kind, size_str, act_key, kw in (self.plan or {}).get("simple_rows", []):
            if kind == "boot":
                p_txt, d_txt = self.t("p_boot"), self.t("d_boot")
            elif kind == "kern":
                p_txt, d_txt = self.t("p_kern"), self.t("d_kern")
            elif kind == "sqfs":
                p_txt, d_txt = self.t("p_sqfs", idx=kw.get("idx", 0)), self.t("d_sqfs")
            else:
                p_txt, d_txt = self.t("p_jffs"), self.t("d_jffs")

            if act_key == "jffs_dynamic":
                a_txt = self.t("a_wipe") if self.wipe_jffs2_var.get() else self.t("a_keep_cfg")
            else:
                a_txt = self.t(act_key, **kw)

            self.simple_tree.insert("", "end", values=(p_txt, d_txt, size_str, a_txt))

        # Nerd Tree
        for idx, reg in enumerate(self.nerd_regions):
            sz = reg.end - reg.start
            aligned_64k = "Yes" if (reg.start % 0x10000 == 0) else "No"
            self.nerd_tree.insert(
                "",
                "end",
                iid=str(idx),
                values=(
                    reg.name,
                    f"0x{reg.start:06X}",
                    f"0x{reg.end:06X}",
                    f"0x{sz:X} ({fmt_size(sz)})",
                    f"0x{reg.max_cap:X}",
                    aligned_64k,
                    reg.info,
                ),
            )

        nerd_ready = "normal" if self.nerd_regions else "disabled"
        self.btn_dump_part.configure(state=nerd_ready)
        self.btn_hex_peek.configure(state=nerd_ready)
        self.btn_export_json.configure(state=nerd_ready)

        self._set_text(self.log_text, "\n".join(self.last_logs))
        self._set_text(self.nerd_text, self.last_nerd_detail)
        self._draw_flash_map()

        # Banner
        if self.last_errors:
            self.build_btn.configure(state="disabled")
            self._set_banner(self.t("banner_err_t"), self.last_errors[0], "error")
        else:
            self.build_btn.configure(state="normal")
            if not (self.plan and self.plan.get("has_update")):
                self._set_banner(self.t("banner_bak_t", size=fmt_size(d.size)), self.t("banner_bak_s"), "info")
            elif self.plan.get("any_fw_change"):
                self._set_banner(self.t("banner_new_t"), self.t("banner_new_s"), "ok")
            else:
                self._set_banner(self.t("banner_same_t"), self.t("banner_same_s"), "warn")

        self._refresh_main_summary()

    def _draw_flash_map(self):
        self.map_canvas.delete("all")
        if not self.dump_scan or not self.nerd_regions:
            return
        total = self.dump_scan.size
        w = max(self.map_canvas.winfo_width(), 600)
        h = 42
        # Background represents free 0xFF flash
        self.map_canvas.create_rectangle(0, 0, w, h, fill=REGION_COLORS["free"], outline="")

        for reg in self.nerd_regions:
            x1 = int((reg.start / total) * w)
            x2 = max(x1 + 3, int((reg.end / total) * w))
            color = REGION_COLORS.get(reg.kind, "#94a3b8")
            self.map_canvas.create_rectangle(x1, 2, x2, h - 2, fill=color, outline="#ffffff", width=1)
            if x2 - x1 > 58:
                short = reg.name.split(" ")[0]
                self.map_canvas.create_text((x1 + x2) // 2, h // 2, text=short, fill="#ffffff", font=("Segoe UI", 8, "bold"))

    # --- Nerd Actions ---
    def _get_selected_region(self) -> FlashRegion | None:
        sel = self.nerd_tree.selection()
        if not sel:
            messagebox.showinfo("Select Region", self.t("msg_select_row"))
            return None
        return self.nerd_regions[int(sel[0])]

    def _dump_selected_region(self):
        if not self.dump_bytes:
            return
        reg = self._get_selected_region()
        if not reg:
            return
        safe_name = re.sub(r"[^A-Za-z0-9_-]+", "_", reg.name).strip("_").lower()
        out = filedialog.asksaveasfilename(
            title=f"Dump {reg.name}",
            initialfile=f"{safe_name}_{hex(reg.start)}.bin",
            defaultextension=".bin",
            filetypes=[("Binary", "*.bin")],
        )
        if not out:
            return
        Path(out).write_bytes(self.dump_bytes[reg.start : reg.end])
        messagebox.showinfo("Dumped", f"Saved {reg.name} ({reg.end - reg.start:,} bytes) to:\n{out}")

    def _hex_peek_selected(self):
        if not self.dump_bytes:
            return
        reg = self._get_selected_region()
        if not reg:
            return
        win = tk.Toplevel(self.root)
        win.title(f"Hex Peek — {reg.name} @ 0x{reg.start:06X}")
        win.geometry("720x420")
        txt = tk.Text(win, font=("Consolas", 9), bg="#0f172a", fg="#e2e8f0", padx=8, pady=8)
        scr = ttk.Scrollbar(win, orient="vertical", command=txt.yview)
        txt.configure(yscrollcommand=scr.set)
        txt.pack(side="left", fill="both", expand=True)
        scr.pack(side="right", fill="y")
        txt.insert("end", format_hexdump(self.dump_bytes[reg.start : reg.end], reg.start, max_len=512))
        txt.configure(state="disabled")

    def _export_json_report(self):
        if not self.dump_scan:
            return
        out = filedialog.asksaveasfilename(
            title="Export JSON Report",
            initialfile="flash_analysis_report.json",
            defaultextension=".json",
            filetypes=[("JSON Report", "*.json")],
        )
        if not out:
            return
        d = self.dump_scan
        report = {
            "tool_version": APP_VERSION,
            "backup_file": os.path.basename(d.path),
            "backup_size_bytes": d.size,
            "bootargs": d.bootargs,
            "mac_detection": {
                "mode": d.mac_info.mode,
                "current_mac": d.mac_info.current_mac,
                "offset": hex(d.mac_info.offset),
            },
            "regions": [
                {
                    "name": r.name,
                    "kind": r.kind,
                    "start": hex(r.start),
                    "end": hex(r.end),
                    "size_bytes": r.end - r.start,
                    "max_safe_cap": hex(r.max_cap),
                    "info": r.info,
                }
                for r in self.nerd_regions
            ],
            "errors": self.last_errors,
            "warnings": self.last_warnings,
        }
        Path(out).write_text(json.dumps(report, indent=2), encoding="utf-8")
        messagebox.showinfo("Exported", f"JSON analysis report saved to:\n{out}")

    # --- Build Output ---
    def build_output(self):
        if not self.can_build or not self.plan or not self.dump_bytes or not self.dump_scan:
            return

        do_wipe = bool(self.wipe_jffs2_var.get() and self.plan.get("jffs2"))
        do_mac = bool(self.change_mac_var.get())
        do_fw = bool(self.plan.get("has_update") and self.plan.get("any_fw_change"))

        if do_mac:
            ok, msg = validate_mac(self.mac_input_var.get())
            if not ok:
                messagebox.showerror("Invalid MAC Address", msg)
                self.tabs.select(self.tab_extras)
                return

        if not (do_fw or do_wipe or do_mac):
            messagebox.showinfo("No Changes", self.t("msg_no_change"))
            return

        orig_name = Path(self.dump_path.get()).name
        out_path = filedialog.asksaveasfilename(
            title=self.t("btn_build"),
            initialfile=f"ready_{orig_name}",
            initialdir=str(Path(self.dump_path.get()).parent),
            defaultextension=".bin",
            filetypes=[("SPI Flash Binary", "*.bin")],
        )
        if not out_path:
            return

        if os.path.abspath(out_path) in (
            os.path.abspath(self.dump_path.get()),
            os.path.abspath(self.upd_path.get()) if self.upd_path.get().strip() else "",
        ):
            messagebox.showerror("Safety Block", "Cannot overwrite your original input file! Pick a new filename.")
            return

        try:
            flash = bytearray(self.dump_bytes)

            if self.plan.get("has_update") and self.upd_bytes and self.plan.get("kernel"):
                kp = self.plan["kernel"]
                new_k = self.upd_bytes[kp["new_offset_in_upd"] : kp["new_offset_in_upd"] + kp["new_len"]]
                clear_k_end = kp["offset"] + max(kp["old_len"], kp["new_len"])
                flash[kp["offset"] : clear_k_end] = b"\xff" * (clear_k_end - kp["offset"])
                flash[kp["offset"] : kp["offset"] + kp["new_len"]] = new_k

                for sp in self.plan["squashfs"]:
                    new_s = self.upd_bytes[sp["new_offset_in_upd"] : sp["new_offset_in_upd"] + sp["new_len"]]
                    clear_s_end = sp["offset"] + max(sp["old_len"], sp["new_len"])
                    flash[sp["offset"] : clear_s_end] = b"\xff" * (clear_s_end - sp["offset"])
                    flash[sp["offset"] : sp["offset"] + sp["new_len"]] = new_s

            if do_wipe:
                j = self.plan["jffs2"]
                flash[j.start : j.end] = b"\xff" * (j.end - j.start)

            if do_mac:
                apply_mac_patch(flash, self.dump_scan.mac_info, self.mac_input_var.get())

            assert len(flash) == len(self.dump_bytes), "Output file size mismatch!"
            boot_lim = self.plan["boot_limit"]
            if not do_mac:
                assert bytes(flash[:boot_lim]) == self.dump_bytes[:boot_lim], "Bootloader bytes unexpectedly changed!"

            Path(out_path).write_bytes(flash)
            messagebox.showinfo("Done", self.t("msg_saved", path=out_path, size=f"{len(flash):,} B ({fmt_size(len(flash))})"))
        except Exception as e:
            messagebox.showerror("Build Failed", f"Error:\n{e}")

    # --- SquashFS Extraction ---
    def start_extract_squashfs(self):
        use_upd = self.extract_source_var.get() == "update"
        scan = self.upd_scan if use_upd else self.dump_scan
        raw_bytes = self.upd_bytes if use_upd else self.dump_bytes

        if not scan or not raw_bytes or not scan.squashfs_list:
            messagebox.showwarning("No SquashFS", "No SquashFS filesystem found in the selected file.")
            return

        target_dir = filedialog.askdirectory(title="Select Folder to Extract Camera Files Into")
        if not target_dir:
            return

        self.extract_btn.configure(state="disabled")
        self.extract_status_lbl.configure(text="Extracting...")

        def worker():
            try:
                unpacked_folders = False
                for idx, sq in enumerate(scan.squashfs_list):
                    blob = raw_bytes[sq.offset : sq.offset + sq.bytes_used]
                    out_sub = os.path.join(target_dir, f"squashfs_{idx}")
                    os.makedirs(out_sub, exist_ok=True)

                    if self.unpacker_kind == "raw":
                        Path(os.path.join(target_dir, f"camera_squashfs_{idx}.sqsh")).write_bytes(blob)
                        continue

                    with tempfile.NamedTemporaryFile(delete=False, suffix=".sqsh") as tf:
                        tf.write(blob)
                        tmp_sqsh = tf.name

                    try:
                        if self.unpacker_kind == "unsquashfs":
                            subprocess.run([self.unpacker_bin, "-f", "-d", out_sub, tmp_sqsh], check=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                            unpacked_folders = True
                        elif self.unpacker_kind == "7z":
                            flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
                            subprocess.run([self.unpacker_bin, "x", "-y", f"-o{out_sub}", tmp_sqsh], check=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE, creationflags=flags)
                            unpacked_folders = True
                        elif self.unpacker_kind == "pysquashfs":
                            from PySquashfsImage import SquashFsImage  # type: ignore

                            img = SquashFsImage.from_file(tmp_sqsh)
                            for item in img:
                                rel = item.path.lstrip("/")
                                if not rel:
                                    continue
                                dest = os.path.join(out_sub, rel)
                                if item.is_dir:
                                    os.makedirs(dest, exist_ok=True)
                                elif item.is_file:
                                    os.makedirs(os.path.dirname(dest), exist_ok=True)
                                    Path(dest).write_bytes(item.read_bytes())
                            img.close()
                            unpacked_folders = True
                    finally:
                        try:
                            os.remove(tmp_sqsh)
                        except OSError:
                            pass

                def on_done():
                    self.extract_btn.configure(state="normal")
                    self.extract_status_lbl.configure(text="Done!")
                    open_folder_in_os(target_dir)
                    msg = (
                        f"Extracted SquashFS contents to:\n{target_dir}"
                        if unpacked_folders
                        else f"Saved raw .sqsh file(s) to:\n{target_dir}\n\nInstall 7-Zip or PySquashfsImage to auto-unpack."
                    )
                    messagebox.showinfo("Extraction Complete", msg)

                self.root.after(0, on_done)
            except Exception as e:
                err = str(e)

                def on_err():
                    self.extract_btn.configure(state="normal")
                    self.extract_status_lbl.configure(text="Failed")
                    messagebox.showerror("Extraction Error", err)

                self.root.after(0, on_err)

        threading.Thread(target=worker, daemon=True).start()


if __name__ == "__main__":
    root = tk.Tk()
    AnjoyToolGUI(root)
    root.mainloop()