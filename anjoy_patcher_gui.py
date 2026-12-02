from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from flash_core import (
    APP_VERSION,
    CompatibilityReport,
    FlashRegion,
    MAC_REGEX,
    PatchOutcome,
    PostPatchValidationError,
    REGION_COLORS,
    ScanResult,
    analyze_compatibility,
    build_patched_image,
    detect_squashfs_unpacker,
    fmt_size,
    format_diff_report_text,
    format_hexdump,
    generate_safe_mac,
    scan_binary,
    validate_mac,
)


try:
    import arabic_reshaper  # type: ignore
    from bidi.algorithm import get_display  # type: ignore

    HAS_BIDI = True
except Exception:
    HAS_BIDI = False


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
        "safe_footer": "Original backup is NEVER modified. Output passes full Post-Patch Validation before saving.",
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
        "banner_err_t": "INCOMPATIBLE — Patching blocked to prevent bricking your camera.",
        "banner_bak_t": "Backup Loaded ({size}) — Ready for Reset, MAC Edit, or Inspection.",
        "banner_bak_s": "No update file selected. You can factory-reset settings, edit MAC, extract SquashFS, or inspect flash.",
        "banner_new_t": "Structurally Compatible — Newer Firmware Verified (Confirm Sensor & Board Rev)",
        "banner_new_s": "CRC32, CPU arch, SoC tag & safe headroom passed. Confirm camera sensor/board revision matches before flashing.",
        "banner_same_t": "Structurally Compatible — Identical Firmware Version to Your Backup.",
        "banner_same_s": "Kernel & OS match your backup — still useful to wipe JFFS2 config or change MAC.",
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
        "msg_select_row": "Select a partition or region row from the table first.",
        "diff_title": "Post-Patch Validation & Partition Diff Report",
        "btn_save_diff": "Export Diff Report (.json)",
        "btn_close": "Close",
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
        "safe_footer": "فایل بکاپ اصلی دستکاری نمی‌شود و خروجی قبل از ذخیره، اعتبارسنجی مجدد (Post-Patch) می‌شود.",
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
        "banner_err_t": "ناسازگار — برای جلوگیری از بریک شدن دوربین ساخت فایل قفل شد.",
        "banner_bak_t": "بکاپ بارگذاری شد ({size}) — آماده برای ریست تنظیمات، تغییر مک یا آنالیز.",
        "banner_bak_s": "فایل آپدیتی انتخاب نشده؛ می‌توانید تنظیمات را ریست کنید، مک را تغییر دهید یا فایل‌ها را استخراج کنید.",
        "banner_new_t": "سازگاری ساختاری تایید شد — فریمور جدیدتر آماده است (سنسور و نسخه برد را چک کنید)",
        "banner_new_s": "بررسی CRC32، معماری CPU، تگ چیپ و فضای امن انجام شد. قبل از رایت مطمئن شوید مدل سنسور تصویر و Revision برد یکی باشد.",
        "banner_same_t": "سازگاری ساختاری تایید شد — نسخه فریمور دقیقاً مشابه بکاپ شماست.",
        "banner_same_s": "کرنل و سیستم‌عامل تغییری نکرده‌اند؛ اما همچنان می‌توانید برای ریست تنظیمات (JFFS2) یا تغییر مک خروجی بگیرید.",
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
        "msg_select_row": "ابتدا یکی از ردیف‌های جدول پارتیشن‌ها را انتخاب کنید.",
        "diff_title": "نتیجه اعتبارسنجی نهایی (Post-Patch) و گزارش تغییرات پارتیشن‌ها",
        "btn_save_diff": "ذخیره گزارش تغییرات (.json)",
        "btn_close": "بستن",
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
    if lang != "fa" or not text:
        return text
    if os.name == "nt":
        # Windows Uniscribe connects Persian glyphs natively; RLE/PDF sets RTL base direction
        # so punctuation and mixed English terms stay in proper right-to-left order.
        return "\n".join(f"\u202b{line}\u202c" if line.strip() else line for line in text.split("\n"))
    if HAS_BIDI:
        return "\n".join(get_display(arabic_reshaper.reshape(line), base_dir="R") for line in text.split("\n"))
    return text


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
        self.report: CompatibilityReport | None = None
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

        self.topbar = ttk.Frame(outer)
        self.topbar.pack(fill="x", pady=(0, 8))

        self.title_lbl = ttk.Label(self.topbar, text="", font=("Segoe UI", 12, "bold"), foreground="#111827")
        self.lang_btn = ttk.Button(self.topbar, text="", width=10, command=self._toggle_language)
        self.nerd_chk = ttk.Checkbutton(self.topbar, text="", variable=self.nerd_mode, command=self._apply_mode_visibility)

        self.files_box = ttk.LabelFrame(outer, text="", padding=10)
        self.files_box.pack(fill="x", pady=(0, 8))
        self.files_box.columnconfigure(1, weight=1)

        self.lbl_backup = ttk.Label(self.files_box, text="", font=("Segoe UI", 9, "bold"))
        self.dump_entry = ttk.Entry(self.files_box, textvariable=self.dump_path)
        self.btn_choose_bak = ttk.Button(self.files_box, text="", command=self._browse_dump)

        self.lbl_update = ttk.Label(self.files_box, text="")
        self.upd_entry = ttk.Entry(self.files_box, textvariable=self.upd_path)
        self.upd_btns = ttk.Frame(self.files_box)
        self.btn_choose_upd = ttk.Button(self.upd_btns, text="", command=self._browse_update)
        self.btn_clear = ttk.Button(self.upd_btns, text="", width=8, command=self._clear_update)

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

        self.action_bar = ttk.Frame(self.tab_main)
        self.action_bar.pack(fill="x", side="bottom", pady=(6, 0))

        self.safe_footer_lbl = ttk.Label(self.action_bar, text="", foreground="#0f5132", font=("Segoe UI", 9))
        self.build_btn = ttk.Button(
            self.action_bar, text="", style="Primary.TButton", command=self.build_output, state="disabled"
        )

    def _build_extras_tab(self):
        self.mac_card = ttk.LabelFrame(self.tab_extras, text="", padding=10)
        self.mac_card.pack(fill="x", pady=(0, 10))

        self.mac_help_lbl = ttk.Label(self.mac_card, text="", foreground="#4b5563", wraplength=800)
        self.mac_help_lbl.pack(anchor="w", pady=(0, 6))

        self.mac_info_row = ttk.Frame(self.mac_card)
        self.mac_info_row.pack(fill="x", pady=(0, 6))
        self.lbl_det_mac = ttk.Label(self.mac_info_row, text="", font=("Segoe UI", 9, "bold"))
        self.detected_mac_lbl = ttk.Label(self.mac_info_row, text="—", foreground="#1d4ed8")

        self.mac_chk = ttk.Checkbutton(
            self.mac_card, text="", variable=self.change_mac_var, command=self._on_mac_toggle, state="disabled"
        )
        self.mac_chk.pack(anchor="w", pady=(2, 6))

        self.mac_edit_row = ttk.Frame(self.mac_card)
        self.mac_edit_row.pack(fill="x")
        self.lbl_new_mac = ttk.Label(self.mac_edit_row, text="")
        self.mac_entry = ttk.Entry(
            self.mac_edit_row, textvariable=self.mac_input_var, width=22, font=("Consolas", 10), state="disabled"
        )
        self.mac_rand_btn = ttk.Button(self.mac_edit_row, text="", command=self._fill_random_mac, state="disabled")

        self.mac_note_lbl = ttk.Label(self.mac_card, text="", foreground="#6b7280", font=("Segoe UI", 8))
        self.mac_note_lbl.pack(anchor="w", pady=(6, 0))

        self.sq_card = ttk.LabelFrame(self.tab_extras, text="", padding=10)
        self.sq_card.pack(fill="x")

        self.sq_help_lbl = ttk.Label(self.sq_card, text="", foreground="#4b5563", wraplength=800)
        self.sq_help_lbl.pack(anchor="w", pady=(0, 6))

        self.sq_src_row = ttk.Frame(self.sq_card)
        self.sq_src_row.pack(fill="x", pady=(0, 6))
        self.lbl_extract_src = ttk.Label(self.sq_src_row, text="", font=("Segoe UI", 9, "bold"))
        self.rad_bak = ttk.Radiobutton(self.sq_src_row, text="", variable=self.extract_source_var, value="backup")
        self.rad_upd = ttk.Radiobutton(self.sq_src_row, text="", variable=self.extract_source_var, value="update")

        self.tool_status_lbl = ttk.Label(
            self.sq_card, text="", foreground="#0f5132" if self.unpacker_kind != "raw" else "#92400e"
        )
        self.tool_status_lbl.pack(anchor="w", pady=(0, 8))

        self.sq_btn_row = ttk.Frame(self.sq_card)
        self.sq_btn_row.pack(fill="x")
        self.extract_btn = ttk.Button(self.sq_btn_row, text="", command=self.start_extract_squashfs, state="disabled")
        self.extract_status_lbl = ttk.Label(self.sq_btn_row, text="", foreground="#1d4ed8")

    def _build_nerd_tab(self):
        self.nerd_map_frame = ttk.LabelFrame(self.tab_nerd, text="", padding=8)
        self.nerd_map_frame.pack(fill="x", pady=(0, 8))

        self.map_canvas = tk.Canvas(
            self.nerd_map_frame, height=42, bg="#ffffff", highlightthickness=1, highlightbackground="#cbd5e1"
        )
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

        self.nerd_detail_frame = ttk.LabelFrame(self.tab_nerd, text="", padding=6)
        self.nerd_detail_frame.pack(fill="both", expand=True)

        self.nerd_text = tk.Text(
            self.nerd_detail_frame, height=8, font=("Consolas", 9), state="disabled", bg="#0f172a", fg="#e2e8f0"
        )
        nscroll = ttk.Scrollbar(self.nerd_detail_frame, orient="vertical", command=self.nerd_text.yview)
        self.nerd_text.configure(yscrollcommand=nscroll.set)
        self.nerd_text.pack(side="left", fill="both", expand=True)
        nscroll.pack(side="right", fill="y")

    def _build_log_tab(self):
        self.log_top = ttk.Frame(self.tab_log)
        self.log_top.pack(fill="x", pady=(0, 6))
        self.lbl_log_hint = ttk.Label(self.log_top, text="")
        self.btn_copy_log = ttk.Button(self.log_top, text="", command=self._copy_log)

        self.log_text = tk.Text(self.tab_log, font=("Consolas", 9), state="disabled", bg="#fafafa")
        scroll = ttk.Scrollbar(self.tab_log, orient="vertical", command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=scroll.set)
        self.log_text.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

    def _toggle_language(self):
        self.lang = "fa" if self.lang == "en" else "en"
        self._apply_language()
        self._render_results()

    def _apply_direction(self):
        is_rtl = self.lang == "fa"
        anc = "e" if is_rtl else "w"
        just = "right" if is_rtl else "left"
        lbl_anc = "ne" if is_rtl else "nw"
        primary_side = "right" if is_rtl else "left"
        opposite_side = "left" if is_rtl else "right"

        # 1. LabelFrame title anchor
        for lf in (
            self.files_box,
            self.opts_box,
            self.mac_card,
            self.sq_card,
            self.nerd_map_frame,
            self.nerd_part_frame,
            self.nerd_detail_frame,
        ):
            lf.configure(labelanchor=lbl_anc)

        # 2. Topbar
        for w in (self.title_lbl, self.lang_btn, self.nerd_chk):
            w.pack_forget()
        self.title_lbl.pack(side=primary_side)
        self.lang_btn.pack(side=opposite_side, padx=(0, 8) if is_rtl else (8, 0))
        self.nerd_chk.pack(side=opposite_side, padx=(4, 8) if is_rtl else (8, 4))

        # 3. File selection grid (mirror label & button columns in RTL)
        for w in (
            self.lbl_backup,
            self.dump_entry,
            self.btn_choose_bak,
            self.lbl_update,
            self.upd_entry,
            self.upd_btns,
        ):
            w.grid_forget()
        for w in (self.btn_choose_upd, self.btn_clear):
            w.pack_forget()

        self.files_box.columnconfigure(0, weight=0)
        self.files_box.columnconfigure(1, weight=1)
        self.files_box.columnconfigure(2, weight=0)
        self.lbl_backup.configure(justify=just)
        self.lbl_update.configure(justify=just)

        if is_rtl:
            self.btn_choose_bak.grid(row=0, column=0, padx=(0, 8), pady=4, sticky="w")
            self.dump_entry.grid(row=0, column=1, sticky="ew", pady=4)
            self.lbl_backup.grid(row=0, column=2, sticky="e", padx=(8, 0), pady=4)

            self.upd_btns.grid(row=1, column=0, padx=(0, 8), pady=4, sticky="w")
            self.upd_entry.grid(row=1, column=1, sticky="ew", pady=4)
            self.lbl_update.grid(row=1, column=2, sticky="e", padx=(8, 0), pady=4)
            self.btn_choose_upd.pack(side="right")
            self.btn_clear.pack(side="right", padx=(0, 4))
        else:
            self.lbl_backup.grid(row=0, column=0, sticky="w", padx=(0, 8), pady=4)
            self.dump_entry.grid(row=0, column=1, sticky="ew", pady=4)
            self.btn_choose_bak.grid(row=0, column=2, padx=(8, 0), pady=4, sticky="e")

            self.lbl_update.grid(row=1, column=0, sticky="w", padx=(0, 8), pady=4)
            self.upd_entry.grid(row=1, column=1, sticky="ew", pady=4)
            self.upd_btns.grid(row=1, column=2, padx=(8, 0), pady=4, sticky="e")
            self.btn_choose_upd.pack(side="left")
            self.btn_clear.pack(side="left", padx=(4, 0))

        # 4. Banner
        self.banner_title.configure(anchor=anc, justify=just)
        self.banner_sub.configure(anchor=anc, justify=just)

        # 5. Main Tab Table & Options
        self.simple_tree.configure(
            displaycolumns=("action", "size", "desc", "part") if is_rtl else ("part", "desc", "size", "action")
        )
        for col in ("part", "desc"):
            self.simple_tree.column(col, anchor=anc)
            self.simple_tree.heading(col, anchor=anc)

        self.chk_wipe.pack_configure(anchor=anc)
        self.mac_summary_lbl.pack_configure(anchor=anc)
        self.mac_summary_lbl.configure(justify=just)

        for w in (self.safe_footer_lbl, self.build_btn):
            w.pack_forget()
        self.safe_footer_lbl.configure(justify=just)
        self.safe_footer_lbl.pack(side=primary_side)
        self.build_btn.pack(side=opposite_side)

        # 6. Extras Tab (MAC & SquashFS)
        for lbl in (self.mac_help_lbl, self.mac_note_lbl, self.sq_help_lbl, self.tool_status_lbl):
            lbl.pack_configure(anchor=anc)
            lbl.configure(justify=just)
        self.mac_chk.pack_configure(anchor=anc)

        for w in (self.lbl_det_mac, self.detected_mac_lbl):
            w.pack_forget()
        self.lbl_det_mac.pack(side=primary_side)
        self.detected_mac_lbl.pack(side=primary_side, padx=(0, 8) if is_rtl else (8, 0))

        for w in (self.lbl_new_mac, self.mac_entry, self.mac_rand_btn):
            w.pack_forget()
        self.lbl_new_mac.pack(side=primary_side, padx=(8, 0) if is_rtl else (0, 8))
        self.mac_entry.pack(side=primary_side)
        self.mac_rand_btn.pack(side=primary_side, padx=(0, 8) if is_rtl else (8, 0))

        for w in (self.lbl_extract_src, self.rad_bak, self.rad_upd):
            w.pack_forget()
        self.lbl_extract_src.pack(side=primary_side, padx=(10, 0) if is_rtl else (0, 10))
        self.rad_bak.pack(side=primary_side, padx=(12, 0) if is_rtl else (0, 12))
        self.rad_upd.pack(side=primary_side)

        for w in (self.extract_btn, self.extract_status_lbl):
            w.pack_forget()
        self.extract_btn.pack(side=primary_side)
        self.extract_status_lbl.pack(side=primary_side, padx=(0, 12) if is_rtl else (12, 0))

        # 7. Log Tab Topbar
        for w in (self.lbl_log_hint, self.btn_copy_log):
            w.pack_forget()
        self.lbl_log_hint.pack(side=primary_side)
        self.btn_copy_log.pack(side=opposite_side)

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

        self._apply_direction()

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

    def analyze(self):
        d_path = self.dump_path.get().strip()
        u_path = self.upd_path.get().strip()

        if not d_path or not os.path.isfile(d_path):
            self.dump_scan, self.dump_bytes, self.report = None, None, None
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

        self.report = analyze_compatibility(self.dump_scan, self.dump_bytes, self.upd_scan, self.upd_bytes)
        self._render_results()

    def _render_results(self):
        for tree in (self.simple_tree, self.nerd_tree):
            for item in tree.get_children():
                tree.delete(item)

        d = self.dump_scan
        u = self.upd_scan
        rep = self.report
        if not d or not rep:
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

        self.detected_mac_lbl.configure(text=d.mac_info.current_mac)
        self.mac_note_lbl.configure(text=d.mac_info.note)
        if d.mac_info.mode in ("uboot_env", "raw"):
            self.mac_chk.configure(state="normal")
        else:
            self.change_mac_var.set(False)
            self.mac_chk.configure(state="disabled")
            self.mac_entry.configure(state="disabled")
            self.mac_rand_btn.configure(state="disabled")

        has_sq = bool(d.squashfs_list or (u and u.squashfs_list))
        self.extract_btn.configure(state="normal" if has_sq else "disabled")
        self.rad_upd.configure(state="normal" if (u and u.squashfs_list) else "disabled")
        if not (u and u.squashfs_list):
            self.extract_source_var.set("backup")

        for kind, size_str, act_key, kw in rep.simple_rows:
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

        for idx, reg in enumerate(rep.nerd_regions):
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

        nerd_ready = "normal" if rep.nerd_regions else "disabled"
        self.btn_dump_part.configure(state=nerd_ready)
        self.btn_hex_peek.configure(state=nerd_ready)
        self.btn_export_json.configure(state=nerd_ready)

        self._set_text(self.log_text, "\n".join(rep.logs))
        self._set_text(self.nerd_text, rep.nerd_detail)
        self._draw_flash_map()

        if rep.level == "incompatible":
            self.build_btn.configure(state="disabled")
            self._set_banner(self.t("banner_err_t"), rep.errors[0], "error")
        elif rep.level == "backup_only":
            self.build_btn.configure(state="normal")
            self._set_banner(self.t("banner_bak_t", size=fmt_size(d.size)), self.t("banner_bak_s"), "info")
        elif rep.level == "structurally_compatible_new":
            self.build_btn.configure(state="normal")
            self._set_banner(self.t("banner_new_t"), self.t("banner_new_s"), "ok")
        else:
            self.build_btn.configure(state="normal")
            self._set_banner(self.t("banner_same_t"), self.t("banner_same_s"), "warn")

        self._refresh_main_summary()

    def _draw_flash_map(self):
        self.map_canvas.delete("all")
        if not self.dump_scan or not self.report or not self.report.nerd_regions:
            return
        total = self.dump_scan.size
        w = max(self.map_canvas.winfo_width(), 600)
        h = 42
        self.map_canvas.create_rectangle(0, 0, w, h, fill=REGION_COLORS["free"], outline="")

        for reg in self.report.nerd_regions:
            x1 = int((reg.start / total) * w)
            x2 = max(x1 + 3, int((reg.end / total) * w))
            color = REGION_COLORS.get(reg.kind, "#94a3b8")
            self.map_canvas.create_rectangle(x1, 2, x2, h - 2, fill=color, outline="#ffffff", width=1)
            if x2 - x1 > 58:
                short = reg.name.split(" ")[0]
                self.map_canvas.create_text((x1 + x2) // 2, h // 2, text=short, fill="#ffffff", font=("Segoe UI", 8, "bold"))

    def _get_selected_region(self) -> FlashRegion | None:
        if not self.report:
            return None
        sel = self.nerd_tree.selection()
        if not sel:
            messagebox.showinfo("Select Region", self.t("msg_select_row"))
            return None
        return self.report.nerd_regions[int(sel[0])]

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
        if not self.dump_scan or not self.report:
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
        rep = self.report
        payload = {
            "tool_version": APP_VERSION,
            "compatibility_level": rep.level,
            "backup_file": os.path.basename(d.path),
            "backup_size_bytes": d.size,
            "bootargs": d.bootargs,
            "mac_detection": {
                "mode": d.mac_info.mode,
                "current_mac": d.mac_info.current_mac,
                "offsets": [hex(o) for o in d.mac_info.offsets],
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
                for r in rep.nerd_regions
            ],
            "errors": rep.errors,
            "warnings": rep.warnings,
        }
        Path(out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        messagebox.showinfo("Exported", f"JSON analysis report saved to:\n{out}")

    def _show_diff_dialog(self, outcome: PatchOutcome, out_path: str):
        win = tk.Toplevel(self.root)
        win.title(self.t("diff_title"))
        win.geometry("860x480")

        body = ttk.Frame(win, padding=10)
        body.pack(fill="both", expand=True)

        txt = tk.Text(body, font=("Consolas", 9), bg="#0f172a", fg="#e2e8f0", padx=10, pady=10)
        scr = ttk.Scrollbar(body, orient="vertical", command=txt.yview)
        txt.configure(yscrollcommand=scr.set)
        txt.pack(side="left", fill="both", expand=True)
        scr.pack(side="right", fill="y")

        txt.insert("end", format_diff_report_text(outcome, out_path))
        txt.configure(state="disabled")

        btn_bar = ttk.Frame(win, padding=(10, 0, 10, 10))
        btn_bar.pack(fill="x")

        def save_json():
            p = filedialog.asksaveasfilename(
                title=self.t("btn_save_diff"),
                initialfile=f"{Path(out_path).stem}_diff_report.json",
                initialdir=str(Path(out_path).parent),
                defaultextension=".json",
                filetypes=[("JSON Report", "*.json")],
            )
            if not p:
                return
            data = {
                "tool_version": APP_VERSION,
                "output_file": out_path,
                "output_size_bytes": len(outcome.output_bytes),
                "total_changed_bytes": outcome.total_changed_bytes,
                "allowed_write_spans": [[hex(s), hex(e)] for s, e in outcome.allowed_write_spans],
                "post_patch_checks": [
                    {"check": n, "passed": ok, "detail": det} for n, ok, det in outcome.validation_checks
                ],
                "partition_diff": [
                    {
                        "region": r.region,
                        "kind": r.kind,
                        "start": hex(r.start),
                        "end": hex(r.end),
                        "old_sha256": r.old_sha256,
                        "new_sha256": r.new_sha256,
                        "changed_bytes": r.changed_bytes,
                        "status": r.status,
                    }
                    for r in outcome.diff_rows
                ],
            }
            Path(p).write_text(json.dumps(data, indent=2), encoding="utf-8")
            messagebox.showinfo("Saved", f"Diff report saved to:\n{p}")

        ttk.Button(btn_bar, text=self.t("btn_save_diff"), command=save_json).pack(side="left")
        ttk.Button(btn_bar, text=self.t("btn_close"), command=win.destroy).pack(side="right")

    def build_output(self):
        if not self.report or not self.report.can_build or not self.dump_bytes or not self.dump_scan:
            return

        do_wipe = bool(self.wipe_jffs2_var.get() and self.report.jffs2)
        do_mac = bool(self.change_mac_var.get())
        do_fw = bool(self.report.has_update and self.report.any_fw_change)

        new_mac: str | None = None
        if do_mac:
            new_mac = self.mac_input_var.get().strip()
            ok, msg = validate_mac(new_mac)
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
            outcome = build_patched_image(
                dump_scan=self.dump_scan,
                dump_bytes=self.dump_bytes,
                report=self.report,
                upd_bytes=self.upd_bytes,
                wipe_jffs2=do_wipe,
                new_mac=new_mac,
            )
            Path(out_path).write_bytes(outcome.output_bytes)
            self._show_diff_dialog(outcome, out_path)
        except PostPatchValidationError as e:
            messagebox.showerror("Post-Patch Validation Failed", f"Output was NOT saved:\n\n{e}")
        except Exception as e:
            messagebox.showerror("Build Failed", f"Error:\n{e}")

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
                            subprocess.run(
                                [self.unpacker_bin, "-f", "-d", out_sub, tmp_sqsh],
                                check=False,
                                stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE,
                            )
                            unpacked_folders = True
                        elif self.unpacker_kind == "7z":
                            flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
                            subprocess.run(
                                [self.unpacker_bin, "x", "-y", f"-o{out_sub}", tmp_sqsh],
                                check=False,
                                stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE,
                                creationflags=flags,
                            )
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