# Anjoy SPI Flash Tool

A cross-platform desktop utility for inspecting, verifying, and safely patching full SPI NOR flash dumps from **Anjoy Vision (Anjvision)** / **SigmaStar** IP camera boards (such as `MC-L12` / `MC-L12B` with `SSC30KQ` + 16 MB SPI NOR).

Built to solve a common hardware-repair headache: manufacturer online `.bin`/`.sw` update packages cannot be flashed directly with external programmers (like `CH341A`/`CH341B` + AsProgrammer) because they lack `IPL`, `U-Boot`, `env`, and factory `crypto` partitions. This tool validates compatibility and injects update payloads strictly into their verified offsets without touching your bootloader or factory keys.

## Screenshots

| Simple Mode — Build & Reset | Simple Mode — MAC & SquashFS Extractor |
| :---: | :---: |
| ![Simple Mode Build](assets/screenshots/Simple-mode-01.png) | ![MAC and SquashFS](assets/screenshots/Simple-mode-02.png) |

| Nerd Mode — Visual Flash Map & Inspector | Nerd Mode — Raw Verification Log |
| :---: | :---: |
| ![Nerd Mode Inspector](assets/screenshots/Nerd-mode-01.png) | ![Raw Log](assets/screenshots/Nerd-mode-02.png) |

## Features

### Simple Mode (Default)
- **Zero-Hex Safety Workflow:** Plain-English status banners and human-readable sizes (`MB` / `KB`).
- **Pre-Flash Guardrails:** Verifies `uImage` CRC32 (header & data), CPU architecture, SigmaStar SoC tag (e.g., `I6E`), and available partition headroom before allowing output generation.
- **Factory-Reset Stuck Settings (JFFS2 Wipe):** Fills the tail `JFFS2` config partition with `0xFF` to recover from corrupted config blocks (e.g., stuck NTP / timezone settings that revert to Manual).
- **Safe MAC Address Patching:** Detects `U-Boot` environment blocks and recalculates `CRC32` automatically when editing `ethaddr`. Automatically locks editing if MAC is not stored in plaintext.
- **One-Click SquashFS Extractor:** Extracts internal Linux root filesystems directly using `unsquashfs`, `7-Zip`, or `PySquashfsImage`.
- **Bilingual UI:** Instant toggle between **English** and **Persian (فارسی)**.

### Nerd Mode (Embedded Inspector)
Toggle **Nerd Mode** in the top bar to unlock low-level firmware analysis tools:
- **Visual SPI NOR Flash Map:** Proportional color-coded bar of the entire flash layout (`Bootloader`, `U-Boot Env`, `Kernel`, `SquashFS`, `Unknown/Crypto`, `JFFS2`, `Free 0xFF`).
- **Hex Partition Table:** Exact start/end hex offsets, byte sizes, 64 KB erase-block alignment, and scanned safe capacity.
- **Deep Header Decoding:**
  - `uImage`: Load address, entry point, build timestamp, OS/Arch/Type/Compression, header & payload CRC32, SHA-256.
  - `SquashFS v4`: Compression algorithm, block size, inode count, flags, build timestamp, SHA-256.
  - **Unknown / Non-`0xFF` Scanner:** Automatically flags unmapped non-empty blocks between partitions (factory `crypto`, NVRAM, calibration blobs).
  - **U-Boot Env Viewer:** Displays parsed key-value variables when a valid CRC32 env block is present.
- **Dump Region / Hex Peek / JSON Report:** Export any individual region as raw `.bin`, inspect the first 512 bytes in Hex+ASCII, or export a structured `.json` report.

## Tested Hardware
- **Anjoy Vision `MC-L12B`** (`SSC3XKX_IMX3XX V5.1_20211227A`) — SigmaStar `SSC30KQ`, Sony `IMX335`, `MD25Q128SIG` (16 MB SPI NOR).
- Compatible with other SigmaStar / Anjoy `ANJOY888` SPI NOR dumps using standard `uImage` + `SquashFS v4` + `JFFS2` layouts.

## Usage

### Option 1: Prebuilt Binaries (Recommended)
Download the latest Windows (`.exe`) or Linux executable from the [Releases](https://github.com/Alireza-jnt/anjoy-spi-flash-tool/releases) page.

### Option 2: Run from Source (Python 3.10+)
No mandatory third-party packages are required (standard `tkinter` only):

```bash
git clone https://github.com/Alireza-jnt/anjoy-spi-flash-tool.git
cd anjoy-spi-flash-tool
python anjoy_patcher_gui.py
```

Optional packages for built-in SquashFS extraction (if `7-Zip` / `unsquashfs` is not installed) and Linux Persian text shaping:

```bash
pip install -r requirements.txt
```

## Flashing Workflow (CH341B + AsProgrammer)
1. Desolder the SPI NOR chip (e.g., `25Q128`), read a full 16 MB backup, and run **Verify IC**.
2. Open your backup `.bin` (and optional Anjoy update file) in **Anjoy SPI Flash Tool**.
3. Confirm the green/yellow compatibility banner, select options (e.g., **Wipe JFFS2**), and click **Save Ready-to-Flash `.bin`**.
4. In AsProgrammer, select your chip, run **Unprotect**, then **Erase + Program + Verify** with the newly generated `.bin`.

> **Disclaimer:** Always keep an untouched copy of your original SPI flash dump before programming. This tool never overwrites your input files, but external SPI flashing carries inherent hardware risks.
