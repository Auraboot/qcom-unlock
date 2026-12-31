# qcom-unlock

**Fast Qualcomm bootloader unlock utility for Xiaomi devices**
Targeted at Redmi Note 12 4G NFC (`topaz`) / Snapdragon 685

*Project by [Auraboot](https://github.com/Auraboot) · README co-authored with Arena.ai Agent Mode (see [Credits & Co-authorship](#credits--co-authorship))*

[![Repository](https://img.shields.io/badge/github-Auraboot%2Fqcom--unlock-blue?style=flat-square)](https://github.com/Auraboot/qcom-unlock)
[![Version](https://img.shields.io/badge/version-1.0.0-brightgreen?style=flat-square)](qcom-unlock.py)
[![Python](https://img.shields.io/badge/python-3.9%2B-blue?style=flat-square)](#requirements)
[![License](https://img.shields.io/badge/license-AGPL--3.0--intended-lightgrey?style=flat-square)](#license)

> ⚠️ **WARNING:** This tool can brick your device. Use only on devices you own.
> Always backup your data before proceeding. The authors and contributors are not responsible for any damage.

---

## Overview

`qcom-unlock` implements multiple exploit chains for unlocking the bootloader on Xiaomi devices with Qualcomm SoCs, without waiting for Xiaomi's official unlock approval or time limits.

Inspired by [lk-unlock](https://github.com/georgiynesterov/lk-unlock) (MTK) but adapted for Qualcomm's UEFI-based ABL architecture.

### Supported Exploit Chains

| Chain | Vulnerability | Method | Requirements |
|-------|-------------|--------|-------------|
| **CVE-2026-24088** | Qualcomm fastboot cmdline injection | `oem set-gpu-preemption` → SELinux permissive | Firmware before March 2026 patch |
| **MQSAS PrivEsc** | Xiaomi HyperOS MQSAS service | Binder IPC → raw partition write | CVE-2026-24088 + MQSAS service |
| **Keymaster TA** | AVB bypass via partition rename | vbmeta rename → RPMB unlock flags | EDL access + vbmeta rename |
| **ABL Patching** | RSA key replacement | Replace Xiaomi public key in ABL | EDL access to flash patched ABL |
| **GBL/efisp** | Unsigned EFI execution | Write UEFI app to efisp → unlock | Android 16+ with GBL |

---

## Project Structure

```
qcom-unlock/
├── qcom-unlock.py          # CLI entry point (argparse)
├── requirements.txt        # Python dependencies
└── qcom_unlock/
    ├── __init__.py         # Package metadata (__version__ = "1.0.0")
    ├── device.py           # topaz / tapas profiles, device detection
    ├── fastboot.py         # fastboot wrappers, token extraction, CVE check
    ├── exploit.py          # cmdline injection, MQSAS PrivEsc, GBL, chain orchestration
    ├── edl.py              # EDL (9008) client, firehose auth, AVB bypass chain
    ├── keymaster.py        # QSEECom / Keymaster TA RPMB unlock flow
    ├── keys.py             # RSA-2048 keypair generation and loading
    ├── patch.py            # ABL parsing, RSA modulus search and replacement
    └── sign.py             # PKCS#1 v1.5 raw RSA token signing
```

Runtime artifacts (`private.pem`, `public.pem`, `signature.bin`, `data/`) are created in the current working directory. The CLI creates `data/` automatically on startup; put your firehose loader and EFI payload there when needed.

---

## How It Works

### Qualcomm ABL Bootloader Architecture

```
PBL (Mask ROM) → XBL (Secondary Bootloader) → ABL (Android Bootloader) → Linux Kernel
                                                      │
                                              ┌───────┴────────┐
                                              │  UEFI Firmware  │
                                              │  Volume with    │
                                              │  LinuxLoader.efi│
                                              │  + RSA keys     │
                                              └─────────────────┘
```

The ABL (Android Bootloader) on Qualcomm devices is a UEFI firmware volume containing:
- **LinuxLoader.efi**: Main bootloader logic with fastboot protocol
- **Xiaomi's RSA public key**: Used to verify unlock signatures
- **Verified Boot module**: AVB 2.0 implementation

### Unlock Mechanism

1. Device generates a one-time unlock token in fastboot mode
2. Token must be RSA-signed with Xiaomi's private key
3. By replacing Xiaomi's public key with our own, we can sign tokens ourselves
4. Alternative: directly modify unlock flags in RPMB via Keymaster TA

---

## Requirements

- **Python 3.9+**
- **fastboot** binary in PATH (Android SDK Platform-Tools)
- **adb** binary (for Android-side operations)
- **cryptography** Python package (`requirements.txt`: `cryptography>=41.0.0`)
- **Qualcomm USB drivers** (Windows) or proper udev rules (Linux)
- For EDL methods: [bkerler/edl](https://github.com/bkerler/edl) or [newbit1/edl](https://github.com/newbit1/edl), plus a device-specific firehose loader and `lsusb` on Linux
- For Keymaster TA: `qseecomd` on the device and a rooted/temporary-root environment

### Installation

```bash
git clone https://github.com/Auraboot/qcom-unlock.git
cd qcom-unlock
pip install -r requirements.txt
# Ensure fastboot and adb are in PATH
# Download Android SDK Platform-Tools: https://developer.android.com/tools/releases/platform-tools
```

Check that the CLI runs:

```bash
python qcom-unlock.py --version
python qcom-unlock.py --help
```

---

## Usage

### Step 0: Initialize (Generate Keys)

```bash
python qcom-unlock.py init          # generates private.pem and public.pem
python qcom-unlock.py init --force  # regenerate if they already exist
```

Generates an RSA-2048 keypair for unlock token signing and ABL patching.

### Step 1: Inspect Device and Vulnerabilities

```bash
# Boot device into fastboot mode (Volume Down + Power)
python qcom-unlock.py info    # device info + exploit availability for the profile
python qcom-unlock.py check   # the above + live CVE-2026-24088 probe
```

### Step 2: Unlock (Choose Your Method)

#### Method A: Fast Exploit (CVE-2026-24088)

If your firmware is before the March 2026 security patch:

```bash
# Probe all available chains (default action for 'exploit')
python qcom-unlock.py exploit probe

# Inject SELinux permissive via cmdline
python qcom-unlock.py exploit cmdline

# Auto-detect and run the best available chain
python qcom-unlock.py exploit full

# Raw partition write through MQSAS (requires cmdline injection first)
python qcom-unlock.py exploit mqsas-write --source payload.img --target /dev/block/by-name/efisp
```

> Note: `cmdline` and `cmdline_mqsas` chains grant **tethered** SELinux permissive / temp root — they need to be repeated after each reboot and do not by themselves flip the unlock flag on all firmware versions.

#### Method B: ABL Patching (via EDL)

If you have EDL access (authorized service or bypass):

```bash
# 1. (Optional) Inspect the ABL binary: ELF headers, UEFI FV, RSA key candidates
python qcom-unlock.py analyze abl_backup.img

# 2. Read ABL from device via EDL
edl /u /r /pabl_a abl_backup.img

# 3. Patch ABL (replace Xiaomi's RSA modulus with ours)
python qcom-unlock.py patch abl_backup.img -o abl_patched.img
#    optional: --no-wipe-block to skip the userdata-wipe patch attempt

# 4. Flash patched ABL via EDL
edl /u /w /pabl_a abl_patched.img

# 5. Reboot to fastboot and unlock
python qcom-unlock.py unlock
```

After unlocking, restore the original ABL via EDL.

#### Method C: Token Signing and Unlock

```bash
# Automatic: read token → sign with private.pem → stage signature.bin → fastboot oem unlock
python qcom-unlock.py unlock
python qcom-unlock.py unlock --dry-run   # sign only, do not send to device

# Manual:
fastboot oem get-token
python qcom-unlock.py sign "TOKEN_HEX_HERE"
fastboot stage signature.bin
fastboot oem unlock
```

#### Method D: EDL AVB Bypass + Keymaster TA

```bash
# Check EDL (9008) presence
python qcom-unlock.py edl-check

# Full chain: EDL → backup GPT → rename vbmeta → xbmeta → reboot
python qcom-unlock.py edl-unlock

# After AVB bypass, on a rooted/temp-rooted boot with qseecomd running:
python qcom-unlock.py keymaster
```

`edl-unlock` disables AVB2 by renaming `vbmeta`; the actual RPMB unlock flag write is performed separately via the Keymaster TA flow (`keymaster` command or the external PoC described in the console output). **Restore the `vbmeta` partition after unlocking.**

---

## Device-Specific Notes

### Redmi Note 12 4G NFC (topaz)

| Property | Value |
|----------|-------|
| Codename | `topaz` |
| Model | 23021RAA2Y |
| SoC | Snapdragon 685 (SM6225-AD) |
| Platform | bengal (Adreno 610) |
| Android | 15 (HyperOS 2.0) |

**Known vulnerabilities:**
- ✅ CVE-2026-24088: Likely vulnerable on firmware before March 2026
- ✅ Keymaster TA: Accessible when AVB bypass is active
- ⬜ GBL/efisp: Requires Android 16+ (not yet applicable)
- ✅ ABL patching: Standard Qualcomm ABL with UEFI FV structure

**EDL access:**
- Xiaomi authentication required
- Patched firehose loader available (Pack 1, may be patched on newer firmware)
- Test point: Two gold pads under motherboard shield
- Firehose loader path expected by `edl.py`: `data/prog_firehose_ddm.elf`

### Redmi Note 12 4G (tapas)

Model 23021RAAEG, same SoC as topaz but with a different firmware partition layout. **Do NOT flash topaz firmware on tapas or vice versa.**

---

## Firmware Version Status

| HyperOS Version | Security Patch | CVE-2026-24088 | Notes |
|----------------|---------------|----------------|-------|
| 2.0.202.0 | 2025-10 | ✅ Likely vulnerable | Confirmed on similar devices |
| 2.0.205.0 | 2025-11 | ✅ Likely vulnerable | |
| 2.0.209.0 | 2026-01 | ✅ Likely vulnerable | Last known vulnerable |
| 2.0.215.0 | 2026-03 | ⬜ Unknown | Check with `qcom-unlock.py check` |

---

## Architecture Reference

### CVE-2026-24088: Qualcomm Fastboot Cmdline Injection

```
fastboot oem set-gpu-preemption 0 androidboot.selinux=permissive
                                        │
                                        ▼
                            Kernel cmdline appended:
                            "msm_kgsl.preempt_enable=0
                             androidboot.selinux=permissive"
                                        │
                                        ▼
                            SELinux boots in Permissive mode
                                        │
                                        ▼
                            Can write to protected partitions
```

**Fix:** Qualcomm patched ABL to validate argument count in `set-gpu-preemption` handler.
[Commit](https://git.codelinaro.org/clo/la/abl/tianocore/edk2/-/commit/1b841bcc)

### Keymaster TA Exploit

```
vbmeta renamed to xbmeta
        │
        ▼
Is_VERIFIED_BOOT_2() returns FALSE
        │
        ▼
NO_AVB path → KEYMASTER_MILESTONE_CALL skipped
        │
        ▼
Keymaster TA allows READ/WRITE_KM_DEVICE_STATE
        │
        ▼
DeviceInfo in RPMB is writable
        │
        ▼
Set is_unlocked=1, is_unlock_critical=1
        │
        ▼
Bootloader unlocked!
```

**Fix:** `Is_VERIFIED_BOOT_2()` now returns compile-time constant.
[Commit](https://git.codelinaro.org/clo/la/abl/tianocore/edk2/-/commit/1b2e5f9c)

### ABL Patching (like lk-unlock)

```
Original ABL                          Patched ABL
┌──────────────────┐                 ┌──────────────────┐
│ Xiaomi RSA Pub   │    ──patch──▶   │ Our RSA Pub      │
│ Key (modulus)    │                 │ Key (modulus)    │
└──────────────────┘                 └──────────────────┘
        │                                    │
        ▼                                    ▼
Token must be signed                We can sign tokens
by Xiaomi private key               ourselves with private.pem
```

---

## Known Limitations

This is a research implementation and **not all chains are turnkey on every device/firmware**:

- `patch` uses heuristic RSA modulus detection inside the UEFI firmware volume; if it cannot locate the key, manual offset identification with Ghidra/IDA is required.
- `--no-wipe-block` currently only prints guidance — the no-wipe patch needs device-specific offsets and does not modify the binary.
- `keymaster.py` uses `DEVICE_INFO_SIZE = 0xCA8` (taken from the Redmi 14R PoC) and approximate unlock flag offsets; these must be adjusted for topaz / your ABL version.
- `exploit full` (GBL chain) expects a prepared UEFI payload at `data/unlock.efi`; the CLI has no dedicated subcommand to generate it yet.
- `edl.py` expects the external `edl` tool and a device-specific firehose loader; EDL detection on Linux relies on `lsusb`.
- `private.pem` is written unencrypted in the working directory — protect it and do not commit it.

---

## Troubleshooting

### "fastboot binary not found"
Install Android SDK Platform-Tools and add to PATH.

### "No fastboot devices found"
- Check USB cable and connection
- Install Qualcomm USB drivers (Windows) or configure udev rules (Linux)
- Ensure device is in fastboot mode (Vol Down + Power)

### CVE-2026-24088 check returns False
- Your firmware may be patched (March 2026+ security update)
- The `set-gpu-preemption` command may not exist on this ABL version
- Try EDL-based methods instead

### EDL authentication fails
- Xiaomi requires server auth for newer firmware
- Place a patched firehose loader at `data/prog_firehose_ddm.elf`
- Try patched firehose loader from XDA Forums, or use a paid EDL service

### "Could not locate RSA public key in ABL"
- Run `python qcom-unlock.py analyze abl.img` and inspect candidates manually
- Determine the modulus offset in Ghidra/IDA for your ABL build

### After patching ABL, device won't boot
- Restore original ABL via EDL: `edl /u /w /pabl_a abl_backup.img`
- Make sure you backed up the original ABL before patching

---

## Roadmap

- [ ] Calibrate Keymaster TA offsets and `DEVICE_INFO_SIZE` for topaz
- [ ] Implement the no-wipe ABL patch with verified per-version offsets
- [ ] Add a CLI command to generate `data/unlock.efi` for the GBL chain
- [ ] Improve RSA key detection accuracy across ABL builds
- [ ] Add `LICENSE` file (AGPL-3.0)
- [ ] Hardware validation reports for `topaz` / `tapas`

---

## Credits & Co-authorship

- **[Auraboot](https://github.com/Auraboot)** — project author and maintainer, exploit-chain research, implementation and documentation
- **Arena.ai Agent Mode** — AI co-author: adaptation of this README to the codebase, CLI reference, project structure, limitations and attribution

Upstream research and references:

- **[lk-unlock](https://github.com/georgiynesterov/lk-unlock)** by georgiynesterov — MTK inspiration
- **[qualcomm_avb_exploit_poc](https://github.com/atlas4381/qualcomm_avb_exploit_poc)** by atlas4381 — Keymaster TA exploit
- **[qualcomm_cmdline_injection_exploit](https://github.com/kasnria001/qualcomm_cmdline_injection_exploit)** — CVE-2026-24088 PoC
- **[liblk](https://github.com/R0rt1z2/liblk)** by R0rt1z2 — MTK library reference
- **[XDA Forums](https://xdaforums.com/)** — Community research and discussion
- **Qualcomm open-source ABL** (edk2) — Bootloader architecture reference

---

## Disclaimer

This tool is for **educational and research purposes only**. Modifying bootloader state can:
- Void your warranty
- Trigger userdata wipe
- Cause bootloops or permanent bricks
- Affect device security guarantees

**Always backup your data. Use at your own risk.**

## License

AGPL-3.0 — Free software, not intended for commercial use or sale. The `LICENSE` file is to be added with a later release.
