"""
Device profile for Redmi Note 12 4G NFC (topaz) and related devices.
Contains known partition layouts, offsets, and device-specific information.
"""

# ─── Topaz (Redmi Note 12 4G NFC) ──────────────────────────────────────────

TOPIAZ_PROFILE = {
    "codename": "topaz",
    "model": "23021RAA2Y",
    "soc": "Snapdragon 685 (SM6225-AD)",
    "platform": "bengal",
    "gpu": "Adreno 610",
    "ram": "4/6/8 GB",
    "storage": "64/128/256 GB",
    "display": "6.67\" AMOLED 1080x2400 120Hz",

    # Partition layout (key partitions for unlock)
    "partitions": {
        "xbl_a": {"offset": None, "size": "4.5 MB"},
        "xbl_config_a": {"offset": None, "size": "128 KB"},
        "abl_a": {"offset": None, "size": "2 MB"},  # Android Bootloader
        "boot_a": {"offset": None, "size": "100 MB"},
        "vbmeta_a": {"offset": None, "size": "8 KB"},  # AVB metadata
        "vbmeta_system_a": {"offset": None, "size": "64 KB"},
        "keymaster": {"offset": None, "size": "512 KB"},  # For TA exploit
        "devinfo": {"offset": None, "size": "1 MB"},   # Device info partition
        "uefivar": {"offset": None, "size": "128 KB"},
        "efisp": None,  # May not exist on Android 15
    },

    # Known fastboot commands on this device
    "fastboot_commands": {
        "get_token": ["oem", "get-token"],
        "device_info": ["oem", "device-info"],
        "unlock": ["oem", "unlock"],
    },

    # EDL information
    "edl": {
        "firehose": "prog_firehose_ddm.elf",  # Approximate
        "sahara_program": None,
        "auth_required": True,
        "auth_bypass_available": True,  # Pack 1 bypass (may be patched)
        "test_point": "Two gold pads under motherboard shield",
    },

    # Firmware versions and vulnerability status
    "firmware_info": {
        "android_version": "15",
        "hyperos_versions": {
            "1.x": {"patch_level": "unknown", "vulnerable": None},
            "2.0.202.0": {"patch_level": "2025-10", "vulnerable": "cmdline_injection"},
            "2.0.205.0": {"patch_level": "2025-11", "vulnerable": "cmdline_injection"},
            "2.0.209.0": {"patch_level": "2026-01", "vulnerable": "cmdline_injection"},
            "2.0.215.0": {"patch_level": "2026-03", "vulnerable": "unknown"},
        },
    },

    # Known exploit applicability
    "exploits": {
        "CVE-2026-24088": {
            "description": "Qualcomm fastboot cmdline injection",
            "available": True,  # Likely vulnerable on firmware before March 2026
            "notes": "Test with: fastboot oem set-gpu-preemption 0 test_value",
        },
        "keymaster_ta": {
            "description": "AVB bypass via vbmeta rename + Keymaster RPMB write",
            "available": True,
            "requires": "EDL access or temp root",
        },
        "gbl_efisp": {
            "description": "GBL exploit via unsigned EFI on efisp partition",
            "available": False,  # Requires Android 16+
            "notes": "Not applicable on Android 15. May work after Android 16 upgrade.",
        },
        "abl_patching": {
            "description": "Replace Xiaomi RSA public key in ABL",
            "available": True,
            "requires": "EDL access to flash patched ABL",
        },
    },
}

# ─── Tapas (Redmi Note 12 4G non-NFC) - similar but different firmware ──────

TAPAS_PROFILE = {
    "codename": "tapas",
    "model": "23021RAAEG",
    "soc": "Snapdragon 685 (SM6225-AD)",
    "platform": "bengal",
    "note": "Same SoC as topaz but different firmware partition layout",
}

# ─── Device detection and profile selection ──────────────────────────────────

def detect_device_profile() -> dict:
    """
    Detect connected device and return its profile.
    Uses fastboot to get product name.
    """
    from .fastboot import get_var, get_device_info

    product = get_var("product")
    info = get_device_info()

    print(f"\n{'=' * 60}")
    print("  DEVICE INFORMATION")
    print(f"{'=' * 60}")
    print(f"  Product:     {product or 'Unknown'}")
    print(f"  Serial:      {info.get('serialno', 'Unknown')}")
    print(f"  Unlocked:    {info.get('unlocked', 'Unknown')}")
    print(f"  Secure:      {info.get('secure', 'Unknown')}")
    print(f"  Bootloader:  {info.get('version-bootloader', 'Unknown')}")
    print(f"  SoC ID:      {info.get('soc_id', 'Unknown')}")
    print(f"  HW Rev:      {info.get('hwrev', 'Unknown')}")
    print(f"  Slot:        {info.get('current-slot', 'Unknown')}")
    print(f"{'=' * 60}\n")

    if product:
        if "topaz" in product.lower():
            return TOPIAZ_PROFILE
        elif "tapas" in product.lower():
            return TAPAS_PROFILE
        else:
            print(f"[?] Unknown product: {product}")
            print("[*] Using generic Qualcomm profile...")
            return TOPIAZ_PROFILE  # Default to topaz-like

    return TOPIAZ_PROFILE


def print_exploit_status(profile: dict) -> None:
    """Print exploit availability for the detected device."""
    print("\n[*] Exploit availability for this device:")
    print("-" * 50)

    exploits = profile.get("exploits", {})
    for name, info in exploits.items():
        status = "✓ AVAILABLE" if info.get("available") else "✗ NOT AVAILABLE"
        print(f"  {name:25s} {status}")
        print(f"    {info.get('description', '')}")
        if info.get("notes"):
            print(f"    Note: {info['notes']}")
        if info.get("requires"):
            print(f"    Requires: {info['requires']}")
        print()

    # Firmware info
    fw = profile.get("firmware_info", {})
    if fw:
        print(f"  Android: {fw.get('android_version', 'Unknown')}")
        for version, details in fw.get("hyperos_versions", {}).items():
            vuln = details.get("vulnerable", "unknown")
            print(f"  HyperOS {version}: vulnerable={vuln}")
