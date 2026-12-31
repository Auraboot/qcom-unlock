"""
Fastboot protocol wrapper for Qualcomm ABL devices.
Handles device detection, variable reading, token extraction,
and unlock command execution.
"""

import re
import subprocess
import sys
from typing import Optional


def _find_fastboot() -> str:
    """Locate fastboot binary in PATH or current directory."""
    import os
    for candidate in ["fastboot", "./fastboot", "./fastboot.exe"]:
        try:
            subprocess.run([candidate, "--version"], capture_output=True, timeout=5)
            return candidate
        except (FileNotFoundError, OSError, subprocess.TimeoutExpired):
            continue
    return "fastboot"  # fallback, will error on use


def run_fastboot(*args: str, check: bool = True, timeout: int = 30) -> subprocess.CompletedProcess:
    """Execute a fastboot command and return the result."""
    fb = _find_fastboot()
    command = [fb, *args]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
    except FileNotFoundError:
        print("[-] fastboot binary not found. Install Android SDK Platform-Tools or add fastboot to PATH.")
        sys.exit(1)
    except subprocess.TimeoutExpired:
        print(f"[-] Fastboot command timed out: {' '.join(args)}")
        sys.exit(1)
    except OSError as exc:
        print(f"[-] Failed to run fastboot: {exc}")
        sys.exit(1)

    if result.returncode != 0 and check:
        error_text = (result.stderr or result.stdout).strip()
        print(f"[-] Fastboot command failed: {' '.join(args)}")
        if error_text:
            print(error_text)
        sys.exit(1)

    return result


def detect_device() -> Optional[str]:
    """Detect a device in fastboot mode. Returns serial number or None."""
    result = run_fastboot("devices", check=False)
    devices = [
        line.strip().split()[0]
        for line in result.stdout.splitlines()
        if line.strip()
    ]
    return devices[0] if devices else None


def get_var(var: str) -> Optional[str]:
    """Read a fastboot variable from the device."""
    result = run_fastboot("getvar", var, check=False)
    output = (result.stdout or "") + (result.stderr or "")
    for line in output.splitlines():
        line = line.strip()
        if var in line.lower():
            # Format: "varname: value" or "(bootloader) varname: value"
            match = re.search(r':\s*(.+)', line)
            if match:
                return match.group(1).strip()
    return None


def get_device_info() -> dict:
    """Gather comprehensive device information from fastboot."""
    info = {}
    variables = [
        "product", "serialno", "unlocked", "secure",
        "version-baseband", "version-bootloader",
        "hwrev", "cpuid", "soc_id",
        "slot-count", "current-slot",
        "partition-type:abl_a", "partition-type:vbmeta_a",
        "max-download-size",
    ]
    for var in variables:
        val = get_var(var)
        if val is not None:
            info[var] = val
    return info


def extract_token(output: str) -> str:
    """Extract unlock token from fastboot output (handles various formats)."""
    token_lines = []

    for line in output.splitlines():
        # Match various token formats from Qualcomm ABL
        match = re.match(r"^(?:\(bootloader\)\s+)?(?:token|Token):\s*(.+)$", line.strip(), re.IGNORECASE)
        if match:
            token_lines.append(match.group(1).strip())

    if token_lines:
        return "".join(token_lines)

    # Try to find hex token in output
    hex_match = re.search(r"([0-9A-Fa-f]{32,})", output)
    if hex_match:
        return hex_match.group(1)

    return ""


def get_unlock_token() -> str:
    """Request the unlock token from the device."""
    # Qualcomm ABL typically uses 'oem get-token' or 'oem device-info'
    for cmd in [
        ("oem", "get-token"),
        ("oem", "get_token"),
        ("getvar", "token"),
        ("oem", "dump-chipid"),
    ]:
        result = run_fastboot(*cmd, check=False)
        output = (result.stdout or "") + (result.stderr or "")

        if "unknown command" in output.lower():
            continue

        token = extract_token(output)
        if token:
            print(f"[+] Token obtained via 'fastboot {' '.join(cmd)}'")
            return token

    print("[-] Could not obtain unlock token from device.")
    print("    Try: fastboot oem get-token")
    sys.exit(1)


def stage_and_unlock(signature_path: str = "signature.bin") -> None:
    """Stage the signature and execute the unlock command."""
    print(f"[+] Staging {signature_path}...")
    run_fastboot("stage", signature_path)

    print("[+] Sending unlock command...")
    run_fastboot("oem", "unlock", check=False)

    # Verify unlock status
    import time
    time.sleep(1)
    unlocked = get_var("unlocked")
    if unlocked and unlocked.lower() in ("yes", "true", "1"):
        print("[+] ✓ Bootloader UNLOCKED successfully!")
    else:
        print("[?] Unlock command sent. Verify with: fastboot getvar unlocked")


def check_cmdline_injection() -> bool:
    """
    Check if CVE-2026-24088 (fastboot cmdline injection) is available.
    Tests 'fastboot oem set-gpu-preemption' command.
    Returns True if the command is accepted (device is vulnerable).
    """
    print("[*] Testing CVE-2026-24088 (fastboot cmdline injection)...")

    # Test with standard value first (should always work on vulnerable builds)
    result = run_fastboot("oem", "set-gpu-preemption", "0", check=False)
    output = (result.stdout or "") + (result.stderr or "")

    if "unknown command" in output.lower():
        print("[-] 'oem set-gpu-preemption' not found on this device.")
        print("    This command may not exist on older/newer ABL builds.")
        return False

    if "FAIL" in output.upper() and "unknown" not in output.lower():
        print("[-] Command exists but failed. May be patched or restricted.")
        return False

    # Now test injection (extra argument)
    print("[*] Testing argument injection...")
    result = run_fastboot(
        "oem", "set-gpu-preemption",
        "0", "androidboot.selinux=permissive",
        check=False
    )
    output = (result.stdout or "") + (result.stderr or "")

    if "OKAY" in output.upper():
        print("[+] ✓ Device is VULNERABLE to CVE-2026-24088!")
        print("    Fastboot cmdline injection is possible.")
        return True
    elif "FAIL" in output.upper():
        print("[-] Injection rejected. Device appears patched.")
        return False
    else:
        print("[?] Unexpected response. Device may be partially vulnerable.")
        print(f"    Output: {output[:200]}")
        return None


def oem_info() -> None:
    """Print OEM-specific fastboot info."""
    print("[*] Querying OEM device info...")
    result = run_fastboot("oem", "device-info", check=False)
    output = (result.stdout or "") + (result.stderr or "")
    if output.strip():
        print(output.strip())
    else:
        print("[-] 'oem device-info' not available on this device.")
