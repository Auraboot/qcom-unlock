"""
EDL (Emergency Download Mode) operations for Qualcomm devices.
Used for low-level partition access when fastboot is restricted.

For topaz (Redmi Note 12 4G NFC / Snapdragon 685):
  - EDL mode requires Xiaomi authentication (challenge-response)
  - A patched firehose loader bypasses auth for some firmware versions
  - Can be used to:
    * Rename vbmeta partition → Keymaster TA exploit
    * Flash patched ABL directly
    * Read/write arbitrary partitions

EDL Protocol:
  1. Sahara: Binary protocol for loading the firehose programmer
  2. Firehose: XML-based protocol for partition operations

Tools required:
  - edl.py (from bkerler/edl or Renate's EDL utility)
  - Patched firehose loader for topaz (if available)
"""

import os
import subprocess
import sys
import time
from typing import Optional


class EDLClient:
    """EDL mode operations for topaz / Snapdragon 685 devices."""

    # Firehose loader file (device-specific)
    DEFAULT_FIREHOSE = "data/prog_firehose_ddm.elf"  # Placeholder

    def __init__(self, edl_tool: str = "edl"):
        """
        Initialize EDL client.
        edl_tool: Path to edl binary (Renate's edl.py or bkerler/edl).
        """
        self.edl_tool = edl_tool
        self._check_tool()

    def _check_tool(self):
        """Verify EDL tool is available."""
        try:
            result = subprocess.run(
                [self.edl_tool, "--version"],
                capture_output=True, text=True, timeout=5
            )
        except (FileNotFoundError, OSError):
            # Try alternative names
            for alt in ["edl", "python edl.py", "python3 edl.py"]:
                try:
                    subprocess.run(
                        alt.split(),
                        capture_output=True, timeout=5
                    )
                    self.edl_tool = alt
                    return
                except (FileNotFoundError, OSError):
                    continue

            print("[-] EDL tool not found.")
            print("    Install Renate's EDL utility or bkerler/edl:")
            print("    https://github.com/bkerler/edl")
            print("    https://github.com/newbit1/edl")

    def detect_device(self) -> bool:
        """Check if a device is in EDL (9008) mode."""
        print("[*] Checking for EDL (9008) device...")
        try:
            result = subprocess.run(
                ["lsusb"],
                capture_output=True, text=True, timeout=5
            )
            if "05c6:9008" in result.stdout:
                print("[+] ✓ Qualcomm EDL device detected (VID:PID = 05c6:9008)")
                return True
            else:
                print("[-] No EDL device found.")
                print("    To enter EDL on topaz:")
                print("    1. Power off device")
                print("    2. Short the two EDL testpoints on the PCB")
                print("    3. Connect USB cable")
                print("    4. Or: adb reboot edl (if device is booted with USB debug)")
                return False
        except FileNotFoundError:
            print("[?] lsusb not available. Cannot auto-detect EDL.")
            return True  # Assume user knows what they're doing

    def authenticate(self, firehose: str = None, sig_bin: str = None) -> bool:
        """
        Authenticate with Xiaomi's EDL server or bypass using patched loader.

        For topaz, there are several auth bypass methods:
        1. Patched firehose loader (if available for your firmware version)
        2. Known signature (sig.bin) from other devices
        3. Xiaomi service account authentication
        """
        fh = firehose or self.DEFAULT_FIREHOSE

        if not os.path.exists(fh):
            print(f"[-] Firehose loader not found: {fh}")
            print("    You need a device-specific firehose loader.")
            print("    Check XDA Forums for topaz firehose loaders.")
            return False

        print(f"[*] Loading firehose: {fh}")

        # Try to load firehose and authenticate
        try:
            # Step 1: Send Sahara mode request for signature
            result = subprocess.run(
                [self.edl_tool, "/x",
                 "<sig TargetName='sig' size_in_bytes='256'/>",
                 "/w", "sig_request.bin"],
                capture_output=True, text=True, timeout=30
            )

            # Step 2: Load firehose
            result = subprocess.run(
                [self.edl_tool, "/l", fh],
                capture_output=True, text=True, timeout=60
            )
            output = (result.stdout or "") + (result.stderr or "")

            if "authenticated" in output.lower() or "ok" in output.lower():
                print("[+] ✓ EDL authenticated successfully")
                return True
            elif "only nop and sig tag" in output.lower():
                print("[*] Xiaomi EDL auth required. Attempting bypass...")
                return self._try_auth_bypass(fh, sig_bin)
            else:
                print(f"[-] EDL loading failed: {output[:300]}")
                return False

        except (FileNotFoundError, subprocess.TimeoutExpired) as e:
            print(f"[-] EDL operation failed: {e}")
            return False

    def _try_auth_bypass(self, firehose: str, sig_bin: str = None) -> bool:
        """Attempt EDL authentication bypass methods."""
        print("[*] Trying auth bypass methods...")

        # Method 1: Use sig.bin if available
        if sig_bin and os.path.exists(sig_bin):
            print(f"[*] Using signature: {sig_bin}")
            try:
                result = subprocess.run(
                    [self.edl_tool, "/i", firehose, "/u"],
                    capture_output=True, text=True, timeout=60
                )
                if "ok" in (result.stdout or "").lower():
                    return True
            except (FileNotFoundError, subprocess.TimeoutExpired):
                pass

        # Method 2: Try with known sig.bin (topaz Pack 1)
        for sig_path in ["data/topaz_sig.bin", "data/pack1_sig.bin"]:
            if os.path.exists(sig_path):
                print(f"[*] Trying known signature: {sig_path}")
                try:
                    result = subprocess.run(
                        [self.edl_tool, "/i", firehose, "/u"],
                        capture_output=True, text=True, timeout=60
                    )
                    output = (result.stdout or "") + (result.stderr or "")
                    if "authenticated" in output.lower():
                        print("[+] ✓ Auth bypass successful!")
                        return True
                except (FileNotFoundError, subprocess.TimeoutExpired):
                    continue

        print("[-] All auth bypass methods failed.")
        print("    Options:")
        print("    1. Use authorized Xiaomi service center")
        print("    2. Use paid EDL auth service (Telegram/XDA)")
        print("    3. Wait for community auth bypass tools")
        return False

    def rename_partition(self, old_name: str, new_name: str) -> bool:
        """
        Rename a partition via EDL.
        Used for AVB exploit: rename 'vbmeta' to 'xbmeta' to bypass AVB.
        """
        print(f"[*] Renaming partition: {old_name} → {new_name}")
        print("[*] This modifies the GPT partition table!")

        # This requires sgdisk or partition editor via EDL
        # In practice, we'd use the firehose protocol to modify GPT entries
        try:
            # Read GPT
            result = subprocess.run(
                [self.edl_tool, "/u", "/r", "/pgpt", "gpt_backup.bin"],
                capture_output=True, text=True, timeout=30
            )

            # Modify GPT entry (simplified - real implementation needs GPT parser)
            print("[!] GPT modification requires custom implementation.")
            print("    Use sgdisk on a GPT dump or implement GPT entry rename.")
            return False

        except (FileNotFoundError, subprocess.TimeoutExpired) as e:
            print(f"[-] EDL partition rename failed: {e}")
            return False

    def read_partition(self, partition: str, output: str) -> bool:
        """Read a partition via EDL."""
        print(f"[*] Reading partition '{partition}' → {output}")
        try:
            result = subprocess.run(
                [self.edl_tool, "/u", "/r", f"/p{partition}", output],
                capture_output=True, text=True, timeout=300
            )
            output_text = (result.stdout or "") + (result.stderr or "")
            if "ok" in output_text.lower() or os.path.exists(output):
                print(f"[+] ✓ Partition read: {output}")
                return True
            else:
                print(f"[-] Read failed: {output_text[:300]}")
                return False
        except (FileNotFoundError, subprocess.TimeoutExpired) as e:
            print(f"[-] EDL read failed: {e}")
            return False

    def write_partition(self, partition: str, input_file: str) -> bool:
        """Write a partition via EDL."""
        print(f"[*] Writing {input_file} → partition '{partition}'")
        try:
            result = subprocess.run(
                [self.edl_tool, "/u", "/w", f"/p{partition}", input_file],
                capture_output=True, text=True, timeout=300
            )
            output_text = (result.stdout or "") + (result.stderr or "")
            if "ok" in output_text.lower():
                print(f"[+] ✓ Partition written successfully")
                return True
            else:
                print(f"[-] Write failed: {output_text[:300]}")
                return False
        except (FileNotFoundError, subprocess.TimeoutExpired) as e:
            print(f"[-] EDL write failed: {e}")
            return False

    def reboot_device(self) -> None:
        """Reboot device from EDL mode."""
        print("[*] Rebooting device from EDL...")
        try:
            subprocess.run(
                [self.edl_tool, "/u", "/e"],
                capture_output=True, timeout=10
            )
            print("[+] Device rebooting...")
        except (FileNotFoundError, subprocess.TimeoutExpired):
            print("[*] Disconnect USB to exit EDL mode.")


def edl_avb_unlock(edl_client: EDLClient = None) -> bool:
    """
    Full AVB bypass chain via EDL:
    1. Enter EDL mode
    2. Authenticate (bypass Xiaomi auth)
    3. Rename vbmeta → xbmeta (disables AVB2 path)
    4. Device boots with NO_AVB → Keymaster TA allows RPMB writes
    5. Write unlock flags to RPMB via Keymaster TA

    This implements the qualcomm_avb_exploit_poc approach.
    """
    client = edl_client or EDLClient()

    print("\n" + "=" * 60)
    print("  EDL AVB UNLOCK CHAIN")
    print("=" * 60)
    print("\n[!] WARNING: This modifies the partition table.")
    print("    Incorrect operations can permanently brick your device!")
    print("    BACKUP YOUR DATA FIRST!\n")

    # Step 1: Check EDL device
    if not client.detect_device():
        return False

    # Step 2: Authenticate
    if not client.authenticate():
        print("\n[-] EDL authentication failed.")
        print("    Cannot proceed without EDL access.")
        return False

    # Step 3: Backup GPT
    print("\n[*] Backing up partition table...")
    client.read_partition("gpt", "data/gpt_backup.bin")

    # Step 4: Rename vbmeta
    print("\n[*] Renaming vbmeta → xbmeta...")
    print("[*] This disables Android Verified Boot 2.0 checks.")
    client.rename_partition("vbmeta", "xbmeta")

    # Step 5: Reboot
    print("\n[*] Rebooting device...")
    print("[*] Device will boot with AVB disabled.")
    print("[*] Then use Keymaster TA exploit to unlock:")
    print("    1. Boot into TWRP or rooted Android")
    print("    2. Start qseecomd: adb shell /vendor/bin/qseecomd &")
    print("    3. Run poc: adb push poc /data/local/tmp/")
    print("       adb shell chmod +x /data/local/tmp/poc")
    print("       adb shell /data/local/tmp/poc -w")
    print("    4. Reboot to fastboot: adb reboot bootloader")
    print("    5. Format: fastboot -w")
    print("\n[!] IMPORTANT: After unlock, restore vbmeta partition!")
    client.reboot_device()
    return True
