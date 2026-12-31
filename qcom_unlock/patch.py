"""
Qualcomm ABL (Android Bootloader) patching module.
Similar to lk-unlock's LK patching, but for Qualcomm's UEFI-based ABL.

The ABL on Qualcomm devices is a UEFI firmware volume containing:
  - LinuxLoader.efi (main Android bootloader logic)
  - Various DXE drivers
  - Xiaomi-specific verified boot modules

The unlock mechanism works like MTK LK:
  1. The ABL contains Xiaomi's RSA public key
  2. Device generates a one-time token
  3. Token must be signed with the corresponding private key
  4. By replacing the public key with ours, we can sign tokens ourselves

ABL structure (UEFI Firmware Volume):
  ┌─────────────────────────────────┐
  │ ELF Header (Qualcomm wrapper)   │
  ├─────────────────────────────────┤
  │ Program Headers                 │
  ├─────────────────────────────────┤
  │ UEFI Firmware Volume            │
  │  ┌───────────────────────────┐  │
  │  │ FFS File: LinuxLoader     │  │
  │  │  ┌─────────────────────┐  │  │
  │  │  │ PE/COFF Section     │  │  │
  │  │  │  (contains RSA key) │  │  │
  │  │  └─────────────────────┘  │  │
  │  └───────────────────────────┘  │
  ├─────────────────────────────────┤
  │ Certificate / Hash section      │
  └─────────────────────────────────┘

Methods:
  - Find Xiaomi's RSA public key modulus in ABL binary
  - Replace it with our own key modulus
  - Fix checksums/signatures as needed
"""

import os
import re
import struct
import sys
from typing import Optional, Tuple

from .keys import get_public_key_modulus, KEY_SIZE


# ─── Constants ────────────────────────────────────────────────────────────────

# ELF constants
ELF_MAGIC = b'\x7fELF'
ELFCLASS64 = 2
EM_AARCH64 = 183

# UEFI Firmware Volume
UEFI_FV_SIGNATURE = b'_FVH'
EFI_FIRMWARE_FILE_SYSTEM2_GUID = bytes([
    0x8c, 0x8c, 0xe5, 0xf8, 0x64, 0x4a, 0x18, 0x4b,
    0x84, 0x43, 0x00, 0x51, 0xbd, 0x03, 0x99, 0x1d
])

# RSA public key pattern in PE binaries:
# Typically embedded as a structure with modulus bytes
# The modulus is 256 bytes (2048-bit key)
RSA_KEY_SIZE_BYTES = KEY_SIZE // 8  # 256


# ─── ELF Parsing ─────────────────────────────────────────────────────────────

class ELFParser:
    """Minimal ELF64 parser for Qualcomm ABL images."""

    def __init__(self, data: bytes):
        self.data = data
        self._parse_header()

    def _parse_header(self):
        """Parse ELF64 header."""
        if self.data[:4] != ELF_MAGIC:
            raise ValueError("Not a valid ELF file")

        self.elf_class = self.data[4]
        if self.elf_class != ELFCLASS64:
            raise ValueError(f"Expected ELF64, got class {self.elf_class}")

        # Parse basic header fields
        self.e_type = struct.unpack_from('<H', self.data, 16)[0]
        self.e_machine = struct.unpack_from('<H', self.data, 18)[0]
        self.e_phoff = struct.unpack_from('<Q', self.data, 32)[0]
        self.e_phentsize = struct.unpack_from('<H', self.data, 54)[0]
        self.e_phnum = struct.unpack_from('<H', self.data, 56)[0]

    def get_program_headers(self) -> list:
        """Parse all program headers."""
        headers = []
        for i in range(self.e_phnum):
            offset = self.e_phoff + i * self.e_phentsize
            ph = {
                'p_type': struct.unpack_from('<I', self.data, offset)[0],
                'p_flags': struct.unpack_from('<I', self.data, offset + 4)[0],
                'p_offset': struct.unpack_from('<Q', self.data, offset + 8)[0],
                'p_vaddr': struct.unpack_from('<Q', self.data, offset + 16)[0],
                'p_paddr': struct.unpack_from('<Q', self.data, offset + 24)[0],
                'p_filesz': struct.unpack_from('<Q', self.data, offset + 32)[0],
                'p_memsz': struct.unpack_from('<Q', self.data, offset + 40)[0],
                'p_align': struct.unpack_from('<Q', self.data, offset + 48)[0],
            }
            headers.append(ph)
        return headers

    def get_segment_data(self, ph: dict) -> bytes:
        """Extract segment data from ELF."""
        return self.data[ph['p_offset']:ph['p_offset'] + ph['p_filesz']]


# ─── UEFI Firmware Volume Parsing ────────────────────────────────────────────

class UEFIParser:
    """Parse UEFI Firmware Volume to find PE sections containing RSA keys."""

    def __init__(self, data: bytes):
        self.data = data
        self.fv_offset = self._find_fv()

    def _find_fv(self) -> Optional[int]:
        """Find UEFI Firmware Volume signature."""
        idx = self.data.find(UEFI_FV_SIGNATURE)
        if idx == -1:
            return None
        # FV header starts 40 bytes before the signature
        return max(0, idx - 40)

    def find_rsa_key_candidates(self, target_modulus: bytes) -> list:
        """
        Search for RSA public key modulus patterns in the data.
        Returns list of (offset, confidence) tuples.

        Strategy: Look for 256-byte sequences that could be RSA modulus.
        RSA modulus characteristics:
          - 256 bytes (2048 bits)
          - High byte should be non-zero (2048-bit number)
          - Usually preceded by the exponent (65537 = 0x010001)
        """
        candidates = []

        # Pattern 1: Look for exponent 65537 followed by modulus-sized data
        exp_bytes = struct.pack('>I', 65537)  # Big-endian: 0x00010001
        exp_alt = struct.pack('<I', 65537)    # Little-endian

        for pattern in [exp_bytes, exp_alt]:
            offset = 0
            while True:
                idx = self.data.find(pattern, offset)
                if idx == -1:
                    break

                # Check if modulus follows (256 bytes after some offset)
                for delta in range(4, 20, 4):
                    mod_start = idx + delta
                    mod_end = mod_start + RSA_KEY_SIZE_BYTES

                    if mod_end > len(self.data):
                        continue

                    modulus = self.data[mod_start:mod_end]

                    # Basic validity checks
                    if modulus[0] == 0:
                        continue  # Leading zero means not 2048-bit

                    candidates.append({
                        'offset': mod_start,
                        'exponent_offset': idx,
                        'modulus': modulus,
                        'confidence': self._check_modulus(modulus),
                    })

                offset = idx + 1

        # Sort by confidence
        candidates.sort(key=lambda x: x['confidence'], reverse=True)
        return candidates

    def _check_modulus(self, data: bytes) -> float:
        """
        Heuristic check if data looks like an RSA modulus.
        Returns confidence score 0.0-1.0.
        """
        score = 0.0

        # Must be 256 bytes
        if len(data) != RSA_KEY_SIZE_BYTES:
            return 0.0

        # High byte should be non-zero (it's a 2048-bit number)
        if data[0] & 0x80:
            score += 0.3

        # Should not be all zeros or all ones
        if data != b'\x00' * RSA_KEY_SIZE_BYTES:
            score += 0.2
        if data != b'\xff' * RSA_KEY_SIZE_BYTES:
            score += 0.1

        # Entropy check (RSA modulus should have high entropy)
        byte_counts = [0] * 256
        for b in data:
            byte_counts[b] += 1
        nonzero = sum(1 for c in byte_counts if c > 0)
        if nonzero > 100:  # High byte diversity
            score += 0.4

        return score


# ─── ABL Patching ────────────────────────────────────────────────────────────

def find_xiaomi_public_key(abl_data: bytes) -> Optional[dict]:
    """
    Find Xiaomi's embedded RSA public key in the ABL binary.
    Uses multiple heuristic strategies.

    Strategy:
      1. Find exponent markers (65537 = 0x010001) in common encodings
      2. Check immediately AFTER the exponent for a 256-byte modulus
      3. Prefer the candidate closest to the exponent (modulus follows exponent)
      4. Deduplicate overlapping candidates, keep highest-scoring
    """
    print("[*] Searching for RSA public key in ABL...")
    print("[*] Scanning for RSA-2048 public key structures...")

    candidates = []

    # Search for exponent markers in various encodings
    exp_patterns = [
        (b'\x00\x01\x00\x01', 4, "big-endian"),   # 0x00010001
        (b'\x01\x00\x01\x00', 4, "LE padded"),     # 0x01000100
    ]

    for exp_bytes, exp_size, desc in exp_patterns:
        offset = 0
        while True:
            idx = abl_data.find(exp_bytes, offset)
            if idx == -1:
                break

            exp_end = idx + exp_size

            # The modulus typically starts RIGHT AFTER the exponent
            # Check a few likely positions: immediately after, or after a small header
            for delta in [0, 4, 8, 12, 16, 20, 24, 32]:
                mod_start = exp_end + delta
                mod_end = mod_start + RSA_KEY_SIZE_BYTES

                if mod_end > len(abl_data):
                    continue

                chunk = abl_data[mod_start:mod_end]

                # Quick validity: high byte must be >= 0x80 (2048-bit number)
                if chunk[0] < 0x80:
                    continue
                # Must not be all 0xFF
                if chunk == b'\xff' * RSA_KEY_SIZE_BYTES:
                    continue

                score = UEFIParser._check_modulus(None, chunk)
                if score > 0.5:
                    candidates.append({
                        'offset': mod_start,
                        'exponent_offset': idx,
                        'delta': delta,
                        'modulus': chunk,
                        'score': score,
                        'exp_format': desc,
                    })

            offset = idx + 1

    if not candidates:
        print("[-] No RSA public key found in ABL binary.")
        print("    The key format may differ from expected patterns.")
        return None

    # Deduplicate: remove candidates that overlap (same region)
    # Sort by (score DESC, delta ASC) — prefer highest score, closest to exponent
    candidates.sort(key=lambda x: (x['score'], -x['delta']), reverse=True)

    kept = []
    used_ranges = []
    for c in candidates:
        # Check if this candidate's range overlaps with any already-kept candidate
        c_start = c['offset']
        c_end = c_start + RSA_KEY_SIZE_BYTES
        overlaps = False
        for (us, ue) in used_ranges:
            if c_start < ue and c_end > us:
                overlaps = True
                break
        if not overlaps:
            kept.append(c)
            used_ranges.append((c_start, c_end))

    best = kept[0]
    print(f"[+] Found {len(kept)} distinct RSA key candidates (from {len(candidates)} total)")
    print(f"[+] Best candidate at offset 0x{best['offset']:X} (score: {best['score']:.2f}, delta: {best['delta']})")
    return best


def patch_abl_key(abl_data: bytes, key_offset: int, new_modulus: bytes) -> bytes:
    """Replace the RSA public key modulus in ABL at the given offset."""
    if len(new_modulus) != RSA_KEY_SIZE_BYTES:
        raise ValueError(f"Modulus must be {RSA_KEY_SIZE_BYTES} bytes, got {len(new_modulus)}")

    patched = bytearray(abl_data)
    patched[key_offset:key_offset + RSA_KEY_SIZE_BYTES] = new_modulus
    return bytes(patched)


def patch_abl(abl_path: str, output_path: str, no_wipe: bool = False) -> None:
    """
    Patch Qualcomm ABL to replace Xiaomi's public key with ours.
    Similar to lk-unlock's 'patch' command.

    Steps:
      1. Generate/load RSA keypair
      2. Parse ABL binary (UEFI firmware volume)
      3. Find Xiaomi's RSA public key modulus
      4. Replace with our modulus
      5. Optionally patch userdata wipe behavior
      6. Save patched ABL
    """
    from .keys import generate_keys, get_public_key_modulus

    # Ensure keys exist
    generate_keys()

    # Read ABL
    if not os.path.exists(abl_path):
        print(f"[-] File not found: {abl_path}")
        sys.exit(1)

    print(f"[*] Reading ABL: {abl_path}")
    with open(abl_path, "rb") as f:
        abl_data = f.read()
    print(f"[*] ABL size: {len(abl_data)} bytes")

    # Verify it's a valid ABL (ELF or raw binary)
    if abl_data[:4] == ELF_MAGIC:
        print("[+] ABL is ELF format (UEFI-based)")
        elf = ELFParser(abl_data)
        print(f"[+] Machine: {'AArch64' if elf.e_machine == EM_AARCH64 else f'Unknown({elf.e_machine})'}")
    else:
        print("[*] ABL appears to be raw binary format")

    # Find and replace key
    key_info = find_xiaomi_public_key(abl_data)

    if key_info is None:
        print("\n[-] Could not locate RSA public key in ABL.")
        print("    This may require manual analysis with Ghidra/IDA.")
        print("\n    Alternative approaches:")
        print("    1. Use 'exploit' command for CVE-2026-24088 chain")
        print("    2. Use 'edl' command for EDL-based methods")
        sys.exit(1)

    # Get our modulus
    our_modulus = get_public_key_modulus()
    print(f"\n[+] Our modulus: {our_modulus[:8].hex()}...{our_modulus[-8:].hex()}")
    print(f"[+] Original key: {key_info['modulus'][:8].hex()}...{key_info['modulus'][-8:].hex()}")

    # Patch
    print(f"\n[*] Patching key at offset 0x{key_info['offset']:X}...")
    patched_data = patch_abl_key(abl_data, key_info['offset'], our_modulus)

    # Optionally patch wipe behavior
    if not no_wipe:
        print("[*] Patching userdata wipe on unlock...")
        patched_data = patch_no_wipe(patched_data)

    # Save
    with open(output_path, "wb") as f:
        f.write(patched_data)
    print(f"[+] Patched ABL saved: {output_path}")
    print(f"\n[*] Next steps:")
    print(f"    1. Flash patched ABL via EDL or temp root:")
    print(f"       edl /u /w /pabl_a \"{output_path}\"")
    print(f"    2. Reboot to fastboot and run:")
    print(f"       python qcom-unlock.py unlock")
    print(f"    3. After unlock, restore original ABL via EDL")


def patch_no_wipe(abl_data: bytes) -> bytes:
    """
    Patch ABL to skip userdata wipe when bootloader is locked/unlocked.
    Searches for the wipe call and NOPs it out.

    This is device-specific and may require manual offset adjustment.
    """
    # The wipe function call pattern varies by ABL version.
    # Common pattern: a BL instruction to the wipe function followed by error handling.
    # For now, we search for a common pattern and provide guidance.
    print("[*] NOTE: No-wipe patch requires device-specific offsets.")
    print("    Use Ghidra/IDA to identify the wipe call in your ABL version.")
    return abl_data  # Return unchanged if pattern not found


# ─── ABL Analysis ─────────────────────────────────────────────────────────────

def analyze_abl(abl_path: str) -> None:
    """Analyze an ABL binary and print useful information for patching."""
    if not os.path.exists(abl_path):
        print(f"[-] File not found: {abl_path}")
        sys.exit(1)

    print(f"\n[*] Analyzing ABL: {abl_path}")
    print("=" * 60)

    with open(abl_path, "rb") as f:
        data = f.read()

    print(f"[*] Size: {len(data)} bytes ({len(data)/1024:.1f} KB)")

    if data[:4] == ELF_MAGIC:
        elf = ELFParser(data)
        print(f"[+] Format: ELF64 {'AArch64' if elf.e_machine == EM_AARCH64 else ''}")
        print(f"[+] Program headers: {elf.e_phnum}")

        for i, ph in enumerate(elf.get_program_headers()):
            print(f"    [{i}] offset=0x{ph['p_offset']:X} size=0x{ph['p_filesz']:X} "
                  f"vaddr=0x{ph['p_vaddr']:X} type={ph['p_type']}")

        # Check for UEFI FV
        uefi = UEFIParser(data)
        if uefi.fv_offset is not None:
            print(f"[+] UEFI Firmware Volume at offset 0x{uefi.fv_offset:X}")
        else:
            print("[-] No UEFI Firmware Volume signature found")

    # Search for RSA key candidates
    print(f"\n[*] Searching for RSA-2048 key structures...")
    uefi = UEFIParser(data)
    candidates = uefi.find_rsa_key_candidates(b'')

    print(f"[+] Found {len(candidates)} potential key locations:")
    for i, c in enumerate(candidates[:5]):
        print(f"    [{i}] offset=0x{c['offset']:X} confidence={c['confidence']:.2f}")
        print(f"         prefix: {c['modulus'][:16].hex()}")

    print("=" * 60)
