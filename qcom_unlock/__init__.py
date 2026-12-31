"""
qcom-unlock - Fast Qualcomm bootloader unlock utility for Xiaomi devices.
Targeted at Redmi Note 12 4G NFC (topaz) / Snapdragon 685.

Inspired by lk-unlock (MTK) but adapted for Qualcomm ABL architecture.
Supports multiple exploit chains:
  - CVE-2026-24088: Fastboot cmdline injection → SELinux permissive
  - Keymaster TA: AVB bypass via partition rename + RPMB unlock
  - ABL patching: Replace Xiaomi public key in Qualcomm ABL (requires EDL/root)
"""

__version__ = "1.0.0"
__author__ = "qcom-unlock project"
