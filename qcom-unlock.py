#!/usr/bin/env python3
"""
qcom-unlock - Fast Qualcomm bootloader unlock utility
For Xiaomi devices with Qualcomm SoCs (Redmi Note 12 4G NFC / topaz)

Exploit chains:
  1. CVE-2026-24088: Fastboot cmdline injection → SELinux permissive
  2. Keymaster TA: AVB bypass → RPMB unlock flags
  3. ABL patching: Replace Xiaomi public key (requires EDL/root)
  4. GBL/efisp: Unsigned EFI execution (Android 16+)

Usage:
  python qcom-unlock.py init                          Generate RSA keypair
  python qcom-unlock.py info                          Show device info
  python qcom-unlock.py check                         Check vulnerability status
  python qcom-unlock.py exploit [chain]               Run exploit chain
  python qcom-unlock.py patch abl.img -o abl_patched  Patch ABL (replace RSA key)
  python qcom-unlock.py sign <token>                  Sign unlock token
  python qcom-unlock.py unlock                        Unlock via fastboot
  python qcom-unlock.py edl-check                     Check EDL availability
  python qcom-unlock.py edl-unlock                    Full EDL AVB unlock chain
  python qcom-unlock.py analyze abl.img               Analyze ABL binary
"""

import argparse
import sys
import os

# Ensure data directory exists
os.makedirs("data", exist_ok=True)


def cmd_init(args):
    """Initialize: generate RSA keypair for unlock signing."""
    from qcom_unlock.keys import generate_keys
    generate_keys(force=args.force)


def cmd_info(args):
    """Show device information."""
    from qcom_unlock.device import detect_device_profile, print_exploit_status
    profile = detect_device_profile()
    print_exploit_status(profile)


def cmd_check(args):
    """Check vulnerability status of connected device."""
    from qcom_unlock.device import detect_device_profile, print_exploit_status
    from qcom_unlock.fastboot import check_cmdline_injection

    profile = detect_device_profile()
    print_exploit_status(profile)

    print("\n[*] Live vulnerability check:")
    print("-" * 40)

    # CVE-2026-24088 check
    result = check_cmdline_injection()
    if result:
        print("[+] Device is vulnerable to CVE-2026-24088 (fastboot cmdline injection)")
        print("    Use: python qcom-unlock.py exploit cmdline")
    elif result is False:
        print("[-] CVE-2026-24088 not available (patched or command missing)")
    else:
        print("[?] Could not determine CVE-2026-24088 status")


def cmd_exploit(args):
    """Run exploit chain."""
    from qcom_unlock.exploit import ExploitChain

    chain = ExploitChain()

    if args.chain == "probe":
        chain.probe_device()
    elif args.chain == "cmdline":
        from qcom_unlock.exploit import QualcomPermissiveExploit
        exploit = QualcomPermissiveExploit()
        exploit.execute(chain_next=True)
    elif args.chain == "full":
        chain.execute_unlock("auto")
    elif args.chain == "mqsas-write":
        from qcom_unlock.exploit import MQSASPrivEsc
        mqsas = MQSASPrivEsc()
        if not args.source or not args.target:
            print("[-] Required: --source <file> --target <block_device>")
            sys.exit(1)
        mqsas.write_block_device(args.source, args.target)
    else:
        chain.execute_unlock(args.chain)


def cmd_patch(args):
    """Patch ABL binary."""
    from qcom_unlock.patch import patch_abl
    output = args.output or args.img.replace(".img", "_patched.img")
    patch_abl(args.img, output, no_wipe=args.no_wipe_block)


def cmd_analyze(args):
    """Analyze ABL binary."""
    from qcom_unlock.patch import analyze_abl
    analyze_abl(args.img)


def cmd_sign(args):
    """Sign unlock token."""
    from qcom_unlock.sign import sign_token_manual
    sign_token_manual(args.token)


def cmd_unlock(args):
    """Unlock device via fastboot."""
    from qcom_unlock.fastboot import detect_device, get_unlock_token, stage_and_unlock
    from qcom_unlock.sign import sign_token

    device = detect_device()
    if not device:
        print("[-] No fastboot device found. Boot into fastboot mode:")
        print("    Power off → Volume Down + Power")
        sys.exit(1)

    print(f"[+] Device found: {device}")

    print("[+] Reading unlock token...")
    token = get_unlock_token()
    print(f"[+] Token: {token[:32]}...")

    print("[+] Signing token...")
    sign_token(token)

    if args.dry_run:
        print("[+] Dry run. Token signed but not sent to device.")
        return

    stage_and_unlock()


def cmd_edl_check(args):
    """Check EDL mode availability."""
    from qcom_unlock.edl import EDLClient
    client = EDLClient()
    client.detect_device()


def cmd_edl_unlock(args):
    """Run EDL-based AVB unlock chain."""
    from qcom_unlock.edl import EDLClient, edl_avb_unlock
    client = EDLClient()
    edl_avb_unlock(client)


def cmd_keymaster_unlock(args):
    """Run Keymaster TA unlock (requires AVB bypass)."""
    from qcom_unlock.keymaster import keymaster_unlock_flow
    keymaster_unlock_flow()


def main():
    parser = argparse.ArgumentParser(
        description="qcom-unlock: Fast Qualcomm bootloader unlock for Xiaomi devices",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exploit chains:
  cmdline     CVE-2026-24088 - Fastboot cmdline injection (SELinux permissive)
  full        Auto-detect and run best available chain
  probe       Probe device for available exploit paths

Examples:
  %(prog)s check                          Check device vulnerabilities
  %(prog)s exploit cmdline                Inject SELinux permissive
  %(prog)s patch abl.img -o abl_p.img    Patch ABL with custom RSA key
  %(prog)s unlock                         Sign token and unlock via fastboot
  %(prog)s edl-unlock                     EDL AVB bypass + Keymaster unlock

⚠ WARNING: Some operations may brick your device. Proceed at your own risk.
        """
    )

    parser.add_argument("--version", action="version", version="qcom-unlock 1.0.0")

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # init
    p_init = subparsers.add_parser("init", help="Generate RSA keypair for unlock signing")
    p_init.add_argument("--force", action="store_true", help="Regenerate keys even if they exist")

    # info
    p_info = subparsers.add_parser("info", help="Show device information and exploit status")

    # check
    p_check = subparsers.add_parser("check", help="Check vulnerability status of device")

    # exploit
    p_exploit = subparsers.add_parser("exploit", help="Run exploit chain")
    p_exploit.add_argument("chain", nargs="?", default="probe",
                          choices=["probe", "cmdline", "full", "mqsas-write"],
                          help="Exploit chain to run")
    p_exploit.add_argument("--source", help="Source file (for mqsas-write)")
    p_exploit.add_argument("--target", help="Target block device (for mqsas-write)")

    # patch
    p_patch = subparsers.add_parser("patch", help="Patch ABL binary (replace RSA key)")
    p_patch.add_argument("img", help="Path to abl.img")
    p_patch.add_argument("-o", "--output", help="Output path for patched ABL")
    p_patch.add_argument("--no-wipe-block", action="store_true",
                        help="Don't patch userdata wipe behavior")

    # analyze
    p_analyze = subparsers.add_parser("analyze", help="Analyze ABL binary")
    p_analyze.add_argument("img", help="Path to abl.img")

    # sign
    p_sign = subparsers.add_parser("sign", help="Sign an unlock token manually")
    p_sign.add_argument("token", help="Hex token string from fastboot")

    # unlock
    p_unlock = subparsers.add_parser("unlock", help="Unlock device via fastboot")
    p_unlock.add_argument("--dry-run", action="store_true",
                         help="Sign token but don't send to device")

    # edl-check
    p_edl = subparsers.add_parser("edl-check", help="Check EDL (9008) mode availability")

    # edl-unlock
    p_edl_unlock = subparsers.add_parser("edl-unlock",
                                         help="Run full EDL AVB bypass unlock chain")

    # keymaster
    p_km = subparsers.add_parser("keymaster",
                                 help="Unlock via Keymaster TA (requires AVB bypass)")

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(0)

    print("[*] qcom-unlock v1.0.0")
    print("[*] Target: Qualcomm ABL (Snapdragon 685 / topaz)")
    print()

    commands = {
        "init": cmd_init,
        "info": cmd_info,
        "check": cmd_check,
        "exploit": cmd_exploit,
        "patch": cmd_patch,
        "analyze": cmd_analyze,
        "sign": cmd_sign,
        "unlock": cmd_unlock,
        "edl-check": cmd_edl_check,
        "edl-unlock": cmd_edl_unlock,
        "keymaster": cmd_keymaster_unlock,
    }

    handler = commands.get(args.command)
    if handler:
        handler(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
