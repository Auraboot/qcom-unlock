"""
RSA token signing for Qualcomm ABL unlock verification.
Qualcomm ABL uses RSA-2048 PKCS#1 v1.5 signature verification,
identical to the MTK LK approach.
"""

import sys

from cryptography.hazmat.primitives import serialization

from .keys import KEY_SIZE, load_private_key


def pkcs1_v15_encode(token: bytes, key_size: int = KEY_SIZE) -> bytes:
    """
    PKCS#1 v1.5 signature encoding (raw RSA).
    Same as lk-unlock: 0x00 0x01 [padding 0xFF...] 0x00 [token]
    """
    byte_len = key_size // 8
    if len(token) > byte_len - 11:
        raise ValueError(f"Token too long: {len(token)} > {byte_len - 11}")
    ps = b'\xff' * (byte_len - len(token) - 3)
    return b'\x00\x01' + ps + b'\x00' + token


def sign_token(token: str | bytes, output: str = "signature.bin") -> str:
    """
    Sign an unlock token with our private key.
    Returns the output file path.
    """
    if isinstance(token, str):
        token = token.encode()

    priv = load_private_key()
    numbers = priv.private_numbers()
    n = numbers.public_numbers.n
    d = numbers.d

    em = pkcs1_v15_encode(token)
    m = int.from_bytes(em, "big")
    s = pow(m, d, n)
    signature = s.to_bytes(KEY_SIZE // 8, "big")

    with open(output, "wb") as f:
        f.write(signature)

    print(f"[+] Token signed → {output} ({len(signature)} bytes)")
    return output


def sign_token_manual(token: str | bytes) -> None:
    """Sign token and print info (for CLI 'sign' command)."""
    if isinstance(token, str):
        token_bytes = token.encode()
    else:
        token_bytes = token

    print(f"[*] Token length: {len(token_bytes)} bytes")
    output = sign_token(token_bytes)
    print(f"[+] Signature saved to '{output}'")
    print("[+] Manual unlock:")
    print("    fastboot stage signature.bin")
    print("    fastboot oem unlock")
