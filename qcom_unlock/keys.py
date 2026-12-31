"""
RSA key generation and management for unlock signature signing.
Same approach as lk-unlock: generate 2048-bit RSA keypair, use private key
to sign unlock tokens that the patched ABL will accept.
"""

import os
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


KEY_SIZE = 2048
PRIVATE_KEY_FILE = "private.pem"
PUBLIC_KEY_FILE = "public.pem"


def generate_keys(force: bool = False) -> None:
    """Generate a new RSA-2048 keypair for unlock signing."""
    if os.path.exists(PRIVATE_KEY_FILE) and not force:
        print(f"[+] Key pair already exists: {PRIVATE_KEY_FILE}")
        return

    print("[+] Generating RSA-2048 key pair...")
    key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=KEY_SIZE,
    )

    # Save private key
    priv_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    with open(PRIVATE_KEY_FILE, "wb") as f:
        f.write(priv_pem)
    print(f"[+] Private key saved: {PRIVATE_KEY_FILE}")

    # Save public key
    pub_pem = key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    with open(PUBLIC_KEY_FILE, "wb") as f:
        f.write(pub_pem)
    print(f"[+] Public key saved: {PUBLIC_KEY_FILE}")


def get_public_key_modulus() -> bytes:
    """Extract the RSA public key modulus (n) as raw bytes for ABL patching."""
    try:
        with open(PRIVATE_KEY_FILE, "rb") as f:
            priv = serialization.load_pem_private_key(f.read(), password=None)
    except FileNotFoundError:
        print(f"[-] {PRIVATE_KEY_FILE} not found. Run 'init' command first.")
        sys.exit(1)

    pub_numbers = priv.public_key().public_numbers()
    n = pub_numbers.n
    return n.to_bytes(KEY_SIZE // 8, "big")


def load_private_key():
    """Load the private key for signing."""
    try:
        with open(PRIVATE_KEY_FILE, "rb") as f:
            return serialization.load_pem_private_key(f.read(), password=None)
    except FileNotFoundError:
        print(f"[-] {PRIVATE_KEY_FILE} not found. Run 'init' command first.")
        sys.exit(1)
