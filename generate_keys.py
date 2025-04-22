#!/usr/bin/env python3
"""Generate sample RSA key pair for testing"""

from crypto import generate_rsa_keypair
from pathlib import Path

if __name__ == '__main__':
    priv_pem, pub_pem = generate_rsa_keypair(2048)
    
    Path('sample_private.pem').write_bytes(priv_pem)
    Path('sample_public.pem').write_bytes(pub_pem)
    
    print("✓ Generated RSA key pair:")
    print("  - sample_private.pem (keep this secret!)")
    print("  - sample_public.pem (use for uploads)")
    print()
    print("Usage:")
    print("  1. Upload a file and provide sample_public.pem as recipient public key")
    print("  2. On decrypt page, provide sample_private.pem to unwrap the AES key")
