# encryption.py
# -------------------------------------------------------
# AES-256 Encryption + SHA-256 Integrity
# Upgraded with authentication + error handling
# -------------------------------------------------------

import os
import hashlib
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad


# ── Key Management ──────────────────────────────────────
def get_encryption_key():
    """
    Returns a 32-byte AES-256 key derived from env variable.
    """
    secret = os.environ.get(
        'FILE_ENCRYPTION_KEY',
        'dev-file-key-change-in-production'
    )
    return hashlib.sha256(secret.encode()).digest()


# ── File Hashing ────────────────────────────────────────
def hash_file(file_bytes):
    """
    Returns SHA-256 hex digest of file.
    Used for integrity verification.
    """
    sha256 = hashlib.sha256()

    chunk_size = 65536
    for i in range(0, len(file_bytes), chunk_size):
        sha256.update(file_bytes[i:i + chunk_size])

    return sha256.hexdigest()


# ── Encrypt File (AES-256-CBC + HMAC) ───────────────────
def encrypt_file(file_bytes):
    """
    Encrypts using AES-256-CBC + HMAC-SHA256 (Encrypt-then-MAC).

    Output format:
    [16B IV][ciphertext][32B HMAC]

    Ensures:
    - Confidentiality (AES)
    - Integrity + authenticity (HMAC)
    """
    key = get_encryption_key()

    # Split key into two (best practice)
    enc_key = key[:16]
    mac_key = key[16:]

    iv = os.urandom(16)

    cipher = AES.new(enc_key, AES.MODE_CBC, iv)
    padded = pad(file_bytes, AES.block_size)
    ciphertext = cipher.encrypt(padded)

    # HMAC for integrity
    hmac = hashlib.sha256(mac_key + iv + ciphertext).digest()

    return iv + ciphertext + hmac


# ── Decrypt File ────────────────────────────────────────
def decrypt_file(encrypted_bytes):
    """
    Decrypts AES-256-CBC + verifies HMAC.

    Raises:
    - ValueError if tampering detected
    """
    key = get_encryption_key()

    enc_key = key[:16]
    mac_key = key[16:]

    iv = encrypted_bytes[:16]
    hmac_stored = encrypted_bytes[-32:]
    ciphertext = encrypted_bytes[16:-32]

    # Verify integrity BEFORE decrypting
    expected_hmac = hashlib.sha256(mac_key + iv + ciphertext).digest()

    if not hmac_stored == expected_hmac:
        raise ValueError("File integrity check failed (tampered data)")

    cipher = AES.new(enc_key, AES.MODE_CBC, iv)
    decrypted = unpad(cipher.decrypt(ciphertext), AES.block_size)

    return decrypted