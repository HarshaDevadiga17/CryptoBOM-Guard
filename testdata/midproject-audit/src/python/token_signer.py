import hashlib
from Crypto.Cipher import DES

TOKEN_DIGEST = "sha1"


def sign_legacy_cookie(payload: bytes) -> str:
    return hashlib.md5(payload).hexdigest()


def legacy_token_digest(payload: bytes) -> bytes:
    return hashlib.new(TOKEN_DIGEST, payload).digest()


def encrypt_pan_legacy(key: bytes, block: bytes) -> bytes:
    return DES.new(key, DES.MODE_ECB).encrypt(block)
