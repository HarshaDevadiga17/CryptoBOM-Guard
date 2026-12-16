import hashlib
from Crypto.Cipher import DES

WEAK_HASH_ALG = "sha1"


def hash_with_indirect_alg(data: bytes) -> bytes:
    return hashlib.new(WEAK_HASH_ALG, data).digest()


def encrypt_des_ecb(key: bytes, data: bytes) -> bytes:
    cipher = DES.new(key, DES.MODE_ECB)
    return cipher.encrypt(data)
