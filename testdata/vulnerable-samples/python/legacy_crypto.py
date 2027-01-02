import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa


def legacy_digest(payload: bytes) -> str:
    return hashlib.md5(payload).hexdigest()


def legacy_sha1(payload: bytes) -> str:
    return hashlib.sha1(payload).hexdigest()


def generate_weak_rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=1024)
