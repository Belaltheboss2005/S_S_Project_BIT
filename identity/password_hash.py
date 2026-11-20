import hashlib

from werkzeug.security import check_password_hash as _check_password_hash
from werkzeug.security import generate_password_hash as _generate_password_hash


PASSWORD_HASH_METHOD = (
    "pbkdf2:sha256:600000"
    if not hasattr(hashlib, "scrypt")
    else "scrypt"
)


def generate_password_hash(password):
    return _generate_password_hash(password, method=PASSWORD_HASH_METHOD)


def check_password_hash(stored_hash, password):
    return _check_password_hash(stored_hash, password)
