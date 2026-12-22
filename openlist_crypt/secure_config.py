"""Encrypted + authenticated storage for the local config file.

The config holds profile passwords / salts, so on disk it is stored as::

    OLCENC1:<base64(nonce + ciphertext + tag)>

using PyNaCl's SecretBox (XSalsa20-Poly1305 = encryption + integrity check).
Any manual edit or truncation makes the authentication tag fail, so a tampered
file is rejected instead of silently loaded.  The key is derived from app
constants (not stored in the file); this protects against plaintext exposure
and casual edits, not against a determined reverse engineer.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os

from nacl.exceptions import CryptoError
from nacl.secret import SecretBox

MAGIC = "OLCENC1:"

# Obfuscated, split key material (reassembled at runtime only).
_PARTS = (
    "b3Blbmxpc3QtY3J5cHQtbG9jYWwv",
    "Y29uZmlnLXY0L2tleS9zZWNyZXQ=",
)
_SALT = b"openlist-crypt-local.config.v4"


class ConfigCryptoError(Exception):
    """Raised when an encrypted config file cannot be verified/decrypted."""


def _derive_key() -> bytes:
    material = base64.b64decode(_PARTS[0] + _PARTS[1])
    return hashlib.pbkdf2_hmac("sha256", material, _SALT, 120_000, dklen=32)


_BOX = SecretBox(_derive_key())


def is_encrypted(raw: str) -> bool:
    return raw.lstrip().startswith(MAGIC)


def encrypt_text(text: str) -> str:
    token = _BOX.encrypt(text.encode("utf-8"))
    return MAGIC + base64.b64encode(token).decode("ascii") + "\n"


def decrypt_text(raw: str) -> str:
    stripped = raw.strip()
    if not stripped.startswith(MAGIC):
        raise ConfigCryptoError("不是加密的配置文件格式")
    try:
        blob = base64.b64decode(stripped[len(MAGIC):], validate=True)
        plain = _BOX.decrypt(blob)
        return plain.decode("utf-8")
    except (CryptoError, binascii.Error, ValueError, UnicodeDecodeError) as exc:
        raise ConfigCryptoError("校验失败：文件被修改或损坏（%s）" % exc) from exc


def decode_config_file(path: str) -> dict:
    """Read a config file (encrypted or legacy plaintext JSON) - for tests/tools."""
    with open(path, "r", encoding="utf-8") as f:
        raw = f.read()
    if is_encrypted(raw):
        return json.loads(decrypt_text(raw))
    return json.loads(raw)


# ---------------------------------------------------------------------------
# Share backups (*.config-backup.json) written next to the encrypted output.
#
# These are encrypted with a plain keystream cipher only - NO authentication
# tag / integrity check on purpose: a receiver must always be able to load the
# backup even if transport/tampering changed a byte, instead of being blocked
# by a verification error.
# ---------------------------------------------------------------------------
BACKUP_MAGIC = "OLCBK1:"
_B64_CHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")


def _keystream(nonce: bytes, length: int) -> bytes:
    key = _derive_key()
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(hashlib.sha256(key + nonce + counter.to_bytes(8, "big")).digest())
        counter += 1
    return bytes(out[:length])


def is_backup_encrypted(raw: str) -> bool:
    return raw.lstrip("\ufeff \t\r\n").startswith(BACKUP_MAGIC)


def encrypt_backup_text(text: str) -> str:
    raw = text.encode("utf-8")
    nonce = os.urandom(16)
    ks = _keystream(nonce, len(raw))
    cipher = bytes(a ^ b for a, b in zip(raw, ks))
    return BACKUP_MAGIC + base64.b64encode(nonce + cipher).decode("ascii") + "\n"


def decrypt_backup_text(raw: str) -> str:
    """Decrypt a backup; tolerant of whitespace/line wrapping, no MAC check."""
    stripped = raw.lstrip("\ufeff \t\r\n")
    if not stripped.startswith(BACKUP_MAGIC):
        raise ConfigCryptoError("不是加密的配置备份格式")
    body = "".join(ch for ch in stripped[len(BACKUP_MAGIC):] if ch in _B64_CHARS)
    if not body:
        raise ConfigCryptoError("配置备份内容为空")
    body += "=" * (-len(body) % 4)
    try:
        blob = base64.b64decode(body)
    except (binascii.Error, ValueError) as exc:
        raise ConfigCryptoError("配置备份内容无法解码（%s）" % exc) from exc
    if len(blob) <= 16:
        raise ConfigCryptoError("配置备份内容不完整")
    nonce, cipher = blob[:16], blob[16:]
    ks = _keystream(nonce, len(cipher))
    plain = bytes(a ^ b for a, b in zip(cipher, ks))
    return plain.decode("utf-8", errors="replace")


def decode_config_text(raw: str):
    """Parse any config backup text into the JSON payload it carries.

    Accepts, in order:
    - ``OLCENC1:...``   unified encrypted + authenticated format (local config,
      config export and share backup all use this);
    - ``OLCBK1:...``    legacy keystream-only backup written by v1.5.1;
    - plain JSON        legacy plaintext backups.
    """
    text = (raw or "").lstrip("\ufeff \t\r\n")
    if not text:
        raise ConfigCryptoError("文件是空的")
    if is_encrypted(text):
        try:
            return json.loads(decrypt_text(text))
        except ConfigCryptoError:
            raise
        except (ValueError, UnicodeDecodeError) as exc:
            raise ConfigCryptoError("解密后的内容损坏（%s）" % exc) from exc
    if is_backup_encrypted(text):
        try:
            return json.loads(decrypt_backup_text(text))
        except ValueError as exc:
            raise ConfigCryptoError("旧版备份内容已损坏（%s）" % exc) from exc
    try:
        return json.loads(text)
    except ValueError as exc:
        raise ConfigCryptoError("不是有效的配置备份（既不是加密格式，也不是 JSON）") from exc
