"""rclone "obscure" password encoding (AES-CTR with a fixed key).

OpenList stores crypt passwords as ``___Obfuscated___`` + obscure(plain).
The tool accepts both plaintext and OpenList/rclone exported values.
"""

import base64
import os

from .aes import aes_ctr_xor

OBFUSCATED_PREFIX = "___Obfuscated___"

_CRYPT_KEY = bytes((
    0x9C, 0x93, 0x5B, 0x48, 0x73, 0x0A, 0x55, 0x4D,
    0x6B, 0xFD, 0x7C, 0x63, 0xC8, 0x86, 0xA9, 0x2B,
    0xD3, 0x90, 0x19, 0x8E, 0xB8, 0x12, 0x8A, 0xFB,
    0xF4, 0xDE, 0x16, 0x2B, 0x8B, 0x95, 0xF6, 0x38,
))


def obscure(plain: str) -> str:
    """Encode a string the way ``rclone obscure`` / OpenList does."""
    raw = plain.encode("utf-8")
    iv = os.urandom(16)
    ct = aes_ctr_xor(_CRYPT_KEY, iv, raw)
    return base64.urlsafe_b64encode(iv + ct).decode("ascii").rstrip("=")


def reveal(obscured: str) -> str:
    """Decode a string produced by :func:`obscure`."""
    s = obscured.strip()
    pad = "=" * ((-len(s)) % 4)
    try:
        raw = base64.urlsafe_b64decode(s + pad)
    except Exception as exc:  # noqa: BLE001
        raise ValueError("不是有效的 rclone/OpenList 混淆值（base64 解码失败）") from exc
    if len(raw) < 16:
        raise ValueError("不是有效的 rclone/OpenList 混淆值（长度不足）")
    iv, body = raw[:16], raw[16:]
    try:
        return aes_ctr_xor(_CRYPT_KEY, iv, body).decode("utf-8")
    except Exception as exc:  # noqa: BLE001
        raise ValueError("不是有效的 rclone/OpenList 混淆值（解密失败）") from exc


def resolve_secret(value: str) -> str:
    """Turn a user supplied password/salt into the real plaintext.

    Values starting with ``___Obfuscated___`` (as stored in OpenList) or
    ``OBSCURED:`` are revealed; anything else is treated as plaintext.
    """
    if value is None:
        return ""
    if value.startswith(OBFUSCATED_PREFIX):
        return reveal(value[len(OBFUSCATED_PREFIX):])
    if value.startswith("OBSCURED:"):
        return reveal(value[len("OBSCURED:"):])
    return value
