"""OpenList / rclone compatible crypt cipher.

Format reference: rclone v1.75.2 ``backend/crypt/cipher.go`` (OpenList's
Crypt driver imports that package directly), plus rclone's ``eme`` and
``base32768`` implementations.

Compatibility summary
---------------------
* key derivation : scrypt(N=16384, r=8, p=1, dkLen=80) over password + salt
                   -> dataKey(32) | nameKey(32) | nameTweak(16)
* file contents  : b"RCLONE\\x00\\x00" + 24-byte nonce, then each 64 KiB
                   plaintext chunk is sealed with XSalsa20-Poly1305
                   (secretbox), nonce incremented (little-endian) per block;
                   each chunk carries a 16-byte Poly1305 tag.
* file names     : standard  -> PKCS#7 padded, AES-256-EME, then encoded
                   obfuscate -> rune rotation (weak obfuscation)
                   off       -> plain name + suffix
* directory names: encrypted only when directory_name_encryption is on
* name encoding  : base64 (raw URL-safe), base32 (lowercase base32hex) or
                   base32768 (SafeEncoding)
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import os
import re
import threading

from nacl import bindings as _nacl
from nacl.exceptions import CryptoError as _CryptoError

from .aes import AES
from .base32768 import SAFE as _BASE32768, Base32768Error
from .obscure import resolve_secret

# ---------------------------------------------------------------------------
# constants (mirrors rclone)
# ---------------------------------------------------------------------------
FILE_MAGIC = b"RCLONE\x00\x00"
FILE_MAGIC_SIZE = len(FILE_MAGIC)
FILE_NONCE_SIZE = 24
FILE_HEADER_SIZE = FILE_MAGIC_SIZE + FILE_NONCE_SIZE  # 32
BLOCK_HEADER_SIZE = 16  # Poly1305 tag
BLOCK_DATA_SIZE = 64 * 1024
BLOCK_SIZE = BLOCK_HEADER_SIZE + BLOCK_DATA_SIZE  # 65552

NAME_BLOCK_SIZE = 16
NAME_MAX_BYTES = 2048

DEFAULT_SALT = bytes((
    0xA8, 0x0D, 0xF4, 0x3A, 0x8F, 0xBD, 0x03, 0x08,
    0xA7, 0xCA, 0xB8, 0x3E, 0x58, 0x1F, 0x86, 0xB1,
))

FILENAME_ENCRYPTION_MODES = ("off", "standard", "obfuscate")
FILENAME_ENCODINGS = ("base64", "base32", "base32768")

_VERSION_RE = re.compile(r"-v\d{4}-\d{2}-\d{2}-\d{6}-\d{3}")
_VERSION_LEN = len("-v2006-01-02-150405.000")  # 24
_INT_RE = re.compile(r"[+-]?\d+")
_OBFUSCATE_QUOTE = "!"


class CryptError(Exception):
    """Any format / validation / wrong-password error."""


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------
def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _mult_by_two(value: bytes) -> bytes:
    """GF(2^128) multiplication by x as specified by EME-32."""
    out = bytearray(16)
    out[0] = ((value[0] << 1) & 0xFF) ^ (135 if value[15] & 0x80 else 0)
    for j in range(1, 16):
        out[j] = ((value[j] << 1) & 0xFF) + (value[j - 1] >> 7)
    return bytes(out)


def _pkcs7_pad(data: bytes, block: int = NAME_BLOCK_SIZE) -> bytes:
    n = block - (len(data) % block)
    return data + bytes((n,)) * n


def _pkcs7_unpad(data: bytes, block: int = NAME_BLOCK_SIZE) -> bytes:
    if not data or len(data) % block != 0:
        raise CryptError("bad PKCS#7 padding in encrypted name")
    n = data[-1]
    if n < 1 or n > block or data[-n:] != bytes((n,)) * n:
        raise CryptError("bad PKCS#7 padding in encrypted name (wrong password/salt or not an encrypted name)")
    return data[:-n]


def _eme_transform(aes: AES, tweak: bytes, data: bytes, decrypt: bool) -> bytes:
    """EME (ECB-Mix-ECB) wide-block transform, port of rfjakob/eme."""
    if len(tweak) != 16 or len(data) % 16 != 0:
        raise CryptError("EME: bad block/tweak size")
    m = len(data) // 16
    if m == 0 or m > 128:
        raise CryptError("EME: operates on 1..128 blocks, got %d" % m)
    op = aes.decrypt_block if decrypt else aes.encrypt_block

    # L_i = 2^i * AES(0), i = 1..m
    l_table = []
    li = aes.encrypt_block(b"\x00" * 16)
    for _ in range(m):
        li = _mult_by_two(li)
        l_table.append(li)

    c = bytearray(len(data))
    for j in range(m):
        ppj = _xor(data[j * 16:(j + 1) * 16], l_table[j])
        c[j * 16:(j + 1) * 16] = op(ppj)

    mp = bytearray(tweak)
    for j in range(m):
        mp = bytearray(_xor(bytes(mp), bytes(c[j * 16:(j + 1) * 16])))
    mp = bytes(mp)
    mc = op(mp)
    big_m = _xor(mp, mc)

    for j in range(1, m):
        big_m = _mult_by_two(big_m)
        c[j * 16:(j + 1) * 16] = _xor(bytes(c[j * 16:(j + 1) * 16]), big_m)

    ccc1 = _xor(mc, tweak)
    for j in range(1, m):
        ccc1 = _xor(ccc1, bytes(c[j * 16:(j + 1) * 16]))
    c[0:16] = ccc1

    for j in range(m):
        cj = op(bytes(c[j * 16:(j + 1) * 16]))
        c[j * 16:(j + 1) * 16] = _xor(cj, l_table[j])
    return bytes(c)


def _split_ext(name: str):
    """Emulate Go's path.Ext + rclone's splitExt (".file" -> base ".file")."""
    i = name.rfind(".")
    if i < 0:
        return name, ""
    base, ext = name[:i], name[i:]
    if ext != "" and base == "":
        base, ext = ext, ""
    return base, ext


def _version_match(name: str) -> bool:
    return _VERSION_RE.search(name) is not None


def _version_remove(name: str):
    """Return (version_string, name_without_version) or (None, name)."""
    base, ext = _split_ext(name)
    if len(base) < _VERSION_LEN:
        return None, name
    if base[-4] != "-":
        return None, name
    start = len(base) - _VERSION_LEN
    candidate = base[start:]
    if not _VERSION_RE.fullmatch(candidate):
        return None, name
    try:
        parsed = candidate[2:-4] + "." + candidate[-3:]
        datetime.datetime.strptime(parsed, "%Y-%m-%d-%H%M%S.%f")
    except ValueError:
        return None, name
    return candidate, base[:start] + ext


def _version_add(name: str, version: str) -> str:
    base, ext = _split_ext(name)
    return base + version + ext


def _nonce_increment(nonce: bytes) -> bytes:
    """Add one to a 24-byte little-endian integer (rclone's nonce.increment)."""
    b = bytearray(nonce)
    for i in range(len(b)):
        b[i] = (b[i] + 1) & 0xFF
        if b[i] != 0:
            break
    return bytes(b)


def _read_full(stream, size: int) -> bytes:
    """Read up to ``size`` bytes, looping until full or EOF."""
    first = stream.read(size)
    if not first or len(first) == size:
        return first
    chunks = [first]
    remaining = size - len(first)
    while remaining > 0:
        more = stream.read(remaining)
        if not more:
            break
        chunks.append(more)
        remaining -= len(more)
    return b"".join(chunks)


# ---------------------------------------------------------------------------
# filename encodings
# ---------------------------------------------------------------------------
class Base64Encoding:
    """base64.RawURLEncoding (no padding, URL-safe alphabet)."""

    @staticmethod
    def encode(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")

    @staticmethod
    def decode(text: str) -> bytes:
        if "=" in text:
            raise CryptError("bad base64 filename encoding (padding not allowed)")
        pad = "=" * ((-len(text)) % 4)
        try:
            return base64.urlsafe_b64decode(text + pad)
        except Exception as exc:  # noqa: BLE001
            raise CryptError("bad base64 filename encoding") from exc


class Base32Encoding:
    """Lowercase base32hex without padding (rclone's caseInsensitiveBase32Encoding)."""

    @staticmethod
    def encode(data: bytes) -> str:
        return base64.b32hexencode(data).decode("ascii").rstrip("=").lower()

    @staticmethod
    def decode(text: str) -> bytes:
        if text.endswith("="):
            raise CryptError("bad base32 filename encoding (padding not allowed)")
        pad = "=" * ((-len(text)) % 8)
        try:
            return base64.b32hexdecode(text.upper() + pad)
        except Exception as exc:  # noqa: BLE001
            raise CryptError("bad base32 filename encoding") from exc


class Base32768Encoding:
    @staticmethod
    def encode(data: bytes) -> str:
        return _BASE32768.encode(data)

    @staticmethod
    def decode(text: str) -> bytes:
        try:
            return _BASE32768.decode(text)
        except Base32768Error as exc:
            raise CryptError(str(exc)) from exc


_ENCODINGS = {
    "base64": Base64Encoding,
    "base32": Base32Encoding,
    "base32768": Base32768Encoding,
}


# ---------------------------------------------------------------------------
# the cipher
# ---------------------------------------------------------------------------
class Cipher:
    def __init__(
        self,
        password: str,
        salt: str = "",
        filename_encryption: str = "off",
        directory_name_encryption: bool = False,
        filename_encoding: str = "base64",
        encrypted_suffix: str = ".bin",
    ):
        mode = (filename_encryption or "off").strip().lower()
        if mode not in FILENAME_ENCRYPTION_MODES:
            raise CryptError("未知的文件名加密方式: %r" % filename_encryption)
        encoding = (filename_encoding or "base64").strip().lower()
        if encoding not in _ENCODINGS:
            raise CryptError("未知的文件名编码: %r" % filename_encoding)

        try:
            plain_password = resolve_secret(password or "")
            plain_salt = resolve_secret(salt or "")
        except ValueError as exc:
            raise CryptError(str(exc)) from exc

        self.mode = mode
        self.filename_encryption = mode
        self.directory_name_encryption = bool(directory_name_encryption)
        self.filename_encoding = encoding
        self._enc = _ENCODINGS[encoding]
        # mirrors rclone's setEncryptedSuffix
        suffix = encrypted_suffix if encrypted_suffix not in (None, "") else ".bin"
        if suffix.lower() == "none":
            self.encrypted_suffix = ""
        else:
            if not suffix.startswith("."):
                suffix = "." + suffix
            self.encrypted_suffix = suffix

        if plain_password == "":
            raise CryptError("主密码不能为空")
        self._plain_password = plain_password
        self._plain_salt = plain_salt
        self._derive_keys(plain_password, plain_salt)

    # -- keys ------------------------------------------------------------
    def _derive_keys(self, password: str, salt: str) -> None:
        salt_bytes = salt.encode("utf-8") if salt != "" else DEFAULT_SALT
        try:
            key = hashlib.scrypt(
                password.encode("utf-8"), salt=salt_bytes,
                n=16384, r=8, p=1, maxmem=128 * 1024 * 1024, dklen=80,
            )
        except (ValueError, MemoryError) as exc:
            raise CryptError("密钥派生失败: %s" % exc) from exc
        self.data_key = key[0:32]
        self.name_key = key[32:64]
        self.name_tweak = key[64:80]
        self._name_aes = AES(self.name_key)

    # -- diagnostics -----------------------------------------------------
    def variant(self, filename_encryption: str) -> "Cipher":
        """Return a cipher with another filename mode, reusing derived keys."""
        mode = (filename_encryption or "off").strip().lower()
        if mode not in FILENAME_ENCRYPTION_MODES:
            raise CryptError("未知的文件名加密方式: %r" % filename_encryption)
        other = object.__new__(Cipher)
        other.__dict__ = dict(self.__dict__)
        other.mode = mode
        other.filename_encryption = mode
        return other

    # -- segments --------------------------------------------------------
    def _encrypt_segment(self, plaintext: str) -> str:
        if plaintext == "":
            return ""
        if self.mode == "standard":
            padded = _pkcs7_pad(plaintext.encode("utf-8"))
            ct = _eme_transform(self._name_aes, self.name_tweak, padded, decrypt=False)
            return self._enc.encode(ct)
        return self._obfuscate_segment(plaintext)

    def _decrypt_segment(self, ciphertext: str) -> str:
        if ciphertext == "":
            return ""
        if self.mode == "standard":
            raw = self._enc.decode(ciphertext)
            if len(raw) % NAME_BLOCK_SIZE != 0:
                raise CryptError("not a multiple of blocksize")
            if len(raw) == 0:
                raise CryptError("too short after decode")
            if len(raw) > NAME_MAX_BYTES:
                raise CryptError("too long after decode")
            padded = _eme_transform(self._name_aes, self.name_tweak, raw, decrypt=True)
            plain = _pkcs7_unpad(padded)
            try:
                return plain.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise CryptError("bad decryption - utf-8 invalid") from exc
        return self._deobfuscate_segment(ciphertext)

    # -- obfuscate mode (weak) ------------------------------------------
    def _obfuscate_segment(self, plaintext: str) -> str:
        if plaintext == "":
            return ""
        try:
            plaintext.encode("utf-8")
        except UnicodeEncodeError:
            # invalid unicode: no rotation, mark with "!." (as rclone does)
            return "!." + plaintext

        dirsum = sum(ord(ch) for ch in plaintext) % 256
        out = [str(dirsum), "."]
        for b in self.name_key:
            dirsum += b

        for ch in plaintext:
            r = ord(ch)
            if ch == _OBFUSCATE_QUOTE:
                out.append("!!")
            elif "0" <= ch <= "9":
                thisdir = (dirsum % 9) + 1
                out.append(chr(ord("0") + (r - ord("0") + thisdir) % 10))
            elif ("A" <= ch <= "Z") or ("a" <= ch <= "z"):
                thisdir = dirsum % 25 + 1
                pos = r - ord("A")
                if pos >= 26:
                    pos -= 6
                pos = (pos + thisdir) % 52
                if pos >= 26:
                    pos += 6
                out.append(chr(ord("A") + pos))
            elif 0xA0 <= r <= 0xFF:
                thisdir = (dirsum % 95) + 1
                out.append(chr(0xA0 + (r - 0xA0 + thisdir) % 96))
            elif r >= 0x100:
                thisdir = (dirsum % 127) + 1
                base = r - (r % 256)
                new_rune = base + (r - base + thisdir) % 256
                if new_rune > 0x10FFFF or 0xD800 <= new_rune <= 0xDFFF:
                    out.append("!")
                    out.append(ch)
                else:
                    out.append(chr(new_rune))
            else:
                out.append(ch)
        return "".join(out)

    def _deobfuscate_segment(self, ciphertext: str) -> str:
        if ciphertext == "":
            return ""
        if "." not in ciphertext:
            raise CryptError("not an encrypted file - no '.' in obfuscated name")
        before, after = ciphertext.split(".", 1)
        if before == _OBFUSCATE_QUOTE:
            return after
        if not _INT_RE.fullmatch(before):
            raise CryptError("not an encrypted file - obfuscated prefix is not a number")
        dirsum = int(before)
        for b in self.name_key:
            dirsum += b

        out = []
        in_quote = False
        for ch in after:
            r = ord(ch)
            if in_quote:
                out.append(ch)
                in_quote = False
            elif ch == _OBFUSCATE_QUOTE:
                in_quote = True
            elif "0" <= ch <= "9":
                thisdir = (dirsum % 9) + 1
                nr = r - thisdir
                if nr < ord("0"):
                    nr += 10
                out.append(chr(nr))
            elif ("A" <= ch <= "Z") or ("a" <= ch <= "z"):
                thisdir = dirsum % 25 + 1
                pos = r - ord("A")
                if pos >= 26:
                    pos -= 6
                pos -= thisdir
                if pos < 0:
                    pos += 52
                if pos >= 26:
                    pos += 6
                out.append(chr(ord("A") + pos))
            elif 0xA0 <= r <= 0xFF:
                thisdir = (dirsum % 95) + 1
                nr = r - thisdir
                if nr < 0xA0:
                    nr += 96
                out.append(chr(nr))
            elif r >= 0x100:
                thisdir = (dirsum % 127) + 1
                base = r - (r % 256)
                nr = base + (r - base - thisdir)
                if nr < base:
                    nr += 256
                if nr <= 0x10FFFF and not (0xD800 <= nr <= 0xDFFF):
                    out.append(chr(nr))
                else:
                    out.append("\ufffd")
            else:
                out.append(ch)
        return "".join(out)

    # -- paths -----------------------------------------------------------
    def _encrypt_path(self, path: str, strip_version: bool) -> str:
        segments = path.split("/")
        last = len(segments) - 1
        out = []
        for i, seg in enumerate(segments):
            if not self.directory_name_encryption and i != last:
                out.append(seg)
                continue
            version = None
            if strip_version and i == last and _version_match(seg):
                ver, stripped = _version_remove(seg)
                if ver is not None and stripped != seg:
                    seg = stripped
                    version = ver
            seg = self._encrypt_segment(seg)
            if version is not None:
                seg = _version_add(seg, version)
            out.append(seg)
        return "/".join(out)

    def _decrypt_path(self, path: str, strip_version: bool) -> str:
        segments = path.split("/")
        last = len(segments) - 1
        out = []
        for i, seg in enumerate(segments):
            if not self.directory_name_encryption and i != last:
                out.append(seg)
                continue
            version = None
            if strip_version and i == last and _version_match(seg):
                ver, stripped = _version_remove(seg)
                if ver is not None and stripped != seg:
                    seg = stripped
                    version = ver
            seg = self._decrypt_segment(seg)
            if version is not None:
                seg = _version_add(seg, version)
            out.append(seg)
        return "/".join(out)

    def encrypt_file_name(self, name: str) -> str:
        """Encrypt a file path/name exactly like rclone's EncryptFileName."""
        if self.mode == "off":
            return name + self.encrypted_suffix
        return self._encrypt_path(name, strip_version=True)

    def decrypt_file_name(self, name: str) -> str:
        """Decrypt a file path/name exactly like rclone's DecryptFileName."""
        if self.mode == "off":
            suffix = self.encrypted_suffix
            remaining = len(name) - len(suffix)
            if remaining <= 0 or not name.endswith(suffix):
                raise CryptError("not an encrypted file - does not match suffix")
            decrypted = name[:remaining]
            if _version_match(decrypted):
                _, unversioned = _version_remove(decrypted)
                if unversioned == "":
                    raise CryptError("not an encrypted file - does not match suffix")
            return decrypted
        return self._decrypt_path(name, strip_version=True)

    def encrypt_dir_name(self, name: str) -> str:
        """Encrypt a directory path like rclone's EncryptDirName."""
        if self.mode == "off" or not self.directory_name_encryption:
            return name
        return self._encrypt_path(name, strip_version=False)

    def decrypt_dir_name(self, name: str) -> str:
        """Decrypt a directory path like rclone's DecryptDirName."""
        if self.mode == "off" or not self.directory_name_encryption:
            return name
        try:
            return self._decrypt_path(name, strip_version=False)
        except CryptError:
            # legacy rclone (<1.76) dir names with a version-like suffix
            base = name.rsplit("/", 1)[-1]
            if _version_match(base):
                try:
                    return self._decrypt_path(name, strip_version=True)
                except CryptError:
                    pass
            raise

    # -- content ---------------------------------------------------------
    @staticmethod
    def encrypted_size(plain_size: int) -> int:
        if plain_size <= 0:
            return FILE_HEADER_SIZE
        return plain_size + FILE_HEADER_SIZE + ((plain_size + BLOCK_DATA_SIZE - 1) // BLOCK_DATA_SIZE) * BLOCK_HEADER_SIZE

    @staticmethod
    def decrypted_size(enc_size: int) -> int:
        if enc_size < FILE_HEADER_SIZE:
            raise CryptError("file is too short to be encrypted")
        body = enc_size - FILE_HEADER_SIZE
        if body == 0:
            return 0
        blocks = (body + BLOCK_SIZE - 1) // BLOCK_SIZE
        return body - blocks * BLOCK_HEADER_SIZE

    def encrypt_stream(self, fin, fout, on_plain=None, cancel: threading.Event | None = None) -> int:
        """Encrypt binary stream ``fin`` into ``fout``; returns plaintext bytes."""
        nonce = os.urandom(FILE_NONCE_SIZE)
        fout.write(FILE_MAGIC + nonce)
        total = 0
        while True:
            if cancel is not None and cancel.is_set():
                raise CryptError("已取消")
            block = _read_full(fin, BLOCK_DATA_SIZE)
            if not block:
                break
            sealed = _nacl.crypto_secretbox(block, nonce, self.data_key)
            fout.write(sealed)
            total += len(block)
            if on_plain is not None:
                on_plain(len(block))
            nonce = _nonce_increment(nonce)
        return total

    def decrypt_stream(self, fin, fout, on_plain=None, cancel: threading.Event | None = None) -> int:
        """Decrypt binary stream ``fin`` into ``fout``; returns plaintext bytes."""
        header = _read_full(fin, FILE_HEADER_SIZE)
        if len(header) < FILE_HEADER_SIZE:
            raise CryptError("file is too short to be encrypted")
        if header[:FILE_MAGIC_SIZE] != FILE_MAGIC:
            raise CryptError("not an encrypted file - bad magic string")
        nonce = header[FILE_MAGIC_SIZE:]
        total = 0
        while True:
            if cancel is not None and cancel.is_set():
                raise CryptError("已取消")
            block = _read_full(fin, BLOCK_SIZE)
            if not block:
                break
            if len(block) < BLOCK_HEADER_SIZE + 1:
                raise CryptError("file has truncated block header")
            try:
                # A block IS the secretbox output: 16-byte Poly1305 tag + ciphertext
                plain = _nacl.crypto_secretbox_open(block, nonce, self.data_key)
            except (_CryptoError, ValueError) as exc:
                raise CryptError("failed to authenticate decrypted block - bad password/salt or corrupted file") from exc
            fout.write(plain)
            total += len(plain)
            if on_plain is not None:
                on_plain(len(plain))
            nonce = _nonce_increment(nonce)
        return total

    def encrypt_bytes(self, data: bytes) -> bytes:
        import io
        out = io.BytesIO()
        self.encrypt_stream(io.BytesIO(data), out)
        return out.getvalue()

    def decrypt_bytes(self, data: bytes) -> bytes:
        import io
        out = io.BytesIO()
        self.decrypt_stream(io.BytesIO(data), out)
        return out.getvalue()

    # -- introspection ---------------------------------------------------
    def public_config(self) -> dict:
        """Config without secrets (safe to echo back / show in UI)."""
        return {
            "filename_encryption": self.mode,
            "directory_name_encryption": self.directory_name_encryption,
            "filenames_encoding": self.filename_encoding,
            "suffix": self.encrypted_suffix,
        }


def mode_label(value: str) -> str:
    return {"off": "关闭", "standard": "标准", "obfuscate": "混淆"}.get(value, value)
