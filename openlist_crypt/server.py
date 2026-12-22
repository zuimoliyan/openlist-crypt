"""Local HTTP server + JSON API for the OpenList Crypt local tool.

Everything is served on 127.0.0.1 only.  A random per-launch token is
injected into the page and required on every ``/api/*`` call, so other
local processes / web pages cannot drive the tool.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import secrets
import sys
import tempfile
import threading
import time
import traceback
import uuid
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import __version__
from .cipher import FILENAME_ENCODINGS, FILENAME_ENCRYPTION_MODES, Cipher, CryptError
from .defaults import DEFAULT_OP, DEFAULT_PROFILE
from .native_picker import PickerError, pick_paths as _native_pick
from . import ops
from . import secure_config

APP_NAME = "OpenListCryptLocal"
STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")

MAX_BODY = 4 * 1024 * 1024

# Portable mode (frozen exe): config + log live next to the exe itself, so the
# exe and its config can be copied / moved together.  Runtime-only state
# (single-instance lock, instance.json) goes to %TEMP% to keep the folder clean.
PORTABLE_CONFIG_NAME = APP_NAME + ".config.json"
PORTABLE_LOG_NAME = APP_NAME + ".log"

# Log housekeeping: on startup a log larger than 2 MB is rotated to ``.log.old``;
# once that backup is older than 7 days it is deleted automatically (checked at
# startup and hourly while the program keeps running).
LOG_ROTATE_BYTES = 2 * 1024 * 1024
LOG_OLD_MAX_AGE_DAYS = 7
LOG_OLD_CHECK_INTERVAL = 3600.0


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _appdata_dir() -> str:
    base = os.path.join(os.environ.get("APPDATA") or os.path.expanduser("~"), APP_NAME)
    os.makedirs(base, exist_ok=True)
    return base


def resolve_data_dir() -> tuple:
    """Return ``(data_dir, mode)``; mode is "override" | "portable" | "appdata"."""
    override = os.environ.get("OLC_DATA_DIR")
    if override:
        os.makedirs(override, exist_ok=True)
        return override, "override"
    if getattr(sys, "frozen", False):
        exe_dir = os.path.dirname(os.path.abspath(sys.executable))
        probe = os.path.join(exe_dir, ".olc-write-probe")
        try:
            with open(probe, "wb") as f:
                f.write(b"ok")
            os.remove(probe)
            return exe_dir, "portable"
        except OSError:
            pass
    return _appdata_dir(), "appdata"


def app_data_dir() -> str:
    """Backwards-compatible helper: directory used to store config + log."""
    return resolve_data_dir()[0]


def _portable_state_dir(data_dir: str) -> str:
    key = hashlib.sha1(os.path.normcase(os.path.abspath(data_dir)).encode("utf-8")).hexdigest()[:12]
    d = os.path.join(tempfile.gettempdir(), APP_NAME, key)
    os.makedirs(d, exist_ok=True)
    return d


def _now_iso() -> str:
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _human(n: int) -> str:
    units = ["B", "KB", "MB", "GB", "TB"]
    v = float(n)
    for u in units:
        if v < 1024 or u == units[-1]:
            return ("%d %s" % (int(v), u)) if u == "B" else ("%.1f %s" % (v, u))
        v /= 1024.0
    return "%d B" % n


def _clean_user_path(text: str) -> str:
    p = (text or "").strip().strip('"').strip("'")
    if not p:
        return ""
    p = os.path.expandvars(os.path.expanduser(p))
    return p


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


# ---------------------------------------------------------------------------
# log
# ---------------------------------------------------------------------------
class SessionLog:
    def __init__(self, file_path: str):
        self.file_path = file_path
        self.lock = threading.Lock()
        self.entries: list[dict] = []

    def add(self, level: str, message: str) -> None:
        now = datetime.datetime.now()
        entry = {
            "time": now.strftime("%H:%M:%S"),
            "date": now.strftime("%Y-%m-%d"),
            "level": level,
            "msg": message,
        }
        line = "%s %s [%s] %s\n" % (entry["date"], entry["time"], level.upper(), message)
        with self.lock:
            self.entries.append(entry)
            if len(self.entries) > 8000:
                self.entries = self.entries[-6000:]
            try:
                with open(self.file_path, "a", encoding="utf-8") as f:
                    f.write(line)
            except OSError:
                pass

    def snapshot(self) -> list[dict]:
        with self.lock:
            return [dict(e) for e in self.entries]

    def export_text(self) -> str:
        with self.lock:
            entries = list(self.entries)
        header = [
            "OpenList Crypt 本地加密工具 v%s 日志" % __version__,
            "导出时间：%s" % _now_iso(),
            "=" * 60,
        ]
        lines = ["%s %s [%s] %s" % (e["date"], e["time"], e["level"].upper(), e["msg"]) for e in entries]
        return "\n".join(header + lines) + "\n"


# ---------------------------------------------------------------------------
# config store (profiles -> config.json)
# ---------------------------------------------------------------------------
# Since schema v3 a profile is the complete scheme: name / password / salt AND
# the 4 crypt parameters.  The encrypt / decrypt pages edit the active profile's
# parameters directly, so a profile can be exported / shared / imported as a
# whole.  Legacy v1/v2 files (where profiles only carried secrets and the 4
# parameters lived in a separate ``ops`` block) are migrated on load.
OP_KEYS = ("filename_encryption", "directory_name_encryption", "encrypted_suffix", "filename_encoding")


def _truthy(value) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return bool(value)


def _normalize_suffix(raw) -> str:
    suffix = str(raw if raw is not None else ".bin").strip()
    if suffix.lower() == "none":
        return "none"
    if not suffix:
        return ".bin"
    if not suffix.startswith("."):
        suffix = "." + suffix
    return suffix


def _normalize_op(raw, base: dict | None = None) -> dict:
    """Lenient normalization used when loading persisted settings."""
    base = base or DEFAULT_OP
    out = {
        "filename_encryption": base["filename_encryption"],
        "directory_name_encryption": bool(base["directory_name_encryption"]),
        "encrypted_suffix": base["encrypted_suffix"],
        "filename_encoding": base["filename_encoding"],
    }
    if not isinstance(raw, dict):
        return out
    mode = str(raw.get("filename_encryption") if raw.get("filename_encryption") is not None else out["filename_encryption"]).strip().lower()
    if mode in FILENAME_ENCRYPTION_MODES:
        out["filename_encryption"] = mode
    enc = str(raw.get("filename_encoding") if raw.get("filename_encoding") is not None else out["filename_encoding"]).strip().lower()
    if enc in FILENAME_ENCODINGS:
        out["filename_encoding"] = enc
    if raw.get("encrypted_suffix") is not None:
        out["encrypted_suffix"] = _normalize_suffix(raw.get("encrypted_suffix"))
    if raw.get("directory_name_encryption") is not None:
        out["directory_name_encryption"] = _truthy(raw.get("directory_name_encryption"))
    return out


def _validate_op_settings(payload: dict, base: dict | None = None) -> dict:
    """Strict validation for settings coming from the UI / API."""
    if not isinstance(payload, dict):
        payload = {}
    base = base or DEFAULT_OP

    def pick(key):
        return payload[key] if key in payload else base.get(key, DEFAULT_OP[key])

    out = {}
    mode = str(pick("filename_encryption") or "off").strip().lower()
    if mode not in FILENAME_ENCRYPTION_MODES:
        raise ApiError(400, "文件名加密方式无效")
    out["filename_encryption"] = mode
    enc = str(pick("filename_encoding") or "base64").strip().lower()
    if enc not in FILENAME_ENCODINGS:
        raise ApiError(400, "文件名编码无效")
    out["filename_encoding"] = enc
    suffix = _normalize_suffix(pick("encrypted_suffix"))
    if suffix.lower() != "none":
        if len(suffix) < 2 or any(ch in suffix for ch in '/\\:*?"<>| '):
            raise ApiError(400, "加密后缀格式不正确，应为以点开头的字符串，例如 .bin")
    out["encrypted_suffix"] = suffix
    out["directory_name_encryption"] = _truthy(pick("directory_name_encryption"))
    return out


def _op_of(profile: dict) -> dict:
    """The 4 crypt parameters of a profile in canonical key order."""
    return {
        "filename_encryption": profile["filename_encryption"],
        "directory_name_encryption": profile["directory_name_encryption"],
        "encrypted_suffix": profile["encrypted_suffix"],
        "filename_encoding": profile["filename_encoding"],
    }


def _is_builtin_profile(profile) -> bool:
    """True for the built-in default profile (it can never be edited/deleted)."""
    if not isinstance(profile, dict):
        return False
    if profile.get("builtin"):
        return True
    return (profile.get("id") == DEFAULT_PROFILE["id"]
            or str(profile.get("name", "")).strip() == DEFAULT_PROFILE["name"])


class Store:
    def __init__(self, path: str, log: SessionLog):
        self.path = path
        self.log = log
        self.lock = threading.RLock()
        self._migrated = False
        self._was_plaintext = False
        self.data = self._load()
        if self._migrated:
            try:
                self._save()
                if self._was_plaintext:
                    self.log.add("info", "检测到旧版明文配置文件，已自动迁移为加密存储（带完整性校验）")
            except OSError:
                pass

    def _load(self) -> dict:
        data = None
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                raw = f.read()
        except FileNotFoundError:
            data = {}
        except (OSError, UnicodeDecodeError) as exc:
            self.log.add("warn", "读取配置文件失败，已使用内置默认配置重新开始：%s" % exc)
            data = {}

        if data is None:
            if secure_config.is_encrypted(raw or ""):
                # encrypted v4 file: verify authentication tag before trusting it
                try:
                    parsed = json.loads(secure_config.decrypt_text(raw))
                    if not isinstance(parsed, dict) or not isinstance(parsed.get("profiles"), list):
                        raise ValueError("bad config structure")
                    data = parsed
                except Exception as exc:  # noqa: BLE001
                    backup = self.path + ".broken"
                    try:
                        os.replace(self.path, backup)
                    except OSError:
                        pass
                    self.log.add("error", "配置文件校验失败（文件可能被修改或损坏），已备份为 %s 并以默认配置重新开始：%s"
                                 % (os.path.basename(backup), exc))
                    data = {}
            else:
                # legacy plaintext JSON (v1-v3): parse once, then re-save encrypted
                try:
                    parsed = json.loads(raw or "")
                    if not isinstance(parsed, dict) or not isinstance(parsed.get("profiles"), list):
                        raise ValueError("bad config structure")
                    data = parsed
                    self._was_plaintext = True
                except Exception as exc:  # noqa: BLE001
                    backup = self.path + ".broken"
                    try:
                        os.replace(self.path, backup)
                    except OSError:
                        pass
                    self.log.add("warn", "配置文件损坏，已备份为 %s 并重新开始：%s" % (os.path.basename(backup), exc))
                    data = {}

        data.setdefault("version", 1)
        data.setdefault("profiles", [])
        data.setdefault("active_id", "")
        raw_profiles = [p for p in data["profiles"] if isinstance(p, dict)]

        # The built-in default profile is never persisted: drop any copy found in
        # the file (v1-v4) and rebuild it below from compiled-in constants.
        migrated = bool(self._was_plaintext)
        legacy_default = None
        profiles = []
        for p in raw_profiles:
            if _is_builtin_profile(p):
                if legacy_default is None:
                    legacy_default = p
                migrated = True
                continue
            profiles.append(p)

        # migration v1/v2 -> v3: every profile carries the 4 crypt parameters.
        # Profiles that do not have them yet get the built-in defaults (standard /
        # directory names encrypted / base64 / .bin); the old separate ``ops``
        # block is dropped because the active profile is now the single source.
        for p in profiles:
            if any(k not in p for k in OP_KEYS):
                migrated = True
            op = _normalize_op(p)
            for k in OP_KEYS:
                p[k] = op[k]
        if "ops" in data:
            data.pop("ops", None)
            migrated = True
        if data.get("version") != 4:
            data["version"] = 4
            migrated = True

        # Built-in default: name / password / salt / 4 params always come from the
        # code constants, so manually editing the config file cannot change it.
        now = _now_iso()
        created = str(data.get("default_created_at") or (legacy_default or {}).get("created_at") or now)
        updated = str(data.get("default_updated_at") or (legacy_default or {}).get("updated_at") or created)
        data["default_created_at"] = created
        data["default_updated_at"] = updated
        prof = {
            "id": DEFAULT_PROFILE["id"],
            "name": DEFAULT_PROFILE["name"],
            "password": DEFAULT_PROFILE["password"],
            "salt": DEFAULT_PROFILE["salt"],
            "builtin": True,
            "created_at": created,
            "updated_at": updated,
        }
        for k in OP_KEYS:
            prof[k] = DEFAULT_PROFILE[k]
        profiles.insert(0, prof)
        data["profiles"] = profiles
        if not data.get("default_seeded"):
            data["default_seeded"] = True
            migrated = True
        if data.get("active_id") not in [p.get("id") for p in profiles]:
            data["active_id"] = prof["id"]
            migrated = True
        self._migrated = migrated
        return data

    def _save(self) -> None:
        with self.lock:
            payload = {
                "version": 4,
                "default_seeded": True,
                "active_id": self.data.get("active_id", ""),
                "profiles": [dict(p) for p in self.data.get("profiles", [])
                             if not _is_builtin_profile(p)],
                "default_created_at": self.data.get("default_created_at", ""),
                "default_updated_at": self.data.get("default_updated_at", ""),
            }
            text = json.dumps(payload, ensure_ascii=False, indent=2)
            blob = secure_config.encrypt_text(text)
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8", newline="\n") as f:
                f.write(blob)
            os.replace(tmp, self.path)

    # -- queries ---------------------------------------------------------
    def list_profiles(self) -> list:
        with self.lock:
            return [dict(p) for p in self.data["profiles"]]

    def get_profile(self, pid: str):
        with self.lock:
            for p in self.data["profiles"]:
                if p.get("id") == pid:
                    return dict(p)
        return None

    def active_id(self) -> str:
        with self.lock:
            ids = [p.get("id") for p in self.data["profiles"]]
            if self.data.get("active_id") not in ids:
                self.data["active_id"] = ids[0] if ids else ""
                self._save()
            return self.data["active_id"]

    # -- mutations -------------------------------------------------------
    def update_profile_params(self, pid: str, payload: dict) -> dict:
        """Update the 4 crypt parameters of one profile (edited on the encrypt /
        decrypt pages).  Only the provided keys change; the rest are kept."""
        with self.lock:
            profile = next((p for p in self.data["profiles"] if p.get("id") == pid), None)
            if profile is None:
                raise ApiError(404, "配置不存在")
            if _is_builtin_profile(profile):
                raise ApiError(400, "「默认配置」是内置配置，不允许修改；如需自定义请新建配置")
            base = _op_of(profile)
            if not isinstance(payload, dict):
                raise ApiError(400, "加密参数格式无效")
            settings = _validate_op_settings(payload, base)
            for k in OP_KEYS:
                profile[k] = settings[k]
            profile["updated_at"] = _now_iso()
            self._save()
            return dict(profile)

    def save_profile(self, payload: dict) -> dict:
        with self.lock:
            existing = {p.get("id"): p for p in self.data["profiles"]}
            old = existing.get(str(payload.get("id") or "")) if payload.get("id") else None
            if old is not None and _is_builtin_profile(old):
                raise ApiError(400, "「默认配置」是内置配置，不允许修改；如需自定义请新建配置")
            fallback = _op_of(old) if old else None
            profile = _validate_profile(payload, fallback)
            pid = profile.get("id") or uuid.uuid4().hex[:12]
            profile["id"] = pid
            for other in self.data["profiles"]:
                if other.get("id") != pid and other.get("name", "").strip().lower() == profile["name"].lower():
                    raise ApiError(400, "已存在同名配置「%s」，请换一个名字" % profile["name"])
            profile["created_at"] = old.get("created_at") if old else _now_iso()
            profile["updated_at"] = _now_iso()
            if old:
                self.data["profiles"] = [profile if p.get("id") == pid else p for p in self.data["profiles"]]
            else:
                self.data["profiles"].append(profile)
            if old is None or self.data.get("active_id") not in [p.get("id") for p in self.data["profiles"]]:
                # a newly created profile becomes the current one
                self.data["active_id"] = pid
            self._save()
            return dict(profile)

    def delete_profile(self, pid: str) -> None:
        with self.lock:
            target = next((p for p in self.data["profiles"] if p.get("id") == pid), None)
            if target is not None and _is_builtin_profile(target):
                raise ApiError(400, "「默认配置」是内置配置，不允许删除")
            self.data["profiles"] = [p for p in self.data["profiles"] if p.get("id") != pid]
            if self.data.get("active_id") == pid:
                self.data["active_id"] = self.data["profiles"][0]["id"] if self.data["profiles"] else ""
            self._save()

    def set_active(self, pid: str) -> None:
        with self.lock:
            if pid not in [p.get("id") for p in self.data["profiles"]]:
                raise ApiError(404, "配置不存在")
            self.data["active_id"] = pid
            self._save()

    def import_profiles(self, items: list) -> dict:
        ok, failed = 0, []
        with self.lock:
            for idx, raw in enumerate(items):
                try:
                    if not isinstance(raw, dict):
                        raise ApiError(400, "不是配置对象")
                    raw_pid = str(raw.get("id") or "")
                    old = next((p for p in self.data["profiles"] if p.get("id") == raw_pid), None) if raw_pid else None
                    if old is not None and _is_builtin_profile(old):
                        raise ApiError(400, "「默认配置」是内置配置，不允许修改")
                    profile = _validate_profile(raw, _op_of(old) if old else None)
                    pid = profile.get("id")
                    names = [p for p in self.data["profiles"]
                             if p.get("name", "").strip().lower() == profile["name"].lower()
                             and p.get("id") != pid]
                    if names:
                        profile["name"] = "%s（导入）" % profile["name"]
                    if old:
                        profile["created_at"] = old.get("created_at", _now_iso())
                        profile["updated_at"] = _now_iso()
                        self.data["profiles"] = [profile if p.get("id") == pid else p for p in self.data["profiles"]]
                    else:
                        profile["id"] = pid or uuid.uuid4().hex[:12]
                        profile["created_at"] = profile.get("created_at") or _now_iso()
                        profile["updated_at"] = _now_iso()
                        self.data["profiles"].append(profile)
                    ok += 1
                except Exception as exc:  # noqa: BLE001
                    failed.append("第 %d 项：%s" % (idx + 1, exc))
            if self.data.get("active_id") not in [p.get("id") for p in self.data["profiles"]]:
                self.data["active_id"] = self.data["profiles"][0]["id"] if self.data["profiles"] else ""
            self._save()
        return {"imported": ok, "failed": failed}


def _validate_profile(payload: dict, fallback_op: dict | None = None) -> dict:
    name = str(payload.get("name") or "").strip()
    if not name:
        raise ApiError(400, "请填写配置名称")
    if len(name) > 60:
        raise ApiError(400, "配置名称过长（最多 60 个字符）")
    password = str(payload.get("password") or "")
    salt = str(payload.get("salt") or "")
    # Constructing the cipher validates password/salt (non-empty, obfuscated values).
    try:
        Cipher(password, salt)
    except CryptError as exc:
        raise ApiError(400, str(exc)) from exc
    settings = _validate_op_settings({k: payload[k] for k in OP_KEYS if k in payload},
                                     fallback_op or DEFAULT_OP)
    out = {
        "id": payload.get("id") or "",
        "name": name,
        "password": password,
        "salt": salt,
    }
    for k in OP_KEYS:
        out[k] = settings[k]
    return out


def _extract_share_profile(data) -> dict:
    """Extract the temporary decryption profile from an uploaded config backup.

    Accepts the share backup written next to an encryption output (which carries
    ``encrypt_profile`` = the exact scheme used for that encryption), a regular
    config export (``profiles`` + ``active_id``), a plain list of profiles, or a
    single profile object.  Nothing here touches the user's own profile store.
    """
    candidates: list = []
    active_id = ""
    encrypt_profile = None
    if isinstance(data, list):
        candidates = data
    elif isinstance(data, dict):
        if isinstance(data.get("encrypt_profile"), dict):
            encrypt_profile = data["encrypt_profile"]
        if isinstance(data.get("profiles"), list):
            candidates = data["profiles"]
            active_id = str(data.get("active_id") or "")
        if not candidates and encrypt_profile is None and ("password" in data or "salt" in data):
            candidates = [data]
    else:
        raise ApiError(400, "配置备份文件格式不正确：无法识别其中的配置")

    source = None
    if encrypt_profile is not None:
        source = dict(encrypt_profile)
        if not str(source.get("name") or "").strip():
            named = next((p for p in candidates if isinstance(p, dict)
                          and p.get("password") == source.get("password")
                          and p.get("salt") == source.get("salt")), None) or {}
            source["name"] = str(named.get("name") or "").strip() or "分享配置"
    else:
        if active_id:
            source = next((p for p in candidates
                           if isinstance(p, dict) and str(p.get("id") or "") == active_id), None)
        if source is None:
            source = next((p for p in candidates if isinstance(p, dict)), None)
    if not isinstance(source, dict):
        raise ApiError(400, "配置备份里没有可用的配置")
    payload = dict(source)
    if not str(payload.get("name") or "").strip():
        payload["name"] = "分享配置"
    try:
        profile = _validate_profile(payload)
    except ApiError as exc:
        raise ApiError(400, "配置备份无效：%s" % exc.message) from exc
    profile["id"] = ""
    return profile


def _load_backup_text(raw: str):
    """Parse an encrypted config backup (same format as the local config) or a
    legacy plaintext JSON backup into its payload object."""
    try:
        return secure_config.decode_config_text(raw)
    except secure_config.ConfigCryptoError as exc:
        raise ApiError(400, "配置备份无法读取：%s" % exc) from exc


def _backup_import_items(payload) -> list:
    """Extract the profiles list from a decoded backup (share backup, config
    export, plain list or a single profile object)."""
    if isinstance(payload, list):
        items = payload
    elif isinstance(payload, dict):
        if isinstance(payload.get("profiles"), list):
            items = payload["profiles"]
        elif "password" in payload or "salt" in payload:
            items = [payload]
        else:
            items = None
    else:
        items = None
    if not isinstance(items, list):
        raise ApiError(400, "备份文件格式不正确：缺少 profiles 列表")
    return items


_BUILTIN_CRYPT: Cipher | None = None


def _builtin_crypt() -> Cipher:
    """Cipher built from the compiled-in default profile (cached)."""
    global _BUILTIN_CRYPT
    if _BUILTIN_CRYPT is None:
        _BUILTIN_CRYPT = Cipher(
            DEFAULT_PROFILE["password"], DEFAULT_PROFILE["salt"],
            DEFAULT_PROFILE["filename_encryption"], DEFAULT_PROFILE["directory_name_encryption"],
            DEFAULT_PROFILE["filename_encoding"], DEFAULT_PROFILE["encrypted_suffix"])
    return _BUILTIN_CRYPT


def _scheme_is_builtin_default(cipher: Cipher) -> bool:
    """True when the task's effective crypt scheme equals the built-in default
    profile (same password/salt -> same derived keys, same 4 params)."""
    b = _builtin_crypt()
    if (cipher.data_key != b.data_key or cipher.name_key != b.name_key
            or cipher.name_tweak != b.name_tweak):
        return False
    if cipher.mode != b.mode or cipher.directory_name_encryption != b.directory_name_encryption:
        return False
    if cipher.filename_encoding != b.filename_encoding:
        return False
    if cipher.mode == "off" and cipher.encrypted_suffix != b.encrypted_suffix:
        return False
    return True


def _backup_file_path(dest: str) -> str:
    """Where the optional config backup is written: inside the output folder,
    at the same level as the output files, named after the output folder."""
    root = os.path.abspath(dest)
    name = os.path.basename(root.rstrip("\\/")) or APP_NAME
    stamp = datetime.date.today().strftime("%Y-%m-%d")
    return os.path.join(root, "%s.%s.config-backup.json" % (name, stamp))


# ---------------------------------------------------------------------------
# tasks
# ---------------------------------------------------------------------------
class Task(ops.NullHooks):
    def __init__(self, kind: str, profile: dict, settings: dict, sources: list, dest: str, overwrite: bool,
                 session_log: SessionLog, backup_payload: dict | None = None, backup_forced: bool = False):
        self.id = uuid.uuid4().hex[:10]
        self.kind = kind  # "encrypt" | "decrypt"
        self.profile = profile
        self.settings = settings
        self.sources = sources
        self.dest = dest
        self.overwrite = overwrite
        self.session_log = session_log
        self.backup_payload = backup_payload
        self.backup_file = ""
        self.backup_forced = bool(backup_forced)
        self.state = "starting"
        self.error = ""
        self.summary = None
        self.files_total = 0
        self.files_done = 0
        self.bytes_total = 0
        self.bytes_done = 0
        self.current = ""
        self.started_at = time.time()
        self.finished_at = None
        self.cancel_event = threading.Event()
        self.lock = threading.Lock()
        self.logs: list[dict] = []
        self._log_seq = 0
        self.thread = threading.Thread(target=self._run, name="olc-task-" + self.id, daemon=True)

    # -- hooks -----------------------------------------------------------
    def log(self, message: str, level: str = "info") -> None:
        self._append_log(level, message)

    def _append_log(self, level: str, message: str) -> None:
        entry = {"seq": self._log_seq + 1, "time": datetime.datetime.now().strftime("%H:%M:%S"),
                 "level": level, "msg": message}
        with self.lock:
            self._log_seq += 1
            entry["seq"] = self._log_seq
            self.logs.append(entry)
        self.session_log.add(level, "[%s] %s" % (self.kind, message))

    def bytes_add(self, n: int) -> None:
        self.bytes_done += n

    def file_status(self, text: str) -> None:
        self.current = text

    def file_done(self) -> None:
        self.files_done += 1
        self.current = ""

    # -- lifecycle -------------------------------------------------------
    def start(self) -> None:
        self.thread.start()

    def cancel(self) -> None:
        self.cancel_event.set()

    def _run(self) -> None:
        kind_cn = "加密" if self.kind == "encrypt" else "解密"
        try:
            self.state = "running"
            p = self.profile
            s = self.settings
            cipher = Cipher(p["password"], p.get("salt", ""), s["filename_encryption"],
                            s.get("directory_name_encryption", False), s["filename_encoding"],
                            s.get("encrypted_suffix", ".bin"))
            self._append_log("info", "开始%s · 配置「%s」· 方式=%s · 目录加密=%s · 编码=%s · 后缀=%s" % (
                kind_cn, p["name"], s["filename_encryption"], "启用" if s.get("directory_name_encryption") else "禁用",
                s["filename_encoding"], s.get("encrypted_suffix", ".bin")))
            self._append_log("info", "源：%s" % "；".join(self.sources))
            self._append_log("info", "输出目录：%s" % self.dest)
            has_folder_src = any(os.path.isdir(s) for s in self.sources)
            if has_folder_src:
                self._append_log("info", "选择的文件夹会连同文件夹本身（加密后的目录名）一起%s到输出目录" % kind_cn)

            if self.kind == "encrypt":
                ops.validate_encrypt_dest(self.sources, self.dest, cipher)
            items = ops.scan_sources(self.sources, self)
            files = [it for it in items if it["kind"] == "file"]
            self.files_total = len(files)
            if self.kind == "encrypt":
                self.bytes_total = sum(it["size"] for it in files)
            else:
                total = 0
                for it in files:
                    try:
                        total += Cipher.decrypted_size(it["size"])
                    except CryptError:
                        total += it["size"]
                self.bytes_total = total
            self._append_log("info", "共 %d 个文件，%d 个目录，合计 %s" % (self.files_total, len(items) - len(files), _human(self.bytes_total)))

            if self.kind == "encrypt":
                summary = ops.encrypt_items(cipher, items, self.dest, self.overwrite, self, self.cancel_event)
                if self.backup_payload:
                    self._write_backup()
            else:
                summary = ops.decrypt_items(cipher, items, self.dest, self.overwrite, self, self.cancel_event)

            self.summary = summary
            self.state = "done"
            self._append_log("warn" if summary["failed"] else "info", "%s完成：成功 %d 个文件（%s），跳过 %d 个，失败 %d 个" % (
                kind_cn, summary["files"], _human(summary["bytes"]), summary["skipped"], summary["failed"]))
        except ops.OperationCancelled:
            self.state = "cancelled"
            self._append_log("warn", "任务已取消，已完成的文件会保留，未完成的临时文件已清理")
        except Exception as exc:  # noqa: BLE001
            self.state = "error"
            self.error = str(exc)
            self._append_log("error", "任务失败：%s" % exc)
            self.session_log.add("debug", traceback.format_exc())
        finally:
            self.finished_at = time.time()

    def _write_backup(self) -> None:
        """Write the 'backup current encryption config' file inside the output dir.

        Content is encrypted (simple keystream, no integrity check) so the file
        never holds plaintext passwords; any copy of the app can decrypt it.
        """
        path = _backup_file_path(self.dest)
        try:
            text = json.dumps(self.backup_payload, ensure_ascii=False, indent=2)
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write(secure_config.encrypt_text(text))
        except OSError as exc:
            self._append_log("error", "写入配置备份失败：%s" % exc)
            return
        self.backup_file = path
        if self.backup_forced:
            self._append_log("warn", "当前加密方案与内置「默认配置」不一致，已自动生成配置备份（接收方加载该备份后才能解密）")
        count = len(self.backup_payload.get("profiles") or [])
        self._append_log("info", "已备份当前全部配置（%d 个配置）到：%s" % (count, path))
        self._append_log("info", "配置备份内容已加密（与本机配置相同的加密与校验方式），接收方加载时自动解密")

    # -- snapshot --------------------------------------------------------
    def snapshot(self, since: int = 0) -> dict:
        with self.lock:
            new_logs = [e for e in self.logs if e["seq"] > since]
            last_seq = self._log_seq
        return {
            "id": self.id,
            "kind": self.kind,
            "state": self.state,
            "error": self.error,
            "summary": self.summary,
            "profile_name": self.profile.get("name", ""),
            "sources": self.sources,
            "dest": self.dest,
            "files_total": self.files_total,
            "files_done": self.files_done,
            "bytes_total": self.bytes_total,
            "bytes_done": self.bytes_done,
            "current": self.current,
            "elapsed": round((self.finished_at or time.time()) - self.started_at, 1),
            "logs": new_logs,
            "last_seq": last_seq,
            "backup_file": self.backup_file,
        }


# ---------------------------------------------------------------------------
# native pickers (in-process Win32 dialogs; see native_picker.py)
# ---------------------------------------------------------------------------
def pick_paths(kind: str) -> list:
    if kind not in ("dir", "files"):
        raise ApiError(400, "无效的选择类型")
    try:
        return _native_pick(kind)
    except PickerError as exc:
        raise ApiError(500, "打开系统选择框失败：%s。请直接在输入框中粘贴路径" % exc)
    except Exception as exc:  # noqa: BLE001
        raise ApiError(500, "打开系统选择框失败：%s。请直接在输入框中粘贴路径" % exc)


# ---------------------------------------------------------------------------
# HTTP server
# ---------------------------------------------------------------------------
class AppServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, handler, log: SessionLog, store: Store, data_dir: str, data_mode: str = "appdata"):
        super().__init__(addr, handler)
        self.log = log
        self.store = store
        self.data_dir = data_dir
        self.data_mode = data_mode
        self.auth_token = secrets.token_urlsafe(24)
        # temporary shared decryption config loaded from a config backup file;
        # kept in memory only, never written into the user's profiles
        self.share = None
        self.task_lock = threading.Lock()
        self.task: Task | None = None
        self.index_html = _load_template()

    def handle_error(self, request, client_address):
        # Browsers routinely abort keep-alive connections; that is not an error.
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionError, TimeoutError, OSError)):
            return
        self.log.add("debug", "连接处理异常：%s" % traceback.format_exc())


def _load_template() -> str:
    with open(os.path.join(STATIC_DIR, "index.html"), "r", encoding="utf-8") as f:
        return f.read()


class Handler(BaseHTTPRequestHandler):
    server_version = "OpenListCryptLocal/" + __version__
    protocol_version = "HTTP/1.1"

    # silence default stderr logging
    def log_message(self, fmt, *args):  # noqa: A003
        pass

    # -- low level -------------------------------------------------------
    def _send(self, status: int, body: bytes, ctype: str, extra: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.end_headers()
        if body:
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _json(self, status: int, obj) -> None:
        self._send(status, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def _error(self, status: int, message: str) -> None:
        self._json(status, {"error": message})

    def _read_json(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            length = 0
        if length > MAX_BODY:
            raise ApiError(413, "请求内容过大")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            raise ApiError(400, "请求格式不是有效的 JSON") from exc
        if not isinstance(data, dict):
            raise ApiError(400, "请求格式无效")
        return data

    def _authorized(self) -> bool:
        token = self.headers.get("X-Auth-Token") or ""
        if secrets.compare_digest(token, self.server.auth_token):
            return True
        self._error(403, "会话令牌无效，请刷新页面（或重新运行程序）")
        return False

    # -- GET -------------------------------------------------------------
    def do_GET(self):  # noqa: N802
        try:
            path = self.path.split("?", 1)[0]
            query = {}
            if "?" in self.path:
                for pair in self.path.split("?", 1)[1].split("&"):
                    if "=" in pair:
                        k, v = pair.split("=", 1)
                        query[k] = v
            if path in ("/", "/index.html"):
                html = self.server.index_html.replace("__OLC_TOKEN__", self.server.auth_token).replace(
                    "__OLC_VERSION__", __version__)
                self._send(200, html.encode("utf-8"), "text/html; charset=utf-8")
                return
            if path == "/favicon.ico":
                self._send(204, b"", "image/x-icon")
                return
            if path.startswith("/api/"):
                if not self._authorized():
                    return
                self._get_api(path, query)
                return
            self._error(404, "not found")
        except ApiError as exc:
            self._error(exc.status, exc.message)
        except Exception as exc:  # noqa: BLE001
            self.server.log.add("debug", "GET %s 出错：%s\n%s" % (self.path, exc, traceback.format_exc()))
            self._error(500, "服务器内部错误：%s" % exc)

    def _get_api(self, path: str, query: dict) -> None:
        srv = self.server
        if path == "/api/state":
            self._json(200, {
                "app": APP_NAME,
                "version": __version__,
                "data_dir": srv.data_dir,
                "data_mode": srv.data_mode,
                "config_file": srv.store.path,
                "profiles": srv.store.list_profiles(),
                "active_id": srv.store.active_id(),
                "share": srv.share,
                "task": srv.task.snapshot(0) if srv.task else None,
            })
            return
        if path == "/api/logs":
            self._json(200, {"entries": srv.log.snapshot()})
            return
        if path == "/api/task":
            task = srv.task
            if task is None or (query.get("id") and query["id"] != task.id):
                raise ApiError(404, "任务不存在或已结束")
            try:
                since = int(query.get("since") or "0")
            except ValueError:
                since = 0
            self._json(200, task.snapshot(since))
            return
        if path == "/api/logs/export":
            text = srv.log.export_text()
            stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
            filename = "openlist-crypt-log-%s.txt" % stamp
            self._send(200, text.encode("utf-8"), "text/plain; charset=utf-8", {
                "Content-Disposition": "attachment; filename=\"%s\"" % filename,
                "X-Log-Filename": filename,
            })
            return
        raise ApiError(404, "未知接口")

    # -- POST ------------------------------------------------------------
    def do_POST(self):  # noqa: N802
        try:
            path = self.path.split("?", 1)[0]
            if not path.startswith("/api/"):
                raise ApiError(404, "not found")
            if not self._authorized():
                return
            data = self._read_json()
            self._post_api(path, data)
        except ApiError as exc:
            self._error(exc.status, exc.message)
        except Exception as exc:  # noqa: BLE001
            self.server.log.add("debug", "POST %s 出错：%s\n%s" % (self.path, exc, traceback.format_exc()))
            self._error(500, "服务器内部错误：%s" % exc)

    def _post_api(self, path: str, data: dict) -> None:
        srv = self.server
        store = srv.store

        if path == "/api/profile/save":
            profile = store.save_profile(data)
            srv.log.add("info", "已保存配置「%s」" % profile["name"])
            self._json(200, {"profile": profile, "profiles": store.list_profiles(), "active_id": store.active_id()})
            return

        if path == "/api/profile/params":
            pid = str(data.get("id") or "")
            profile = store.update_profile_params(pid, data.get("settings") if isinstance(data.get("settings"), dict) else {})
            self._json(200, {"profile": profile, "profiles": store.list_profiles(), "active_id": store.active_id()})
            return

        if path == "/api/profile/delete":
            pid = str(data.get("id") or "")
            prof = store.get_profile(pid)
            if prof is None:
                raise ApiError(404, "配置不存在")
            store.delete_profile(pid)
            srv.log.add("info", "已删除配置「%s」" % prof.get("name", ""))
            self._json(200, {"profiles": store.list_profiles(), "active_id": store.active_id()})
            return

        if path == "/api/profile/activate":
            pid = str(data.get("id") or "")
            store.set_active(pid)
            self._json(200, {"active_id": store.active_id()})
            return

        if path == "/api/config/export":
            payload = {
                "app": APP_NAME,
                "kind": "config-export",
                "version": __version__,
                "exported_at": datetime.datetime.now().isoformat(timespec="seconds"),
                "profiles": store.list_profiles(),
                "active_id": store.active_id(),
            }
            text = secure_config.encrypt_text(json.dumps(payload, ensure_ascii=False, indent=2))
            srv.log.add("info", "已导出配置备份（已加密并带完整性校验，共 %d 个配置）" % len(payload["profiles"]))
            self._json(200, {"text": text, "count": len(payload["profiles"])})
            return

        if path == "/api/config/import":
            raw_text = data.get("text") if isinstance(data.get("text"), str) else None
            if raw_text is None and isinstance(data.get("data"), str):
                raw_text = data["data"]
            if raw_text is not None:
                items = _backup_import_items(_load_backup_text(raw_text))
            else:
                items = data.get("profiles")
                if not isinstance(items, list):
                    raise ApiError(400, "备份文件格式不正确：缺少 profiles 列表")
            if data.get("dry_run"):
                self._json(200, {"count": len(items)})
                return
            if not items:
                raise ApiError(400, "备份文件里没有配置")
            result = store.import_profiles(items)
            srv.log.add("info", "导入配置备份：成功 %d 个，失败 %d 个" % (result["imported"], len(result["failed"])))
            result["profiles"] = store.list_profiles()
            result["active_id"] = store.active_id()
            self._json(200, result)
            return

        if path == "/api/share/load":
            raw = data.get("data")
            if isinstance(raw, str):
                payload = _load_backup_text(raw)
            elif isinstance(raw, (dict, list)):
                payload = raw
            else:
                payload = data
            share_profile = _extract_share_profile(payload)
            filename = os.path.basename(str(data.get("filename") or "").strip()) or "配置备份.json"
            srv.share = {"profile": share_profile, "filename": filename}
            srv.log.add("info", "已加载临时分享配置「%s」（来源：%s）：文件名加密=%s · 目录名加密=%s · 编码=%s · 后缀=%s；仅用于本次解密，不会改动本机配置" % (
                share_profile["name"], filename, share_profile["filename_encryption"],
                "启用" if share_profile["directory_name_encryption"] else "禁用",
                share_profile["filename_encoding"], share_profile["encrypted_suffix"]))
            self._json(200, {"share": srv.share, "settings": _op_of(share_profile)})
            return

        if path == "/api/share/clear":
            if srv.share is not None:
                srv.log.add("info", "已清除临时分享配置")
            srv.share = None
            self._json(200, {"ok": True})
            return

        if path == "/api/preview":
            try:
                cipher = Cipher(
                    str(data.get("password") or ""), str(data.get("salt") or ""),
                    str(data.get("filename_encryption") or "off"),
                    bool(data.get("directory_name_encryption", False)),
                    str(data.get("filename_encoding") or "base64"),
                    str(data.get("encrypted_suffix") or ".bin"),
                )
            except CryptError as exc:
                raise ApiError(400, str(exc)) from exc
            sample = str(data.get("sample") or "").strip()
            is_dir = bool(data.get("is_dir"))
            if str(data.get("direction") or "encrypt").lower() == "decrypt":
                try:
                    name = cipher.decrypt_dir_name(sample) if is_dir else cipher.decrypt_file_name(sample)
                except CryptError as exc:
                    msg = str(exc)
                    if "suffix" in msg.lower():
                        msg = "不是当前参数下的加密文件名（缺少后缀，或文件名加密方式 / 后缀与 OpenList 不一致）"
                    self._json(200, {"ok": False, "error": msg})
                    return
                self._json(200, {"ok": True, "decrypted": name, "sample": sample})
                return
            try:
                if is_dir:
                    encrypted = cipher.encrypt_dir_name(sample)
                    decrypted = cipher.decrypt_dir_name(encrypted)
                else:
                    encrypted = cipher.encrypt_file_name(sample)
                    decrypted = cipher.decrypt_file_name(encrypted)
                ok = (decrypted == sample) and bool(encrypted)
            except CryptError as exc:
                self._json(200, {"ok": False, "error": str(exc)})
                return
            self._json(200, {"ok": ok, "encrypted": encrypted, "sample": sample})
            return

        if path == "/api/pick":
            paths = pick_paths(str(data.get("kind") or ""))
            self._json(200, {"paths": paths})
            return

        if path == "/api/task/start":
            self._start_task(data)
            return

        if path == "/api/task/cancel":
            task = srv.task
            if task is not None and task.state in ("starting", "running"):
                task.cancel()
                self._json(200, {"ok": True})
            else:
                self._json(200, {"ok": False, "message": "当前没有正在运行的任务"})
            return

        if path == "/api/shutdown":
            srv.log.add("info", "用户请求退出程序")
            self._json(200, {"ok": True})
            threading.Thread(target=_deferred_shutdown, args=(srv,), daemon=True).start()
            return

        raise ApiError(404, "未知接口")

    def _start_task(self, data: dict) -> None:
        srv = self.server
        kind = str(data.get("kind") or "")
        if kind not in ("encrypt", "decrypt"):
            raise ApiError(400, "任务类型无效")
        use_share = bool(data.get("use_share"))
        if use_share:
            if kind != "decrypt":
                raise ApiError(400, "临时分享配置仅用于解密")
            if not isinstance(srv.share, dict) or not isinstance(srv.share.get("profile"), dict):
                raise ApiError(400, "尚未加载临时分享配置，请先点「选择配置」加载配置备份文件")
            profile = dict(srv.share["profile"])
            profile["name"] = "临时分享配置（%s）" % (profile.get("name") or "分享配置")
        else:
            profile = srv.store.get_profile(str(data.get("profile_id") or ""))
            if profile is None:
                raise ApiError(400, "请先选择一个配置")
        sources = []
        raw_sources = data.get("sources")
        if not isinstance(raw_sources, list):
            raw_sources = []
        for s in raw_sources:
            p = _clean_user_path(str(s))
            if not p:
                continue
            if not os.path.isabs(p):
                raise ApiError(400, "请填写完整路径（例如 D:\\文件夹）：%s" % p)
            if not os.path.exists(p):
                raise ApiError(400, "路径不存在：%s" % p)
            if p not in sources:
                sources.append(os.path.abspath(p))
        if not sources:
            raise ApiError(400, "请先选择要%s的文件或文件夹" % ("加密" if kind == "encrypt" else "解密"))
        dest = _clean_user_path(str(data.get("dest") or ""))
        if not dest:
            raise ApiError(400, "请选择输出目录")
        if not os.path.isabs(dest):
            raise ApiError(400, "输出目录请填写完整路径（例如 D:\\输出目录）")
        dest = os.path.abspath(dest)
        if os.path.exists(dest) and not os.path.isdir(dest):
            raise ApiError(400, "输出路径已存在且不是文件夹：%s" % dest)
        # the 4 crypt parameters: explicit ones (from the page) override the profile's own
        prof_op = _op_of(profile)
        settings = _validate_op_settings(
            data.get("settings") if isinstance(data.get("settings"), dict) and data.get("settings") else {},
            prof_op)
        # make sure the profile + settings can actually build a cipher
        try:
            cipher = Cipher(profile["password"], profile.get("salt", ""), settings["filename_encryption"],
                            settings["directory_name_encryption"], settings["filename_encoding"],
                            settings["encrypted_suffix"])
        except CryptError as exc:
            raise ApiError(400, "配置「%s」或加密参数不可用：%s" % (profile.get("name", ""), exc)) from exc
        if kind == "encrypt":
            try:
                ops.validate_encrypt_dest(sources, dest, cipher)
            except ValueError as exc:
                raise ApiError(400, str(exc)) from exc

        # optional: back up all user profiles + the exact scheme used for this
        # encryption into a JSON file inside the output folder.
        # When the effective scheme is NOT the built-in default profile, the
        # backup is mandatory: otherwise a receiver with only the default
        # profile could never decrypt the output.
        backup_payload = None
        backup_forced = False
        if kind == "encrypt":
            backup_forced = not _scheme_is_builtin_default(cipher)
            if data.get("backup_config") or backup_forced:
                backup_payload = {
                "app": APP_NAME,
                "kind": "share-config-backup",
                "version": __version__,
                "exported_at": datetime.datetime.now().isoformat(timespec="seconds"),
                "profiles": srv.store.list_profiles(),
                "active_id": srv.store.active_id(),
                "encrypt_profile": {
                    "name": profile.get("name", ""),
                    "password": profile.get("password", ""),
                    "salt": profile.get("salt", ""),
                    **{k: settings[k] for k in OP_KEYS},
                },
            }

        with srv.task_lock:
            if srv.task is not None and srv.task.state in ("starting", "running"):
                raise ApiError(409, "已有任务正在运行，请等待完成或先取消")
            task = Task(kind, profile, settings, sources, dest, bool(data.get("overwrite", False)), srv.log,
                        backup_payload=backup_payload, backup_forced=backup_forced)
            srv.task = task
            task.start()
        self._json(200, {"task_id": task.id, "task": task.snapshot(0)})


def _deferred_shutdown(srv: AppServer) -> None:
    time.sleep(0.35)
    srv.shutdown()


# ---------------------------------------------------------------------------
# single instance + browser launch
# ---------------------------------------------------------------------------
def _acquire_lock(data_dir: str):
    """Return an open file handle holding the single-instance lock, or None."""
    try:
        import msvcrt
    except ImportError:
        return True
    path = os.path.join(data_dir, "instance.lock")
    f = open(path, "a+b")
    try:
        f.seek(0)
        if os.path.getsize(path) == 0:
            f.write(b"0")
            f.flush()
        f.seek(0)
        msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
        return f
    except OSError:
        f.close()
        return None


def _msgbox(text: str, title: str = "OpenList Crypt 本地加密工具") -> None:
    if os.name == "nt":
        try:
            import ctypes
            ctypes.windll.user32.MessageBoxW(0, str(text), str(title), 0x40)
            return
        except Exception:  # noqa: BLE001
            pass
    try:
        print(text)
    except Exception:  # noqa: BLE001
        pass


def _open_in_browser(url: str) -> None:
    opened = False
    try:
        opened = bool(webbrowser.open(url, new=2))
    except Exception:  # noqa: BLE001
        opened = False
    if not opened:
        _msgbox("请在浏览器中打开下面的地址：\n%s" % url)


def _open_browser_later(url: str) -> None:
    time.sleep(0.45)
    if os.environ.get("OLC_NO_BROWSER") == "1":
        return
    _open_in_browser(url)


def _log_old_path(log_path: str) -> str:
    return log_path + ".old"


def _cleanup_log_old(log_path: str, now: float | None = None) -> bool:
    """Delete ``<log>.old`` once it has existed for more than LOG_OLD_MAX_AGE_DAYS."""
    old_path = _log_old_path(log_path)
    try:
        mtime = os.path.getmtime(old_path)
    except OSError:
        return False
    if now is None:
        now = time.time()
    if now - mtime <= LOG_OLD_MAX_AGE_DAYS * 24 * 3600:
        return False
    try:
        os.remove(old_path)
    except OSError:
        return False
    return True


def _log_old_janitor(log_path: str, log: "SessionLog") -> None:
    """Background check: delete an expired ``.log.old`` while the app keeps running."""
    while True:
        time.sleep(LOG_OLD_CHECK_INTERVAL)
        if _cleanup_log_old(log_path):
            try:
                log.add("info", "已自动清理超过 %d 天的旧日志备份：%s" % (
                    LOG_OLD_MAX_AGE_DAYS, os.path.basename(_log_old_path(log_path))))
            except Exception:  # noqa: BLE001
                pass


def _instance_file(data_dir: str) -> str:
    return os.path.join(data_dir, "instance.json")


def main() -> int:
    data_dir, data_mode = resolve_data_dir()
    if data_mode == "portable":
        config_path = os.path.join(data_dir, PORTABLE_CONFIG_NAME)
        log_path = os.path.join(data_dir, PORTABLE_LOG_NAME)
        state_dir = _portable_state_dir(data_dir)
    else:
        config_path = os.path.join(data_dir, "config.json")
        log_path = os.path.join(data_dir, "app.log")
        state_dir = data_dir
    lock = _acquire_lock(state_dir)
    inst_path = _instance_file(state_dir)
    if lock is None:
        # another instance is already running: never start a second server.
        # Just bring the existing control window to the front (or open its page).
        if os.environ.get("OLC_NO_GUI") != "1":
            try:
                from .control_panel import focus_existing
                if focus_existing(timeout=4.0):
                    return 0
            except Exception:  # noqa: BLE001
                pass
        url = ""
        try:
            with open(inst_path, "r", encoding="utf-8") as f:
                url = json.load(f).get("url") or ""
        except Exception:  # noqa: BLE001
            pass
        if url:
            if os.environ.get("OLC_NO_BROWSER") != "1":
                try:
                    webbrowser.open(url, new=2)
                except Exception:  # noqa: BLE001
                    _msgbox("程序已在运行，请在浏览器中打开：\n%s" % url)
        else:
            _msgbox("程序已在运行中。请在任务管理器中确认 OpenListCryptLocal.exe，或稍后再双击一次。")
        return 0

    # Only the single owning instance touches the log files.
    expired_cleaned = _cleanup_log_old(log_path)
    try:
        if os.path.getsize(log_path) > LOG_ROTATE_BYTES:
            os.replace(log_path, _log_old_path(log_path))
    except OSError:
        pass
    log = SessionLog(log_path)
    if expired_cleaned:
        log.add("info", "已自动清理超过 %d 天的旧日志备份：%s" % (
            LOG_OLD_MAX_AGE_DAYS, os.path.basename(_log_old_path(log_path))))

    try:
        store = Store(config_path, log)
        server = AppServer(("127.0.0.1", 0), Handler, log, store, data_dir, data_mode)
        port = server.server_address[1]
        url = "http://127.0.0.1:%d/" % port
        try:
            with open(inst_path, "w", encoding="utf-8") as f:
                json.dump({"url": url, "pid": os.getpid(), "started_at": _now_iso()}, f)
        except OSError:
            pass
        log.add("info", "服务已启动：%s" % url)
        log.add("info", "数据目录：%s（模式：%s）" % (data_dir, data_mode))
        log.add("info", "配置文件：%s" % config_path)

        serve_thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.25}, daemon=True)
        serve_thread.start()
        threading.Thread(target=_log_old_janitor, args=(log_path, log), daemon=True,
                         name="olc-log-janitor").start()

        # control window on the main thread: two buttons, "打开浏览器界面" and "关闭进程".
        # OLC_NO_GUI=1 falls back to the old headless mode (used by automated tests).
        if os.environ.get("OLC_NO_GUI") != "1":
            try:
                from .control_panel import ControlPanel
                panel = ControlPanel(
                    url,
                    open_browser=lambda: _open_in_browser(url),
                    request_quit=lambda: threading.Thread(target=server.shutdown, daemon=True).start(),
                    is_dead=lambda: not serve_thread.is_alive(),
                )
                panel.run()
                return 0
            except Exception as exc:  # noqa: BLE001
                log.add("warn", "控制窗口不可用，改用无界面模式：%s" % exc)
        if os.environ.get("OLC_NO_BROWSER") != "1":
            threading.Thread(target=_open_browser_later, args=(url,), daemon=True).start()
        while serve_thread.is_alive():
            serve_thread.join(timeout=0.5)
        return 0
    except Exception as exc:  # noqa: BLE001
        log.add("error", "启动失败：%s\n%s" % (exc, traceback.format_exc()))
        _msgbox("启动失败：%s\n\n详细信息已写入日志：%s" % (exc, log_path))
        return 1
    finally:
        try:
            os.remove(inst_path)
        except OSError:
            pass


if __name__ == "__main__":
    sys.exit(main())
