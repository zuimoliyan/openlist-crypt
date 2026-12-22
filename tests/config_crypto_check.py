"""Checks for the encrypted + authenticated config file (v1.5.0, schema v4).

Covers:
- config.json is written encrypted (OLCENC1:) and contains no plaintext secrets
- custom profiles survive round-trips; the built-in default is never persisted
- editing the file (bit flip / truncated / garbage) fails verification -> the
  file is backed up as .broken and the app starts with the built-in default
- a legacy plaintext config whose default entry was edited is migrated and the
  edit to the built-in default is ignored (always compiled-in values)
- __version__ bumped + config JSON schema version 4
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from openlist_crypt import __version__  # noqa: E402
from openlist_crypt.defaults import DEFAULT_PROFILE  # noqa: E402
from openlist_crypt.secure_config import decode_config_file, is_encrypted  # noqa: E402
from openlist_crypt.server import SessionLog, Store  # noqa: E402

OP_KEYS = ("filename_encryption", "directory_name_encryption", "encrypted_suffix", "filename_encoding")
BASE_OP = {"filename_encryption": "standard", "directory_name_encryption": True,
           "encrypted_suffix": ".bin", "filename_encoding": "base64"}


def main():
    tmp = tempfile.mkdtemp(prefix="olc_cfgcrypto_")
    try:
        log = SessionLog(os.path.join(tmp, "app.log"))
        path = os.path.join(tmp, "config.json")

        # 1) fresh store: encrypted on disk, no plaintext secrets, default not persisted
        s = Store(path, log)
        raw = open(path, encoding="utf-8").read()
        assert is_encrypted(raw), raw[:30]
        assert DEFAULT_PROFILE["password"] not in raw and DEFAULT_PROFILE["salt"] not in raw
        try:
            json.loads(raw)
            raise AssertionError("config file should not be plaintext JSON")
        except json.JSONDecodeError:
            pass
        decoded = decode_config_file(path)
        assert decoded["version"] == 4 and decoded["profiles"] == [], decoded
        assert decoded["active_id"] == "default"
        assert [p["name"] for p in s.list_profiles()] == ["默认配置"]
        d = s.list_profiles()[0]
        assert d["password"] == DEFAULT_PROFILE["password"] and d["salt"] == DEFAULT_PROFILE["salt"]
        assert {k: d[k] for k in OP_KEYS} == BASE_OP
        print("PASS  fresh config encrypted (OLCENC1:), no plaintext secrets, built-in default not persisted")

        # 2) custom profile persists encrypted and round-trips
        custom = s.save_profile({"name": "我的加密盘", "password": "P@ss-中文-1", "salt": "Salt-xyz-9"})
        s.set_active("default")
        raw = open(path, encoding="utf-8").read()
        assert is_encrypted(raw) and "P@ss-中文-1" not in raw and "Salt-xyz-9" not in raw
        decoded = decode_config_file(path)
        assert [p["name"] for p in decoded["profiles"]] == ["我的加密盘"], decoded["profiles"]
        s2 = Store(path, log)
        names = [p["name"] for p in s2.list_profiles()]
        assert names == ["默认配置", "我的加密盘"], names
        assert s2.active_id() == "default"
        got = next(p for p in s2.list_profiles() if p["id"] == custom["id"])
        assert got["password"] == "P@ss-中文-1" and got["salt"] == "Salt-xyz-9"
        print("PASS  custom profiles round-trip through encrypted storage; default stays first & active")

        # 3) tampered ciphertext -> verification fails, .broken backup, default-only start
        tampered = raw[:44] + ("A" if raw[44] != "A" else "B") + raw[45:]
        open(path, "w", encoding="utf-8").write(tampered)
        s3 = Store(path, log)
        assert [p["name"] for p in s3.list_profiles()] == ["默认配置"], s3.list_profiles()
        d3 = s3.list_profiles()[0]
        assert d3["password"] == DEFAULT_PROFILE["password"] and {k: d3[k] for k in OP_KEYS} == BASE_OP
        assert os.path.exists(path + ".broken") and open(path + ".broken", encoding="utf-8").read() == tampered
        assert is_encrypted(open(path, encoding="utf-8").read())
        log_text = open(os.path.join(tmp, "app.log"), encoding="utf-8").read()
        assert "校验失败" in log_text and "config.json.broken" in log_text, log_text[-300:]
        print("PASS  tampered config rejected (auth tag), backed up as .broken, app starts with built-in default")

        for name, bad in [
            ("truncated", raw[: len(raw) // 2]),
            ("garbage after magic", "OLCENC1:not-base64!!!"),
            ("random bytes", "OLCENC1:" + "A" * 64),
        ]:
            p2 = os.path.join(tmp, "bad_%s.json" % name.replace(" ", "_"))
            open(p2, "w", encoding="utf-8").write(bad)
            sbad = Store(p2, log)
            assert [p["name"] for p in sbad.list_profiles()] == ["默认配置"], (name, sbad.list_profiles())
            assert os.path.exists(p2 + ".broken"), name
        print("PASS  truncated / malformed / random encrypted files all rejected safely")

        # 4) legacy plaintext config with an edited built-in default is migrated;
        #    the tampered default values are discarded (compiled-in values win)
        legacy_path = os.path.join(tmp, "legacy", "config.json")
        os.makedirs(os.path.dirname(legacy_path))
        json.dump({
            "version": 3, "active_id": "u1", "default_seeded": True,
            "profiles": [
                {"id": "default", "name": "默认配置", "password": "hacker", "salt": "hacker-salt",
                 "builtin": True, "filename_encryption": "off", "directory_name_encryption": False,
                 "encrypted_suffix": ".hack", "filename_encoding": "base32",
                 "created_at": "2026-01-01 00:00:00", "updated_at": "2026-01-01 00:00:00"},
                {"id": "u1", "name": "用户盘", "password": "user-pass", "salt": "user-salt", **BASE_OP},
            ],
        }, open(legacy_path, "w", encoding="utf-8"), ensure_ascii=False)
        sl = Store(legacy_path, log)
        dl = next(p for p in sl.list_profiles() if p["id"] == "default")
        assert dl["password"] == DEFAULT_PROFILE["password"] and dl["salt"] == DEFAULT_PROFILE["salt"]
        assert {k: dl[k] for k in OP_KEYS} == BASE_OP, dl
        assert [p["name"] for p in sl.list_profiles()] == ["默认配置", "用户盘"]
        assert sl.active_id() == "u1"
        migrated_raw = open(legacy_path, encoding="utf-8").read()
        assert is_encrypted(migrated_raw) and "hacker" not in migrated_raw
        migrated = decode_config_file(legacy_path)
        assert migrated["version"] == 4 and [p["name"] for p in migrated["profiles"]] == ["用户盘"]
        print("PASS  legacy plaintext config migrated to encrypted v4; edited default ignored, custom kept")

        # 5) version bump sanity
        assert __version__ == "1.5.0", __version__
        print("PASS  version is 1.5.0 (encrypted config v4)")

        print("\nCONFIG CRYPTO OK")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
