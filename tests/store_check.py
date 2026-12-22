"""Store / API checks for profile seeding, legacy migration and param editing.

(The former 口令 / token unit tests lived in tests/token_check.py; the token
feature was removed in v1.4.0 and replaced by the config-backup share flow
covered by tests/share_config_check.py.)
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import threading
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from openlist_crypt.cipher import Cipher  # noqa: E402
from openlist_crypt.secure_config import decode_config_file, is_encrypted  # noqa: E402
from openlist_crypt.server import AppServer, Handler, SessionLog, Store  # noqa: E402

SETTINGS = {
    "filename_encryption": "standard",
    "directory_name_encryption": True,
    "encrypted_suffix": ".bin",
    "filename_encoding": "base64",
}
OP_KEYS = ("filename_encryption", "directory_name_encryption", "encrypted_suffix", "filename_encoding")


def op_of(profile):
    return {k: profile[k] for k in OP_KEYS}


def main():
    tmp = tempfile.mkdtemp(prefix="olc_store_")
    try:
        log = SessionLog(os.path.join(tmp, "app.log"))
        for sub in ("recv", "legacy", "srv"):
            os.makedirs(os.path.join(tmp, sub), exist_ok=True)

        # fresh store -> built-in default profile seeded once
        recv_path = os.path.join(tmp, "recv", "config.json")
        recv = Store(recv_path, log)
        seeded = recv.list_profiles()
        assert [p["name"] for p in seeded] == ["默认配置"], seeded
        assert seeded[0]["builtin"] is True
        assert seeded[0]["password"] == "zuimoliyan" and seeded[0]["salt"] == "___Obfuscated___xJ5otQ31L4ODUp9DQshOGw", seeded
        assert op_of(seeded[0]) == SETTINGS, seeded
        assert recv.active_id() == seeded[0]["id"]
        assert len(Store(recv_path, log).list_profiles()) == 1  # seeded once, not duplicated on reload
        Cipher(seeded[0]["password"], seeded[0]["salt"], **op_of(seeded[0]))
        print("PASS  default profile seeded from built-in defaults (默认配置 + 4 picture-default params)")

        # a saved profile copies the 4 defaults when not given
        prof = recv.save_profile({"name": "示例加密盘", "password": "P@ss 中文 123", "salt": "Salt-777"})
        assert op_of(prof) == SETTINGS, prof
        print("PASS  new profile defaults to the picture-default scheme")

        # owner encrypts, receiver with the same profile secrets + params decrypts
        c1 = Cipher(prof["password"], prof["salt"], **op_of(prof))
        c2 = Cipher(prof["password"], prof["salt"], **op_of(prof))
        for name in ("照片 2024.jpg", "合同.pdf"):
            enc_name = c1.encrypt_file_name(name)
            assert c2.decrypt_file_name(enc_name) == name
        enc_dir = c1.encrypt_dir_name("子目录")
        assert c2.decrypt_dir_name(enc_dir) == "子目录"
        blob = os.urandom(150000)
        assert c2.decrypt_bytes(c1.encrypt_bytes(blob)) == blob
        print("PASS  cipher built from a profile's secrets + params encrypts/decrypts names + contents")

        # legacy v2 config (profiles without params + separate ops) migrates to v3
        legacy_path = os.path.join(tmp, "legacy", "config.json")
        with open(legacy_path, "w", encoding="utf-8") as f:
            json.dump({
                "version": 2, "default_seeded": True, "active_id": "abc",
                "profiles": [{"id": "abc", "name": "旧配置", "password": "old-pass", "salt": "old-salt",
                              "created_at": "2026-01-01 00:00:00", "updated_at": "2026-01-01 00:00:00"}],
                "ops": {"encrypt": {"filename_encryption": "off", "directory_name_encryption": False,
                                    "encrypted_suffix": ".bin", "filename_encoding": "base64"},
                        "decrypt": {"filename_encryption": "off", "directory_name_encryption": False,
                                    "encrypted_suffix": ".bin", "filename_encoding": "base64"}},
            }, f, ensure_ascii=False)
        legacy = Store(legacy_path, log)
        lp = legacy.list_profiles()[0]
        assert op_of(lp) == SETTINGS, lp  # defaults from the built-in scheme
        assert is_encrypted(open(legacy_path, encoding="utf-8").read())
        saved_legacy = decode_config_file(legacy_path)
        assert saved_legacy["version"] == 4 and "ops" not in saved_legacy, saved_legacy
        assert [p["name"] for p in saved_legacy["profiles"]] == ["旧配置"], saved_legacy["profiles"]
        assert legacy.active_id() == "abc"
        print("PASS  legacy v2 config migrated to v3 (params defaulted, ops dropped)")

        # HTTP-level: profile param editing + validation
        srv_store = Store(os.path.join(tmp, "srv", "config.json"), log)
        p2 = srv_store.save_profile({"name": "HTTP盘", "password": "http-pass", "salt": "http-salt"})
        server = AppServer(("127.0.0.1", 0), Handler, log, srv_store, os.path.join(tmp, "srv"))
        t = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        t.start()
        base = "http://127.0.0.1:%d" % server.server_address[1]

        def call(path, body=None):
            req = urllib.request.Request(base + path, data=None if body is None else json.dumps(body).encode("utf-8"),
                                         headers={"X-Auth-Token": server.auth_token, "Content-Type": "application/json"},
                                         method="GET" if body is None else "POST")
            with urllib.request.urlopen(req, timeout=10) as r:
                return json.loads(r.read().decode("utf-8"))

        try:
            state = call("/api/state")
            assert "ops" not in state and "share" in state, state.keys()
            default = next(p for p in state["profiles"] if p.get("builtin"))
            upd = call("/api/profile/params", {"id": p2["id"], "settings": {"filename_encoding": "base32768"}})
            assert upd["profile"]["filename_encoding"] == "base32768", upd["profile"]
            assert upd["profile"]["filename_encryption"] == SETTINGS["filename_encryption"]
            try:
                call("/api/profile/params", {"id": p2["id"], "settings": {"encrypted_suffix": "bad suffix"}})
                raise AssertionError("bad suffix should fail")
            except urllib.error.HTTPError as exc:
                assert exc.code == 400
            assert op_of(next(p for p in call("/api/state")["profiles"] if p["id"] == default["id"])) == SETTINGS
            print("PASS  /api/profile/params over HTTP (valid edit + bad suffix rejected)")
        finally:
            server.shutdown()
            server.server_close()

        print("\nSTORE OK")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
