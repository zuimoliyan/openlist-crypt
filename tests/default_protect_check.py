"""Checks for built-in default profile protection.

Covers:
- default profile is marked builtin and always present (recreated if missing)
- default cannot be deleted / saved / params-updated / overwritten by import
- the removed 口令 endpoints (/api/token/*) answer 404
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

from openlist_crypt.defaults import DEFAULT_PROFILE  # noqa: E402
from openlist_crypt.server import ApiError, AppServer, Handler, SessionLog, Store  # noqa: E402

OP_KEYS = ("filename_encryption", "directory_name_encryption", "encrypted_suffix", "filename_encoding")
BASE_OP = {"filename_encryption": "standard", "directory_name_encryption": True,
           "encrypted_suffix": ".bin", "filename_encoding": "base64"}
OTHER_OP = {"filename_encryption": "obfuscate", "directory_name_encryption": False,
            "encrypted_suffix": ".enc", "filename_encoding": "base32"}


def op_of(p):
    return {k: p[k] for k in OP_KEYS}


def main():
    tmp = tempfile.mkdtemp(prefix="olc_default_")
    try:
        log = SessionLog(os.path.join(tmp, "app.log"))

        # ---- store level: default seeded + builtin flag --------------------
        cfg_path = os.path.join(tmp, "main", "config.json")
        os.makedirs(os.path.dirname(cfg_path), exist_ok=True)
        s = Store(cfg_path, log)
        profs = s.list_profiles()
        assert len(profs) == 1 and profs[0]["name"] == "默认配置", profs
        d = profs[0]
        assert d.get("builtin") is True, d
        assert d["password"] == DEFAULT_PROFILE["password"] and d["salt"] == DEFAULT_PROFILE["salt"]
        assert op_of(d) == BASE_OP, d
        from openlist_crypt.secure_config import decode_config_file, is_encrypted
        raw_cfg = open(cfg_path, encoding="utf-8").read()
        assert is_encrypted(raw_cfg), raw_cfg[:20]
        saved = decode_config_file(cfg_path)
        assert saved["profiles"] == [], saved  # built-in default is never persisted
        assert saved["active_id"] == "default"

        # delete / save / params edit on default are rejected
        for label, fn in [
            ("delete", lambda: s.delete_profile(d["id"])),
            ("save", lambda: s.save_profile({"id": d["id"], "name": "改名", "password": "x", "salt": ""})),
            ("params", lambda: s.update_profile_params(d["id"], {"filename_encryption": "off"})),
        ]:
            try:
                fn()
                raise AssertionError("default %s should be rejected" % label)
            except ApiError as exc:
                assert exc.status == 400 and "默认配置" in exc.message and "不允许" in exc.message, (label, exc.message)
        assert s.list_profiles()[0]["name"] == "默认配置" and op_of(s.get_profile(d["id"])) == BASE_OP
        print("PASS  default profile is marked builtin; delete / save / params edit are rejected")

        # import backup must not overwrite the built-in default
        res = s.import_profiles([dict(d, name="默认配置", password="hacked", **OTHER_OP)])
        assert res["imported"] == 0 and res["failed"], res
        assert "不允许修改" in res["failed"][0], res
        cur = s.get_profile(d["id"])
        assert cur["password"] == DEFAULT_PROFILE["password"] and op_of(cur) == BASE_OP, cur
        print("PASS  importing a backup cannot overwrite the default profile:", res["failed"][0])

        # if a legacy config lost the default, it is recreated on load
        recovered_path = os.path.join(tmp, "recover", "config.json")
        os.makedirs(os.path.dirname(recovered_path), exist_ok=True)
        with open(recovered_path, "w", encoding="utf-8") as f:
            json.dump({
                "version": 3, "default_seeded": True, "active_id": "abc",
                "profiles": [{"id": "abc", "name": "其他配置", "password": "p", "salt": "s", **BASE_OP}],
            }, f, ensure_ascii=False)
        rec = Store(recovered_path, log)
        rec_names = [p["name"] for p in rec.list_profiles()]
        assert rec_names == ["默认配置", "其他配置"], rec_names
        rec_default = next(p for p in rec.list_profiles() if p["name"] == "默认配置")
        assert rec_default.get("builtin") is True and op_of(rec_default) == BASE_OP
        assert rec.active_id() == "abc"  # existing active selection is kept
        assert [p["name"] for p in rec.list_profiles()] == ["默认配置", "其他配置"]
        print("PASS  missing default profile is recreated on load and marked builtin")

        # ---- HTTP API level ------------------------------------------------
        srv_dir = os.path.join(tmp, "srv")
        os.makedirs(srv_dir, exist_ok=True)
        srv_store = Store(os.path.join(srv_dir, "config.json"), log)
        other = srv_store.save_profile({"name": "另一个盘", "password": "other-pass", "salt": "other-salt"})
        default = next(p for p in srv_store.list_profiles() if p.get("builtin"))
        server = AppServer(("127.0.0.1", 0), Handler, log, srv_store, srv_dir)
        t = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        t.start()
        base = "http://127.0.0.1:%d" % server.server_address[1]

        def call(path, body=None):
            req = urllib.request.Request(base + path, data=None if body is None else json.dumps(body).encode("utf-8"),
                                         headers={"X-Auth-Token": server.auth_token, "Content-Type": "application/json"},
                                         method="GET" if body is None else "POST")
            with urllib.request.urlopen(req, timeout=10) as r:
                return json.loads(r.read().decode("utf-8"))

        def expect_400(path, body, hint):
            try:
                call(path, body)
                raise AssertionError("%s should fail" % path)
            except urllib.error.HTTPError as exc:
                assert exc.code == 400, exc.code
                msg = json.loads(exc.read().decode("utf-8"))["error"]
                assert hint in msg, (path, msg)
                return msg

        try:
            # default protected over HTTP
            expect_400("/api/profile/delete", {"id": default["id"]}, "不允许删除")
            expect_400("/api/profile/save", {"id": default["id"], "name": "改名", "password": "x",
                                              "salt": "", **BASE_OP}, "不允许修改")
            expect_400("/api/profile/params", {"id": default["id"], "settings": {"filename_encoding": "base32"}}, "不允许修改")
            st = call("/api/state")
            assert any(p["id"] == default["id"] and p.get("builtin") and op_of(p) == BASE_OP for p in st["profiles"])
            print("PASS  HTTP: default profile cannot be deleted / saved / params-edited")

            # the 口令 (config token) feature has been removed: old endpoints are gone
            for path, body in (("/api/token/make", {"profile_id": default["id"]}),
                               ("/api/token/parse", {"token": "OLC1:x", "page": "decrypt"})):
                try:
                    call(path, body)
                    raise AssertionError("%s should be 404" % path)
                except urllib.error.HTTPError as exc:
                    assert exc.code == 404, (path, exc.code)
            print("PASS  HTTP: removed 口令 endpoints answer 404")
        finally:
            server.shutdown()
            server.server_close()

        print("\nDEFAULT PROTECT OK")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
