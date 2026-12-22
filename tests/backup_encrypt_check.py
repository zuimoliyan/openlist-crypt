"""Focused check: one unified encrypted+authenticated config format everywhere.

Covers the changed behavior only:
- share backup written inside output dir (beside outputs, named after the output
  dir) uses the same OLCENC1 format as the local config file (no plaintext);
- config export (/api/config/export) is encrypted the same way and is
  interchangeable: export -> share load, export -> config import,
  share backup -> config import, share backup -> share load;
- tampering is rejected with the same integrity check as the local config;
- legacy plaintext JSON backup still loads.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from openlist_crypt.server import AppServer, Handler, SessionLog, Store  # noqa: E402


def call(server, path, body=None, expect_error=False):
    req = urllib.request.Request(
        server.base + path,
        data=None if body is None else json.dumps(body).encode("utf-8"),
        headers={"X-Auth-Token": server.auth_token, "Content-Type": "application/json"},
        method="GET" if body is None else "POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if not expect_error:
            raise
        return {"status": exc.code, "message": exc.read().decode("utf-8", "replace")}


def main():
    tmp = tempfile.mkdtemp(prefix="olc_bkenc_")
    log = SessionLog(os.path.join(tmp, "app.log"))
    store_dir = os.path.join(tmp, "store")
    os.makedirs(store_dir)
    store = Store(os.path.join(store_dir, "config.json"), log)
    store.save_profile({"name": "我的加密盘", "password": "custom-pass", "salt": "custom-salt",
                        "filename_encryption": "obfuscate", "directory_name_encryption": True,
                        "encrypted_suffix": ".enc", "filename_encoding": "base32"})
    store.set_active("default")

    server = AppServer(("127.0.0.1", 0), Handler, log, store, tmp)
    th = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
    th.start()
    server.base = "http://127.0.0.1:%d" % server.server_address[1]
    try:
        src = os.path.join(tmp, "plain")
        os.makedirs(os.path.join(src, "sub"))
        open(os.path.join(src, "a.txt"), "wb").write(b"hello backup")
        open(os.path.join(src, "sub", "b.txt"), "wb").write(b"nested")
        out_dir = os.path.join(tmp, "enc_out")
        os.makedirs(out_dir)

        res = call(server, "/api/task/start", {
            "kind": "encrypt", "profile_id": "default", "sources": [src], "dest": out_dir,
            "overwrite": True, "backup_config": True,
            "settings": {"filename_encryption": "off", "directory_name_encryption": True,
                         "encrypted_suffix": ".bin", "filename_encoding": "base64"},
        })
        tid = res["task_id"]
        for _ in range(600):
            snap = call(server, "/api/task?id=%s&since=0" % tid)
            if snap["state"] not in ("starting", "running"):
                break
            time.sleep(0.1)
        assert snap["state"] == "done", snap
        backup_file = os.path.join(out_dir, "enc_out.config-backup.json")
        assert snap["backup_file"] == backup_file and os.path.isfile(backup_file), snap
        entries = os.listdir(out_dir)
        assert "enc_out.config-backup.json" in entries and len(entries) == 2, entries
        raw = open(backup_file, encoding="utf-8").read()
        assert raw.startswith("OLCENC1:"), raw[:40]
        assert "custom-pass" not in raw and "custom-salt" not in raw and "默认配置" not in raw
        print("PASS  share backup: inside output dir, OLCENC1 encrypted, no plaintext")

        # share backup -> share load
        loaded = call(server, "/api/share/load", {"data": raw, "filename": "enc_out.config-backup.json"})
        prof = loaded["share"]["profile"]
        assert prof["password"] == "zuimoliyan" and prof["filename_encryption"] == "off", prof
        print("PASS  share backup loads as temporary share config")

        # share backup -> config page import (same file works in both places)
        before = len(store.list_profiles())
        imp = call(server, "/api/config/import", {"text": raw})
        assert imp["imported"] >= 1 and len(imp["profiles"]) >= before, imp
        print("PASS  share backup can also be imported via config page (universal)")

        # config export -> encrypted, and accepted by both share load and config import
        pre = call(server, "/api/config/export", {})
        exp_text = pre["text"]
        assert exp_text.startswith("OLCENC1:") and "custom-pass" not in exp_text
        assert pre["count"] == len(store.list_profiles()), pre
        share2 = call(server, "/api/share/load", {"data": exp_text, "filename": "export.json"})
        assert share2["share"]["profile"]["password"]
        dry = call(server, "/api/config/import", {"text": exp_text, "dry_run": True})
        assert dry["count"] == len(store.list_profiles()), dry
        print("PASS  config export is OLCENC1; works for share load and config import (universal)")

        # tamper -> same integrity failure as local config
        i = len(raw) // 2
        bad = raw[:i] + ("A" if raw[i] != "A" else "B") + raw[i + 1:]
        err = call(server, "/api/share/load", {"data": bad, "filename": "bad.json"}, expect_error=True)
        assert err["status"] == 400 and "校验失败" in err["message"], err
        err2 = call(server, "/api/config/import", {"text": bad}, expect_error=True)
        assert err2["status"] == 400 and "校验失败" in err2["message"], err2
        print("PASS  modified backup rejected by the same integrity check as local config")

        # legacy plaintext JSON backup still accepted
        plain = json.dumps({"profiles": [dict(prof, name="旧明文备份")]}, ensure_ascii=False)
        loaded3 = call(server, "/api/share/load", {"data": plain, "filename": "old.json"})
        assert loaded3["share"]["profile"]["name"] == "旧明文备份"
        imp3 = call(server, "/api/config/import", {"text": plain})
        assert imp3["imported"] == 1, imp3
        print("PASS  legacy plaintext JSON backup still loads / imports")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
