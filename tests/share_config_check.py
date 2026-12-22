"""Backend / API checks for the config-backup share flow (replaces 口令).

Covers:
- encrypting with ``backup_config`` writes ``<输出目录>.config-backup.json`` next
  to the output folder, containing ALL profiles, active_id and the exact
  4 crypt parameters used for that encryption (even if they were only edited
  on the page and differ from the saved profile);
- a second user loads that file via /api/share/load (temporary share config),
  decrypts with use_share=true, and gets the original tree back without their
  own profiles / active_id / config file being touched;
- /api/share/load also accepts a regular export backup (profiles + active_id);
- clearing / missing share, bad files, token endpoints removed.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from openlist_crypt.server import AppServer, Handler, SessionLog, Store  # noqa: E402

OP_KEYS = ("filename_encryption", "directory_name_encryption", "encrypted_suffix", "filename_encoding")
PAGE_OP = {"filename_encryption": "obfuscate", "directory_name_encryption": True,
           "encrypted_suffix": ".enc", "filename_encoding": "base32"}
SAVED_OP = {"filename_encryption": "standard", "directory_name_encryption": True,
            "encrypted_suffix": ".bin", "filename_encoding": "base64"}


def tree_files(root):
    out = set()
    for base, _dirs, files in os.walk(root):
        for name in files:
            out.add(os.path.relpath(os.path.join(base, name), root).replace("\\", "/"))
    return out


class Harness:
    def __init__(self, base_dir, store, log):
        self.server = AppServer(("127.0.0.1", 0), Handler, log, store, base_dir)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)

    def __enter__(self):
        self.thread.start()
        self.base = "http://127.0.0.1:%d" % self.server.server_address[1]
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()

    def call(self, path, body=None, timeout=20):
        req = urllib.request.Request(
            self.base + path,
            data=None if body is None else json.dumps(body).encode("utf-8"),
            headers={"X-Auth-Token": self.server.auth_token, "Content-Type": "application/json"},
            method="GET" if body is None else "POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))

    def expect_http(self, path, body, status, hint=""):
        try:
            self.call(path, body)
            raise AssertionError("%s should fail with %s" % (path, status))
        except urllib.error.HTTPError as exc:
            assert exc.code == status, (exc.code, exc.read()[:300])
            raw = exc.read().decode("utf-8", "replace") if False else ""
            return raw

    def wait_task(self, task_id, timeout=120):
        end = time.time() + timeout
        since = 0
        snap = None
        while time.time() < end:
            snap = self.call("/api/task?id=%s&since=%d" % (task_id, since))
            since = snap.get("last_seq", since)
            if snap["state"] not in ("starting", "running"):
                return snap
            time.sleep(0.05)
        raise AssertionError("task timeout: %r" % (snap,))


def main():
    tmp = tempfile.mkdtemp(prefix="olc_share_")
    try:
        log = SessionLog(os.path.join(tmp, "app.log"))

        # ---------------- sender -------------------------------------------
        sender_dir = os.path.join(tmp, "sender")
        os.makedirs(sender_dir)
        sender_store = Store(os.path.join(sender_dir, "config.json"), log)
        custom = sender_store.save_profile({
            "name": "我的加密盘", "password": "custom-pass",
            "salt": "custom-salt", **SAVED_OP,
        })
        # make the built-in default active, and encrypt using page-overridden
        # params (PAGE_OP) that are NOT saved in the default profile: the
        # backup must still capture PAGE_OP as the effective scheme.
        sender_store.set_active("default")
        default = next(p for p in sender_store.list_profiles() if p.get("builtin"))

        src = os.path.join(tmp, "plain")
        os.makedirs(os.path.join(src, "照片", "2024"))
        os.makedirs(os.path.join(src, "空文件夹"))
        open(os.path.join(src, "照片", "a.txt"), "wb").write(b"hello share config\n")
        open(os.path.join(src, "照片", "2024", "b.bin"), "wb").write(os.urandom(70000))
        # the selected folder itself is part of the encrypted tree, so it is
        # restored as a folder when decrypting the output container.
        expected = {"plain/" + p for p in tree_files(src)}

        with Harness(sender_dir, sender_store, log) as sender:
            out_dir = os.path.join(tmp, "enc_out")
            res = sender.call("/api/task/start", {
                "kind": "encrypt", "profile_id": default["id"], "sources": [src], "dest": out_dir,
                "settings": PAGE_OP, "backup_config": True,
            })
            snap = sender.wait_task(res["task_id"])
            assert snap["state"] == "done", snap
            backup_file = snap.get("backup_file") or ""
            assert backup_file == os.path.join(out_dir, "enc_out.config-backup.json"), backup_file
            assert os.path.isfile(backup_file), backup_file
            # backup lives INSIDE the output dir, at the same level as the output files
            assert os.path.basename(backup_file) == "enc_out.config-backup.json"
            assert os.path.dirname(os.path.abspath(backup_file)) == os.path.abspath(out_dir)

            backup = json.load(open(backup_file, encoding="utf-8"))
            assert backup["kind"] == "share-config-backup", backup.get("kind")
            assert [p["name"] for p in backup["profiles"]] == ["默认配置", "我的加密盘"], backup["profiles"]
            assert backup["active_id"] == "default", backup["active_id"]
            ep = backup["encrypt_profile"]
            assert ep["name"] == "默认配置", ep
            assert ep["password"] == default["password"] and ep["salt"] == default["salt"], ep
            assert {k: ep[k] for k in OP_KEYS} == PAGE_OP, ep
            # all profiles really preserved (passwords/salts for the other one too)
            saved_custom = next(p for p in backup["profiles"] if p["name"] == "我的加密盘")
            assert saved_custom["password"] == custom["password"] and saved_custom["salt"] == custom["salt"]
            print("PASS  encrypt backup written inside output dir (same level as output files) with all profiles + effective page params")

            # without the checkbox: no backup file
            out2 = os.path.join(tmp, "enc_no_backup")
            res = sender.call("/api/task/start", {
                "kind": "encrypt", "profile_id": default["id"], "sources": [src], "dest": out2,
                "settings": PAGE_OP,
            })
            snap2 = sender.wait_task(res["task_id"])
            assert snap2["state"] == "done" and not snap2.get("backup_file"), snap2
            assert not os.path.exists(os.path.join(out2, "enc_out2.config-backup.json"))
            print("PASS  no backup file when the checkbox is off")

        # ---------------- receiver -----------------------------------------
        recv_dir = os.path.join(tmp, "receiver")
        os.makedirs(recv_dir)
        recv_store = Store(os.path.join(recv_dir, "config.json"), log)
        recv_store.save_profile({"name": "接收方自有配置", "password": "own-pass", "salt": "own-salt", **SAVED_OP})
        recv_store.set_active("default")
        before_state = json.loads(json.dumps({
            "profiles": recv_store.list_profiles(), "active_id": recv_store.active_id(),
            "config_text": open(os.path.join(recv_dir, "config.json"), encoding="utf-8").read(),
        }))

        with Harness(recv_dir, recv_store, log) as recv:
            st = recv.call("/api/state")
            assert st.get("share") is None
            # token feature is gone
            recv.expect_http("/api/token/make", {"profile_id": "default"}, 404)
            recv.expect_http("/api/token/parse", {"token": "OLC1:x"}, 404)

            # load share backup (exactly what the decrypt page uploads)
            loaded = recv.call("/api/share/load", {"data": backup, "filename": os.path.basename(backup_file)})
            sp = loaded["share"]["profile"]
            assert loaded["settings"] == PAGE_OP, loaded
            assert sp["password"] == default["password"] and sp["salt"] == default["salt"], sp
            assert loaded["share"]["filename"] == "enc_out.config-backup.json"
            # receiver's own profiles / active / config file untouched by loading
            after_load = recv.call("/api/state")
            assert [(p["name"], p["id"]) for p in after_load["profiles"]] == \
                   [(p["name"], p["id"]) for p in before_state["profiles"]]
            assert after_load["active_id"] == before_state["active_id"]
            assert open(os.path.join(recv_dir, "config.json"), encoding="utf-8").read() == before_state["config_text"]
            print("PASS  receiver loads temp share config without touching its own profiles/config")

            # decrypt with use_share
            restored = os.path.join(tmp, "restored")
            res = recv.call("/api/task/start", {
                "kind": "decrypt", "use_share": True, "sources": [out_dir], "dest": restored,
                "settings": PAGE_OP, "profile_id": "",
            })
            snap3 = recv.wait_task(res["task_id"])
            assert snap3["state"] == "done" and snap3["summary"]["failed"] == 0, snap3
            assert snap3["summary"]["files"] == len(expected), snap3
            assert "临时分享配置" in snap3["profile_name"], snap3["profile_name"]
            assert tree_files(restored) == expected, (tree_files(restored), expected)
            assert open(os.path.join(restored, "plain", "照片", "a.txt"), "rb").read() == b"hello share config\n"
            print("PASS  receiver decrypts via temporary share config and restores original tree")

            # receiver's config still untouched after decrypting
            assert open(os.path.join(recv_dir, "config.json"), encoding="utf-8").read() == before_state["config_text"]

            # clear share -> use_share refused; state no longer exposes share
            recv.call("/api/share/clear", {})
            st2 = recv.call("/api/state")
            assert st2.get("share") is None
            recv.expect_http("/api/task/start", {
                "kind": "decrypt", "use_share": True, "sources": [out_dir],
                "dest": os.path.join(tmp, "restored_bad"), "settings": PAGE_OP,
            }, 400)
            recv.expect_http("/api/task/start", {
                "kind": "encrypt", "use_share": True, "profile_id": "default",
                "sources": [src], "dest": os.path.join(tmp, "bad_enc"), "settings": PAGE_OP,
            }, 400)
            print("PASS  clearing share disables use_share; use_share is decrypt-only")

            # bad files rejected cleanly
            recv.expect_http("/api/share/load", {"data": {"profiles": []}, "filename": "x.json"}, 400)
            recv.expect_http("/api/share/load", {"data": {"foo": "bar"}, "filename": "x.json"}, 400)
            recv.expect_http("/api/share/load", {"data": {"profiles": [{"name": "坏", "password": "", "salt": ""}]},
                                                  "filename": "x.json"}, 400)
            print("PASS  invalid share backups are rejected with 400")

            # regular export backup (profiles + active_id, no encrypt_profile) also works
            export_backup = {
                "app": "OpenListCryptLocal", "version": "test",
                "profiles": [dict(default), dict(custom, id="abc123")],
                "active_id": "abc123",
            }
            loaded2 = recv.call("/api/share/load", {"data": export_backup, "filename": "export.json"})
            sp2 = loaded2["share"]["profile"]
            assert sp2["name"] == "我的加密盘" and sp2["password"] == custom["password"], sp2
            assert loaded2["settings"] == SAVED_OP, loaded2
            # still nothing saved into receiver's store
            assert [p["name"] for p in recv.call("/api/state")["profiles"]] == ["默认配置", "接收方自有配置"]
            print("PASS  regular export backup can also be loaded as temporary share config (active profile picked)")

        print("\nSHARE CONFIG OK")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
