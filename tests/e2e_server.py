"""End-to-end test of the local server API (used before freezing the exe).

Usage:
    python tests/e2e_server.py            # runs the module via python
    python tests/e2e_server.py --exe PATH # tests a frozen exe instead
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from openlist_crypt.secure_config import decode_config_file, is_encrypted  # noqa: E402


def http(url, method="GET", body=None, token=None, timeout=30):
    data = None
    headers = {}
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["X-Auth-Token"] = token
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, dict(resp.headers), raw
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()


def wait_for(fn, timeout=20, interval=0.2, desc="condition"):
    end = time.time() + timeout
    last = None
    while time.time() < end:
        try:
            last = fn()
            if last:
                return last
        except Exception as exc:  # noqa: BLE001
            last = exc
        time.sleep(interval)
    raise AssertionError("timeout waiting for %s (last=%r)" % (desc, last))


def tree_files(root):
    out = {}
    for dirpath, _dirs, files in os.walk(root):
        for fn in files:
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root).replace("\\", "/")
            with open(full, "rb") as f:
                out[rel] = hashlib.sha256(f.read()).hexdigest()
    return out


def run_process(argv, cwd, env, data_dir, instance_path):
    proc = subprocess.Popen(argv, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    inst = wait_for(lambda: json.load(open(instance_path, encoding="utf-8")) if os.path.exists(instance_path) and open(instance_path, encoding="utf-8").read().strip() else None, timeout=40, desc="instance.json")
    if not inst.get("url"):
        raise AssertionError("no url in instance.json")
    return proc, inst["url"]


def call_state(base, token):
    return json.loads(http(base + "api/state", token=token)[2])


def wait_task(base, token, task_id, timeout=120):
    since = 0
    logs = []
    end = time.time() + timeout
    while time.time() < end:
        status, _h, raw = http("%sapi/task?id=%s&since=%d" % (base, task_id, since), token=token)
        assert status == 200, (status, raw)
        snap = json.loads(raw)
        logs.extend(snap["logs"])
        since = snap["last_seq"]
        if snap["state"] not in ("starting", "running"):
            snap["all_logs"] = logs
            return snap
        time.sleep(0.25)
    raise AssertionError("task timeout")


def main():
    use_exe = None
    if "--exe" in sys.argv:
        use_exe = os.path.abspath(sys.argv[sys.argv.index("--exe") + 1])
    tmp = tempfile.mkdtemp(prefix="olc_e2e_")
    data_dir = os.path.join(tmp, "appdata")
    work = os.path.join(tmp, "work")
    os.makedirs(data_dir)
    os.makedirs(work)
    os.makedirs(os.path.join(work, "plain", "子目录"))
    with open(os.path.join(work, "plain", "hello.txt"), "wb") as f:
        f.write(b"hello openlist crypt\n")
    with open(os.path.join(work, "plain", "big.bin"), "wb") as f:
        f.write(os.urandom(200000))
    with open(os.path.join(work, "plain", "中文 名称.txt"), "w", encoding="utf-8") as f:
        f.write("中文内容\n")
    with open(os.path.join(work, "plain", "子目录", "nested.dat"), "wb") as f:
        f.write(b"x" * 70000)
    expected = tree_files(os.path.join(work, "plain"))
    expected_with_root = {"plain/" + k: v for k, v in expected.items()}

    env = dict(os.environ)
    env["OLC_DATA_DIR"] = data_dir
    env["OLC_NO_BROWSER"] = "1"
    env["OLC_NO_GUI"] = "1"
    instance_path = os.path.join(data_dir, "instance.json")
    if use_exe:
        argv = [use_exe]
        cwd = tmp
    else:
        argv = [sys.executable, "-m", "openlist_crypt.server"]
        cwd = ROOT
    proc, base = run_process(argv, cwd, env, data_dir, instance_path)
    print("server up:", base)
    try:
        # --- page & auth ---
        status, headers, raw = http(base)
        assert status == 200, status
        html = raw.decode("utf-8")
        m = re.search(r'const TOKEN = "([^"]+)"', html)
        assert m, "token not injected"
        token = m.group(1)
        assert "__OLC_TOKEN__" not in html and "__OLC_VERSION__" not in html
        status, _h, raw = http(base + "api/state")
        assert status == 403, ("expected 403 without token", status)
        status, _h, raw = http(base + "api/state", token="wrong")
        assert status == 403
        status, _h, raw = http(base + "api/state", token=token)
        assert status == 200, raw
        st = json.loads(raw)
        assert [p["name"] for p in st["profiles"]] == ["默认配置"], st["profiles"]
        assert st["active_id"] == st["profiles"][0]["id"] and st["profiles"][0]["password"] == "zuimoliyan", st["profiles"]
        assert st["profiles"][0]["salt"] == "___Obfuscated___xJ5otQ31L4ODUp9DQshOGw", st["profiles"]
        assert st["data_mode"] == "override" and st["config_file"] == os.path.join(data_dir, "config.json"), st
        assert "ops" not in st, st.keys()
        settings = {"filename_encryption": "standard", "directory_name_encryption": True,
                    "encrypted_suffix": ".bin", "filename_encoding": "base64"}
        dp = st["profiles"][0]
        assert {k: dp[k] for k in settings} == settings, dp  # picture defaults
        print("PASS  page served, token auth enforced, built-in default profile seeded (standard/dir/base64/.bin)")

        # --- validation ---
        status, _h, raw = http(base + "api/profile/save", "POST", {"name": "", "password": "x"}, token)
        assert status == 400, raw
        status, _h, raw = http(base + "api/profile/save", "POST", {"name": "nopass", "password": ""}, token)
        assert status == 400, raw
        status, _h, raw = http(base + "api/profile/save", "POST", {"name": "badmode", "password": "x", "filename_encryption": "nope"}, token)
        assert status == 400, raw
        status, _h, raw = http(base + "api/profile/save", "POST", {"name": "badsuffix", "password": "x", "filename_encryption": "off", "encrypted_suffix": "bad suffix"}, token)
        assert status == 400, raw
        print("PASS  profile / crypt parameter validation errors rejected")

        # --- save profile ---
        profile = {"name": "我的加密盘", "password": "P@ss w0rd! 中文", "salt": "salt-123"}
        status, _h, raw = http(base + "api/profile/save", "POST", profile, token)
        assert status == 200, raw
        res = json.loads(raw)
        pid = res["profile"]["id"]
        assert res["active_id"] == pid
        assert {k: res["profile"][k] for k in settings} == settings, res["profile"]  # missing params -> defaults
        cfg_path = os.path.join(data_dir, "config.json")
        assert is_encrypted(open(cfg_path, encoding="utf-8").read()), "config file must be encrypted"
        raw_cfg = decode_config_file(cfg_path)
        saved_prof = next(p for p in raw_cfg["profiles"] if p["id"] == pid)
        assert raw_cfg["version"] == 4 and "ops" not in raw_cfg and {k: saved_prof[k] for k in settings} == settings, raw_cfg
        print("PASS  profile saved with picture-default params & persisted (encrypted schema v4), id =", pid)

        # --- profile crypt parameters edited on the encrypt / decrypt pages ---
        status, _h, raw = http(base + "api/profile/params", "POST", {"id": pid, "settings": {"filename_encryption": "obfuscate", "directory_name_encryption": False, "filename_encoding": "base32"}}, token)
        assert status == 200, raw
        upd = json.loads(raw)["profile"]
        assert upd["filename_encryption"] == "obfuscate" and upd["directory_name_encryption"] is False and upd["filename_encoding"] == "base32", upd
        assert upd["encrypted_suffix"] == ".bin" and upd["password"] == profile["password"], upd  # untouched keys kept
        status, _h, raw = http(base + "api/profile/params", "POST", {"id": pid, "settings": {"filename_encryption": "standard", "directory_name_encryption": True, "filename_encoding": "base64"}}, token)
        assert status == 200, raw
        status, _h, raw = http(base + "api/profile/params", "POST", {"id": pid, "settings": {"encrypted_suffix": "bad suffix"}}, token)
        assert status == 400, raw
        raw_cfg = decode_config_file(cfg_path)
        saved_prof = next(p for p in raw_cfg["profiles"] if p["id"] == pid)
        assert {k: saved_prof[k] for k in settings} == settings, saved_prof
        print("PASS  profile params updated via /api/profile/params (partial update, invalid rejected, persisted)")

        # --- duplicate name rejected ---
        status, _h, raw = http(base + "api/profile/save", "POST", dict(profile, name="我的加密盘"), token)
        assert status == 400, raw

        # --- preview ---
        base_pv = dict(settings, password=profile["password"], salt=profile["salt"])
        status, _h, raw = http(base + "api/preview", "POST", dict(base_pv, sample="照片 2024.jpg", is_dir=False), token)
        assert status == 200, raw
        pv = json.loads(raw)
        assert pv["ok"] and pv["encrypted"] != "照片 2024.jpg", pv
        status, _h, raw = http(base + "api/preview", "POST", dict(base_pv, sample=pv["encrypted"], is_dir=False, direction="decrypt"), token)
        assert status == 200, raw
        pv2 = json.loads(raw)
        assert pv2["ok"] and pv2["decrypted"] == "照片 2024.jpg", pv2
        print("PASS  name preview & decrypt preview:", pv["encrypted"], "->", pv2["decrypted"])

        # --- bad paths rejected ---
        status, _h, raw = http(base + "api/task/start", "POST", {"kind": "encrypt", "profile_id": pid, "sources": ["Z:\\nope\\nope"], "dest": os.path.join(work, "out"), "settings": settings}, token)
        assert status == 400, raw
        status, _h, raw = http(base + "api/task/start", "POST", {"kind": "encrypt", "profile_id": pid, "sources": [os.path.join(work, "plain")], "dest": os.path.join(work, "plain", "out"), "settings": settings}, token)
        assert status == 400, raw
        print("PASS  invalid task paths rejected")

        # --- encrypt ---
        out_dir = os.path.join(work, "encrypted_upload")
        status, _h, raw = http(base + "api/task/start", "POST", {"kind": "encrypt", "profile_id": pid, "sources": [os.path.join(work, "plain")], "dest": out_dir, "overwrite": False, "settings": settings}, token)
        assert status == 200, raw
        start = json.loads(raw)
        snap = wait_task(base, token, start["task_id"])
        assert snap["state"] == "done", snap
        assert snap["summary"]["files"] == 4 and snap["summary"]["failed"] == 0, snap["summary"]
        enc_files = tree_files(out_dir)
        assert len(enc_files) == 4, enc_files
        assert not any(k.endswith(".olc-part") for k in enc_files)
        status, _h, raw = http(base + "api/preview", "POST", dict(base_pv, sample="plain", is_dir=True, direction="encrypt"), token)
        vpv = json.loads(raw)
        assert vpv["ok"] and vpv["encrypted"] != "plain", vpv
        enc_plain = vpv["encrypted"]
        assert all(k.startswith(enc_plain + "/") for k in enc_files), list(enc_files)[:2]
        print("PASS  encrypt task done, folder itself encrypted as:", enc_plain)

        # --- re-run without overwrite skips ---
        status, _h, raw = http(base + "api/task/start", "POST", {"kind": "encrypt", "profile_id": pid, "sources": [os.path.join(work, "plain")], "dest": out_dir, "overwrite": False, "settings": settings}, token)
        snap2 = wait_task(base, token, json.loads(raw)["task_id"])
        assert snap2["summary"]["skipped"] == 4 and snap2["summary"]["files"] == 0, snap2["summary"]
        print("PASS  existing files skipped without overwrite")

        # --- decrypt selecting the encrypted folder: restores the folder name too ---
        dec_dir = os.path.join(work, "restored")
        enc_folder = os.path.join(out_dir, enc_plain)
        status, _h, raw = http(base + "api/task/start", "POST", {"kind": "decrypt", "profile_id": pid, "sources": [enc_folder], "dest": dec_dir, "overwrite": False}, token)
        assert status == 200, raw
        snap3 = wait_task(base, token, json.loads(raw)["task_id"])
        assert snap3["state"] == "done" and snap3["summary"]["files"] == 4, snap3
        assert tree_files(dec_dir) == expected_with_root, tree_files(dec_dir)
        print("PASS  decrypt task restores original folder (plain/) and tree byte-for-byte")

        # --- decrypt selecting the plain output container: transparent fallback ---
        dec_container = os.path.join(work, "restored_container")
        status, _h, raw = http(base + "api/task/start", "POST", {"kind": "decrypt", "profile_id": pid, "sources": [out_dir], "dest": dec_container, "overwrite": False}, token)
        assert status == 200, raw
        snap3b = wait_task(base, token, json.loads(raw)["task_id"])
        assert snap3b["state"] == "done" and snap3b["summary"]["files"] == 4, snap3b
        assert tree_files(dec_container) == expected_with_root, tree_files(dec_container)
        print("PASS  decrypt task with plain container folder (output dir) decrypts contents only")

        # --- wrong password: decrypt must fail gracefully ---
        bad = {"name": "错误密码", "password": "wrong-password"}
        status, _h, raw = http(base + "api/profile/save", "POST", bad, token)
        assert status == 200, raw
        bad_id = json.loads(raw)["profile"]["id"]
        status, _h, raw = http(base + "api/profile/activate", "POST", {"id": bad_id}, token)
        assert status == 200
        dec_bad = os.path.join(work, "restored_bad")
        status, _h, raw = http(base + "api/task/start", "POST", {"kind": "decrypt", "profile_id": bad_id, "sources": [enc_folder], "dest": dec_bad, "overwrite": False, "settings": settings}, token)
        snap4 = wait_task(base, token, json.loads(raw)["task_id"])
        assert snap4["state"] == "done", snap4
        assert snap4["summary"]["files"] == 0 and not tree_files(dec_bad), snap4["summary"]
        print("PASS  wrong password fails gracefully, no bogus plaintext written:", snap4["summary"])

        # --- cancel quick check (start big task then cancel) ---
        os.makedirs(os.path.join(work, "plain2"), exist_ok=True)
        with open(os.path.join(work, "plain2", "huge.bin"), "wb") as f:
            chunk = os.urandom(1024 * 1024)
            for _ in range(60):
                f.write(chunk)
        status, _h, raw = http(base + "api/task/start", "POST", {"kind": "encrypt", "profile_id": pid, "sources": [os.path.join(work, "plain2")], "dest": os.path.join(work, "out_cancel"), "overwrite": False, "settings": settings}, token)
        assert status == 200, raw
        tid = json.loads(raw)["task_id"]
        time.sleep(0.05)
        http(base + "api/task/cancel", "POST", {}, token)
        snapc = wait_task(base, token, tid)
        assert snapc["state"] in ("cancelled", "done"), snapc["state"]
        leftovers = [k for k in tree_files(os.path.join(work, "out_cancel") or work) if k.endswith(".olc-part")]
        for dp, _dn, fns in os.walk(os.path.join(work, "out_cancel")):
            for fn in fns:
                assert not fn.endswith(".olc-part"), fn
        print("PASS  cancel handled (state=%s)" % snapc["state"])

        # --- logs export ---
        status, headers, raw = http(base + "api/logs/export", token=token)
        assert status == 200
        text = raw.decode("utf-8")
        assert "加密完成" in text and "解密" in text, text[:500]
        assert "attachment" in headers.get("Content-Disposition", "")
        print("PASS  log export works, %d chars" % len(text))
        status, _h, raw = http(base + "api/logs", token=token)
        entries = json.loads(raw)["entries"]
        assert status == 200 and len(entries) > 5 and any("加密" in e["msg"] for e in entries), entries[:3]
        print("PASS  in-page log API returns %d entries" % len(entries))

        # --- config export / import (via API) ---
        exported = json.loads(http(base + "api/state", token=token)[2])
        assert all(k in p for p in exported["profiles"] for k in settings), exported["profiles"]
        payload = {"profiles": exported["profiles"]}
        status, _h, raw = http(base + "api/config/import", "POST", payload, token)
        imp = json.loads(raw)
        user_profiles = [p for p in exported["profiles"] if not p.get("builtin")]
        # the built-in 默认配置 cannot be overwritten by an import; the rest re-import fine
        assert status == 200 and imp["imported"] == len(user_profiles), imp
        assert len(imp["failed"]) == 1 and "默认配置" in imp["failed"][0], imp
        assert len(user_profiles) == len(exported["profiles"]) - 1
        # an old backup profile without the 4 params imports with the built-in defaults
        status, _h, raw = http(base + "api/config/import", "POST", {"profiles": [{"name": "旧备份", "password": "oldpw", "salt": "oldsalt"}]}, token)
        imp2 = json.loads(raw)
        assert status == 200 and imp2["imported"] == 1, imp2
        old = next(p for p in call_state(base, token)["profiles"] if p["name"] == "旧备份")
        assert {k: old[k] for k in settings} == settings, old
        print("PASS  config export/import works (includes 4 params; old backups get defaults):", imp["imported"], "+1")

        # --- shutdown ---
        status, _h, raw = http(base + "api/shutdown", "POST", {}, token)
        assert status == 200
        proc.wait(timeout=15)
        print("PASS  shutdown exits cleanly, exit code =", proc.returncode)
    finally:
        if proc.poll() is None:
            proc.kill()
        if os.path.exists(os.path.join(data_dir, "app.log")):
            print("---- app.log (tail) ----")
            with open(os.path.join(data_dir, "app.log"), encoding="utf-8") as f:
                print("\n".join(f.read().splitlines()[-6:]))
        shutil.rmtree(tmp, ignore_errors=True)
    print("\nE2E OK")


if __name__ == "__main__":
    main()
