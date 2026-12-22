"""Browser UI check for the config-backup share flow (v1.4.0).

Scenario (two separate app instances / data dirs):
  sender:   encrypt page -> 勾选「备份当前加密配置」-> 开始加密
            => <输出目录>.config-backup.json is written next to the output dir,
               containing all profiles + the effective scheme (page overrides included)
  receiver: fresh data dir (only its own 默认配置) -> decrypt page -> 勾选「添加解密配置」
            -> 「选择配置」上传 that json -> top-left becomes「临时分享配置」 with the
               sender's scheme, decrypt params locked -> 开始解密 -> original tree restored,
               receiver's own config.json / profiles untouched -> 退出分享配置 restores UI.

Usage:
    python tests/ui_share_check.py                  # module server
    python tests/ui_share_check.py --exe PATH       # frozen exe
    python tests/ui_share_check.py --shots DIR      # keep screenshots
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
import urllib.request

from playwright.sync_api import sync_playwright

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def tree_files(root):
    out = {}
    for dirpath, _dirs, files in os.walk(root):
        for fn in files:
            if fn.endswith(".olc-part"):
                continue
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root).replace("\\", "/")
            with open(full, "rb") as f:
                out[rel] = hashlib.sha256(f.read()).hexdigest()
    return out


class App:
    def __init__(self, argv, cwd, env, data_dir):
        self.data_dir = data_dir
        self.instance_path = os.path.join(data_dir, "instance.json")
        self.proc = subprocess.Popen(argv, cwd=cwd, env=env)

    def wait_url(self, timeout=40):
        end = time.time() + timeout
        while time.time() < end:
            try:
                url = json.load(open(self.instance_path, encoding="utf-8")).get("url")
                if url:
                    return url
            except Exception:  # noqa: BLE001
                pass
            time.sleep(0.2)
        raise AssertionError("server did not start")

    def stop(self):
        try:
            if self.proc.poll() is None:
                if os.name == "nt":
                    subprocess.run(["taskkill", "/PID", str(self.proc.pid), "/T", "/F"], capture_output=True)
                else:
                    self.proc.kill()
        finally:
            time.sleep(0.3)


def set_hidden(page, selector, value):
    page.evaluate(
        "([sel, v]) => { const n = document.querySelector(sel); n.value = v; n.dispatchEvent(new Event('input', { bubbles: true })); }",
        [selector, value],
    )


def page_token(page):
    m = re.search(r'const TOKEN = "([^"]+)"', page.content())
    assert m, "auth token not found in page"
    return m.group(1)


def api_state(base_url, token):
    req = urllib.request.Request(base_url.rstrip("/") + "/api/state", headers={"X-Auth-Token": token})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read().decode("utf-8"))


def main():
    use_exe = None
    if "--exe" in sys.argv:
        use_exe = os.path.abspath(sys.argv[sys.argv.index("--exe") + 1])
    shots = None
    if "--shots" in sys.argv:
        shots = os.path.abspath(sys.argv[sys.argv.index("--shots") + 1])
        os.makedirs(shots, exist_ok=True)

    tmp = tempfile.mkdtemp(prefix="olc_share_ui_")
    work = os.path.join(tmp, "work")
    sender_dir = os.path.join(tmp, "sender_data")
    receiver_dir = os.path.join(tmp, "receiver_data")
    os.makedirs(sender_dir); os.makedirs(receiver_dir)

    plain = os.path.join(work, "plain")
    os.makedirs(os.path.join(plain, "照片", "2024"))
    with open(os.path.join(plain, "照片", "a.txt"), "wb") as f:
        f.write(b"hello share config ui\n")
    with open(os.path.join(plain, "照片", "2024", "b.bin"), "wb") as f:
        f.write(os.urandom(70000))
    expected = {"plain/" + k: v for k, v in tree_files(plain).items()}

    def make_env(data_dir):
        return dict(os.environ, OLC_DATA_DIR=data_dir, OLC_NO_BROWSER="1", OLC_NO_GUI="1")

    if use_exe:
        argv = [use_exe]; cwd = tmp
    else:
        argv = [sys.executable, "-m", "openlist_crypt.server"]; cwd = ROOT

    out_dir = os.path.join(work, "enc_out")
    backup_file = os.path.join(out_dir, "enc_out.config-backup.json")
    restored = os.path.join(work, "restored")
    page_errors = []
    sender = App(argv, cwd, make_env(sender_dir), sender_dir)
    receiver = None
    try:
        url1 = sender.wait_url()
        with sync_playwright() as p:
            browser = p.chromium.launch(channel="chrome", headless=True)
            ctx1 = browser.new_context(viewport={"width": 1360, "height": 980})
            page = ctx1.new_page()
            page.on("pageerror", lambda exc: page_errors.append("sender pageerror: %s" % exc))
            page.on("console", lambda msg: page_errors.append("sender console.%s: %s" % (msg.type, msg.text)) if msg.type == "error" else None)
            page.on("dialog", lambda d: d.accept())
            page.goto(url1)
            page.wait_for_selector("#panel-encrypt:not(.hidden)")

            # ---- sender: use the built-in 默认配置 but override page params (transient) ----
            page.check("#enc-unlock")
            page.select_option("#enc-mode", "obfuscate")
            page.select_option("#enc-encoding", "base32")
            assert page.input_value("#enc-dir") == "true"
            page.wait_for_timeout(500)
            page.check("#enc-backup-config")
            set_hidden(page, "#enc-sources", plain)
            set_hidden(page, "#enc-dest", out_dir)
            if shots:
                page.screenshot(path=os.path.join(shots, "encrypt_backup_on.png"), full_page=True)
            page.click("#btn-start-encrypt")
            page.wait_for_function("document.getElementById('task-state').textContent === '已完成'", timeout=60000)
            logs_text = page.inner_text("#task-log")
            assert "加密完成" in logs_text, logs_text
            assert "已备份当前全部配置" in logs_text, logs_text
            assert os.path.isfile(backup_file), backup_file
            assert os.path.dirname(os.path.abspath(backup_file)) == os.path.abspath(out_dir), backup_file
            assert os.path.basename(backup_file) in os.listdir(out_dir), os.listdir(out_dir)
            backup = json.load(open(backup_file, encoding="utf-8"))
            assert backup["kind"] == "share-config-backup" and backup["exported_at"]
            assert [p["name"] for p in backup["profiles"]] == ["默认配置"], backup["profiles"]
            ep = backup["encrypt_profile"]
            assert ep["name"] == "默认配置" and ep["password"] == "zuimoliyan", ep
            assert ep["filename_encryption"] == "obfuscate" and ep["directory_name_encryption"] is True, ep
            assert ep["filename_encoding"] == "base32" and ep["encrypted_suffix"] == ".bin", ep
            # saved built-in default must remain untouched by the transient page overrides
            sender_cfg_path = os.path.join(sender_dir, "config.json")
            assert open(sender_cfg_path, encoding="utf-8").read().lstrip().startswith("OLCENC1:")
            from openlist_crypt.secure_config import decode_config_file
            cfg = decode_config_file(sender_cfg_path)
            assert not any(x.get("id") == "default" or x.get("builtin") for x in cfg["profiles"]), cfg["profiles"]
            page.wait_for_function("document.getElementById('toast-wrap').textContent.includes('config-backup.json')", timeout=8000)
            toast_text = page.inner_text("#toast-wrap")
            assert "enc_out.config-backup.json" in toast_text and "输出目录内" in toast_text, toast_text
            print("PASS  sender: 备份当前加密配置 checked -> encrypt done, backup json next to output dir, toast mentions it")

            # ---- receiver: fresh instance ----
            receiver = App(argv, cwd, make_env(receiver_dir), receiver_dir)
            url2 = receiver.wait_url()
            ctx2 = browser.new_context(viewport={"width": 1360, "height": 980})
            page2 = ctx2.new_page()
            page2.on("pageerror", lambda exc: page_errors.append("receiver pageerror: %s" % exc))
            page2.on("console", lambda msg: page_errors.append("receiver console.%s: %s" % (msg.type, msg.text)) if msg.type == "error" else None)
            page2.on("dialog", lambda d: d.accept())
            page2.goto(url2)
            page2.wait_for_selector("#panel-encrypt:not(.hidden)")
            recv_cfg_path = os.path.join(receiver_dir, "config.json")
            recv_cfg_before = open(recv_cfg_path, encoding="utf-8").read()
            recv_token = page_token(page2)
            page2.click('.tab[data-tab="decrypt"]')
            page2.wait_for_selector("#panel-decrypt:not(.hidden)")
            assert page2.inner_text("#active-label").strip() == "当前配置"
            assert page2.input_value("#dec-mode") == "standard"

            # starting decrypt in share mode without a file -> refused with a toast, no task
            page2.check("#dec-share-toggle")
            assert page2.inner_text("#active-label").strip() == "临时分享配置"
            assert page2.inner_text("#share-profile-name").strip() == "尚未选择配置"
            set_hidden(page2, "#dec-sources", out_dir)
            set_hidden(page2, "#dec-dest", restored)
            page2.click("#btn-start-decrypt")
            page2.wait_for_function("document.getElementById('toast-wrap').textContent.includes('请先点「选择配置」')", timeout=5000)
            assert page2.evaluate("() => document.getElementById('task-card').classList.contains('hidden')")
            print("PASS  receiver: 添加解密配置 without a file -> header shows 临时分享配置/尚未选择配置 and start is refused")

            # choose the backup file
            page2.set_input_files("#dec-share-input", backup_file)
            page2.wait_for_function("document.getElementById('share-profile-name').textContent.trim() === '默认配置'", timeout=10000)
            assert page2.inner_text("#active-label").strip() == "临时分享配置"
            assert page2.evaluate("() => document.getElementById('active-select').classList.contains('hidden')")
            assert page2.evaluate("() => !document.getElementById('dec-share-row').classList.contains('hidden')")
            assert "enc_out.config-backup.json" in page2.inner_text("#dec-share-file")
            assert page2.is_visible("#dec-share-clear")
            note = page2.inner_text("#dec-share-op-note")
            assert "正在使用临时分享配置「默认配置」" in note and "不会改动你现有的配置" in note, note
            # scheme applied from the backup + locked
            assert page2.input_value("#dec-mode") == "obfuscate", page2.input_value("#dec-mode")
            assert page2.input_value("#dec-dir") == "true"
            assert page2.input_value("#dec-encoding") == "base32"
            assert page2.is_disabled("#dec-unlock") and page2.is_disabled("#dec-mode") and page2.is_disabled("#dec-dir")
            assert page2.is_disabled("#dec-encoding")
            assert page2.evaluate("() => document.getElementById('dec-mode').closest('.op-card').classList.contains('op-locked')")
            assert "混淆" in page2.inner_text("#dec-op-summary") and "base32" in page2.inner_text("#dec-op-summary")
            # the encrypt page is NOT affected by the share config
            page2.click('.tab[data-tab="encrypt"]')
            assert page2.input_value("#enc-mode") == "standard" and page2.inner_text("#active-label").strip() == "当前配置"
            page2.click('.tab[data-tab="decrypt"]')
            assert page2.inner_text("#active-label").strip() == "临时分享配置"
            if shots:
                page2.screenshot(path=os.path.join(shots, "decrypt_share_loaded.png"), full_page=True)
            print("PASS  receiver: backup file loaded -> 临时分享配置 active, params from backup shown + locked, encrypt page unaffected")

            # name preview still works with the share profile (it only computes, never changes params)
            from openlist_crypt.cipher import Cipher
            share_cipher = Cipher(ep["password"], ep["salt"], ep["filename_encryption"], ep["directory_name_encryption"],
                                  ep["filename_encoding"], ep["encrypted_suffix"])
            sample_plain = "照片 2024.jpg"
            sample_enc = share_cipher.encrypt_file_name(sample_plain)
            page2.fill("#dec-pv-sample", sample_enc)
            page2.click("#dec-pv-btn")
            page2.wait_for_function("document.getElementById('dec-pv-out').classList.contains('ok')", timeout=10000)
            pv = page2.inner_text("#dec-pv-out")
            assert sample_enc in pv and "→" in pv and sample_plain in pv, pv
            assert page2.is_disabled("#dec-mode") and page2.input_value("#dec-mode") == "obfuscate"
            print("PASS  receiver: 名称预览 uses the share config (cipher name -> 照片 2024.jpg) while params stay locked")

            # reload keeps the temporary share config (server-side memory, still not persisted to disk)
            page2.reload()
            page2.wait_for_selector("#panel-decrypt:not(.hidden)")
            assert page2.inner_text("#active-label").strip() == "临时分享配置", page2.inner_text("#active-label")
            assert page2.inner_text("#share-profile-name").strip() == "默认配置"
            assert page2.input_value("#dec-mode") == "obfuscate" and page2.input_value("#dec-encoding") == "base32"
            assert page2.is_checked("#dec-share-toggle") and page2.is_disabled("#dec-unlock")
            print("PASS  receiver: reload keeps the temporary share config (header + locked params + checked toggle)")

            # decrypt with the share config
            set_hidden(page2, "#dec-sources", out_dir)
            set_hidden(page2, "#dec-dest", restored)
            page2.click("#btn-start-decrypt")
            page2.wait_for_function("document.getElementById('task-state').textContent === '已完成'", timeout=60000)
            tlog = page2.inner_text("#task-log")
            assert "解密完成" in tlog and "临时分享配置（默认配置）" in tlog, tlog
            got = tree_files(restored)
            assert got == expected, (got, expected)
            assert open(os.path.join(restored, "plain", "照片", "a.txt"), "rb").read() == b"hello share config ui\n"
            print("PASS  receiver: decrypt via 临时分享配置 restores the original tree (3 files, task log names the share config)")

            # receiver's own config file is byte-identical
            assert open(recv_cfg_path, encoding="utf-8").read() == recv_cfg_before
            st = api_state(url2, recv_token)
            assert [p["name"] for p in st["profiles"]] == ["默认配置"], st["profiles"]
            assert st["active_id"] == "default" and st["share"]["filename"] == "enc_out.config-backup.json"
            print("PASS  receiver: own config.json / profiles / active profile untouched by loading + decrypting")

            # 退出分享配置 -> back to 当前配置
            page2.click("#dec-share-clear")
            page2.wait_for_function("document.getElementById('active-label').textContent.trim() === '当前配置'", timeout=5000)
            assert page2.evaluate("() => !document.getElementById('active-select').classList.contains('hidden')")
            assert page2.input_value("#active-select") == "default"
            assert page2.input_value("#dec-mode") == "standard" and page2.input_value("#dec-encoding") == "base64"
            assert not page2.is_checked("#dec-share-toggle")
            assert page2.evaluate("() => document.getElementById('dec-share-row').classList.contains('hidden')")
            assert page2.evaluate("() => document.getElementById('dec-share-op-note').classList.contains('hidden')")
            assert not page2.is_disabled("#dec-unlock")
            st2 = api_state(url2, recv_token)
            assert st2["share"] is None
            print("PASS  receiver: 退出分享配置 restores 当前配置, own params and unlocks controls")

            # toggle off via checkbox after loading also clears
            page2.check("#dec-share-toggle")
            page2.set_input_files("#dec-share-input", backup_file)
            page2.wait_for_function("document.getElementById('share-profile-name').textContent.trim() === '默认配置'", timeout=10000)
            page2.uncheck("#dec-share-toggle")
            page2.wait_for_function("document.getElementById('active-label').textContent.trim() === '当前配置'", timeout=5000)
            assert page2.input_value("#dec-mode") == "standard"
            assert "尚未选择配置" not in page2.inner_text("#share-profile-name") or page2.evaluate("() => document.getElementById('share-profile-name').classList.contains('hidden')")
            assert page2.evaluate("() => document.getElementById('dec-share-file').textContent.includes('尚未选择')")
            print("PASS  receiver: unchecking 添加解密配置 clears the share config and restores 当前配置")

            # sender done: shutdown via button
            page.click('.tab[data-tab="encrypt"]')
            page.click("#btn-shutdown")
            page.wait_for_selector("#bye:not(.hidden)", timeout=10000)
            sender.proc.wait(timeout=15)
            browser.close()

        if page_errors:
            print("PAGE ERRORS:")
            for e in page_errors:
                print("   ", e)
            raise SystemExit(1)
        print("\nSHARE UI OK")
    finally:
        sender.stop()
        if receiver is not None:
            receiver.stop()
        if os.environ.get("OLC_KEEP") == "1":
            print("kept:", tmp)
        else:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
