"""Focused UI check for the built-in default profile and the backup/share UI.

- 默认配置 is read-only in the config page (all fields, save and delete disabled).
- 默认配置 is marked 内置 in the profile list; a newly created profile stays editable/deletable.
- The old 口令 (token) controls are gone; the encrypt page has the「备份当前加密配置」checkbox
  and the decrypt page has the「添加解密配置」share panel (unchecked/row hidden by default).
- Checking「添加解密配置」turns the top-left selector into「临时分享配置」and locks the
  decrypt params/unlock; unchecking restores「当前配置」.
- Page parameter edits under 默认配置 are transient: the saved default stays standard/true/base64/.bin.

Usage:
    python tests/ui_default_protect_check.py
    python tests/ui_default_protect_check.py --exe PATH [--shot out.png]
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

from playwright.sync_api import sync_playwright

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

FORM_IDS = ["f-name", "f-password", "f-salt", "f-mode", "f-dir", "f-encoding", "f-suffix"]


def main():
    use_exe = None
    if "--exe" in sys.argv:
        use_exe = os.path.abspath(sys.argv[sys.argv.index("--exe") + 1])
    shot = None
    if "--shot" in sys.argv:
        shot = os.path.abspath(sys.argv[sys.argv.index("--shot") + 1])
    tmp = tempfile.mkdtemp(prefix="olc_default_ui_")
    data_dir = os.path.join(tmp, "appdata")
    os.makedirs(data_dir)
    env = dict(os.environ, OLC_DATA_DIR=data_dir, OLC_NO_BROWSER="1", OLC_NO_GUI="1")
    instance_path = os.path.join(data_dir, "instance.json")
    argv = [use_exe] if use_exe else [sys.executable, "-m", "openlist_crypt.server"]
    cwd = tmp if use_exe else ROOT
    proc = subprocess.Popen(argv, cwd=cwd, env=env)
    errors = []
    try:
        end = time.time() + 40
        url = None
        while time.time() < end:
            try:
                url = json.load(open(instance_path, encoding="utf-8")).get("url")
                if url:
                    break
            except Exception:  # noqa: BLE001
                pass
            time.sleep(0.2)
        assert url, "server did not start"
        cfg_path = os.path.join(data_dir, "config.json")

        def cfg_profile(pid):
            raw = open(cfg_path, encoding="utf-8").read()
            assert raw.lstrip().startswith("OLCENC1:"), "config must stay encrypted"
            from openlist_crypt.defaults import DEFAULT_PROFILE
            from openlist_crypt.secure_config import decode_config_file
            cfg = decode_config_file(cfg_path)
            assert not any(p.get("builtin") for p in cfg["profiles"]), cfg["profiles"]
            if pid == "default":
                return DEFAULT_PROFILE
            return next(p for p in cfg["profiles"] if p["id"] == pid)

        with sync_playwright() as p:
            browser = p.chromium.launch(channel="chrome", headless=True)
            page = browser.new_context(viewport={"width": 1360, "height": 980}).new_page()
            page.on("pageerror", lambda exc: errors.append("pageerror: %s" % exc))
            page.on("console", lambda msg: errors.append("console.%s: %s" % (msg.type, msg.text)) if msg.type == "error" else None)
            page.on("dialog", lambda d: d.accept())
            page.goto(url)
            page.wait_for_selector("#panel-encrypt:not(.hidden)")

            # --- old 口令 controls are gone; backup checkbox + share panel exist ---
            assert page.evaluate("() => !document.querySelector('.token-row') && !document.querySelector('[id*=\"token\"]')")
            assert page.is_visible("#enc-backup-config")
            assert not page.is_checked("#enc-backup-config") and not page.is_disabled("#enc-backup-config")
            assert "备份当前加密配置" in page.inner_text("#panel-encrypt .backup-row")
            page.click('.tab[data-tab="decrypt"]')
            page.wait_for_selector("#panel-decrypt:not(.hidden)")
            assert page.is_visible("#dec-share-toggle") and not page.is_checked("#dec-share-toggle")
            assert page.locator("#dec-share-pick").count() == 1 and "选择配置" in page.locator("#dec-share-pick").text_content()
            assert page.evaluate("() => document.getElementById('dec-share-row').classList.contains('hidden')")
            assert page.evaluate("() => document.getElementById('dec-share-op-note').classList.contains('hidden')")
            print("PASS  old 口令 controls removed; backup checkbox (encrypt) + share panel (decrypt) present by default")

            # --- checking 添加解密配置 turns the top-left selector into 临时分享配置 and locks params ---
            page.check("#dec-share-toggle")
            assert page.is_visible("#dec-share-pick") and page.is_visible("#dec-share-file")
            assert page.inner_text("#active-label").strip() == "临时分享配置", page.inner_text("#active-label")
            assert page.evaluate("() => document.getElementById('active-select').classList.contains('hidden')")
            assert page.is_visible("#share-profile-name") and "尚未选择配置" in page.inner_text("#share-profile-name")
            assert not page.evaluate("() => document.getElementById('dec-share-row').classList.contains('hidden')")
            assert page.is_disabled("#dec-unlock") and page.is_disabled("#dec-mode")
            assert not page.is_disabled("#dec-pv-btn")  # name preview stays usable in share mode
            assert "参数由分享配置锁定" in page.inner_text("#panel-decrypt .op-unlock")
            assert "尚未选择配置备份文件" in page.inner_text("#dec-share-op-note")
            # unchecking restores 当前配置 + normal controls
            page.uncheck("#dec-share-toggle")
            assert page.inner_text("#active-label").strip() == "当前配置", page.inner_text("#active-label")
            assert page.evaluate("() => !document.getElementById('active-select').classList.contains('hidden')")
            assert not page.is_disabled("#dec-unlock")
            assert "启用修改" in page.inner_text("#panel-decrypt .op-unlock")
            assert page.evaluate("() => document.getElementById('dec-share-row').classList.contains('hidden')")
            print("PASS  share toggle switches header to 临时分享配置, locks params; unchecking restores 当前配置")

            # --- page param edit under default is transient, default saved config stays untouched ---
            page.click('.tab[data-tab="encrypt"]')
            page.wait_for_selector("#panel-encrypt:not(.hidden)")
            page.check("#enc-unlock")  # 启用修改 only unlocks the UI; edits under 默认配置 stay transient
            page.select_option("#enc-mode", "off")
            page.wait_for_timeout(700)
            assert page.input_value("#enc-mode") == "off" and page.input_value("#dec-mode") == "off"
            assert cfg_profile("default")["filename_encryption"] == "standard", cfg_profile("default")
            assert cfg_profile("default")["directory_name_encryption"] is True
            assert cfg_profile("default")["filename_encoding"] == "base64"
            toast_text = page.inner_text("#toast-wrap") if page.locator("#toast-wrap").count() else ""
            assert "默认配置" in toast_text and "不会写回" in toast_text, toast_text
            page.reload()
            page.wait_for_selector("#panel-encrypt:not(.hidden)")
            assert page.input_value("#enc-mode") == "standard"
            print("PASS  edits under default are transient; saved default profile stays standard/true/base64/.bin")

            # --- config page: default is locked/read-only ---
            page.click('.tab[data-tab="config"]')
            page.wait_for_selector("#panel-config:not(.hidden)")
            page.locator("#profile-items .profile-item").first.click()
            assert "默认配置（内置 · 不可修改）" in page.inner_text("#form-title"), page.inner_text("#form-title")
            assert "内置" in page.inner_text("#profile-items .profile-item.builtin")
            assert page.evaluate("(ids) => ids.every(id => document.getElementById(id).disabled)", FORM_IDS)
            assert page.is_disabled("#btn-save-profile") and page.is_disabled("#btn-delete-profile")
            assert "不可修改" in page.inner_text("#form-status") and "不可删除" in page.inner_text("#form-status")
            assert page.input_value("#f-name") == "默认配置"
            if shot:
                page.screenshot(path=shot, full_page=True)
            print("PASS  config page: default profile fields/save/delete are disabled and marked 内置/不可修改")

            # --- new profile is editable/deletable; backup/share UI stays available for it ---
            page.click("#btn-new-profile")
            assert "新建配置" in page.inner_text("#form-title")
            assert not page.is_disabled("#f-name") and not page.is_disabled("#btn-save-profile")
            page.fill("#f-name", "自定义盘")
            page.fill("#f-password", "custom-pass")
            page.fill("#f-salt", "custom-salt")
            page.click("#btn-save-profile")
            page.wait_for_function("document.getElementById('active-select').value !== 'default'", timeout=10000)
            new_id = page.input_value("#active-select")
            assert new_id and new_id != "default"
            assert "编辑配置" in page.inner_text("#form-title")
            assert not page.is_disabled("#f-name") and not page.is_disabled("#btn-save-profile") and not page.is_disabled("#btn-delete-profile")
            assert "内置" not in page.inner_text("#profile-items .profile-item.selected")
            page.click('.tab[data-tab="encrypt"]')
            page.wait_for_selector("#panel-encrypt:not(.hidden)")
            assert page.is_visible("#enc-backup-config") and not page.is_disabled("#enc-backup-config")
            assert page.inner_text("#active-label").strip() == "当前配置"
            print("PASS  non-default profile: editable/deletable, backup checkbox + normal header still available")

            # --- switching back to default; deleting custom profile still works ---
            page.select_option("#active-select", "default")
            page.wait_for_function("document.getElementById('active-select').value === 'default'")
            page.wait_for_timeout(200)
            page.click('.tab[data-tab="config"]')
            page.wait_for_selector("#panel-config:not(.hidden)")
            page.locator("#profile-items .profile-item", has_text="自定义盘").click()
            assert not page.is_disabled("#btn-delete-profile")
            page.click("#btn-delete-profile")
            page.wait_for_function("document.querySelectorAll('#profile-items .profile-item').length === 1", timeout=10000)
            assert "默认配置" in page.inner_text("#profile-items")
            print("PASS  switching back to default works; custom profile can still be deleted")
            browser.close()
        assert not errors, errors
        print("\nDEFAULT PROTECT UI OK")
    finally:
        try:
            if proc.poll() is None:
                if os.name == "nt":
                    subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True)
                else:
                    proc.kill()
        finally:
            time.sleep(0.3)
            shutil.rmtree(tmp, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
