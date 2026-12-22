"""Focused UI check: 「启用修改」 checkbox locks the crypt-parameter controls.

When unchecked (default) all controls inside the encrypt / decrypt parameter
card are disabled and greyed, but the displayed values still take effect for
the actual task.  Checking it enables editing; unchecking again only locks the
UI and keeps the values that were chosen.

Usage:
    python tests/ui_unlock_check.py            # module server
    python tests/ui_unlock_check.py --exe PATH # frozen exe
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

ENC_IDS = ["enc-mode", "enc-dir", "enc-encoding", "enc-suffix",
           "enc-pv-sample", "enc-pv-kind", "enc-pv-btn"]
DEC_IDS = ["dec-mode", "dec-dir", "dec-encoding", "dec-suffix",
           "dec-pv-sample", "dec-pv-kind", "dec-pv-btn"]


def main():
    use_exe = None
    if "--exe" in sys.argv:
        use_exe = os.path.abspath(sys.argv[sys.argv.index("--exe") + 1])
    shot = None
    if "--shot" in sys.argv:
        shot = os.path.abspath(sys.argv[sys.argv.index("--shot") + 1])
    tmp = tempfile.mkdtemp(prefix="olc_unlock_")
    data_dir = os.path.join(tmp, "appdata")
    work = os.path.join(tmp, "work")
    os.makedirs(data_dir)
    os.makedirs(work)
    src = os.path.join(work, "src")
    os.makedirs(src)
    with open(os.path.join(src, "a.txt"), "wb") as f:
        f.write(b"lock check\n")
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

        def cfg_default():
            raw = open(cfg_path, encoding="utf-8").read()
            assert raw.lstrip().startswith("OLCENC1:"), "config must stay encrypted"
            from openlist_crypt.defaults import DEFAULT_PROFILE
            from openlist_crypt.secure_config import decode_config_file
            cfg = decode_config_file(cfg_path)
            assert not any(p.get("id") == "default" or p.get("builtin") for p in cfg["profiles"]), cfg["profiles"]
            return DEFAULT_PROFILE

        def all_disabled(page, ids):
            return page.evaluate("(ids) => ids.every(id => document.getElementById(id).disabled)", ids)

        with sync_playwright() as p:
            browser = p.chromium.launch(channel="chrome", headless=True)
            page = browser.new_context(viewport={"width": 1360, "height": 980}).new_page()
            page.on("pageerror", lambda exc: errors.append("pageerror: %s" % exc))
            page.on("console", lambda msg: errors.append("console.%s: %s" % (msg.type, msg.text)) if msg.type == "error" else None)
            page.goto(url)
            page.wait_for_selector("#panel-encrypt:not(.hidden)")

            # --- default: both cards locked, controls disabled, values still standard/true/base64/.bin ---
            for prefix, ids in (("enc", ENC_IDS), ("dec", DEC_IDS)):
                assert page.is_checked("#%s-unlock" % prefix) is False
                assert page.evaluate("(p) => document.getElementById(p + '-mode').closest('.op-card').classList.contains('op-locked')", prefix)
                assert all_disabled(page, ids), prefix
                assert page.input_value("#%s-mode" % prefix) == "standard"
                assert page.input_value("#%s-dir" % prefix) == "true"
                assert page.input_value("#%s-encoding" % prefix) == "base64"
            assert page.locator("#panel-encrypt .op-head-tools label.op-unlock").inner_text().strip() == "启用修改"
            assert page.locator("#panel-decrypt .op-head-tools label.op-unlock").inner_text().strip() == "启用修改"
            if shot:
                page.screenshot(path=shot, full_page=True)
            print("PASS  default: both cards locked/greyed (controls disabled), values standard/true/base64/.bin")

            # --- cannot operate controls while locked (click on disabled select does nothing; typing blocked) ---
            assert page.evaluate("() => { const s = document.getElementById('enc-mode'); s.focus(); return document.activeElement.id !== 'enc-mode'; }")
            page.click("#enc-pv-btn", force=True)
            assert page.inner_text("#enc-pv-out").startswith("加密后的名字会显示在这里")
            print("PASS  locked controls cannot be focused/activated")

            # --- check 启用修改 on encrypt page: controls become usable ---
            page.check("#enc-unlock")
            assert not page.evaluate("() => document.getElementById('enc-mode').closest('.op-card').classList.contains('op-locked')")
            assert page.evaluate("() => ['enc-mode','enc-encoding','enc-dir','enc-pv-sample','enc-pv-kind','enc-pv-btn'].every(id => !document.getElementById(id).disabled)")
            page.select_option("#enc-mode", "off")
            assert page.input_value("#enc-mode") == "off"
            assert not page.evaluate("() => document.getElementById('enc-suffix-field').classList.contains('hidden')")
            assert page.evaluate("() => document.getElementById('enc-dir').disabled")  # existing rule: dir off when mode=off
            page.wait_for_timeout(600)
            # 默认配置 is built-in/read-only: page edits are transient and never written back
            assert cfg_default()["filename_encryption"] == "standard" and cfg_default()["directory_name_encryption"] is True, cfg_default()
            assert page.input_value("#dec-mode") == "off"  # mirrored to the other page
            print("PASS  启用修改 checked: controls editable, chose mode=off (shown on both pages; built-in default stays standard on disk)")

            # --- uncheck: UI locks again but mode=off stays in effect for the page ---
            page.uncheck("#enc-unlock")
            assert all_disabled(page, ENC_IDS)
            assert page.input_value("#enc-mode") == "off" and page.input_value("#dec-mode") == "off"
            assert "关闭" in page.inner_text("#enc-op-summary"), page.inner_text("#enc-op-summary")
            assert cfg_default()["filename_encryption"] == "standard" and cfg_default()["directory_name_encryption"] is True

            # decrypt page is still locked and untouched by encrypt checkbox
            assert page.is_checked("#dec-unlock") is False and all_disabled(page, DEC_IDS)

            # --- actual encrypt while locked still uses the displayed mode=off -> a.txt.bin ---
            out = os.path.join(work, "out")
            page.evaluate("([s, d]) => { const a = document.getElementById('enc-sources'); a.value = s; a.dispatchEvent(new Event('input', { bubbles: true })); const b = document.getElementById('enc-dest'); b.value = d; b.dispatchEvent(new Event('input', { bubbles: true })); }", [src, out])
            page.click("#btn-start-encrypt")
            page.wait_for_function("document.getElementById('task-state').textContent === '已完成'", timeout=60000)
            produced = sorted(os.listdir(os.path.join(out, "src")))
            assert produced == ["a.txt.bin"], produced
            print("PASS  locked UI still applies the chosen value: encrypted src/a.txt -> src/a.txt.bin")

            # --- decrypt page: check -> edit -> uncheck keeps value ---
            page.click('.tab[data-tab="decrypt"]')
            page.wait_for_selector("#panel-decrypt:not(.hidden)")
            page.check("#dec-unlock")
            assert page.evaluate("() => ['dec-mode','dec-encoding','dec-pv-sample','dec-pv-kind','dec-pv-btn'].every(id => !document.getElementById(id).disabled)")
            page.select_option("#dec-mode", "standard")
            assert not page.evaluate("() => document.getElementById('dec-dir').disabled")
            assert page.evaluate("() => document.getElementById('dec-suffix-field').classList.contains('hidden')")
            page.wait_for_timeout(600)
            page.uncheck("#dec-unlock")
            assert all_disabled(page, DEC_IDS)
            assert page.evaluate("() => document.getElementById('dec-mode').closest('.op-card').classList.contains('op-locked')")
            assert page.input_value("#dec-mode") == "standard" and page.input_value("#enc-mode") == "standard"
            assert cfg_default()["filename_encryption"] == "standard", cfg_default()
            assert page.is_checked("#enc-unlock") is False and all_disabled(page, ENC_IDS)
            print("PASS  decrypt page: 启用修改 check -> edit back to standard -> uncheck locks UI, value kept")

            # --- reload: locks are unchecked by default, saved params still shown ---
            page.click('.tab[data-tab="encrypt"]')
            page.wait_for_selector("#panel-encrypt:not(.hidden)")
            page.reload()
            page.wait_for_selector("#panel-encrypt:not(.hidden)")
            assert page.is_checked("#enc-unlock") is False and all_disabled(page, ENC_IDS)
            assert page.input_value("#enc-mode") == "standard"
            page.click('.tab[data-tab="decrypt"]')
            assert page.is_checked("#dec-unlock") is False and all_disabled(page, DEC_IDS)
            assert page.input_value("#dec-mode") == "standard"
            print("PASS  reload: both cards locked again by default, params retained")
            browser.close()
        assert not errors, errors
        print("\nUNLOCK FEATURE OK")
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
