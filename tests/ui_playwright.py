"""Browser UI test with Playwright (uses the locally installed Chrome)."""

from __future__ import annotations

import hashlib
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
from openlist_crypt.secure_config import decode_config_file, is_encrypted  # noqa: E402

SETTINGS = {"filename_encryption": "standard", "directory_name_encryption": True,
            "encrypted_suffix": ".bin", "filename_encoding": "base64"}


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


def main():
    use_exe = None
    if "--exe" in sys.argv:
        use_exe = os.path.abspath(sys.argv[sys.argv.index("--exe") + 1])
    tmp = tempfile.mkdtemp(prefix="olc_ui_")
    data_dir = os.path.join(tmp, "appdata")
    work = os.path.join(tmp, "work")
    shots = os.path.join(tmp, "shots")
    os.makedirs(data_dir); os.makedirs(shots)
    plain = os.path.join(work, "plain")
    os.makedirs(os.path.join(plain, "子目录"))
    with open(os.path.join(plain, "hello.txt"), "wb") as f:
        f.write(b"hello openlist crypt\n")
    with open(os.path.join(plain, "video 2024.mp4"), "wb") as f:
        f.write(os.urandom(150000))
    with open(os.path.join(plain, "子目录", "中文.txt"), "w", encoding="utf-8") as f:
        f.write("中文内容\n")
    expected = tree_files(plain)

    env = dict(os.environ)
    env["OLC_DATA_DIR"] = data_dir
    env["OLC_NO_BROWSER"] = "1"
    env["OLC_NO_GUI"] = "1"
    instance_path = os.path.join(data_dir, "instance.json")
    if use_exe:
        argv = [use_exe]; cwd = tmp
    else:
        argv = [sys.executable, "-m", "openlist_crypt.server"]; cwd = ROOT
    proc = subprocess.Popen(argv, cwd=cwd, env=env)
    page_errors = []
    try:
        end = time.time() + 40
        url = None
        while time.time() < end:
            try:
                with open(instance_path, encoding="utf-8") as f:
                    url = json.load(f).get("url")
                if url:
                    break
            except Exception:  # noqa: BLE001
                pass
            time.sleep(0.2)
        assert url, "server did not start"

        with sync_playwright() as p:
            browser = p.chromium.launch(channel="chrome", headless=True)
            ctx = browser.new_context(viewport={"width": 1360, "height": 980}, accept_downloads=True)
            page = ctx.new_page()
            page.on("pageerror", lambda exc: page_errors.append("pageerror: %s" % exc))
            page.on("console", lambda msg: page_errors.append("console.%s: %s" % (msg.type, msg.text)) if msg.type == "error" else None)
            page.on("dialog", lambda d: d.accept())
            page.goto(url)
            page.wait_for_selector("#profile-items", state="attached")
            page.wait_for_selector("#panel-encrypt:not(.hidden)")
            # the crypt-parameter cards start locked ("启用修改" unchecked); unlock them for the legacy flow below
            page.evaluate("() => { for (const id of ['enc-unlock', 'dec-unlock']) { const n = document.getElementById(id); if (!n.checked) n.click(); } }")
            # built-in default profile is present; 口令 UI is gone and replaced by
            # the config-backup checkbox (encrypt) + temporary share panel (decrypt)
            assert "默认配置" in page.inner_text("#profile-items")
            assert page.locator(".token-row").count() == 0 and page.locator("[id*='token']").count() == 0
            assert page.locator("#enc-backup-config").count() == 1 and page.locator("#dec-share-toggle").count() == 1
            assert page.locator("#dec-share-pick").count() == 1
            # every picker button shares the same icon+label structure
            icon_btns = page.evaluate("""() => [...document.querySelectorAll('[data-pick]')].map(b => [b.querySelector('.ico') ? 1 : 0, (b.querySelector('.btn-label') || b.querySelector('.pick-dest-text') || {}).textContent])""")
            assert all(x[0] == 1 for x in icon_btns) and len(icon_btns) == 6, icon_btns
            # default profile carries the picture defaults: standard / dir enc / base64 / suffix .bin
            assert page.input_value("#enc-mode") == "standard", page.input_value("#enc-mode")
            assert page.input_value("#enc-dir") == "true"
            assert page.input_value("#enc-encoding") == "base64"
            assert page.input_value("#enc-suffix") == ".bin"
            # suffix input is only shown when filename encryption == off
            assert page.evaluate("() => document.getElementById('enc-suffix-field').classList.contains('hidden')")
            assert page.evaluate("() => document.getElementById('dec-suffix-field').classList.contains('hidden')")
            print("PASS  default profile present with picture defaults, icons consistent, suffix hidden unless mode=off")

            # --- create profile through the UI ---
            page.click('.tab[data-tab="config"]')
            page.click("#btn-new-profile")
            # new-profile form is prefilled with the picture defaults
            assert page.input_value("#f-mode") == "standard" and page.input_value("#f-dir") == "true"
            assert page.input_value("#f-encoding") == "base64" and page.input_value("#f-suffix") == ".bin"
            # config page now holds the 4 crypt parameters; suffix shows only for 文件名加密=关闭
            assert page.evaluate("() => document.getElementById('f-suffix-field').classList.contains('hidden')")
            page.select_option("#f-mode", "off")
            assert not page.evaluate("() => document.getElementById('f-suffix-field').classList.contains('hidden')")
            assert page.evaluate("() => document.getElementById('f-dir').disabled")
            page.select_option("#f-mode", "standard")
            assert page.evaluate("() => document.getElementById('f-suffix-field').classList.contains('hidden')")
            assert not page.evaluate("() => document.getElementById('f-dir').disabled")
            page.fill("#f-name", "UI 测试加密盘")
            page.fill("#f-password", "UiPass!中文123")
            page.fill("#f-salt", "UiSalt-777")
            page.click("#btn-save-profile")
            page.wait_for_function("document.getElementById('profile-items').textContent.includes('UI 测试加密盘')", timeout=10000)
            page.wait_for_selector(".profile-item .pi-name")
            page.wait_for_function("document.getElementById('form-status').textContent.includes('已保存')", timeout=10000)
            cfg_path = os.path.join(data_dir, "config.json")
            raw_cfg = open(cfg_path, encoding="utf-8").read()
            assert is_encrypted(raw_cfg) and "UiPass" not in raw_cfg, "config must be encrypted on disk"
            cfg = decode_config_file(cfg_path)
            ui_prof = next(p for p in cfg["profiles"] if p["name"] == "UI 测试加密盘")
            assert set(ui_prof) == {"id", "name", "password", "salt", "filename_encryption", "directory_name_encryption",
                                    "encrypted_suffix", "filename_encoding", "created_at", "updated_at"}, ui_prof
            assert {k: ui_prof[k] for k in SETTINGS} == SETTINGS, ui_prof
            assert [p["name"] for p in cfg["profiles"]] == ["UI 测试加密盘"], [p["name"] for p in cfg["profiles"]]
            assert cfg["version"] == 4 and "ops" not in cfg, cfg.keys()
            print("PASS  profile created via UI (name/password/salt + 4 crypt params stored, encrypted schema v4)")
            page.screenshot(path=os.path.join(shots, "config.png"), full_page=True)
            # reset the form's dirty flag after the mode toggle above
            page.locator("#profile-items .profile-item", has_text="UI 测试加密盘").click()

            # --- encrypt page: params come from the active profile & preview ---
            page.click('.tab[data-tab="encrypt"]')
            assert page.input_value("#active-select") == ui_prof["id"]
            assert page.input_value("#enc-mode") == "standard" and page.input_value("#enc-dir") == "true"
            assert page.input_value("#enc-encoding") == "base64"
            summary = page.inner_text("#enc-op-summary")
            assert "标准" in summary and "启用" in summary and "base64" in summary, summary
            page.fill("#enc-pv-sample", "照片 2024.jpg")
            page.click("#enc-pv-btn")
            page.wait_for_function("document.getElementById('enc-pv-out').classList.contains('ok')")
            pv_text = page.inner_text("#enc-pv-out")
            assert "→" in pv_text and "照片 2024.jpg" in pv_text, pv_text
            print("PASS  encrypt-page params prefilled from profile + name preview in UI:", pv_text)

            # --- editing a param on one page syncs to the other page, the profile and the config form ---
            page.select_option("#enc-encoding", "base32")
            page.wait_for_timeout(600)
            assert page.input_value("#dec-encoding") == "base32", page.input_value("#dec-encoding")
            assert page.input_value("#f-encoding") == "base32", page.input_value("#f-encoding")
            cfg = decode_config_file(os.path.join(data_dir, "config.json"))
            cur = next(p for p in cfg["profiles"] if p["id"] == ui_prof["id"])
            assert cur["filename_encoding"] == "base32", cur
            page.select_option("#enc-encoding", "base64")
            page.wait_for_timeout(600)
            cfg = decode_config_file(os.path.join(data_dir, "config.json"))
            cur = next(p for p in cfg["profiles"] if p["id"] == ui_prof["id"])
            assert cur["filename_encoding"] == "base64", cur
            print("PASS  page param edit syncs to other page + profile + config form and persists")

            # --- suffix input visibility on the op pages ---
            page.select_option("#enc-mode", "off")
            assert not page.evaluate("() => document.getElementById('enc-suffix-field').classList.contains('hidden')")
            assert not page.evaluate("() => document.getElementById('dec-suffix-field').classList.contains('hidden')")
            assert page.evaluate("() => document.getElementById('enc-dir').disabled")
            page.select_option("#enc-mode", "standard")
            assert page.evaluate("() => document.getElementById('enc-suffix-field').classList.contains('hidden')")
            assert page.evaluate("() => document.getElementById('dec-suffix-field').classList.contains('hidden')")
            page.wait_for_timeout(600)  # let debounced save land (back to standard)
            print("PASS  suffix input shown only while filename encryption = off (both pages)")

            # --- encrypt through the UI (paths are set through the picker buttons' hidden store) ---
            def set_paths(selector, value):
                page.evaluate(
                    "([sel, v]) => { const n = document.querySelector(sel); n.value = v; n.dispatchEvent(new Event('input', { bubbles: true })); }",
                    [selector, value],
                )
            set_paths("#enc-sources", plain)
            out_dir = os.path.join(work, "crypt_upload")
            set_paths("#enc-dest", out_dir)
            assert plain in page.inner_text("#enc-sources-list"), page.inner_text("#enc-sources-list")
            assert out_dir in page.inner_text("#enc-dest-btn"), page.inner_text("#enc-dest-btn")
            layout = page.evaluate("() => ({ sh: document.documentElement.scrollHeight, ih: window.innerHeight, sw: document.documentElement.scrollWidth })")
            print("INFO  encrypt page layout:", layout)
            page.screenshot(path=os.path.join(shots, "encrypt_compact.png"), full_page=True)
            page.click("#btn-start-encrypt")
            page.wait_for_function("document.getElementById('task-state').textContent === '已完成'", timeout=60000)
            logs_text = page.inner_text("#task-log")
            assert "加密完成" in logs_text, logs_text
            assert "方式=standard · 目录加密=启用" in logs_text, logs_text
            assert len(tree_files(out_dir)) == 3, tree_files(out_dir)
            assert page.inner_text("#task-count").startswith("文件 3 / 3"), page.inner_text("#task-count")
            page.screenshot(path=os.path.join(shots, "encrypt_done.png"), full_page=True)
            print("PASS  encrypt task finished in UI, logs shown, 3 files produced")

            # --- logs shown in-page (modal), not downloaded directly ---
            page.click("#btn-view-log")
            page.wait_for_selector("#log-modal:not(.hidden)")
            page.wait_for_function("document.getElementById('log-view').textContent.includes('加密完成')", timeout=10000)
            modal_text = page.inner_text("#log-view")
            assert "加密完成" in modal_text and "共" in page.inner_text("#log-modal-sub"), modal_text[:200]
            print("PASS  log modal shows full log in page:", page.inner_text("#log-modal-sub"))
            page.screenshot(path=os.path.join(shots, "logs_modal.png"))
            with page.expect_download() as dl:
                page.click("#btn-log-save")
            d = dl.value
            assert d.suggested_filename.startswith("openlist-crypt-log-") and d.suggested_filename.endswith(".txt"), d.suggested_filename
            log_path = os.path.join(tmp, d.suggested_filename)
            d.save_as(log_path)
            content = open(log_path, encoding="utf-8").read()
            assert "加密完成" in content, content[:400]
            page.click("#btn-log-close")
            page.wait_for_selector("#log-modal", state="hidden")
            print("PASS  log modal can save txt file", d.suggested_filename, "(%d chars)" % len(content))

            # --- export config backup: 1) "Save as" dialog picks a custom folder ---
            page.click('.tab[data-tab="config"]')
            page.evaluate("""() => {
                window.showSaveFilePicker = async (opts) => {
                    window.__pickerOpts = { suggestedName: opts.suggestedName };
                    return { name: opts.suggestedName, createWritable: async () => ({
                        write: async (blob) => { window.__savedText = await blob.text(); },
                        close: async () => {},
                    }) };
                };
            }""")
            page.click("#btn-export-config")
            page.wait_for_function("() => typeof window.__savedText === 'string' && window.__savedText.length > 0", timeout=10000)
            picker_opts = page.evaluate("() => window.__pickerOpts")
            saved_text = page.evaluate("() => window.__savedText")
            assert picker_opts["suggestedName"].startswith("openlist-crypt-config-") and picker_opts["suggestedName"].endswith(".json"), picker_opts
            backup = json.loads(saved_text)
            backup_prof = next(p for p in backup["profiles"] if p["name"] == "UI 测试加密盘")
            assert backup_prof["password"] == "UiPass!中文123"
            assert {k: backup_prof[k] for k in SETTINGS} == SETTINGS, backup_prof
            print("PASS  export uses Save-as dialog (custom folder/filename) and backup contains 4 params:", picker_opts["suggestedName"])
            # 2) fallback download when the browser has no Save-as support
            page.evaluate("() => { window.showSaveFilePicker = undefined; window.__savedText = ''; }")
            with page.expect_download() as dl2:
                page.click("#btn-export-config")
            d2 = dl2.value
            assert d2.suggested_filename.startswith("openlist-crypt-config-") and d2.suggested_filename.endswith(".json"), d2.suggested_filename
            backup_path = os.path.join(tmp, d2.suggested_filename)
            d2.save_as(backup_path)
            backup = json.load(open(backup_path, encoding="utf-8"))
            backup_prof = next(p for p in backup["profiles"] if p["name"] == "UI 测试加密盘")
            assert backup_prof["password"] == "UiPass!中文123" and {k: backup_prof[k] for k in SETTINGS} == SETTINGS
            print("PASS  export falls back to download when Save-as is unavailable:", d2.suggested_filename)

            # --- import backup via UI ---
            page.click("#btn-new-profile")
            page.set_input_files("#file-import-config", backup_path)
            page.wait_for_function("document.querySelectorAll('#profile-items .profile-item').length === 2")
            assert "UI 测试加密盘" in page.inner_text("#profile-items")
            print("PASS  config import via UI works")

            # --- decrypt through the UI ---
            page.click('.tab[data-tab="decrypt"]')
            page.wait_for_selector("#panel-decrypt:not(.hidden)")
            assert page.input_value("#dec-mode") == "standard", page.input_value("#dec-mode")
            assert page.input_value("#dec-dir") == "true", page.input_value("#dec-dir")
            assert page.input_value("#dec-encoding") == "base64"
            page.screenshot(path=os.path.join(shots, "decrypt_compact.png"), full_page=True)
            set_paths("#dec-sources", out_dir)
            dec_dir = os.path.join(work, "restored")
            set_paths("#dec-dest", dec_dir)
            page.click("#btn-start-decrypt")
            page.wait_for_function("document.getElementById('task-log').textContent.includes('解密完成')", timeout=60000)
            page.wait_for_function("document.getElementById('task-state').textContent === '已完成'", timeout=15000)
            expected_with_root = {"plain/" + k: v for k, v in expected.items()}
            assert tree_files(dec_dir) == expected_with_root, tree_files(dec_dir)
            print("PASS  decrypt task finished in UI, original tree restored")

            # --- reload: profile & task state remembered ---
            page.reload()
            page.wait_for_function("document.getElementById('active-select').value !== ''", timeout=15000)
            page.wait_for_function("document.getElementById('task-state').textContent === '已完成'", timeout=15000)
            assert "解密完成" in page.inner_text("#task-log")
            assert page.input_value("#enc-mode") == "standard" and page.input_value("#enc-dir") == "true"
            assert page.input_value("#enc-encoding") == "base64"
            page.click('.tab[data-tab="decrypt"]')
            assert page.input_value("#dec-mode") == "standard" and page.input_value("#dec-dir") == "true"
            saved = decode_config_file(os.path.join(data_dir, "config.json"))
            active = next(p for p in saved["profiles"] if p["id"] == saved["active_id"])
            assert saved["version"] == 4 and "ops" not in saved
            assert {k: active[k] for k in SETTINGS} == SETTINGS, active
            print("PASS  reload keeps profile, params, task result and logs")

            # --- config page: the 4 params are part of the profile form ---
            page.click('.tab[data-tab="config"]')
            page.wait_for_selector("#profile-items .profile-item")
            assert page.locator("#f-mode").count() == 1 and page.locator("#f-dir").count() == 1
            assert page.input_value("#f-mode") == "standard" and page.input_value("#f-dir") == "true"
            assert page.input_value("#f-encoding") == "base64"
            assert page.evaluate("() => document.getElementById('f-suffix-field').classList.contains('hidden')")

            # --- shutdown via UI ---
            page.click("#btn-shutdown")
            page.wait_for_selector("#bye:not(.hidden)", timeout=10000)
            proc.wait(timeout=15)
            print("PASS  shutdown button stops server (exit code %s)" % proc.returncode)
            browser.close()

        if page_errors:
            print("PAGE ERRORS:")
            for e in page_errors:
                print("   ", e)
            raise SystemExit(1)
        print("\nUI OK")
    finally:
        if proc.poll() is None:
            proc.kill()
        if os.environ.get("OLC_KEEP") == "1":
            print("kept:", tmp)
        else:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
