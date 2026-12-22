"""Clean-start check for the portable exe.

Reproduces the reported issue: an old version left a config with an extra
profile ("test") in %APPDATA%\\OpenListCryptLocal\\config.json.  When the
portable exe is started in a fresh folder (no config next to the exe), it used
to copy that legacy AppData config over, so the UI showed the stale "test"
profile next to the built-in default one.

Expected now: a fresh portable folder only ever gets the built-in default
profile; %APPDATA% legacy config is never read or copied.

Usage:
    python tests/clean_start_check.py [--exe dist/OpenListCryptLocal.exe]
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from openlist_crypt.secure_config import decode_config_file, is_encrypted  # noqa: E402


def http(url, body=None, token=None):
    headers = {"Content-Type": "application/json"} if body is not None else {}
    if token:
        headers["X-Auth-Token"] = token
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8") if body is not None else None,
        headers=headers,
        method="POST" if body is not None else "GET",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        return resp.read()


def main() -> int:
    exe_src = os.path.join(ROOT, "dist", "OpenListCryptLocal.exe")
    if "--exe" in sys.argv:
        exe_src = os.path.abspath(sys.argv[sys.argv.index("--exe") + 1])
    assert os.path.exists(exe_src), exe_src

    tmp = tempfile.mkdtemp(prefix="olc_clean_start_")
    proc = None
    try:
        portable = os.path.join(tmp, "portable")
        appdata = os.path.join(tmp, "appdata")
        temp_dir = os.path.join(tmp, "temp")
        os.makedirs(portable)
        os.makedirs(os.path.join(appdata, "OpenListCryptLocal"))
        os.makedirs(temp_dir)

        exe = os.path.join(portable, "OpenListCryptLocal.exe")
        shutil.copy2(exe_src, exe)

        # legacy v2 config left behind by an older version (extra "test" profile)
        legacy = {
            "version": 2,
            "profiles": [{
                "id": "fb4a03e469ca",
                "name": "test",
                "password": "zuimoliyan",
                "salt": "___Obfuscated___xJ5otQ31L4ODUp9DQshOGw",
                "created_at": "2026-12-22 10:13:57",
                "updated_at": "2026-12-22 10:22:02",
            }],
            "active_id": "fb4a03e469ca",
            "ops": {
                "encrypt": {"filename_encryption": "standard", "filename_encoding": "base64",
                            "encrypted_suffix": ".bin", "directory_name_encryption": False},
                "decrypt": {"filename_encryption": "standard", "filename_encoding": "base64",
                            "encrypted_suffix": ".bin", "directory_name_encryption": False},
            },
        }
        legacy_path = os.path.join(appdata, "OpenListCryptLocal", "config.json")
        with open(legacy_path, "w", encoding="utf-8") as f:
            json.dump(legacy, f, ensure_ascii=False, indent=2)

        env = dict(os.environ)
        env.update({
            "APPDATA": appdata,
            "LOCALAPPDATA": os.path.join(tmp, "localappdata"),
            "TEMP": temp_dir,
            "TMP": temp_dir,
            "TMPDIR": temp_dir,
            "OLC_NO_GUI": "1",
            "OLC_NO_BROWSER": "1",
        })
        env.pop("OLC_DATA_DIR", None)
        proc = subprocess.Popen([exe], cwd=portable, env=env,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        inst = None
        for _ in range(300):
            base_tmp = os.path.join(temp_dir, "OpenListCryptLocal")
            if os.path.isdir(base_tmp):
                for d in os.listdir(base_tmp):
                    cand = os.path.join(base_tmp, d, "instance.json")
                    if os.path.exists(cand):
                        inst = cand
                        break
            if inst:
                break
            if proc.poll() is not None:
                break
            time.sleep(0.1)
        assert inst, "exe did not start / instance.json not created"
        url = json.load(open(inst, encoding="utf-8"))["url"]
        html = http(url).decode("utf-8")
        token = re.search(r'const TOKEN = "([^"]+)"', html).group(1)

        config_path = os.path.join(portable, "OpenListCryptLocal.config.json")
        assert os.path.exists(config_path), "portable config was not created next to the exe"
        raw_cfg = open(config_path, encoding="utf-8").read()
        assert is_encrypted(raw_cfg), "config must be stored encrypted"
        assert "zuimoliyan" not in raw_cfg and "test" not in raw_cfg, "plaintext secrets leaked into config"
        cfg = decode_config_file(config_path)
        assert cfg["profiles"] == [], "built-in default must not be persisted: %s" % cfg
        assert cfg["active_id"] == "default", cfg["active_id"]

        state = json.loads(http(url + "api/state", token=token))
        assert [p["name"] for p in state["profiles"]] == ["默认配置"], state["profiles"]
        assert state["active_id"] == "default", state["active_id"]

        log_path = os.path.join(portable, "OpenListCryptLocal.log")
        if os.path.exists(log_path):
            log_text = open(log_path, encoding="utf-8").read()
            assert "旧版 AppData" not in log_text and "复制到 exe" not in log_text, log_text
        # legacy AppData file must be untouched (not deleted, not modified)
        assert json.load(open(legacy_path, encoding="utf-8"))["version"] == 2

        # create a second profile and make sure it persists, then remove config and restart:
        # again only default should appear (no stale copy from AppData or memory)
        st = json.loads(http(url + "api/profile/save", {
            "name": "自定义", "password": "p", "salt": "s",
            "filename_encryption": "standard", "directory_name_encryption": True,
            "encrypted_suffix": ".bin", "filename_encoding": "base64",
        }, token))
        assert any(p["name"] == "自定义" for p in st["profiles"]), st
        http(url + "api/shutdown", {}, token)
        proc.wait(timeout=20)
        proc = None

        os.remove(config_path)
        for suffix in (".log",):
            p = os.path.join(portable, "OpenListCryptLocal" + suffix)
            if os.path.exists(p):
                os.remove(p)

        proc = subprocess.Popen([exe], cwd=portable, env=env,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        inst2 = None
        for _ in range(300):
            base_tmp = os.path.join(temp_dir, "OpenListCryptLocal")
            if os.path.isdir(base_tmp):
                for d in os.listdir(base_tmp):
                    cand = os.path.join(base_tmp, d, "instance.json")
                    if os.path.exists(cand):
                        inst2 = cand
                        break
            if inst2 and json.load(open(inst2, encoding="utf-8")).get("url") != url:
                break
            inst2 = None
            if proc.poll() is not None:
                break
            time.sleep(0.1)
        assert inst2, "exe did not restart"
        url2 = json.load(open(inst2, encoding="utf-8"))["url"]
        html2 = http(url2).decode("utf-8")
        token2 = re.search(r'const TOKEN = "([^"]+)"', html2).group(1)
        cfg2 = decode_config_file(config_path)
        assert cfg2["profiles"] == [] and is_encrypted(open(config_path, encoding="utf-8").read()), cfg2
        http(url2 + "api/shutdown", {}, token2)
        proc.wait(timeout=20)
        proc = None

        print("CLEAN START OK: portable exe with stale %APPDATA% config -> only 默认配置; "
              "after deleting json/log and restarting -> still only 默认配置")
        return 0
    finally:
        if proc is not None and proc.poll() is None:
            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True)
        time.sleep(0.3)
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
