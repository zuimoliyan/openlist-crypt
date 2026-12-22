"""Cross-validate our cipher against the official rclone v1.75.2 binary.

OpenList's Crypt driver imports rclone's backend/crypt (v1.75.2), so
byte-identical output with rclone == byte-identical output with OpenList.

Usage: python tests/crosscheck_rclone.py
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from openlist_crypt.cipher import Cipher  # noqa: E402
from openlist_crypt.obscure import obscure  # noqa: E402
from openlist_crypt.ops import scan_sources, encrypt_items, decrypt_items, NullHooks  # noqa: E402

RCLONE = os.path.join(os.path.dirname(ROOT), "tools", "rclone.exe")
if not os.path.exists(RCLONE):
    RCLONE = shutil.which("rclone") or RCLONE


def rclone(args, cwd, check=True):
    proc = subprocess.run([RCLONE] + args, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if check and proc.returncode != 0:
        raise RuntimeError("rclone %s failed (%s):\n%s\n%s" % (args, proc.returncode, proc.stdout, proc.stderr))
    return proc


def tree_files(root):
    out = {}
    for dirpath, dirnames, filenames in os.walk(root):
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root).replace("\\", "/")
            with open(full, "rb") as f:
                out[rel] = hashlib.sha256(f.read()).hexdigest()
    return out


def tree_dirs(root):
    dirs = set()
    for dirpath, dirnames, filenames in os.walk(root):
        for dn in dirnames:
            full = os.path.join(dirpath, dn)
            rel = os.path.relpath(full, root).replace("\\", "/")
            if any(filenames):
                dirs.add(rel)
    # keep only dirs that (transitively) contain files
    all_files = tree_files(root)
    keep = set()
    for rel in dirs:
        prefix = rel + "/"
        if any(f.startswith(prefix) for f in all_files):
            keep.add(rel)
    return keep


def build_plain(root):
    rnd = __import__("os").urandom
    files = {
        "empty.bin": b"",
        "hello.txt": b"hello world\n",
        "exact64k.bin": rnd(65536),
        "over64k.bin": rnd(65537),
        "multi.bin": rnd(65536 * 3 + 123),
        "中文 文件 (测试).txt": "你好，OpenList！\n".encode("utf-8"),
        "a!b#c%d.e f.txt": b"quotes and symbols\n",
        "UPPER lower 123.TXT": b"case test\n",
        "name with spaces & symbols [x].dat": b"symbols\n",
        "emoji-📦-file.bin": rnd(1000),
        ("x" * 120) + ".txt": b"long name\n",
        "movie-v2024-01-02-030405-123.mkv": rnd(5000),
        "dirA/子目录/深层的文件.txt": "深层\n".encode("utf-8"),
        "dirB/UpperDir/File.TXT": b"nested\n",
        "dirA/Bang!Name.txt": b"bang\n",
    }
    for rel, data in files.items():
        full = os.path.join(root, *rel.split("/"))
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as f:
            f.write(data)
    os.makedirs(os.path.join(root, "dirA", "empty_sub"), exist_ok=True)


def write_conf(path, crypt_dir, password, salt, opts):
    lines = [
        "[base]",
        "type = local",
        "",
        "[crypt]",
        "type = crypt",
        "remote = base:%s" % crypt_dir,
        "filename_encryption = %s" % opts["filename_encryption"],
        "directory_name_encryption = %s" % ("true" if opts["directory_name_encryption"] else "false"),
        "filename_encoding = %s" % opts["filename_encoding"],
        "suffix = %s" % opts["suffix"],
        "password = %s" % obscure(password),
    ]
    if salt != "":
        lines.append("password2 = %s" % obscure(salt))
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")


MATRIX = [
    dict(filename_encryption="off", directory_name_encryption=False, filename_encoding="base64", suffix=".bin", salt="salt"),
    dict(filename_encryption="off", directory_name_encryption=False, filename_encoding="base64", suffix=".enc", salt=""),
    dict(filename_encryption="standard", directory_name_encryption=False, filename_encoding="base64", suffix=".bin", salt="salt"),
    dict(filename_encryption="standard", directory_name_encryption=True, filename_encoding="base64", suffix=".bin", salt="salt"),
    dict(filename_encryption="standard", directory_name_encryption=True, filename_encoding="base64", suffix=".bin", salt=""),
    dict(filename_encryption="obfuscate", directory_name_encryption=False, filename_encoding="base64", suffix=".bin", salt="salt"),
    dict(filename_encryption="obfuscate", directory_name_encryption=True, filename_encoding="base64", suffix=".bin", salt="salt"),
    dict(filename_encryption="standard", directory_name_encryption=True, filename_encoding="base32", suffix=".bin", salt="salt"),
    dict(filename_encryption="standard", directory_name_encryption=True, filename_encoding="base32768", suffix=".bin", salt="salt"),
    dict(filename_encryption="standard", directory_name_encryption=False, filename_encoding="base32768", suffix=".bin", salt="salt"),
    dict(filename_encryption="obfuscate", directory_name_encryption=True, filename_encoding="base32", suffix=".abc", salt="salt"),
]
PASSWORD = "P@ss w0rd! 中文"


def run_case(idx, opts):
    password, salt = PASSWORD, opts["salt"]
    tmp = tempfile.mkdtemp(prefix="olc_xcheck_%d_" % idx)
    failures = []
    try:
        plain = os.path.join(tmp, "plain")
        os.makedirs(plain)
        build_plain(plain)
        expected_files = tree_files(plain)
        expected_with_root = {"plain/" + k: v for k, v in expected_files.items()}
        expected_dirs = tree_dirs(plain)

        conf = os.path.join(tmp, "rclone.conf")
        write_conf(conf, "rclone_out", password, salt, opts)
        # selecting folder ``plain`` encrypts the folder itself: rclone's
        # equivalent is copying it to ``crypt:plain`` (encrypted folder name).
        rclone(["--config", conf, "copy", "plain", "crypt:plain"], tmp)

        cipher = Cipher(password, salt, opts["filename_encryption"], opts["directory_name_encryption"],
                        opts["filename_encoding"], opts["suffix"])

        # --- our encrypt vs rclone encrypt -----------------------------
        # Ciphertext bytes can never be identical (random 24-byte nonce per
        # file); what must match is the encrypted name tree and file sizes,
        # while content compatibility is proven by cross-decryption below.
        our_out = os.path.join(tmp, "our_out")
        hooks = NullHooks()
        items = scan_sources([plain], hooks)
        encrypt_items(cipher, items, our_out, True, hooks)

        r_files = tree_files(os.path.join(tmp, "rclone_out"))
        o_files = tree_files(our_out)
        if set(r_files) != set(o_files):
            only_r = sorted(set(r_files) - set(o_files))
            only_o = sorted(set(o_files) - set(r_files))
            failures.append("encrypted name tree mismatch: only_rclone=%s only_ours=%s" % (only_r[:5], only_o[:5]))
        if not all(k.startswith(cipher.encrypt_dir_name("plain") + "/") for k in o_files):
            failures.append("selected folder itself was not encrypted as the top-level folder: %s" % sorted(o_files)[:3])
        size_diff = sorted(k for k in set(r_files) & set(o_files)
                           if os.path.getsize(os.path.join(tmp, "rclone_out", *k.split("/")))
                           != os.path.getsize(os.path.join(our_out, *k.split("/"))))
        if size_diff:
            failures.append("encrypted sizes differ: %s" % size_diff[:5])
        if tree_dirs(os.path.join(tmp, "rclone_out")) != tree_dirs(our_out):
            failures.append("dir structure mismatch after encrypt: %s vs %s" %
                            (sorted(tree_dirs(os.path.join(tmp, "rclone_out")))[:5], sorted(tree_dirs(our_out))[:5]))
        # empty source dir must survive as encrypted dir
        enc_plain = cipher.encrypt_dir_name("plain")
        if not any(True for _ in os.scandir(os.path.join(our_out, enc_plain, cipher.encrypt_dir_name("dirA"))) if _.name == cipher.encrypt_dir_name("empty_sub")):
            failures.append("empty directory was not preserved")

        # --- rclone decrypts our output --------------------------------
        conf2 = os.path.join(tmp, "rclone_our.conf")
        write_conf(conf2, "our_out", password, salt, opts)
        rclone(["--config", conf2, "copy", "crypt:", "restored_by_rclone"], tmp)
        if tree_files(os.path.join(tmp, "restored_by_rclone")) != expected_with_root:
            failures.append("rclone failed to restore our encrypted output")

        # --- we decrypt rclone's output (select the encrypted folder) --
        dec_out = os.path.join(tmp, "our_restored")
        items2 = scan_sources([os.path.join(tmp, "rclone_out", enc_plain)], hooks)
        decrypt_items(cipher, items2, dec_out, True, hooks)
        if tree_files(dec_out) != expected_with_root:
            got = tree_files(dec_out)
            failures.append("we failed to restore rclone output: missing=%s extra=%s" %
                            (sorted(set(expected_with_root) - set(got))[:5], sorted(set(got) - set(expected_with_root))[:5]))

        # --- we decrypt our own output (select the encrypted folder) ---
        dec2 = os.path.join(tmp, "our_restored2")
        items3 = scan_sources([os.path.join(our_out, enc_plain)], hooks)
        decrypt_items(cipher, items3, dec2, True, hooks)
        if tree_files(dec2) != expected_with_root:
            failures.append("we failed to restore our own output")

        # --- rclone decrypts rclone output (sanity of harness) ---------
        rclone(["--config", conf, "copy", "crypt:", "restored_rclone"], tmp)
        if tree_files(os.path.join(tmp, "restored_rclone")) != expected_with_root:
            failures.append("rclone failed to restore rclone output (harness issue)")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return failures


def main():
    print("rclone:", rclone(["--version"], os.getcwd(), check=False).stdout.splitlines()[0])
    # obscure compatibility
    out = rclone(["reveal", "--", obscure("reveal-me-中文")], os.getcwd())
    assert out.stdout.strip() == "reveal-me-中文", out.stdout
    print("obscure/reveal compatible with rclone: OK")

    total_fail = 0
    for idx, opts in enumerate(MATRIX):
        failures = run_case(idx, opts)
        tag = "%s/dir=%s/%s/%s%s" % (opts["filename_encryption"], opts["directory_name_encryption"],
                                     opts["filename_encoding"], opts["suffix"], "" if opts["salt"] else "/nosalt")
        if failures:
            total_fail += 1
            print("FAIL", tag)
            for f in failures:
                print("    -", f)
        else:
            print("PASS", tag)
    print("\n%d/%d cases passed" % (len(MATRIX) - total_fail, len(MATRIX)))
    return 1 if total_fail else 0


if __name__ == "__main__":
    sys.exit(main())
