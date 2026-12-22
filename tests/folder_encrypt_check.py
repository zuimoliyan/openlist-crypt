"""Focused check: selecting a folder encrypts/decrypts the folder itself.

Covers the user-facing rule: selecting ``test/`` (containing ``1.txt``) with
target folder ``out/`` produces ``out/<enc(test)>/<enc(1.txt)>``, and selecting
the encrypted folder ``out/<enc(test)>`` for decryption restores
``<dest>/test/1.txt``.  Also checks a plain container folder (the destination
itself) falls back to decrypting its contents, and the "folder name is not
encrypted" parameter combinations.
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from openlist_crypt.cipher import Cipher  # noqa: E402
from openlist_crypt.ops import (  # noqa: E402
    NullHooks, decrypt_items, encrypt_items, scan_sources, validate_encrypt_dest,
)

PASSWORD = "zuimoliyan"
SALT = "___Obfuscated___xJ5otQ31L4ODUp9DQshOGw"


def walk_rel(root):
    out = {}
    for dp, dns, fns in os.walk(root):
        for fn in fns:
            full = os.path.join(dp, fn)
            rel = os.path.relpath(full, root).replace("\\", "/")
            out[rel] = open(full, "rb").read()
    return out


def make_plain(root):
    os.makedirs(os.path.join(root, "sub", "deep"))
    with open(os.path.join(root, "1.txt"), "wb") as f:
        f.write(b"hello folder\n")
    with open(os.path.join(root, "sub", "2.txt"), "wb") as f:
        f.write(b"nested\n")
    with open(os.path.join(root, "sub", "deep", "3.txt"), "wb") as f:
        f.write(b"deep\n")
    os.makedirs(os.path.join(root, "empty_dir"))
    return {"1.txt": b"hello folder\n", "sub/2.txt": b"nested\n", "sub/deep/3.txt": b"deep\n"}


def case_standard(tmp):
    plain_root = os.path.join(tmp, "std", "src")
    test_dir = os.path.join(plain_root, "test")
    os.makedirs(test_dir)
    expected = make_plain(test_dir)
    cipher = Cipher(PASSWORD, SALT, "standard", True, "base64", ".bin")
    enc_test = cipher.encrypt_dir_name("test")
    assert enc_test != "test" and "/" not in enc_test and "\\" not in enc_test

    out = os.path.join(tmp, "std", "out")
    validate_encrypt_dest([test_dir], out, cipher)
    encrypt_items(cipher, scan_sources([test_dir]), out, True, NullHooks())
    entries = sorted(os.listdir(out))
    assert entries == [enc_test], entries
    tree = walk_rel(out)
    assert set(tree) == {
        "%s/%s" % (enc_test, cipher.encrypt_file_name("1.txt")),
        "%s/%s/%s" % (enc_test, cipher.encrypt_dir_name("sub"), cipher.encrypt_file_name("2.txt")),
        "%s/%s/%s/%s" % (enc_test, cipher.encrypt_dir_name("sub"), cipher.encrypt_dir_name("deep"), cipher.encrypt_file_name("3.txt")),
    }, sorted(tree)
    assert os.path.isdir(os.path.join(out, enc_test, cipher.encrypt_dir_name("sub"), cipher.encrypt_dir_name("deep")))
    assert os.path.isdir(os.path.join(out, enc_test, cipher.encrypt_dir_name("empty_dir")))

    # decrypt selecting the encrypted folder itself -> restored/test/...
    restored = os.path.join(tmp, "std", "restored")
    decrypt_items(cipher, scan_sources([os.path.join(out, enc_test)]), restored, True, NullHooks())
    assert walk_rel(restored) == {"test/" + k: v for k, v in expected.items()}, walk_rel(restored)
    assert os.path.isdir(os.path.join(restored, "test", "empty_dir"))

    # decrypt selecting the plain container (output dir) -> contents only, same result
    restored2 = os.path.join(tmp, "std", "restored2")
    decrypt_items(cipher, scan_sources([out]), restored2, True, NullHooks())
    assert walk_rel(restored2) == {"test/" + k: v for k, v in expected.items()}, walk_rel(restored2)

    # decryption of a folder whose name is NOT ciphertext must not silently lose files
    print("PASS  standard/dir=on:", "test ->", enc_test, "-> test/ (folder name + contents)")


def case_dir_off(tmp):
    test_dir = os.path.join(tmp, "diroff", "test")
    os.makedirs(test_dir)
    expected = make_plain(test_dir)
    cipher = Cipher(PASSWORD, SALT, "standard", False, "base64", ".bin")
    out = os.path.join(tmp, "diroff", "out")
    validate_encrypt_dest([test_dir], out, cipher)
    encrypt_items(cipher, scan_sources([test_dir]), out, True, NullHooks())
    tree = walk_rel(out)
    assert all(k.startswith("test/") for k in tree), sorted(tree)
    assert set(tree) == {"test/" + cipher.encrypt_file_name("1.txt"),
                         "test/sub/" + cipher.encrypt_file_name("2.txt"),
                         "test/sub/deep/" + cipher.encrypt_file_name("3.txt")}, sorted(tree)
    restored = os.path.join(tmp, "diroff", "restored")
    decrypt_items(cipher, scan_sources([os.path.join(out, "test")]), restored, True, NullHooks())
    assert walk_rel(restored) == {"test/" + k: v for k, v in expected.items()}, walk_rel(restored)
    # dest = parent of source would write into the source folder itself -> rejected
    try:
        validate_encrypt_dest([test_dir], os.path.dirname(test_dir), cipher)
    except ValueError as exc:
        assert "上一级" in str(exc), exc
    else:
        raise AssertionError("dest=parent with plain dir names must be rejected")
    print("PASS  dir=off: test stays test/ with encrypted files; unsafe dest=parent rejected")


def case_mode_off(tmp):
    test_dir = os.path.join(tmp, "modeoff", "test")
    os.makedirs(test_dir)
    expected = make_plain(test_dir)
    cipher = Cipher(PASSWORD, SALT, "off", False, "base64", ".bin")
    out = os.path.join(tmp, "modeoff", "out")
    encrypt_items(cipher, scan_sources([test_dir]), out, True, NullHooks())
    tree = walk_rel(out)
    assert all(k.startswith("test/") and k.endswith(".bin") for k in tree), sorted(tree)
    restored = os.path.join(tmp, "modeoff", "restored")
    decrypt_items(cipher, scan_sources([os.path.join(out, "test")]), restored, True, NullHooks())
    assert walk_rel(restored) == {"test/" + k: v for k, v in expected.items()}, walk_rel(restored)
    print("PASS  mode=off: test/1.txt.bin -> restored test/1.txt")


def case_multiple(tmp):
    base = os.path.join(tmp, "multi", "src")
    for name in ("a", "b"):
        os.makedirs(os.path.join(base, name))
    for name in ("a", "b"):
        with open(os.path.join(base, name, "f.txt"), "wb") as f:
            f.write((name + "\n").encode())
    cipher = Cipher(PASSWORD, SALT, "obfuscate", True, "base32", ".bin")
    out = os.path.join(tmp, "multi", "out")
    encrypt_items(cipher, scan_sources([os.path.join(base, "a"), os.path.join(base, "b")]), out, True, NullHooks())
    entries = sorted(os.listdir(out))
    assert entries == sorted([cipher.encrypt_dir_name("a"), cipher.encrypt_dir_name("b")]), entries
    restored = os.path.join(tmp, "multi", "restored")
    decrypt_items(cipher, scan_sources([out]), restored, True, NullHooks())
    assert walk_rel(restored) == {"a/f.txt": b"a\n", "b/f.txt": b"b\n"}, walk_rel(restored)
    print("PASS  two selected folders -> two encrypted top-level folders; container decrypt restores both")


def main():
    tmp = tempfile.mkdtemp(prefix="olc_folder_check_")
    try:
        case_standard(tmp)
        case_dir_off(tmp)
        case_mode_off(tmp)
        case_multiple(tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("\nFOLDER FEATURE OK")


if __name__ == "__main__":
    main()
