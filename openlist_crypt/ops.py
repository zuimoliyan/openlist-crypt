"""Filesystem level encrypt / decrypt operations built on :mod:`cipher`."""

from __future__ import annotations

import os
import threading

from .cipher import CryptError, Cipher, FILE_MAGIC, FILE_MAGIC_SIZE

TEMP_SUFFIX = ".olc-part"
COPY_CHUNK = 1024 * 1024


class OperationCancelled(Exception):
    pass


class NullHooks:
    """No-op hooks; override what you need."""

    def log(self, message: str, level: str = "info") -> None:  # noqa: D401
        pass

    def bytes_add(self, nbytes: int) -> None:
        pass

    def file_status(self, text: str) -> None:
        pass

    def file_done(self) -> None:
        pass


def _check_cancel(cancel) -> None:
    if cancel is not None and cancel.is_set():
        raise OperationCancelled()


def _norm(path: str) -> str:
    return os.path.normcase(os.path.abspath(path))


def _is_same_or_inside(child: str, parent: str) -> bool:
    c, p = _norm(child), _norm(parent)
    if c == p:
        return True
    if not p.endswith(os.sep):
        p += os.sep
    return c.startswith(p)


def _human(n: int) -> str:
    units = ["B", "KB", "MB", "GB", "TB"]
    v = float(n)
    for u in units:
        if v < 1024 or u == units[-1]:
            return ("%d %s" % (int(v), u)) if u == "B" else ("%.2f %s" % (v, u))
        v /= 1024.0
    return "%d B" % n


# ---------------------------------------------------------------------------
# scanning
# ---------------------------------------------------------------------------
def scan_sources(sources, hooks=None) -> list:
    """Expand files/folders into a flat list of items.

    Item: dict(kind="dir"|"file", parts=tuple[str, ...], abs=str, size=int)
    ``parts`` is the path relative to the selected folder's parent and uses raw
    on-disk names.

    A selected folder is part of the tree itself: it is emitted first as a
    ``root_item`` directory (parts = (folder_name,)) and its children follow
    with the folder name as their first part.  So selecting ``test`` encrypts
    to ``<enc(test)>/...`` under the destination instead of scattering its
    contents directly there.  Drive roots (``D:\\``) have no name of their
    own, so only their contents are listed.  ``root_id`` ties every item back
    to the selected source folder it came from.
    """
    hooks = hooks or NullHooks()
    items = []
    for src in sources:
        src = os.path.abspath(src)
        if os.path.isdir(src):
            root_name = os.path.basename(os.path.normpath(src))
            prefix = (root_name,) if root_name else ()
            if prefix:
                items.append({"kind": "dir", "parts": prefix, "abs": src, "size": 0,
                              "root_id": src, "root_item": True})
            stack = [(src, prefix)]
            while stack:
                cur, rel = stack.pop()
                try:
                    with os.scandir(cur) as it:
                        entries = sorted(it, key=lambda e: e.name)
                except OSError as exc:
                    hooks.log("无法读取目录 %s：%s，已跳过" % (cur, exc), "warn")
                    continue
                subdirs = []
                for entry in entries:
                    try:
                        is_dir = entry.is_dir(follow_symlinks=False)
                        is_file = entry.is_file(follow_symlinks=False) or (entry.is_symlink() and entry.is_file())
                    except OSError:
                        continue
                    child_rel = rel + (entry.name,)
                    if is_dir:
                        items.append({"kind": "dir", "parts": child_rel, "abs": entry.path, "size": 0, "root_id": src})
                        subdirs.append((entry.path, child_rel))
                    elif is_file:
                        try:
                            size = entry.stat().st_size
                        except OSError:
                            size = 0
                        items.append({"kind": "file", "parts": child_rel, "abs": entry.path, "size": size, "root_id": src})
                for sub in reversed(subdirs):
                    stack.append(sub)
        elif os.path.isfile(src):
            items.append({"kind": "file", "parts": (os.path.basename(src),), "abs": src, "size": os.path.getsize(src)})
        else:
            raise FileNotFoundError("路径不存在：%s" % src)
    return items


# ---------------------------------------------------------------------------
# encryption
# ---------------------------------------------------------------------------
def validate_encrypt_dest(sources, dest: str, cipher=None) -> None:
    dest = os.path.abspath(dest)
    for src in sources:
        src = os.path.abspath(src)
        if os.path.isdir(src):
            if _is_same_or_inside(dest, src):
                raise ValueError("输出目录不能位于源文件夹内部，否则会递归加密：%s" % dest)
            if cipher is not None:
                root_name = os.path.basename(os.path.normpath(src))
                if root_name:
                    target = os.path.join(dest, cipher.encrypt_dir_name(root_name))
                    if _norm(target) == _norm(src):
                        raise ValueError(
                            "输出目录不能是源文件夹的上一级文件夹：当前参数下文件夹名不会被加密，"
                            "加密输出会直接写回源文件夹。请更换输出目录，或启用会加密目录名的参数"
                            "（文件名加密选「标准」/「混淆」且「目录名加密」启用）。")
    if os.path.exists(dest) and not os.path.isdir(dest):
        raise ValueError("输出路径不是文件夹：%s" % dest)


def encrypt_items(cipher: Cipher, items, dest: str, overwrite: bool, hooks=None,
                  cancel: threading.Event | None = None) -> dict:
    hooks = hooks or NullHooks()
    dest = os.path.abspath(dest)
    os.makedirs(dest, exist_ok=True)
    summary = {"files": 0, "dirs": 0, "skipped": 0, "failed": 0, "bytes": 0}
    dir_cache = {}

    def enc_dir_parts(parts):
        out = []
        for p in parts:
            out.append(cipher.encrypt_dir_name(p))
        return out

    def ensure_dir(rel_parts):
        key = tuple(rel_parts)
        if key in dir_cache:
            return dir_cache[key]
        path = os.path.join(dest, *rel_parts) if rel_parts else dest
        os.makedirs(path, exist_ok=True)
        dir_cache[key] = path
        return path

    for item in items:
        _check_cancel(cancel)
        parts = item["parts"]
        if item["kind"] == "dir":
            target_parts = enc_dir_parts(parts)
            ensure_dir(target_parts)
            summary["dirs"] += 1
            continue

        try:
            target_parts = enc_dir_parts(parts[:-1]) + [cipher.encrypt_file_name(parts[-1])]
        except Exception as exc:  # noqa: BLE001
            summary["failed"] += 1
            hooks.log("无法加密文件名 %s：%s" % ("/".join(parts), exc), "error")
            hooks.file_done()
            continue
        parent = ensure_dir(target_parts[:-1])
        target = os.path.join(parent, target_parts[-1])
        rel_text = "/".join(parts)
        target_rel = "/".join(target_parts)
        hooks.file_status(rel_text)

        if os.path.exists(target) and not overwrite:
            summary["skipped"] += 1
            hooks.log("已存在，跳过：%s → %s" % (rel_text, target_rel), "warn")
            hooks.file_done()
            continue

        tmp = target + TEMP_SUFFIX
        try:
            hooks.log("加密：%s → %s（%s）" % (rel_text, target_rel, _human(item["size"])))
            with open(item["abs"], "rb") as fin, open(tmp, "wb") as fout:
                n = cipher.encrypt_stream(fin, fout, on_plain=hooks.bytes_add, cancel=cancel)
            os.replace(tmp, target)
            summary["files"] += 1
            summary["bytes"] += n
        except OperationCancelled:
            _quiet_remove(tmp)
            raise
        except Exception as exc:  # noqa: BLE001
            _quiet_remove(tmp)
            summary["failed"] += 1
            hooks.log("加密失败：%s：%s" % (rel_text, exc), "error")
        hooks.file_done()
    return summary


# ---------------------------------------------------------------------------
# decryption
# ---------------------------------------------------------------------------
def _safe_component(name: str) -> bool:
    if name in ("", ".", ".."):
        return False
    if any(ch in name for ch in ("/", "\\", "\x00")):
        return False
    return True


MODE_CN = {"off": "关闭", "standard": "标准", "obfuscate": "混淆"}


def _hint_name_mismatch(cipher: Cipher, raw_name: str, abs_path: str) -> str:
    """Best-effort explanation for a file skipped during decryption."""
    try:
        with open(abs_path, "rb") as f:
            head = f.read(FILE_MAGIC_SIZE)
    except OSError:
        return ""
    if head != FILE_MAGIC:
        return "文件开头不是 RCLONE 密文头，可能不是用 Crypt 加密的文件"
    # content is a crypt file: check whether another filename mode fits the name
    for alt in ("standard", "obfuscate", "off"):
        if alt == cipher.filename_encryption:
            continue
        try:
            name = cipher.variant(alt).decrypt_file_name(raw_name)
        except Exception:  # noqa: BLE001
            continue
        if name:
            return ("文件内容是密文，但文件名不是「%s」加密：按「%s」可还原为「%s」，"
                    "请把配置里的文件名加密改成「%s」后重试" % (MODE_CN.get(cipher.filename_encryption, cipher.filename_encryption),
                                                          MODE_CN.get(alt, alt), name, MODE_CN.get(alt, alt)))
    if cipher.filename_encryption == "off":
        return ("文件内容是密文，但文件名没有「%s」后缀；如果 OpenList 里文件名加密确实选了「关闭」，"
                "请核对后缀设置是否一致" % cipher.encrypted_suffix)
    return "文件内容是密文，但文件名无法按当前配置解密；请核对 OpenList 里的「文件名加密」「后缀」「编码」设置"


def decrypt_items(cipher: Cipher, items, dest: str, overwrite: bool, hooks=None,
                  cancel: threading.Event | None = None) -> dict:
    hooks = hooks or NullHooks()
    dest = os.path.abspath(dest)
    os.makedirs(dest, exist_ok=True)
    summary = {"files": 0, "dirs": 0, "skipped": 0, "failed": 0, "bytes": 0}
    dir_cache = {}
    skip_prefixes = []  # tuples of raw parts whose subtree is skipped
    transparent = {}  # root_id -> leading raw parts to strip (plain container folder)

    def is_skipped(parts) -> bool:
        for pre in skip_prefixes:
            if parts[:len(pre)] == pre:
                return True
        return False

    def ensure_dir(rel_parts):
        key = tuple(rel_parts)
        if key in dir_cache:
            return dir_cache[key]
        path = os.path.join(dest, *rel_parts) if rel_parts else dest
        os.makedirs(path, exist_ok=True)
        dir_cache[key] = path
        return path

    for item in items:
        _check_cancel(cancel)
        orig_parts = item["parts"]
        if is_skipped(orig_parts):
            continue
        raw_text = "/".join(orig_parts)
        rid = item.get("root_id")
        parts = orig_parts[transparent[rid]:] if rid in transparent else orig_parts
        if not parts:
            continue

        if item["kind"] == "dir":
            try:
                dec_parts = [cipher.decrypt_dir_name(p) for p in parts]
            except Exception as exc:  # noqa: BLE001
                if item.get("root_item") and rid:
                    # The selected folder itself is not ciphertext (e.g. the plain
                    # output folder holding encrypted folders): treat it as a
                    # container and decrypt what is inside it.
                    transparent[rid] = len(orig_parts)
                    hooks.log("文件夹名不是当前配置下的密文，按普通容器处理并解密其中内容：%s（%s）" % (raw_text, exc), "info")
                    continue
                skip_prefixes.append(orig_parts)
                summary["skipped"] += 1
                hooks.log("目录名无法解密，整棵子树已跳过：%s（%s）" % (raw_text, exc), "warn")
                continue
            if not all(_safe_component(p) for p in dec_parts):
                skip_prefixes.append(orig_parts)
                summary["skipped"] += 1
                hooks.log("目录名解密结果不安全，已跳过：%s" % raw_text, "warn")
                continue
            ensure_dir(dec_parts)
            summary["dirs"] += 1
            continue

        # file
        if parts[-1].lower().endswith(".config-backup.json"):
            # config backup dropped inside the output dir by the encrypt side: never ciphertext
            summary["skipped"] += 1
            hooks.log("忽略配置备份文件（不参与解密）：%s" % raw_text, "info")
            hooks.file_done()
            continue
        try:
            dec_parent = [cipher.decrypt_dir_name(p) for p in parts[:-1]]
            dec_name = cipher.decrypt_file_name(parts[-1])
        except CryptError as exc:
            summary["skipped"] += 1
            hint = _hint_name_mismatch(cipher, parts[-1], item["abs"])
            detail = "%s；%s" % (exc, hint) if hint else str(exc)
            hooks.log("无法识别的加密文件，已跳过：%s（%s）" % (raw_text, detail), "warn")
            hooks.file_done()
            continue
        if not (_safe_component(dec_name) and all(_safe_component(p) for p in dec_parent)):
            summary["skipped"] += 1
            hooks.log("解密后的文件名不安全，已跳过：%s" % raw_text, "warn")
            hooks.file_done()
            continue

        parent = ensure_dir(dec_parent)
        target = os.path.join(parent, dec_name)
        target_rel = "/".join(dec_parent + [dec_name])
        hooks.file_status(dec_name)

        if os.path.exists(target) and not overwrite:
            summary["skipped"] += 1
            hooks.log("已存在，跳过：%s → %s" % (raw_text, target_rel), "warn")
            hooks.file_done()
            continue

        tmp = target + TEMP_SUFFIX
        try:
            hooks.log("解密：%s → %s" % (raw_text, target_rel))
            with open(item["abs"], "rb") as fin, open(tmp, "wb") as fout:
                n = cipher.decrypt_stream(fin, fout, on_plain=hooks.bytes_add, cancel=cancel)
            os.replace(tmp, target)
            summary["files"] += 1
            summary["bytes"] += n
        except OperationCancelled:
            _quiet_remove(tmp)
            raise
        except Exception as exc:  # noqa: BLE001
            _quiet_remove(tmp)
            summary["failed"] += 1
            hooks.log("解密失败：%s：%s（密码/盐值不匹配或文件损坏）" % (raw_text, exc), "error")
        hooks.file_done()
    return summary


def _quiet_remove(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass
