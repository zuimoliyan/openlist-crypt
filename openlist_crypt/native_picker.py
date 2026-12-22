"""Native Windows file / folder pickers built on ctypes (no subprocesses).

* files  -> comdlg32.GetOpenFileNameW (multi-select)
* folder -> shell IFileOpenDialog with FOS_PICKFOLDERS (modern Vista dialog)

Both run on the calling thread and pump their own message loop, so they can
be invoked straight from an HTTP handler thread.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import os
import uuid

IS_WINDOWS = os.name == "nt"


class PickerError(RuntimeError):
    pass


if IS_WINDOWS:
    _user32 = ctypes.WinDLL("user32", use_last_error=True)
    _comdlg32 = ctypes.WinDLL("comdlg32", use_last_error=True)
    _ole32 = ctypes.WinDLL("ole32", use_last_error=True)

    _user32.GetForegroundWindow.restype = wt.HWND
    _user32.GetForegroundWindow.argtypes = []

    class GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", ctypes.c_uint32),
            ("Data2", ctypes.c_uint16),
            ("Data3", ctypes.c_uint16),
            ("Data4", ctypes.c_ubyte * 8),
        ]

        @classmethod
        def from_str(cls, text: str) -> "GUID":
            raw = uuid.UUID(text).bytes_le
            guid = cls()
            ctypes.memmove(ctypes.byref(guid), raw, 16)
            return guid

    CLSID_FileOpenDialog = GUID.from_str("DC1C5A9C-E88A-4dde-A5A1-60F82A20AEF7")
    IID_IFileOpenDialog = GUID.from_str("d57c7288-d4ad-4768-be02-9d969532d960")
    IID_IShellItem = GUID.from_str("43826d1e-e718-42ee-bc55-a1e261c37bfe")

    _ole32.CoInitializeEx.argtypes = [ctypes.c_void_p, wt.DWORD]
    _ole32.CoInitializeEx.restype = ctypes.c_long
    _ole32.CoUninitialize.argtypes = []
    _ole32.CoUninitialize.restype = None
    _ole32.CoCreateInstance.argtypes = [
        ctypes.POINTER(GUID), ctypes.c_void_p, wt.DWORD,
        ctypes.POINTER(GUID), ctypes.POINTER(ctypes.c_void_p),
    ]
    _ole32.CoCreateInstance.restype = ctypes.c_long
    _ole32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
    _ole32.CoTaskMemFree.restype = None

    class OPENFILENAMEW(ctypes.Structure):
        _fields_ = [
            ("lStructSize", wt.DWORD),
            ("hwndOwner", wt.HWND),
            ("hInstance", ctypes.c_void_p),
            ("lpstrFilter", ctypes.c_void_p),
            ("lpstrCustomFilter", ctypes.c_void_p),
            ("nMaxCustFilter", wt.DWORD),
            ("nFilterIndex", wt.DWORD),
            ("lpstrFile", ctypes.c_void_p),
            ("nMaxFile", wt.DWORD),
            ("lpstrFileTitle", ctypes.c_void_p),
            ("nMaxFileTitle", wt.DWORD),
            ("lpstrInitialDir", ctypes.c_void_p),
            ("lpstrTitle", ctypes.c_void_p),
            ("Flags", wt.DWORD),
            ("nFileOffset", wt.WORD),
            ("nFileExtension", wt.WORD),
            ("lpstrDefExt", ctypes.c_void_p),
            ("lCustData", wt.LPARAM),
            ("lpfnHook", ctypes.c_void_p),
            ("lpTemplateName", ctypes.c_void_p),
            ("pvReserved", ctypes.c_void_p),
            ("dwReserved", wt.DWORD),
            ("FlagsEx", wt.DWORD),
        ]

    _comdlg32.GetOpenFileNameW.argtypes = [ctypes.POINTER(OPENFILENAMEW)]
    _comdlg32.GetOpenFileNameW.restype = wt.BOOL
    _comdlg32.CommDlgExtendedError.argtypes = []
    _comdlg32.CommDlgExtendedError.restype = wt.DWORD

    def _com(obj: int, index: int, restype, argtypes, *args):
        """Call COM vtable slot ``index`` of interface pointer ``obj``."""
        vtbl = ctypes.cast(
            ctypes.c_void_p(obj), ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p))
        ).contents
        proto = ctypes.WINFUNCTYPE(restype, ctypes.c_void_p, *argtypes)
        return proto(vtbl[index])(obj, *args)

    def _release(obj: int) -> None:
        if obj:
            try:
                _com(obj, 2, wt.ULONG, [])
            except Exception:  # noqa: BLE001
                pass

    def _foreground_hwnd():
        try:
            hwnd = int(_user32.GetForegroundWindow() or 0)
        except Exception:  # noqa: BLE001
            return None
        return hwnd or None

    class _ComApartment:
        """CoInitializeEx(APARTMENTTHREADED) scope; ignores already-initialized."""

        def __enter__(self):
            hr = _ole32.CoInitializeEx(None, 0x2)
            self._uninit = hr in (0, 1)  # S_OK / S_FALSE
            return self

        def __exit__(self, *exc):
            if self._uninit:
                _ole32.CoUninitialize()

    def _pick_files(title: str, owner, initial_dir=None) -> list:
        buf = ctypes.create_unicode_buffer(65536)
        filter_buf = ctypes.create_unicode_buffer("所有文件 (*.*)\0*.*\0\0", 64)
        title_buf = ctypes.create_unicode_buffer(title)
        init_buf = ctypes.create_unicode_buffer(initial_dir) if initial_dir else None
        ofn = OPENFILENAMEW()
        ofn.lStructSize = ctypes.sizeof(OPENFILENAMEW)
        ofn.hwndOwner = owner
        ofn.lpstrFilter = ctypes.cast(filter_buf, ctypes.c_void_p)
        ofn.nFilterIndex = 1
        ofn.lpstrFile = ctypes.cast(buf, ctypes.c_void_p)
        ofn.nMaxFile = len(buf)
        ofn.lpstrTitle = ctypes.cast(title_buf, ctypes.c_void_p)
        if init_buf is not None:
            ofn.lpstrInitialDir = ctypes.cast(init_buf, ctypes.c_void_p)
        OFN_ALLOWMULTISELECT = 0x00000200
        OFN_EXPLORER = 0x00080000
        OFN_FILEMUSTEXIST = 0x00001000
        OFN_PATHMUSTEXIST = 0x00000800
        OFN_NOCHANGEDIR = 0x00000008
        OFN_HIDEREADONLY = 0x00000004
        ofn.Flags = (OFN_ALLOWMULTISELECT | OFN_EXPLORER | OFN_FILEMUSTEXIST
                     | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_HIDEREADONLY)
        with _ComApartment():
            ok = _comdlg32.GetOpenFileNameW(ctypes.byref(ofn))
            if not ok:
                err = int(_comdlg32.CommDlgExtendedError() or 0)
                if err == 0:
                    return []  # user cancelled
                raise PickerError("文件选择框出错（错误码 0x%08x）" % err)
        parts = [p for p in buf[:].split("\0") if p]
        if not parts:
            return []
        if len(parts) == 1:
            return [os.path.normpath(parts[0])]
        folder = parts[0]
        return [os.path.normpath(os.path.join(folder, p)) for p in parts[1:]]

    def _pick_folder(title: str, owner, initial_dir=None) -> list:
        with _ComApartment():
            dlg = ctypes.c_void_p()
            hr = _ole32.CoCreateInstance(
                ctypes.byref(CLSID_FileOpenDialog), None, 0x1,  # CLSCTX_INPROC_SERVER
                ctypes.byref(IID_IFileOpenDialog), ctypes.byref(dlg),
            )
            if hr != 0 or not dlg.value:
                raise PickerError("无法创建文件夹选择框（0x%08x）" % (hr & 0xFFFFFFFF))
            d_obj = dlg.value
            try:
                # IFileDialog::GetOptions(10) / SetOptions(9)
                options = wt.DWORD(0)
                _com(d_obj, 10, ctypes.c_long, [ctypes.POINTER(wt.DWORD)], ctypes.byref(options))
                FOS_PICKFOLDERS = 0x00000020
                FOS_FORCEFILESYSTEM = 0x00000040
                FOS_PATHMUSTEXIST = 0x00000800
                FOS_NOCHANGEDIR = 0x00000008
                new_opts = (options.value | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM
                            | FOS_PATHMUSTEXIST | FOS_NOCHANGEDIR)
                hr = _com(d_obj, 9, ctypes.c_long, [wt.DWORD], new_opts)
                if hr != 0:
                    raise PickerError("无法配置文件夹选择框（0x%08x）" % (hr & 0xFFFFFFFF))
                title_buf = ctypes.create_unicode_buffer(title)
                # IFileDialog::SetTitle(17)
                _com(d_obj, 17, ctypes.c_long, [wt.LPCWSTR], title_buf)
                if initial_dir:
                    # best effort: IFileDialog::SetFolder via SHCreateItemFromParsingName is
                    # optional; the dialog remembers the last folder on its own.
                    pass
                # IModalWindow::Show(3)
                hr = _com(d_obj, 3, ctypes.c_long, [wt.HWND], owner)
                if (hr & 0xFFFFFFFF) == 0x800704C7:  # HRESULT_FROM_WIN32(ERROR_CANCELLED)
                    return []
                if hr != 0:
                    raise PickerError("文件夹选择框返回错误（0x%08x）" % (hr & 0xFFFFFFFF))
                # IFileDialog::GetResult(20)
                item = ctypes.c_void_p()
                hr = _com(d_obj, 20, ctypes.c_long, [ctypes.POINTER(ctypes.c_void_p)], ctypes.byref(item))
                if hr != 0 or not item.value:
                    return []
                try:
                    # IShellItem::GetDisplayName(5) with SIGDN_FILESYSPATH
                    psz = wt.LPWSTR()
                    hr = _com(item.value, 5, ctypes.c_long,
                              [wt.DWORD, ctypes.POINTER(wt.LPWSTR)],
                              0x80058000, ctypes.byref(psz))
                    if hr != 0 or not psz.value:
                        return []
                    path = psz.value
                    _ole32.CoTaskMemFree(ctypes.cast(psz, ctypes.c_void_p))
                    return [os.path.normpath(path)]
                finally:
                    _release(item.value)
            finally:
                _release(d_obj)


def pick_paths(kind: str, owner=None, initial_dir: str | None = None) -> list:
    """Show a native Windows dialog and return the chosen paths ([] if cancelled)."""
    if not IS_WINDOWS:
        raise PickerError("仅支持 Windows 系统")
    if kind not in ("dir", "files"):
        raise PickerError("无效的选择类型")
    if owner is None:
        owner = _foreground_hwnd()
    if kind == "dir":
        return _pick_folder("选择文件夹", owner, initial_dir)
    return _pick_files("选择文件（可多选）", owner, initial_dir)
