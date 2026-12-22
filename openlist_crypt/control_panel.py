"""Native Win32 control window shown when the exe is launched.

Two buttons: "打开浏览器界面" (open the local web UI) and "关闭进程" (stop the
local service and exit).  Built with ctypes only so no GUI toolkit is needed
inside the PyInstaller one-file exe.  Closing the window (X) behaves like
"关闭进程".

A second launch never starts another server: it calls :func:`focus_existing`
to bring the already-running window to the front (see server.main).
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import os
import sys
import time

IS_WINDOWS = os.name == "nt"

WINDOW_CLASS = "OpenListCryptLocalControl"
WINDOW_TITLE = "OpenList Crypt 本地加密工具"
ID_OPEN_BROWSER = 101
ID_QUIT = 102
TIMER_ID = 1
TIMER_MS = 300

_WM_DESTROY = 0x0002
_WM_CLOSE = 0x0010
_WM_QUIT = 0x0012
_WM_COMMAND = 0x0111
_WM_TIMER = 0x0113
_WM_SETFONT = 0x0030
_WM_SETICON = 0x0080
_WM_CTLCOLORSTATIC = 0x0138
_ICON_SMALL = 0
_ICON_BIG = 1
_IMAGE_ICON = 1
_LR_LOADFROMFILE = 0x0010
_SM_CXICON = 11
_SM_CYICON = 12
_SM_CXSMICON = 49
_SM_CYSMICON = 50
_IDI_APPLICATION = 32512
_WS_OVERLAPPED = 0x00000000
_WS_CAPTION = 0x00C00000
_WS_SYSMENU = 0x00080000
_WS_MINIMIZEBOX = 0x00020000
_WS_CHILD = 0x40000000
_WS_VISIBLE = 0x10000000
_WS_TABSTOP = 0x00010000
_BS_DEFPUSHBUTTON = 0x00000001
_BS_PUSHBUTTON = 0x00000000
_SS_LEFT = 0x00000000
_SW_SHOW = 5
_SW_RESTORE = 9
_COLOR_BTNFACE = 15
_TRANSPARENT = 1
_DEFAULT_CHARSET = 1
_CLEARTYPE_QUALITY = 5

if IS_WINDOWS:
    _user32 = ctypes.WinDLL("user32", use_last_error=True)
    _gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)
    _shell32 = ctypes.WinDLL("shell32", use_last_error=True)

    _LRESULT = ctypes.c_ssize_t
    _WNDPROC = ctypes.WINFUNCTYPE(_LRESULT, wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM)

    class _WNDCLASSEXW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wt.UINT),
            ("style", wt.UINT),
            ("lpfnWndProc", _WNDPROC),
            ("cbClsExtra", ctypes.c_int),
            ("cbWndExtra", ctypes.c_int),
            ("hInstance", wt.HINSTANCE),
            ("hIcon", wt.HICON),
            ("hCursor", wt.HANDLE),
            ("hbrBackground", wt.HBRUSH),
            ("lpszMenuName", wt.LPCWSTR),
            ("lpszClassName", wt.LPCWSTR),
            ("hIconSm", wt.HICON),
        ]

    _user32.RegisterClassExW.argtypes = [ctypes.POINTER(_WNDCLASSEXW)]
    _user32.RegisterClassExW.restype = wt.ATOM
    _user32.CreateWindowExW.argtypes = [
        wt.DWORD, wt.LPCWSTR, wt.LPCWSTR, wt.DWORD,
        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        wt.HWND, wt.HMENU, wt.HINSTANCE, wt.LPVOID,
    ]
    _user32.CreateWindowExW.restype = wt.HWND
    _user32.DefWindowProcW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
    _user32.DefWindowProcW.restype = _LRESULT
    _user32.SendMessageW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
    _user32.SendMessageW.restype = _LRESULT
    _user32.LoadCursorW.argtypes = [wt.HINSTANCE, ctypes.c_void_p]
    _user32.LoadCursorW.restype = wt.HANDLE
    _user32.LoadIconW.argtypes = [wt.HINSTANCE, ctypes.c_void_p]
    _user32.LoadIconW.restype = wt.HICON
    _user32.LoadImageW.argtypes = [wt.HINSTANCE, wt.LPCWSTR, wt.UINT, ctypes.c_int, ctypes.c_int, wt.UINT]
    _user32.LoadImageW.restype = wt.HANDLE
    _shell32.ExtractIconExW.argtypes = [wt.LPCWSTR, ctypes.c_int, ctypes.POINTER(wt.HICON), ctypes.POINTER(wt.HICON), wt.UINT]
    _shell32.ExtractIconExW.restype = wt.UINT
    _user32.GetSystemMetrics.argtypes = [ctypes.c_int]
    _user32.GetSystemMetrics.restype = ctypes.c_int
    _user32.ShowWindow.argtypes = [wt.HWND, ctypes.c_int]
    _user32.ShowWindow.restype = wt.BOOL
    _user32.UpdateWindow.argtypes = [wt.HWND]
    _user32.UpdateWindow.restype = wt.BOOL
    _user32.GetMessageW.argtypes = [ctypes.POINTER(wt.MSG), wt.HWND, wt.UINT, wt.UINT]
    _user32.GetMessageW.restype = ctypes.c_long
    _user32.TranslateMessage.argtypes = [ctypes.POINTER(wt.MSG)]
    _user32.TranslateMessage.restype = wt.BOOL
    _user32.DispatchMessageW.argtypes = [ctypes.POINTER(wt.MSG)]
    _user32.DispatchMessageW.restype = _LRESULT
    _user32.PostQuitMessage.argtypes = [ctypes.c_int]
    _user32.PostQuitMessage.restype = None
    _user32.DestroyWindow.argtypes = [wt.HWND]
    _user32.DestroyWindow.restype = wt.BOOL
    _user32.SetTimer.argtypes = [wt.HWND, ctypes.c_size_t, wt.UINT, ctypes.c_void_p]
    _user32.SetTimer.restype = ctypes.c_size_t
    _user32.GetSysColorBrush.argtypes = [ctypes.c_int]
    _user32.GetSysColorBrush.restype = wt.HBRUSH
    _user32.FindWindowW.argtypes = [wt.LPCWSTR, wt.LPCWSTR]
    _user32.FindWindowW.restype = wt.HWND
    _user32.IsIconic.argtypes = [wt.HWND]
    _user32.IsIconic.restype = wt.BOOL
    _user32.SetForegroundWindow.argtypes = [wt.HWND]
    _user32.SetForegroundWindow.restype = wt.BOOL
    _user32.BringWindowToTop.argtypes = [wt.HWND]
    _user32.BringWindowToTop.restype = wt.BOOL
    _user32.FlashWindow.argtypes = [wt.HWND, wt.BOOL]
    _user32.FlashWindow.restype = wt.BOOL
    _user32.MessageBoxW.argtypes = [wt.HWND, wt.LPCWSTR, wt.LPCWSTR, wt.UINT]
    _user32.MessageBoxW.restype = ctypes.c_int

    _user32.GetDC.argtypes = [wt.HWND]
    _user32.GetDC.restype = wt.HDC
    _user32.ReleaseDC.argtypes = [wt.HWND, wt.HDC]
    _user32.ReleaseDC.restype = ctypes.c_int
    _gdi32.GetDeviceCaps.argtypes = [wt.HDC, ctypes.c_int]
    _gdi32.GetDeviceCaps.restype = ctypes.c_int
    _gdi32.SetBkMode.argtypes = [wt.HDC, ctypes.c_int]
    _gdi32.SetBkMode.restype = ctypes.c_int
    _gdi32.CreateFontW.argtypes = [
        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        wt.DWORD, wt.DWORD, wt.DWORD, wt.DWORD, wt.DWORD, wt.DWORD, wt.DWORD,
        wt.DWORD, wt.LPCWSTR,
    ]
    _gdi32.CreateFontW.restype = wt.HANDLE


def _scale(x: int) -> int:
    """Scale a 96-DPI pixel value by the system DPI (best effort)."""
    try:
        dc = _user32.GetDC(None)
        try:
            dpi = _gdi32.GetDeviceCaps(dc, 88)  # LOGPIXELSX
        finally:
            _user32.ReleaseDC(None, dc)
        if dpi and dpi > 0:
            return int(round(x * dpi / 96.0))
    except Exception:  # noqa: BLE001
        pass
    return x


def _make_font(pixel_height: int, weight: int):
    return _gdi32.CreateFontW(
        -pixel_height, 0, 0, 0, weight, 0, 0, 0, _DEFAULT_CHARSET, 0, 0,
        _CLEARTYPE_QUALITY, 0, "Microsoft YaHei UI",
    )


def _load_app_icons():
    """Load the app icon (big + small) for the control window / taskbar.

    Without this the window class uses the generic IDI_APPLICATION icon, so
    the taskbar button shows a blank-page icon even though the exe itself has
    the custom icon embedded.
    """
    big = small = None
    bases = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        bases.append(meipass)
    here = os.path.dirname(os.path.abspath(__file__))
    bases.append(os.path.dirname(here))  # project root during source runs
    bases.append(here)
    for base in bases:
        path = os.path.join(base, "assets", "app.ico")
        if not os.path.isfile(path):
            continue
        big = _user32.LoadImageW(None, path, _IMAGE_ICON,
                                 _user32.GetSystemMetrics(_SM_CXICON),
                                 _user32.GetSystemMetrics(_SM_CYICON), _LR_LOADFROMFILE)
        small = _user32.LoadImageW(None, path, _IMAGE_ICON,
                                   _user32.GetSystemMetrics(_SM_CXSMICON),
                                   _user32.GetSystemMetrics(_SM_CYSMICON), _LR_LOADFROMFILE)
        if big:
            break
    if not big or not small:
        # frozen exe without the bundled ico: use the icon embedded in the exe
        hb, hs = wt.HICON(), wt.HICON()
        try:
            n = _shell32.ExtractIconExW(sys.executable, 0, ctypes.byref(hb), ctypes.byref(hs), 1)
        except Exception:  # noqa: BLE001
            n = 0
        if n:
            big = big or hb.value
            small = small or hs.value
    if not big:
        big = _user32.LoadIconW(None, ctypes.c_void_p(_IDI_APPLICATION))
    if not small:
        small = big
    return big, small


def focus_existing(timeout: float = 4.0) -> bool:
    """Bring the control window of an already-running instance to the front."""
    if not IS_WINDOWS:
        return False
    deadline = time.time() + timeout
    while time.time() < deadline:
        hwnd = _user32.FindWindowW(WINDOW_CLASS, None)
        if hwnd:
            if _user32.IsIconic(hwnd):
                _user32.ShowWindow(hwnd, _SW_RESTORE)
            else:
                _user32.ShowWindow(hwnd, _SW_SHOW)
            _user32.BringWindowToTop(hwnd)
            _user32.SetForegroundWindow(hwnd)
            try:
                _user32.FlashWindow(hwnd, True)
            except Exception:  # noqa: BLE001
                pass
            return True
        time.sleep(0.15)
    return False


class ControlPanel:
    """Small native window with two buttons; ``run()`` blocks until closed."""

    def __init__(self, url: str, open_browser, request_quit, is_dead):
        self.url = url
        self._open_browser_cb = open_browser
        self._request_quit_cb = request_quit
        self._is_dead = is_dead
        self._hwnd = None
        self._quitting = False
        self._wndproc = None

    # -- helpers ---------------------------------------------------------
    def _open_browser(self) -> None:
        try:
            self._open_browser_cb()
        except Exception:  # noqa: BLE001
            _user32.MessageBoxW(self._hwnd, "无法自动打开浏览器，请手动访问：\n" + self.url, WINDOW_TITLE, 0x40)

    def _quit(self) -> None:
        if self._quitting:
            return
        self._quitting = True
        try:
            self._request_quit_cb()
        except Exception:  # noqa: BLE001
            pass
        self._destroy()

    def _destroy(self) -> None:
        hwnd = self._hwnd
        self._hwnd = None
        if hwnd:
            try:
                _user32.DestroyWindow(hwnd)
            except Exception:  # noqa: BLE001
                pass

    def _on_message(self, hwnd, msg, wparam, lparam):
        try:
            if msg == _WM_COMMAND:
                cid = int(wparam) & 0xFFFF
                if cid == ID_OPEN_BROWSER:
                    self._open_browser()
                    return 0
                if cid == ID_QUIT:
                    self._quit()
                    return 0
            elif msg == _WM_TIMER:
                if self._hwnd and self._is_dead():
                    self._destroy()
                return 0
            elif msg == _WM_CLOSE:
                self._quit()
                return 0
            elif msg == _WM_DESTROY:
                _user32.PostQuitMessage(0)
                return 0
            elif msg == _WM_CTLCOLORSTATIC:
                _gdi32.SetBkMode(wt.HDC(wparam), _TRANSPARENT)
                return int(_user32.GetSysColorBrush(_COLOR_BTNFACE))
        except Exception:  # noqa: BLE001
            pass
        return _user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    # -- creation --------------------------------------------------------
    def _create(self) -> None:
        if not IS_WINDOWS:
            raise RuntimeError("control window requires Windows")
        hinst = None
        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.GetModuleHandleW.argtypes = [wt.LPCWSTR]
            k32.GetModuleHandleW.restype = wt.HMODULE
            hinst = k32.GetModuleHandleW(None)
        except Exception:  # noqa: BLE001
            hinst = None

        big_icon, small_icon = _load_app_icons()
        self._icons = (big_icon, small_icon)
        self._wndproc = _WNDPROC(self._on_message)
        wc = _WNDCLASSEXW()
        wc.cbSize = ctypes.sizeof(_WNDCLASSEXW)
        wc.style = 0x0003  # CS_VREDRAW | CS_HREDRAW
        wc.lpfnWndProc = self._wndproc
        wc.hInstance = hinst
        wc.hIcon = big_icon
        wc.hIconSm = small_icon
        wc.hCursor = _user32.LoadCursorW(None, ctypes.c_void_p(32512))
        wc.hbrBackground = wt.HBRUSH(_COLOR_BTNFACE + 1)
        wc.lpszMenuName = None
        wc.lpszClassName = WINDOW_CLASS
        atom = _user32.RegisterClassExW(ctypes.byref(wc))
        if not atom and ctypes.get_last_error() not in (0, 1410):  # 1410 = class already exists
            raise OSError("RegisterClassExW failed: %d" % ctypes.get_last_error())

        s = _scale
        client_w, client_h = s(500), s(246)
        screen_w = _user32.GetSystemMetrics(0)
        screen_h = _user32.GetSystemMetrics(1)
        outer_w, outer_h = client_w + s(16), client_h + s(39)
        x = max(0, (screen_w - outer_w) // 2)
        y = max(0, (screen_h - outer_h) // 3)

        hwnd = _user32.CreateWindowExW(
            0, WINDOW_CLASS, WINDOW_TITLE,
            _WS_OVERLAPPED | _WS_CAPTION | _WS_SYSMENU | _WS_MINIMIZEBOX,
            x, y, outer_w, outer_h, None, None, hinst, None,
        )
        if not hwnd:
            raise OSError("CreateWindowExW failed: %d" % ctypes.get_last_error())
        self._hwnd = hwnd
        # Make sure the title bar / taskbar / Alt+Tab pick up the app icon
        if big_icon:
            _user32.SendMessageW(hwnd, _WM_SETICON, _ICON_BIG, big_icon)
        if small_icon:
            _user32.SendMessageW(hwnd, _WM_SETICON, _ICON_SMALL, small_icon)

        f_title = _make_font(s(21), 700)
        f_text = _make_font(s(14), 400)
        f_small = _make_font(s(12), 400)

        def add(cls, text, cx, cy, cw, ch, ident, style, font):
            h = _user32.CreateWindowExW(
                0, cls, text, _WS_CHILD | _WS_VISIBLE | style,
                cx, cy, cw, ch, hwnd, ident, hinst, None,
            )
            if h and font:
                _user32.SendMessageW(h, _WM_SETFONT, font, 1)
            return h

        add("STATIC", "OpenList Crypt 本地加密工具", s(26), s(22), s(452), s(30), None, _SS_LEFT, f_title)
        add("STATIC", "本地加密服务正在运行（仅本机 127.0.0.1，文件不会离开这台电脑）", s(26), s(60), s(452), s(22), None, _SS_LEFT, f_text)
        add("STATIC", "服务地址：" + self.url, s(26), s(86), s(452), s(20), None, _SS_LEFT, f_small)
        add("STATIC", "点击「打开浏览器界面」开始使用；点「关闭进程」退出。", s(26), s(114), s(452), s(24), None, _SS_LEFT, f_small)
        add("STATIC", "再次双击程序不会启动第二个进程，只会把这个窗口调到前面。", s(26), s(136), s(452), s(22), None, _SS_LEFT, f_small)
        add("BUTTON", "打开浏览器界面", s(26), s(184), s(176), s(34), ID_OPEN_BROWSER,
            _WS_TABSTOP | _BS_DEFPUSHBUTTON, f_text)
        add("BUTTON", "关闭进程", s(214), s(184), s(120), s(34), ID_QUIT,
            _WS_TABSTOP | _BS_PUSHBUTTON, f_text)

        _user32.SetTimer(hwnd, TIMER_ID, TIMER_MS, None)
        _user32.ShowWindow(hwnd, _SW_SHOW)
        _user32.UpdateWindow(hwnd)

    def run(self) -> int:
        self._create()
        msg = wt.MSG()
        while True:
            ret = _user32.GetMessageW(ctypes.byref(msg), None, 0, 0)
            if ret <= 0:
                break
            _user32.TranslateMessage(ctypes.byref(msg))
            _user32.DispatchMessageW(ctypes.byref(msg))
        return 0
