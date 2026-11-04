"""Windows' own "Open" dialog, run as a script in its own process. Prints the chosen path (or nothing).

Standard library only, so it runs before anything else is loaded. A shortcut stays the shortcut: Blotter checks the
.lnk itself, never what it points to.
"""

import ctypes
import sys
from ctypes import wintypes

TITLE = "Choose a file for Blotter to check"
_TOPMOST = 0x00000008  # WS_EX_TOPMOST, so the dialog doesn't open behind the browser
_FLAGS = (0x00001000 | 0x00000800 |  # the file and its folder must exist
          0x00000004 | 0x00000008 |  # no read-only box; the working folder stays as it is
          0x00080000 | 0x00100000)   # the modern dialog; a shortcut isn't followed
_ROOM = 32768  # the longest path Windows allows


class _OpenFileName(ctypes.Structure):
    _fields_ = [("lStructSize", wintypes.DWORD), ("hwndOwner", wintypes.HWND), ("hInstance", wintypes.HINSTANCE),
                ("lpstrFilter", wintypes.LPCWSTR), ("lpstrCustomFilter", wintypes.LPWSTR),
                ("nMaxCustFilter", wintypes.DWORD), ("nFilterIndex", wintypes.DWORD), ("lpstrFile", wintypes.LPWSTR),
                ("nMaxFile", wintypes.DWORD), ("lpstrFileTitle", wintypes.LPWSTR), ("nMaxFileTitle", wintypes.DWORD),
                ("lpstrInitialDir", wintypes.LPCWSTR), ("lpstrTitle", wintypes.LPCWSTR), ("Flags", wintypes.DWORD),
                ("nFileOffset", wintypes.WORD), ("nFileExtension", wintypes.WORD), ("lpstrDefExt", wintypes.LPCWSTR),
                ("lCustData", wintypes.LPARAM), ("lpfnHook", ctypes.c_void_p), ("lpTemplateName", wintypes.LPCWSTR),
                ("pvReserved", ctypes.c_void_p), ("dwReserved", wintypes.DWORD), ("FlagsEx", wintypes.DWORD)]


def _box(owner, path) -> _OpenFileName:
    return _OpenFileName(lStructSize=ctypes.sizeof(_OpenFileName), hwndOwner=owner, nMaxFile=_ROOM, lpstrTitle=TITLE,
                         lpstrFile=ctypes.cast(path, wintypes.LPWSTR), Flags=_FLAGS)


def choose() -> str:
    user32, dialogs = ctypes.WinDLL("user32"), ctypes.WinDLL("comdlg32")
    user32.CreateWindowExW.restype = wintypes.HWND
    user32.CreateWindowExW.argtypes = (wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_int,
                                       ctypes.c_int, ctypes.c_int, ctypes.c_int, wintypes.HWND, wintypes.HMENU,
                                       wintypes.HINSTANCE, ctypes.c_void_p)
    user32.SetForegroundWindow.argtypes = (wintypes.HWND,)
    dialogs.GetOpenFileNameW.argtypes = (ctypes.POINTER(_OpenFileName),)
    owner = user32.CreateWindowExW(_TOPMOST, "STATIC", TITLE, 0, 0, 0, 0, 0, None, None, None, None)
    user32.SetForegroundWindow(owner)
    path = ctypes.create_unicode_buffer(_ROOM)
    box = _box(owner, path)
    return path.value if dialogs.GetOpenFileNameW(ctypes.byref(box)) else ""


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    print(choose())
