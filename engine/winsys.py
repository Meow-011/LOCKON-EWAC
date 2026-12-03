"""Absolute paths for the Windows tools the engine runs.

`subprocess.run(["ipconfig"])` asks CreateProcess to search for `ipconfig.exe`,
and that search includes the current working directory before System32. The
engine's working directory is not something it chooses, so a planted
`ipconfig.exe` there would run instead of the real one — with whatever privilege
the engine has. Every system tool is therefore named by its full path, taken
from the OS (not from %SystemRoot%, which is just an environment variable).
"""
import os
import sys

_system_dir = None


def _system_directory():
    global _system_dir
    if _system_dir is None:
        path = None
        if sys.platform == "win32":
            try:
                import ctypes
                buf = ctypes.create_unicode_buffer(260)
                if ctypes.windll.kernel32.GetSystemDirectoryW(buf, 260):
                    path = buf.value
            except Exception:
                path = None
            if not path:
                path = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
        _system_dir = path or ""
    return _system_dir


def system_tool(name: str) -> str:
    """Full path to a System32 executable on Windows; the bare name elsewhere."""
    if sys.platform != "win32":
        return name
    exe = name if name.lower().endswith(".exe") else name + ".exe"
    return os.path.join(_system_directory(), exe)


def harden_child_process_search():
    """Stop CreateProcess searching the working directory for bare names.

    Defence in depth for anything that still passes a bare program name: with
    this set, the current directory is not part of the executable search path
    for processes this one starts.
    """
    if sys.platform == "win32":
        os.environ["NoDefaultCurrentDirectoryInExePath"] = "1"
