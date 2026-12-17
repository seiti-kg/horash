"""Local Windows files selected through the native dialog, scoped to one window."""
import ctypes
import hashlib
import os
import re
import secrets
import stat
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

import scanner

if os.name == "nt":
    import msvcrt
    from ctypes import wintypes

    _win = ctypes.WinDLL("kernel32", use_last_error=True)
    _win.CreateFileW.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                 wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    _win.CreateFileW.restype = wintypes.HANDLE
    _win.CloseHandle.argtypes = (wintypes.HANDLE,)
    _win.GetDriveTypeW.argtypes = (wintypes.LPCWSTR,)
    _win.GetFileInformationByHandleEx.argtypes = (wintypes.HANDLE, ctypes.c_int,
                                                 wintypes.LPVOID, wintypes.DWORD)

    class _BasicInfo(ctypes.Structure):
        _fields_ = [("creation", ctypes.c_int64), ("access", ctypes.c_int64),
                    ("write", ctypes.c_int64), ("change", ctypes.c_int64),
                    ("attributes", wintypes.DWORD)]


_EXPIRED = "Seleção expirada. Selecione o arquivo novamente."
_CHANGED = "O arquivo foi alterado. Selecione-o novamente."
_UNREADABLE = "Arquivo indisponível ou em uso. Feche outros programas e selecione-o novamente."
_BUSY = "Operação em andamento. Tente novamente."


def _check_local(path):
    # Reject UNC, device paths, named streams and mapped network drives.
    if (not path.is_absolute() or not re.fullmatch(r"[A-Za-z]:", path.drive)
            or ":" in str(path)[2:] or _win.GetDriveTypeW(path.anchor) not in (2, 3, 5, 6)):
        raise ValueError


def _open_locked(path):
    # GENERIC_READ, FILE_SHARE_READ only, OPEN_EXISTING. Other readers (the
    # engines) are allowed. No writes, replacement or deletion while in use.
    handle = _win.CreateFileW(str(path), 0x80000000, 1, None, 3, 0x00200000, None)
    if handle == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except OSError:
        _win.CloseHandle(handle)
        raise
    return os.fdopen(fd, "rb", buffering=0)


def _identity(stream):
    info = os.fstat(stream.fileno())
    basic = _BasicInfo()
    handle = msvcrt.get_osfhandle(stream.fileno())
    if not _win.GetFileInformationByHandleEx(handle, 0, ctypes.byref(basic), ctypes.sizeof(basic)):
        raise ctypes.WinError(ctypes.get_last_error())
    if not stat.S_ISREG(info.st_mode) or basic.attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError
    # Windows ChangeTime also catches metadata edits, including restored mtime.
    return info.st_dev, info.st_ino, info.st_size, basic.write, basic.change


@dataclass
class _Selection:
    path: Path
    identity: tuple
    digest: str | None = None
    progress: int = 0
    busy: bool = False
    cancelled: threading.Event = field(default_factory=threading.Event)


def _digest(stream, selection, report):
    sha = hashlib.sha256()
    buffer = memoryview(bytearray(4 * 1024 * 1024))
    while not selection.cancelled.is_set():
        count = stream.readinto(buffer)
        if count == 0:
            return sha.hexdigest()
        sha.update(buffer[:count])
        if report:
            selection.progress += count
    return None


def _public_result(result):
    # CLI output, reasons and summaries can all contain paths, even truncated
    # ones. Preserve engine status and signature names, never relay raw output.
    data = {"infected": result["infected"], "complete": result["complete"],
            "warnings": [], "signatures": []}
    for name in ("ClamAV", "YARA"):
        engine = result[name.lower()]
        clean = {k: engine[k] for k in ("status", "infected", "available", "time_ms") if k in engine}
        data[name.lower()] = clean
        if engine["infected"]:
            signature = engine.get("signature") or ""
            if re.fullmatch(r"[\w.(),+ -]{1,500}", signature):
                clean["signature"] = signature
                data["signatures"].append(f"{name}:{signature}")
        elif engine["status"] != "clean":
            reason = {"skipped": "tamanho acima do limite do motor",
                      "unavailable": "indisponível"}.get(engine["status"], "falha na análise")
            if "timeout" in str(engine.get("reason", "")).lower():
                reason = "tempo limite excedido"
            clean["reason"] = reason
            data["warnings"].append(f"{name}: {reason}")
    if result.get("error"):
        data["error"] = "Nenhum motor concluiu a análise."
    if data["infected"]:
        data["summary"] = "; ".join(data["signatures"]) or "Detectado"
        if not data["complete"]:
            data["summary"] += " (parcial)"
    else:
        data["summary"] = "Limpo" if data["complete"] else "Parcial"
    return data


class NativeFiles:
    """Expose only the five public methods with window.expose()."""

    def __init__(self, url, scan_slots=None):
        self._url = url.rstrip("/")
        self._files = {}
        self._state = threading.Condition()
        self._dialog = threading.Lock()
        self._slots = scan_slots or threading.BoundedSemaphore(2)
        self._hash_slots = threading.BoundedSemaphore(2)
        self._closed = False
        self._active = 0
        self._generation = 0

    def _allowed(self):
        if self._closed or os.name != "nt":
            return False
        try:
            import webview
            return webview.windows[0].get_current_url() in (self._url, self._url + "/")
        except Exception:
            return False

    def choose_files(self):
        with self._state:
            generation = self._generation
        if not self._allowed():
            return {"error": _EXPIRED}
        if not self._dialog.acquire(blocking=False):
            return {"error": _BUSY}
        try:
            import webview
            choices = webview.windows[0].create_file_dialog(webview.FileDialog.OPEN, allow_multiple=True)
            selected = {}
            for name in choices or ():
                with self._state:
                    if generation != self._generation:
                        return {"error": _EXPIRED}
                path = Path(name)
                _check_local(path)
                path = path.resolve(strict=True)
                _check_local(path)
                with _open_locked(path) as stream:
                    selected[secrets.token_urlsafe(24)] = _Selection(path, _identity(stream))
            if not self._allowed():
                return {"error": _EXPIRED}
            with self._state:
                if self._closed or generation != self._generation:
                    return {"error": _EXPIRED}
                self._files.update(selected)
            return [{"token": token, "name": item.path.name, "size": item.identity[2]}
                    for token, item in selected.items()]
        except ValueError:
            return {"error": "Selecione arquivos regulares de uma unidade local."}
        except Exception:
            return {"error": _UNREADABLE}
        finally:
            self._dialog.release()

    def hash_progress(self, token):
        if not isinstance(token, str) or not self._allowed():
            return -1
        with self._state:
            item = self._files.get(token)
            return item.progress if item else -1

    def hash_file(self, token):
        return self._process(token, scan=False)

    def scan_file(self, token):
        return self._process(token, scan=True)

    def _process(self, token, scan):
        if not isinstance(token, str) or not self._allowed():
            return {"error": _EXPIRED}
        slots = self._slots if scan else self._hash_slots
        with self._state:
            item = self._files.get(token)
            if not item:
                return {"error": _EXPIRED}
            if scan and not item.digest:
                return {"error": "Calcule o hash antes de iniciar o scan."}
            if item.busy or not slots.acquire(blocking=False):
                return {"error": _BUSY}
            item.busy = True
            self._active += 1
        try:
            started = time.monotonic()
            with _open_locked(item.path) as stream:
                if _identity(stream) != item.identity:
                    return {"error": _CHANGED}
                if not scan:
                    item.progress = 0
                # No lock while waiting for VT. Recheck the bytes under the
                # same read lock that remains held until both engines finish.
                digest = _digest(stream, item, report=not scan)
                if not digest or item.cancelled.is_set():
                    return {"error": _EXPIRED}
                if item.digest and digest != item.digest:
                    return {"error": _CHANGED}
                if scan:
                    scan_start = time.monotonic()
                    cancel = item.cancelled if item.identity[2] > scanner.CLAMAV_MAX_BYTES else None
                    data = _public_result(scanner.scan_file(str(item.path), cancel=cancel))
                    end = time.monotonic()
                    data.update(size=item.identity[2], upload_time_ms=0,
                                scan_time_ms=int((end - scan_start) * 1000),
                                total_time_ms=int((end - started) * 1000))
                else:
                    data = {"hash": digest}
                if _identity(stream) != item.identity:
                    return {"error": _CHANGED}
                item.digest = digest
            if item.cancelled.is_set() or not self._allowed():
                return {"error": _EXPIRED}
            return data
        except (OSError, ValueError):
            return {"error": _UNREADABLE}
        except Exception:
            return {"error": "Não foi possível concluir a análise local."}
        finally:
            with self._state:
                item.busy = False
                slots.release()
                self._active -= 1
                self._state.notify_all()

    def release_file(self, token):
        """Release one token (bool) or a batch (count), in one bridge call."""
        batch = isinstance(token, list)
        if not self._allowed():
            return 0 if batch else False
        if not batch and not isinstance(token, str):
            return False
        tokens = {t for t in token if isinstance(t, str)} if batch else (token,)
        released = 0
        with self._state:
            for key in tokens:
                item = self._files.pop(key, None)
                if item:
                    item.cancelled.set()
                    released += 1
        return released if batch else bool(released)

    def _reset(self):
        """Forget the previous page before injecting the bridge into a new one."""
        with self._state:
            self._generation += 1
            for item in self._files.values():
                item.cancelled.set()
            self._files.clear()

    def _shutdown(self):
        with self._state:
            self._closed = True
            self._reset()
            self._state.wait_for(lambda: not self._active)
