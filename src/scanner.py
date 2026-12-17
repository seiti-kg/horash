#!/usr/bin/env python3
"""
scanner.py - Wrapper ClamAV + YARA para File Hasher
- Suporta arquivos GB via streaming (sem carregar em RAM)
- Sem persistencia: arquivos sao escaneados via temp file e deletados
- Funciona tanto com .exe bundle (sys._MEIPASS) quanto com instalacao sistema
"""
import os
import re
from functools import lru_cache
import sys
import shutil
import subprocess
import tempfile
import glob
import time
import atexit
import socket
import threading
from concurrent.futures import ThreadPoolExecutor

CLAMAV_MAX_MB = 2000
CLAMAV_MAX_BYTES = CLAMAV_MAX_MB * 1024 * 1024
CLAMAV_TIMEOUT_S = 600
YARA_TIMEOUT_S = 300
YARA_LARGE_TIMEOUT_S = 600

# clamd carrega o banco uma vez e reaproveita entre arquivos; o clamscan
# recarrega as assinaturas a cada execucao. Use HORASH_CLAMD=0 para desligar.
CLAMD_ENABLED = os.environ.get("HORASH_CLAMD", "1") != "0"
try:
    CLAMD_PORT = int(os.environ.get("HORASH_CLAMD_PORT", "33110"))
except ValueError:
    CLAMD_PORT = 33110
CLAMD_START_TIMEOUT_S = 60  # cold starts can exceed 25 s with a full database

_clamd_lock = threading.Lock()
_clamd_proc = None
_clamd_conf = None
_clamd_failed = False


def _short(text, limit=200):
    """Uma linha curta para exibir em erro/aviso sem despejar o output inteiro."""
    line = " ".join(str(text or "").split())
    return line[:limit]


def get_bundle_base():
    # PyInstaller extrai para sys._MEIPASS; dev: project_root (parent de src/)
    if hasattr(sys, '_MEIPASS'):
        return sys._MEIPASS
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def get_exe_dir():
    # quando instalado via horash_setup.exe, engines ficam ao lado do exe em {app}, nao em _MEIPASS
    try:
        if hasattr(sys, '_MEIPASS'):
            # sys.executable = C:\Users\...\horash\horash.exe
            exe_dir = os.path.dirname(os.path.abspath(sys.executable))
            if os.path.isdir(exe_dir):
                return exe_dir
        # fallback: cwd ou project root
        return os.getcwd()
    except:
        return os.getcwd()

def find_binary(name_variants):
    """Tenta achar binario em bundle, exe_dir, PATH e locais comuns Windows"""
    bases = _data_dirs()
    # dedup
    seen = []
    for b in bases:
        if b and b not in seen:
            seen.append(b)
    # 1. bundle / exe_dir / cwd
    for base in seen:
        for variant in name_variants:
            for sub in ["clamav", "yara", "bin", ""]:
                cand = os.path.join(base, sub, variant)
                if os.path.isfile(cand):
                    return cand
            cand2 = os.path.join(base, variant)
            if os.path.isfile(cand2):
                return cand2
    
    # 2. PATH
    for variant in name_variants:
        which = shutil.which(variant)
        if which:
            return which
    
    # 3. Locais comuns Windows
    common = [
        r"C:\ClamAV",
        r"C:\Program Files\ClamAV",
        os.path.expandvars(r"%ProgramFiles%\ClamAV"),
        os.path.expandvars(r"%ProgramFiles(x86)%\ClamAV"),
    ]
    for folder in common:
        for variant in name_variants:
            path = os.path.join(folder, variant)
            if os.path.isfile(path):
                return path
    return None

def find_clamscan():
    return find_binary(["clamscan.exe", "clamscan"])

def find_clamdscan():
    return find_binary(["clamdscan.exe", "clamdscan"])

def find_clamd():
    return find_binary(["clamd.exe", "clamd"])

YARA_PYTHON = "yara-python"
YARA_SCRIPT = """import sys, yara
rules = yara.compile(filepath=sys.argv[1])
for match in rules.match(filepath=sys.argv[2]):
    print(match.rule)
"""


def find_yara():
    native = find_binary(["yara64.exe", "yara.exe", "yara"])
    if native:
        return native
    if not getattr(sys, "frozen", False):
        # A pasta local yara/ também pode ser importada como namespace vazio.
        try:
            import yara
            if callable(getattr(yara, "compile", None)):
                return YARA_PYTHON
        except (ImportError, OSError):
            pass
    return None


def yara_command(engine, rules, target):
    if engine == YARA_PYTHON:
        return [sys.executable, "-P", "-c", YARA_SCRIPT, rules, target]
    compiled = find_yara_compiled(rules)
    return [engine, "-C", compiled, target] if compiled else [engine, rules, target]

def _data_dirs():
    dirs = [get_bundle_base(), os.getcwd(), os.path.dirname(os.path.abspath(__file__))]
    if hasattr(sys, "_MEIPASS"):
        dirs.insert(0, get_exe_dir())
    return list(dict.fromkeys(filter(None, dirs)))


def find_yara_rules():
    seen = _data_dirs()
    candidates = []
    for base in seen:
        candidates.extend([
            os.path.join(base, "yara", "rules", "full.yar"),
            os.path.join(base, "yara", "rules", "extended.yar"),
            os.path.join(base, "yara", "rules", "core.yar"),
            os.path.join(base, "yara", "rules.yar"),
            os.path.join(base, "yara", "fallback.yar"),
            os.path.join(base, "rules.yar"),
            os.path.join(base, "rules", "index.yar"),
        ])
    for p in candidates:
        if os.path.isfile(p):
            return p
    # busca recursiva por .yar
    for base in seen:
        for root in [os.path.join(base, "yara")]:
            if os.path.isdir(root):
                files = sorted(glob.glob(os.path.join(root, "**", "*.yar"), recursive=True))
                if files:
                    return files[0]
    return None


def find_yara_compiled(rules_path):
    """Retorna o .yarc compilado se for mais novo que o .yar de origem."""
    if not rules_path or not os.path.isfile(rules_path):
        return None
    try:
        rules_mtime = os.path.getmtime(rules_path)
    except OSError:
        return None
    candidates = [os.path.splitext(rules_path)[0] + ".yarc", rules_path + "c"]
    for candidate in candidates:
        if os.path.isfile(candidate):
            try:
                if os.path.getmtime(candidate) >= rules_mtime:
                    return candidate
            except OSError:
                continue
    return None

def get_clamav_db_path():
    seen = _data_dirs()
    for base in seen:
        for cand in [os.path.join(base, "clamav", "db"), os.path.join(base, "db")]:
            if os.path.isdir(cand):
                return cand
    return None

def _clamd_base_dir():
    """Diretorio gravavel para o config/log do clamd (app ou TEMP)."""
    candidates = []
    for base in (get_exe_dir(), get_bundle_base(), os.getcwd()):
        if base:
            candidates.append(os.path.join(base, "clamav"))
    for directory in candidates:
        if not os.path.isdir(directory):
            continue
        try:
            probe = os.path.join(directory, ".horash-write-test")
            with open(probe, "w", encoding="ascii") as fh:
                fh.write("x")
            os.unlink(probe)
            return directory
        except OSError:
            continue
    return tempfile.gettempdir()


def _write_clamd_config():
    db = get_clamav_db_path()
    if not db:
        return None
    base = _clamd_base_dir()
    conf = os.path.join(base, "horash-clamd.conf")
    log = os.path.join(base, "horash-clamd.log")
    content = "\n".join([
        f'DatabaseDirectory "{os.path.abspath(db)}"',
        f"TCPSocket {CLAMD_PORT}",
        "TCPAddr 127.0.0.1",
        "Foreground yes",
        f'LogFile "{log}"',
        "LogFileMaxSize 1M",
        "LogRotate yes",
        "MaxThreads 4",
        f"MaxScanSize {CLAMAV_MAX_MB}M",
        f"MaxFileSize {CLAMAV_MAX_MB}M",
        "",
    ])
    try:
        with open(conf, "w", encoding="ascii", newline="\n") as fh:
            fh.write(content)
    except (OSError, UnicodeError):
        return None
    return conf


def _parse_version(text):
    match = re.match(r"(?:ClamAV )?(\d+\.\d+\.\d+)(?:$|[/\s])", text.strip())
    return match.group(1) if match else None


def _supported_clamav(version):
    if not version:
        return False
    parts = tuple(map(int, version.split(".")))
    return parts >= (1, 5, 5) or ((1, 4, 7) <= parts < (1, 5, 0))


@lru_cache(maxsize=16)
def _probe_binary(path, mtime_ns, size):
    # Stat fields invalidate the probe after an engine upgrade.
    result = subprocess.run(
        [path, "--version"], capture_output=True, text=True, timeout=5,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if result.returncode == 0:
        return _parse_version(result.stdout)
    return None


def binary_version(path):
    if not path or path == YARA_PYTHON:
        return None
    try:
        info = os.stat(path)
        return _probe_binary(path, info.st_mtime_ns, info.st_size)
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return None


def _daemon_version():
    if _clamd_proc is None or _clamd_proc.poll() is not None:
        return None
    try:
        with socket.create_connection(("127.0.0.1", CLAMD_PORT), timeout=1) as conn:
            conn.sendall(b"zVERSION\0")
            with conn.makefile("rb") as reply:
                line = reply.read(1)
                while line and not line.endswith(b"\0") and len(line) < 512:
                    chunk = reply.read(1)
                    if not chunk:
                        break
                    line += chunk
            if line.startswith(b"ClamAV ") and line.endswith(b"\0"):
                return _parse_version(line[:-1].decode("ascii", errors="replace"))
    except OSError:
        pass
    return None


def _clamd_port_open():
    try:
        with socket.create_connection(("127.0.0.1", CLAMD_PORT), timeout=0.5):
            return True
    except OSError:
        return False


def _stop_clamd():
    global _clamd_proc, _clamd_conf
    proc = _clamd_proc
    _clamd_proc = None
    _clamd_conf = None
    if proc is None or proc.poll() is not None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=5)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def stop_clamd():
    """Encerra somente o clamd iniciado por este processo."""
    with _clamd_lock:
        _stop_clamd()


atexit.register(stop_clamd)


def _ensure_clamd():
    """Inicia/reutiliza um clamd local. Retorna o config ou None."""
    global _clamd_proc, _clamd_conf, _clamd_failed
    if not CLAMD_ENABLED or _clamd_failed:
        return None
    with _clamd_lock:
        if _clamd_failed:
            return None
        expected = binary_version(find_clamscan())
        if not _supported_clamav(expected):
            return None
        if _clamd_conf and _daemon_version() == expected:
            return _clamd_conf
        if _clamd_port_open():
            # Never pass file paths to an unrelated listener on the preferred port.
            _clamd_failed = True
            return None
        clamd = find_clamd()
        clamdscan = find_clamdscan()
        if not clamd or not clamdscan:
            _clamd_failed = True
            return None
        conf = _write_clamd_config()
        if not conf:
            _clamd_failed = True
            return None
        _clamd_conf = conf
        try:
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
            _clamd_proc = subprocess.Popen(
                [clamd, "--foreground", "--config-file=" + conf],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=flags,
            )
        except Exception:
            _clamd_failed = True
            _clamd_conf = None
            return None
        deadline = time.monotonic() + CLAMD_START_TIMEOUT_S
        while time.monotonic() < deadline:
            if _clamd_proc.poll() is not None:
                break
            if _daemon_version() == expected:
                return conf
            time.sleep(0.25)
        _stop_clamd()
        _clamd_failed = True
        return None


def _clamd_connection_error(text):
    low = (text or "").lower()
    return any(marker in low for marker in (
        "could not connect",
        "connection refused",
        "failed to connect",
        "daemon not running",
        "no connection",
    ))


def _scan_with_clamd(file_path):
    """Tenta o daemon; retorna None para cair no clamscan."""
    global _clamd_conf, _clamd_failed
    conf = _ensure_clamd()
    if not conf:
        return None
    clamdscan = find_clamdscan()
    if not clamdscan:
        return None
    cmd = [clamdscan, "--config-file=" + conf, "--no-summary", "--stdout", file_path]
    t0 = time.time()
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=CLAMAV_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        return {
            "available": True,
            "status": "error",
            "infected": False,
            "reason": f"timeout (>{CLAMAV_TIMEOUT_S // 60} min)",
            "error": "Timeout scan (>10min) - arquivo muito grande ou travado",
            "time_ms": int((time.time() - t0) * 1000),
        }
    except Exception:
        return None

    elapsed = int((time.time() - t0) * 1000)
    output = (result.stdout or "") + (result.stderr or "")
    if result.returncode == 1:
        sig = "Desconhecido"
        for line in output.splitlines():
            if "FOUND" in line:
                parts = line.split(":")
                if len(parts) >= 2:
                    sig = parts[-1].replace("FOUND", "").strip()
                break
        return {
            "available": True,
            "status": "infected",
            "infected": True,
            "signature": sig,
            "output": output.strip(),
            "time_ms": elapsed,
        }
    if result.returncode == 0:
        return {
            "available": True,
            "status": "clean",
            "infected": False,
            "signature": None,
            "output": "OK",
            "time_ms": elapsed,
        }
    if _clamd_connection_error(output):
        _clamd_conf = None
        _clamd_failed = True
        return None
    return {
        "available": True,
        "status": "error",
        "infected": False,
        "reason": _short(output) or f"exit {result.returncode}",
        "error": output.strip() or f"exit {result.returncode}",
        "time_ms": elapsed,
    }


def daily_db_mtime(db):
    """Modification time of the local daily file, not the feed publication date."""
    times = []
    for name in ("daily.cvd", "daily.cld"):
        try:
            times.append(os.path.getmtime(os.path.join(db, name)))
        except OSError:
            continue
    return max(times, default=None)


def check_scanners():
    clamscan = find_clamscan()
    yara = find_yara()
    rules = find_yara_rules()
    db = get_clamav_db_path()
    version = binary_version(clamscan)
    return {
        "clamav_path": clamscan,
        "clamav_version": version,
        "clamav_outdated": bool(version and not _supported_clamav(version)),
        "yara_version": binary_version(yara),
        "clamav_available": _supported_clamav(version),
        "clamav_db": db,
        "clamav_daily_mtime": daily_db_mtime(db) if db else None,
        "yara_path": yara,
        "yara_available": bool(yara),
        "yara_rules": rules,
        "yara_rules_available": bool(rules),
        "yara_compiled": None if yara == YARA_PYTHON else find_yara_compiled(rules),
    }

def scan_with_clamav(file_path):
    """Retorna dict com status: clean|infected|error|unavailable|skipped."""
    clamscan = find_clamscan()
    if not clamscan:
        return {
            "available": False,
            "status": "unavailable",
            "infected": False,
            "reason": "ClamAV nao encontrado",
            "error": "ClamAV nao encontrado. Instale via tools/install_clamav.ps1 ou bundle no .exe",
        }

    # O ClamAV nao consegue abrir arquivos acima de 2 GiB; com --max-filesize ele
    # pularia o arquivo e retornaria "OK", escondendo a cobertura parcial.
    try:
        size = os.path.getsize(file_path)
    except OSError as e:
        return {
            "available": True,
            "status": "error",
            "infected": False,
            "reason": f"nao foi possivel ler o arquivo: {e}",
            "error": str(e),
            "time_ms": 0,
        }
    if size > CLAMAV_MAX_BYTES:
        return {
            "available": True,
            "status": "skipped",
            "infected": False,
            "signature": None,
            "reason": f"arquivo maior que {CLAMAV_MAX_MB} MB (limite do ClamAV)",
            "output": "",
            "time_ms": 0,
        }

    version = binary_version(clamscan)
    if not _supported_clamav(version):
        reason = f"ClamAV {version or 'sem versao verificada'}: atualize o motor para 1.5.5 ou superior"
        return {"available": False, "status": "unavailable", "infected": False,
                "reason": reason, "error": reason}

    if CLAMD_ENABLED:
        daemon_result = _scan_with_clamd(file_path)
        if daemon_result is not None:
            return daemon_result

    db = get_clamav_db_path()
    cmd = [clamscan, "--no-summary", "--stdout"]
    if db:
        cmd.extend(["--database", db])
    cmd.extend([f"--max-filesize={CLAMAV_MAX_MB}M", f"--max-scansize={CLAMAV_MAX_MB}M"])
    cmd.append(file_path)
    t0 = time.time()

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=CLAMAV_TIMEOUT_S)
        elapsed = int((time.time() - t0) * 1000)
        output = (result.stdout or "") + (result.stderr or "")
        # clamscan exit code: 0 clean, 1 infected, 2 error
        if result.returncode == 1:
            sig = "Desconhecido"
            for line in output.splitlines():
                if "FOUND" in line:
                    parts = line.split(":")
                    if len(parts) >= 2:
                        sig = parts[-1].replace("FOUND", "").strip()
                    break
            return {
                "available": True,
                "status": "infected",
                "infected": True,
                "signature": sig,
                "output": output.strip(),
                "time_ms": elapsed,
            }
        if result.returncode == 0:
            return {
                "available": True,
                "status": "clean",
                "infected": False,
                "signature": None,
                "output": "OK",
                "time_ms": elapsed,
            }
        return {
            "available": True,
            "status": "error",
            "infected": False,
            "reason": _short(output) or f"exit {result.returncode}",
            "error": output.strip() or f"exit {result.returncode}",
            "time_ms": elapsed,
        }
    except subprocess.TimeoutExpired:
        return {
            "available": True,
            "status": "error",
            "infected": False,
            "reason": f"timeout (>{CLAMAV_TIMEOUT_S // 60} min)",
            "error": "Timeout scan (>10min) - arquivo muito grande ou travado",
            "time_ms": int((time.time() - t0) * 1000),
        }
    except Exception as e:
        return {
            "available": True,
            "status": "error",
            "infected": False,
            "reason": _short(e),
            "error": str(e),
            "time_ms": int((time.time() - t0) * 1000),
        }

def _limit_yara_memory(pid):
    """Limit resident pages of this Windows child, not file size or virtual memory."""
    import ctypes
    from ctypes import wintypes

    win = ctypes.WinDLL("kernel32", use_last_error=True)
    win.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    win.OpenProcess.restype = wintypes.HANDLE
    win.CloseHandle.argtypes = (wintypes.HANDLE,)
    win.SetProcessWorkingSetSizeEx.argtypes = (
        wintypes.HANDLE, ctypes.c_size_t, ctypes.c_size_t, wintypes.DWORD)
    handle = win.OpenProcess(0x0100, False, pid)  # PROCESS_SET_QUOTA
    if not handle:
        return False
    try:
        # QUOTA_LIMITS_HARDWS_MAX_ENABLE. Mapped file pages can be paged out.
        return bool(win.SetProcessWorkingSetSizeEx(handle, 256 * 1024, 1024**3, 0x04))
    finally:
        win.CloseHandle(handle)


_large_yara_lock = threading.Lock()


def _run_yara(cmd, file_path, timeout=None, cancel=None):
    try:
        large = os.name == "nt" and os.path.getsize(file_path) > CLAMAV_MAX_BYTES
    except OSError:
        large = False
    if timeout is None:
        timeout = YARA_LARGE_TIMEOUT_S if large else YARA_TIMEOUT_S
    if not large:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)

    # Covers both the HTTP server and the native bridge, even across a reload.
    with _large_yara_lock, subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        creationflags=subprocess.CREATE_NO_WINDOW,
    ) as proc:
        try:
            if not _limit_yara_memory(proc.pid):
                print("[scan] Windows não aplicou o limite de memória residente do YARA")
            deadline = time.monotonic() + timeout
            while True:
                if cancel is not None and cancel.is_set():
                    raise InterruptedError("Scan cancelado")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(cmd, timeout)
                try:
                    out, err = proc.communicate(timeout=remaining if cancel is None else min(.5, remaining))
                    break
                except subprocess.TimeoutExpired:
                    if cancel is None:
                        raise
        except BaseException:
            proc.kill()
            proc.communicate()
            raise
        return subprocess.CompletedProcess(cmd, proc.returncode, out, err)


def scan_with_yara(file_path, cancel=None):
    """Retorna dict com status: clean|infected|error|unavailable."""
    yara = find_yara()
    rules = find_yara_rules()
    if not yara:
        return {
            "available": False,
            "status": "unavailable",
            "infected": False,
            "reason": "YARA nao encontrado",
            "error": "YARA nao encontrado",
        }
    if not rules:
        return {
            "available": True,
            "status": "error",
            "infected": False,
            "reason": "regras YARA nao encontradas (yara/rules.yar)",
            "error": "Regras YARA nao encontradas (yara/rules.yar)",
        }
    t0 = time.time()

    if os.path.isdir(rules):
        yar_files = glob.glob(os.path.join(rules, "**", "*.yar"), recursive=True)
        if not yar_files:
            return {
                "available": True,
                "status": "error",
                "infected": False,
                "reason": "nenhuma regra .yar encontrada",
                "error": "Nenhuma regra .yar encontrada",
                "time_ms": int((time.time() - t0) * 1000),
            }
        hits = []
        failures = max(0, len(yar_files) - 50)
        for rf in yar_files[:50]:
            if cancel is not None and cancel.is_set():
                raise InterruptedError("Scan cancelado")
            try:
                r = _run_yara(yara_command(yara, rf, file_path), file_path, 60, cancel)
                if r.returncode:
                    failures += 1
                elif r.stdout.strip():
                    hits.append(r.stdout.strip())
            except Exception:
                failures += 1
        elapsed = int((time.time() - t0) * 1000)
        if hits:
            return {
                "available": True,
                "status": "infected",
                "infected": True,
                "signature": "; ".join(hits)[:500],
                "output": "\n".join(hits)[:2000],
                "time_ms": elapsed,
            }
        if failures:
            return {
                "available": True,
                "status": "error",
                "infected": False,
                "reason": f"falha em {failures} arquivo(s) de regras",
                "error": f"Falha ao executar YARA em {failures} arquivo(s) de regras",
                "time_ms": elapsed,
            }
        return {
            "available": True,
            "status": "clean",
            "infected": False,
            "output": "OK",
            "time_ms": elapsed,
        }

    cmd = yara_command(yara, rules, file_path)
    try:
        result = _run_yara(cmd, file_path, cancel=cancel)
        elapsed = int((time.time() - t0) * 1000)
        output = (result.stdout or "").strip()
        if result.returncode != 0:
            err = (result.stderr or output or f"exit {result.returncode}").strip()
            return {
                "available": True,
                "status": "error",
                "infected": False,
                "reason": _short(err),
                "error": err,
                "time_ms": elapsed,
            }
        if output:
            sigs = list(set([line.split()[0] for line in output.splitlines() if line.strip()]))
            return {
                "available": True,
                "status": "infected",
                "infected": True,
                "signature": ", ".join(sigs)[:500],
                "output": output[:2000],
                "time_ms": elapsed,
            }
        return {
            "available": True,
            "status": "clean",
            "infected": False,
            "output": "OK",
            "time_ms": elapsed,
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "available": True,
            "status": "error",
            "infected": False,
            "reason": f"timeout (>{int(exc.timeout)} s)",
            "error": "Timeout YARA",
            "time_ms": int((time.time() - t0) * 1000),
        }
    except Exception as e:
        return {
            "available": True,
            "status": "error",
            "infected": False,
            "reason": _short(e),
            "error": str(e),
            "time_ms": int((time.time() - t0) * 1000),
        }

def _engine_warning(name, result):
    status = result.get("status")
    if status in ("clean", "infected"):
        return None
    reason = result.get("reason") or result.get("error") or "falha"
    if status == "skipped":
        return f"{name}: ignorado ({reason})"
    if status == "unavailable":
        return f"{name}: indisponivel"
    return f"{name}: erro ({reason})"


def _future_result(future, engine):
    try:
        return future.result()
    except Exception as e:
        return {
            "available": True,
            "status": "error",
            "infected": False,
            "reason": f"{engine}: {_short(e)}",
            "error": str(e),
            "time_ms": 0,
        }


def scan_file(file_path, *, cancel=None):
    """Roda ClamAV + YARA em paralelo e retorna o veredito agregado."""
    with ThreadPoolExecutor(max_workers=2) as pool:
        clam_future = pool.submit(scan_with_clamav, file_path)
        if cancel is None:
            yara_future = pool.submit(scan_with_yara, file_path)
        else:
            yara_future = pool.submit(scan_with_yara, file_path, cancel=cancel)
        clam = _future_result(clam_future, "ClamAV")
        yara = _future_result(yara_future, "YARA")

    infected = bool(clam.get("infected") or yara.get("infected"))
    signatures = []
    if clam.get("infected") and clam.get("signature"):
        signatures.append(f"ClamAV:{clam['signature']}")
    if yara.get("infected") and yara.get("signature"):
        signatures.append(f"YARA:{yara['signature']}")

    warnings = [
        warning
        for warning in (
            _engine_warning("ClamAV", clam),
            _engine_warning("YARA", yara),
        )
        if warning
    ]
    ran = [
        result
        for result in (clam, yara)
        if result.get("status") in ("clean", "infected")
    ]
    complete = (
        clam.get("status") in ("clean", "infected")
        and yara.get("status") in ("clean", "infected")
    )

    if infected:
        summary = "; ".join(signatures) or "Detectado"
        if not complete:
            summary += " (parcial)"
    elif complete:
        summary = "Limpo"
    else:
        summary = "Parcial" + (": " + "; ".join(warnings) if warnings else "")

    result = {
        "infected": infected,
        "signatures": signatures,
        "clamav": clam,
        "yara": yara,
        "complete": complete,
        "warnings": warnings,
        "summary": summary,
    }
    if not ran:
        result["error"] = "Nenhum engine concluiu o scan"
    return result


if __name__ == "__main__":
    import sys
    print("Check:", check_scanners())
    if len(sys.argv) > 1:
        print(scan_file(sys.argv[1]))
