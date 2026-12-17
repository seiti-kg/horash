"""Exercise the same cmd.exe lifetime as a shortcut without opening a GUI."""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(os.name == "nt", "Windows launcher")
class LauncherTests(unittest.TestCase):
    def test_exits_after_window_close_without_keyboard_input(self):
        with tempfile.TemporaryDirectory(prefix="horash launcher ") as tmp:
            root = Path(tmp)
            shutil.copy2(ROOT / "horash.bat", root)
            (root / "src").mkdir()
            shutil.copy2(ROOT / "src/main.py", root / "src")
            (root / "src/webview.py").write_text(
                "from unittest.mock import MagicMock\n"
                "class Window:\n"
                "    events = MagicMock()\n"
                "    def expose(self, *funcs): assert len(funcs) == 5\n"
                "def create_window(*args, **options): return Window()\n"
                "def start(): pass\n"
            )
            (root / "src/native_files.py").write_text(
                "from unittest.mock import Mock\nNativeFiles = Mock()\n"
            )
            (root / "src/server.py").write_text(
                "import http.server\nSCAN_SLOTS = None\n"
                "def create_server(): return http.server.HTTPServer(('127.0.0.1',0),http.server.BaseHTTPRequestHandler)\n"
                "def check_scanners(): return {}\n"
                "def stop_clamd(): print('stopped')\n"
            )
            with subprocess.Popen(
                ["cmd.exe", "/d", "/c", "horash.bat"], cwd=root,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                creationflags=subprocess.CREATE_NO_WINDOW,
            ) as proc:
                try:
                    # Keep stdin open. communicate() would send EOF and mask a pause.
                    code = proc.wait(timeout=15)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                output = proc.stdout.read()
            self.assertEqual(code, 0, output)
            self.assertIn(b"stopped", output)
            self.assertNotIn(b"pause", (root / "horash.bat").read_bytes().lower())
