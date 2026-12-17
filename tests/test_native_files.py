"""Windows handles and real bytes, with only the picker and engines stubbed."""
import hashlib
import json
import os
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import native_files


URL = "http://127.0.0.1:8765"
CLEAN = {"status": "clean", "available": True, "infected": False, "time_ms": 1}


@unittest.skipUnless(os.name == "nt", "Win32 native file handles")
class NativeFilesTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="horash file ")
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name, "música teste.txt")
        self.path.write_bytes(b"test")
        self.window = Mock()
        self.window.get_current_url.return_value = URL + "/"
        self.dialog = self.window.create_file_dialog
        self.dialog.return_value = (str(self.path),)
        webview = SimpleNamespace(windows=[self.window], FileDialog=SimpleNamespace(OPEN=10))
        self.enterContext(patch.dict(sys.modules, webview=webview))
        self.slots = threading.BoundedSemaphore(1)
        self.api = native_files.NativeFiles(URL, self.slots)
        self.addCleanup(self.api._shutdown)
        self.clam = self.enterContext(patch.object(native_files.scanner, "scan_with_clamav", return_value=CLEAN))
        self.yara = self.enterContext(patch.object(native_files.scanner, "scan_with_yara", return_value=CLEAN))

    def select(self):
        return self.api.choose_files()[0]["token"]

    def test_picker_hash_scan_and_release(self):
        content = b"a" * (4 * 1024 * 1024 + 7)
        self.path.write_bytes(content)
        selected, = self.api.choose_files()
        token = selected["token"]
        self.dialog.assert_called_once_with(10, allow_multiple=True)
        self.assertEqual(selected, {"name": self.path.name, "size": len(content), "token": token})
        self.assertNotIn(str(self.path.parent), json.dumps(selected))
        self.assertIn("error", self.api.scan_file(token))
        self.assertEqual(self.api.hash_progress(token), 0)
        self.assertEqual(self.api.hash_file(token), {"hash": hashlib.sha256(content).hexdigest()})
        self.assertEqual(self.api.hash_progress(token), len(content))
        result = self.api.scan_file(token)
        self.assertTrue(result["complete"])
        self.assertEqual(result["summary"], "Limpo")
        self.assertEqual(result["upload_time_ms"], 0)
        self.assertGreaterEqual(result["total_time_ms"], result["scan_time_ms"])
        self.yara.assert_called_once_with(str(self.path.resolve()))
        self.assertTrue(self.api.release_file(token))
        self.assertFalse(self.api.release_file(token))
        self.assertEqual(self.api.hash_progress(token), -1)
        self.assertIn("error", self.api.hash_file(token))
        self.assertIn("error", self.api.scan_file(token))
        self.path.unlink()  # No retained file handles.

    def test_no_arbitrary_paths_or_network_shares(self):
        for arg in (str(self.path), None, [], {}, "unknown"):
            self.assertIn("error", self.api.hash_file(arg))
            self.assertIn("error", self.api.scan_file(arg))
            self.assertFalse(self.api.release_file(arg))
        for name in ("relative", r"\\host\share\file", r"\\.\NUL", str(self.path) + ":stream"):
            self.dialog.return_value = (name,)
            self.assertIn("error", self.api.choose_files())
        self.dialog.return_value = None
        self.assertEqual(self.api.choose_files(), [])
        self.yara.assert_not_called()

    def test_wrong_origin_rejected_for_all_methods(self):
        token = self.select()
        self.api.hash_file(token)
        for origin in (URL + "0/", "https://127.0.0.1:8765", URL + "@example.org/", None):
            self.window.get_current_url.return_value = origin
            self.assertIn("error", self.api.choose_files())
            self.assertIn("error", self.api.hash_file(token))
            self.assertIn("error", self.api.scan_file(token))
            self.assertEqual(self.api.hash_progress(token), -1)
            self.assertFalse(self.api.release_file(token))
            self.assertEqual(self.api.release_file([token]), 0)
        self.dialog.assert_called_once()
        self.yara.assert_not_called()

    def test_batch_release_is_scoped_and_idempotent(self):
        first, second, keep = self.select(), self.select(), self.select()
        batch = [first, first, second, None, {}, "unknown"]
        self.assertEqual(self.api.release_file(batch), 2)
        self.assertEqual(self.api.release_file(batch), 0)
        self.assertEqual(self.api.hash_progress(first), -1)
        self.assertEqual(self.api.hash_progress(second), -1)
        self.assertEqual(self.api.hash_progress(keep), 0)
        self.assertIs(self.api.release_file(keep), True)
        self.assertIs(self.api.release_file(keep), False)

    def test_reset_during_dialog_discards_previous_page_selection(self):
        first = self.select()
        opened, finish = threading.Event(), threading.Event()

        def choose(*args, **kwargs):
            opened.set()
            finish.wait(3)
            return (str(self.path),)

        self.dialog.side_effect = choose
        with ThreadPoolExecutor(1) as pool:
            pending = pool.submit(self.api.choose_files)
            try:
                self.assertTrue(opened.wait(3))
                self.api._reset()
            finally:
                finish.set()
            self.assertIn("error", pending.result())
        self.assertEqual(self.api.hash_progress(first), -1)
        self.assertFalse(self.api._files)
        self.assertEqual(self.api.hash_progress(self.select()), 0)

    def test_reset_does_not_wait_for_engine_or_reuse_its_slot(self):
        token = self.select()
        self.api.hash_file(token)
        entered, finish = threading.Event(), threading.Event()

        def scan(path):
            entered.set()
            finish.wait(3)
            return CLEAN

        self.clam.side_effect = scan
        with ThreadPoolExecutor(1) as pool:
            pending = pool.submit(self.api.scan_file, token)
            try:
                self.assertTrue(entered.wait(3))
                self.api._reset()
                self.assertFalse(pending.done())
                self.assertEqual(self.api.hash_progress(token), -1)
                self.assertFalse(self.slots.acquire(blocking=False))
            finally:
                finish.set()
            self.assertIn("error", pending.result())
        self.assertTrue(self.slots.acquire(blocking=False))
        self.slots.release()

    def test_changed_between_dialog_and_hash_or_replaced_before_scan(self):
        token = self.select()
        self.path.write_bytes(b"longer")
        self.assertIn("alterado", self.api.hash_file(token)["error"])
        token = self.select()
        self.api.hash_file(token)
        other = self.path.with_suffix(".tmp")
        other.write_bytes(b"longer")
        other.replace(self.path)
        self.assertIn("alterado", self.api.scan_file(token)["error"])
        self.yara.assert_not_called()

    def test_digest_mismatch_even_if_all_metadata_matches(self):
        with patch.object(native_files, "_identity", return_value=(1, 2, 4, 0, 0)):
            token = self.select()
            self.api.hash_file(token)
            self.path.write_bytes(b"edit")
            self.assertIn("alterado", self.api.scan_file(token)["error"])
        self.clam.assert_not_called()

    def test_exclusive_writes_during_engine_execution(self):
        token = self.select()
        self.api.hash_file(token)
        entered, finish = threading.Event(), threading.Event()

        def slow_scan(path):
            entered.set()
            finish.wait(3)
            return CLEAN

        self.clam.side_effect = slow_scan
        with ThreadPoolExecutor(1) as pool:
            future = pool.submit(self.api.scan_file, token)
            try:
                self.assertTrue(entered.wait(3))
                self.assertEqual(self.path.read_bytes(), b"test")
                with self.assertRaises(PermissionError):
                    self.path.write_bytes(b"edit")
                with self.assertRaises(PermissionError):
                    self.path.unlink()
                self.assertFalse(self.slots.acquire(blocking=False))
                self.assertIn("error", self.api.scan_file(token))
            finally:
                finish.set()
            self.assertTrue(future.result()["complete"])
        self.path.write_bytes(b"edit")

    def test_busy_http_slots_and_engine_failure_do_not_leak_paths(self):
        token = self.select()
        self.api.hash_file(token)
        with self.slots:
            self.assertIn("error", self.api.scan_file(token))
            self.clam.assert_not_called()
        self.clam.side_effect = OSError(f"failed: {self.path}")
        self.yara.return_value = dict(CLEAN, status="infected", infected=True,
                                      output=f"Test_Rule {self.path}", signature="Test_Rule")
        result = self.api.scan_file(token)
        self.assertNotIn(self.path.name, json.dumps(result, ensure_ascii=False))
        self.assertNotIn(str(self.path.parent), str(result))
        self.assertTrue(result["infected"])
        self.assertFalse(result["complete"])
        self.assertIn("Test_Rule", result["summary"])
        self.assertTrue(result["warnings"])

    def test_native_path_bypasses_http_size_limit_but_keeps_partial_verdict(self):
        size = 10 * 1024**3 + 1
        self.clam.return_value = dict(CLEAN, status="skipped")
        with patch.object(native_files, "_identity", return_value=(1, 2, size, 0, 0)):
            token = self.select()
            self.api.hash_file(token)
            result = self.api.scan_file(token)
        self.assertFalse(result["complete"])
        self.assertEqual(result["size"], size)
        self.assertIn("limite", result["warnings"][0])
        self.yara.assert_called_once()

    def test_release_cancels_hash_and_shutdown_invalidates_all_tokens(self):
        token = self.select()
        entered, proceed = threading.Event(), threading.Event()
        digest = native_files._digest

        def wait_for_release(*args, **kwargs):
            entered.set()
            proceed.wait(3)
            return digest(*args, **kwargs)

        with patch.object(native_files, "_digest", side_effect=wait_for_release), ThreadPoolExecutor(1) as pool:
            future = pool.submit(self.api.hash_file, token)
            try:
                self.assertTrue(entered.wait(3))
                self.assertTrue(self.api.release_file(token))
            finally:
                proceed.set()
            self.assertIn("error", future.result())
        token = self.select()
        self.api._shutdown()
        self.assertEqual(self.api.hash_progress(token), -1)
        self.assertIn("error", self.api.choose_files())
        self.path.unlink()
