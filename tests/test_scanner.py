import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))

import scanner  # noqa: E402


CLEAN = {"available": True, "status": "clean", "infected": False}
ERROR = {"available": True, "status": "error", "infected": False, "reason": "timeout"}
UNAVAILABLE = {"available": False, "status": "unavailable", "infected": False, "reason": "nao instalado"}
SKIPPED = {"available": True, "status": "skipped", "infected": False, "reason": "arquivo grande"}
INFECTED = {"available": True, "status": "infected", "infected": True, "signature": "Sig.Test"}


class ScanContractTests(unittest.TestCase):
    def _scan(self, clam, yara):
        with patch.object(scanner, "scan_with_clamav", return_value=clam), patch.object(
            scanner, "scan_with_yara", return_value=yara
        ):
            return scanner.scan_file("arquivo.bin")

    def test_both_clean_is_complete(self):
        result = self._scan(CLEAN, CLEAN)
        self.assertTrue(result["complete"])
        self.assertFalse(result["infected"])
        self.assertEqual(result["summary"], "Limpo")
        self.assertEqual(result["warnings"], [])
        self.assertNotIn("error", result)

    def test_clamav_error_with_yara_clean_is_partial(self):
        result = self._scan(ERROR, CLEAN)
        self.assertFalse(result["complete"])
        self.assertFalse(result["infected"])
        self.assertTrue(any("ClamAV" in w for w in result["warnings"]))
        self.assertTrue(result["summary"].startswith("Parcial"))
        self.assertNotIn("error", result)

    def test_clamav_skipped_is_partial(self):
        result = self._scan(SKIPPED, CLEAN)
        self.assertFalse(result["complete"])
        self.assertTrue(any("ignorado" in w for w in result["warnings"]))

    def test_engine_unavailable_is_partial(self):
        result = self._scan(UNAVAILABLE, CLEAN)
        self.assertFalse(result["complete"])
        self.assertTrue(any("indisponivel" in w for w in result["warnings"]))

    def test_yara_infected_is_complete_and_reported(self):
        result = self._scan(CLEAN, INFECTED)
        self.assertTrue(result["complete"])
        self.assertTrue(result["infected"])
        self.assertIn("YARA:Sig.Test", result["signatures"])

    def test_infected_with_engine_error_is_partial(self):
        result = self._scan(ERROR, INFECTED)
        self.assertFalse(result["complete"])
        self.assertTrue(result["infected"])
        self.assertTrue(result["summary"].endswith("(parcial)"))

    def test_no_engine_available_sets_error(self):
        result = self._scan(UNAVAILABLE, UNAVAILABLE)
        self.assertFalse(result["complete"])
        self.assertIn("error", result)
        self.assertIn("Nenhum engine", result["error"])

    def test_all_engines_errored_sets_error(self):
        result = self._scan(ERROR, ERROR)
        self.assertFalse(result["complete"])
        self.assertIn("error", result)


class ClamdTests(unittest.TestCase):
    def test_daemon_scan_is_clean(self):
        with patch.object(scanner, "_ensure_clamd", return_value="clamd.conf"), patch.object(
            scanner, "find_clamdscan", return_value="clamdscan.exe"
        ), patch.object(
            scanner.subprocess,
            "run",
            return_value=subprocess.CompletedProcess([], 0, "arquivo: OK", ""),
        ) as run:
            result = scanner._scan_with_clamd("arquivo.bin")
        self.assertEqual(result["status"], "clean")
        self.assertEqual(run.call_args[0][0][:2], ["clamdscan.exe", "--config-file=clamd.conf"])

    def test_daemon_scan_reports_signature(self):
        with patch.object(scanner, "_ensure_clamd", return_value="clamd.conf"), patch.object(
            scanner, "find_clamdscan", return_value="clamdscan.exe"
        ), patch.object(
            scanner.subprocess,
            "run",
            return_value=subprocess.CompletedProcess([], 1, "arquivo: Sig.Test FOUND", ""),
        ):
            result = scanner._scan_with_clamd("arquivo.bin")
        self.assertTrue(result["infected"])
        self.assertEqual(result["signature"], "Sig.Test")

    def test_connection_error_falls_back(self):
        with patch.object(scanner, "_ensure_clamd", return_value="clamd.conf"), patch.object(
            scanner, "find_clamdscan", return_value="clamdscan.exe"
        ), patch.object(
            scanner.subprocess,
            "run",
            return_value=subprocess.CompletedProcess([], 2, "Could not connect to clamd", ""),
        ), patch.object(scanner, "_clamd_conf", "clamd.conf"), patch.object(scanner, "_clamd_failed", False):
            result = scanner._scan_with_clamd("arquivo.bin")
        self.assertIsNone(result)

    def test_config_uses_database_and_loopback(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "db")
            os.makedirs(db)
            with patch.object(scanner, "get_clamav_db_path", return_value=db), patch.object(
                scanner, "_clamd_base_dir", return_value=tmp
            ):
                conf = scanner._write_clamd_config()
            text = Path(conf).read_text(encoding="ascii")
        self.assertIn(f'DatabaseDirectory "{db}"', text)
        self.assertIn("TCPSocket 33110", text)
        self.assertIn("TCPAddr 127.0.0.1", text)
        self.assertIn("MaxScanSize 2000M", text)

    def test_unsupported_clamav_returns_partial(self):
        for version in ("1.5.4", "1.4.6", None):
            with self.subTest(version=version), patch.object(
                scanner, "find_clamscan", return_value="clamscan.exe"
            ), patch.object(scanner, "binary_version", return_value=version), patch.object(
                scanner, "scan_with_yara", return_value=CLEAN
            ), patch.object(scanner, "_scan_with_clamd") as daemon:
                result = scanner.scan_file(__file__)
                daemon.assert_not_called()
                self.assertFalse(result["complete"])
                self.assertIn("atualize", result["clamav"]["reason"])

    def test_version_floor_and_daemon_response(self):
        for version in ("1.4.7", "1.5.5", "1.6.0"):
            self.assertTrue(scanner._supported_clamav(version))
        self.assertEqual(scanner._parse_version("ClamAV 1.5.5/1234/Today"), "1.5.5")
        self.assertIsNone(scanner._parse_version("UNKNOWN COMMAND"))

    def test_unrelated_listener_is_not_used(self):
        with patch.object(scanner, "CLAMD_ENABLED", True), patch.object(
            scanner, "_clamd_failed", False
        ), patch.object(scanner, "_clamd_conf", None), patch.object(
            scanner, "binary_version", return_value="1.5.5"
        ), patch.object(scanner, "_clamd_port_open", return_value=True):
            self.assertIsNone(scanner._ensure_clamd())

    def test_scan_prefers_daemon(self):
        self.enterContext(patch.object(scanner, "binary_version", return_value="1.5.5"))
        with patch.object(scanner, "find_clamscan", return_value="clamscan.exe"), patch.object(
            scanner.os.path, "getsize", return_value=10
        ), patch.object(scanner, "CLAMD_ENABLED", True), patch.object(
            scanner, "_scan_with_clamd", return_value=CLEAN
        ), patch.object(
            scanner.subprocess, "run"
        ) as run:
            result = scanner.scan_with_clamav("arquivo.bin")
        self.assertEqual(result["status"], "clean")
        run.assert_not_called()


class ParallelEngineTests(unittest.TestCase):
    def test_both_engines_start_before_either_finishes(self):
        barrier = threading.Barrier(2, timeout=2)

        def engine(_path):
            barrier.wait()
            return CLEAN

        with patch.object(scanner, "scan_with_clamav", side_effect=engine), patch.object(
            scanner, "scan_with_yara", side_effect=engine
        ):
            result = scanner.scan_file("arquivo.bin")
        self.assertTrue(result["complete"])
        self.assertFalse(result["infected"])


class RuleSelectionTests(unittest.TestCase):
    def test_prefers_installed_full_over_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "yara", "rules"))
            full = os.path.join(tmp, "yara", "rules", "full.yar")
            fallback = os.path.join(tmp, "yara", "fallback.yar")
            Path(full).write_text("rule Full { condition: true }", encoding="utf-8")
            Path(fallback).write_text("rule Fallback { condition: true }", encoding="utf-8")
            with patch.object(scanner, "get_bundle_base", return_value=tmp), patch.object(
                scanner, "get_exe_dir", return_value=tmp
            ), patch.object(scanner.os, "getcwd", return_value=tmp):
                self.assertEqual(scanner.find_yara_rules(), full)

    def test_compiled_rules_must_be_newer_than_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            rules = os.path.join(tmp, "full.yar")
            compiled = os.path.join(tmp, "full.yarc")
            Path(rules).write_text("rule X { condition: true }", encoding="utf-8")
            Path(compiled).write_bytes(b"compiled")
            os.utime(rules, (1000, 1000))
            os.utime(compiled, (2000, 2000))
            self.assertEqual(scanner.find_yara_compiled(rules), compiled)
            os.utime(compiled, (500, 500))
            self.assertIsNone(scanner.find_yara_compiled(rules))

    def test_scan_uses_compiled_rules(self):
        with patch.object(scanner, "find_yara", return_value="yara64.exe"), patch.object(
            scanner, "find_yara_rules", return_value="rules.yar"
        ), patch.object(
            scanner, "find_yara_compiled", return_value="rules.yarc"
        ), patch.object(
            scanner.subprocess,
            "run",
            return_value=subprocess.CompletedProcess([], 0, "", ""),
        ) as run:
            result = scanner.scan_with_yara("arquivo.bin")
        self.assertEqual(run.call_args[0][0][:3], ["yara64.exe", "-C", "rules.yarc"])
        self.assertEqual(result["status"], "clean")

    def test_scan_uses_source_when_no_compiled_rules(self):
        with patch.object(scanner, "find_yara", return_value="yara64.exe"), patch.object(
            scanner, "find_yara_rules", return_value="rules.yar"
        ), patch.object(
            scanner, "find_yara_compiled", return_value=None
        ), patch.object(
            scanner.subprocess,
            "run",
            return_value=subprocess.CompletedProcess([], 0, "", ""),
        ) as run:
            scanner.scan_with_yara("arquivo.bin")
        self.assertEqual(run.call_args[0][0][:2], ["yara64.exe", "rules.yar"])


@unittest.skipUnless(os.name == "nt", "Windows memory management")
class LargeYaraTests(unittest.TestCase):
    def test_limit_applies_to_child_only(self):
        with subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.read()"],
                              stdin=subprocess.PIPE) as proc:
            try:
                self.assertTrue(scanner._limit_yara_memory(proc.pid))
            finally:
                proc.communicate(timeout=15)

    def test_large_scan_uses_longer_deadline_without_affecting_small_files(self):
        with patch.object(scanner.os.path, "getsize", return_value=scanner.CLAMAV_MAX_BYTES + 1), \
             patch.object(scanner.subprocess, "Popen") as start, \
             patch.object(scanner, "_limit_yara_memory", return_value=True):
            proc = start.return_value.__enter__.return_value
            proc.communicate.return_value = ("", "")
            scanner._run_yara(["yara"], "large")
            remaining = proc.communicate.call_args.kwargs["timeout"]
            self.assertGreater(remaining, scanner.YARA_TIMEOUT_S)
            self.assertLessEqual(remaining, scanner.YARA_LARGE_TIMEOUT_S)
        with patch.object(scanner.os.path, "getsize", return_value=scanner.CLAMAV_MAX_BYTES), \
             patch.object(scanner.subprocess, "run") as run:
            scanner._run_yara(["yara"], "small")
            self.assertEqual(run.call_args.kwargs["timeout"], scanner.YARA_TIMEOUT_S)

    def test_large_scan_cancels_only_its_own_child(self):
        stop = threading.Event()
        timer = threading.Timer(.15, stop.set)
        with patch.object(scanner.os.path, "getsize", return_value=10 * 1024**3):
            timer.start()
            try:
                with self.assertRaises(InterruptedError):
                    scanner._run_yara([sys.executable, "-c", "import time; time.sleep(30)"], "sample", 5, stop)
            finally:
                timer.cancel()

    def test_large_output_and_timeout(self):
        with patch.object(scanner.os.path, "getsize", return_value=10 * 1024**3):
            result = scanner._run_yara([sys.executable, "-c", "print('Rule')"], "sample", 10)
            self.assertEqual(result.stdout.strip(), "Rule")
            with self.assertRaises(subprocess.TimeoutExpired):
                scanner._run_yara([sys.executable, "-c", "import time; time.sleep(30)"], "sample", .2)


class ClamAVLimitTests(unittest.TestCase):
    def test_large_file_is_skipped_without_subprocess(self):
        with patch.object(scanner, "find_clamscan", return_value="clamscan.exe"), patch.object(
            scanner.os.path, "getsize", return_value=scanner.CLAMAV_MAX_BYTES + 1
        ):
            result = scanner.scan_with_clamav("grande.bin")
        self.assertEqual(result["status"], "skipped")
        self.assertFalse(result["infected"])
        self.assertIn("limite", result["reason"])

    def test_missing_binary_is_unavailable(self):
        with patch.object(scanner, "find_clamscan", return_value=None):
            result = scanner.scan_with_clamav("x.bin")
        self.assertEqual(result["status"], "unavailable")
        self.assertFalse(result["available"])

    def test_missing_yara_rules_is_error(self):
        with patch.object(scanner, "find_yara", return_value="yara64.exe"), patch.object(
            scanner, "find_yara_rules", return_value=None
        ):
            result = scanner.scan_with_yara("x.bin")
        self.assertEqual(result["status"], "error")
        self.assertIn("regras", result["reason"])


class EngineDiscoveryTests(unittest.TestCase):
    def test_common_clamscan_is_not_another_engine(self):
        with patch.object(scanner.shutil, "which", return_value=None), patch.object(
            scanner.os.path, "isfile", side_effect=lambda path: path == r"C:\ClamAV\clamscan.exe"
        ):
            self.assertTrue(scanner.find_clamscan())
            for name in ["yara64.exe", "clamd.exe", "clamdscan.exe"]:
                self.assertIsNone(scanner.find_binary([name]))

    def test_offline_build_prefers_updated_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            installed, bundled = Path(tmp) / "installed", Path(tmp) / "bundle"
            for base in (installed, bundled):
                (base / "clamav/db").mkdir(parents=True)
                (base / "yara/rules").mkdir(parents=True)
                (base / "yara/rules/full.yar").touch()
            with patch.object(sys, "_MEIPASS", str(bundled), create=True), patch.object(
                scanner, "get_exe_dir", return_value=str(installed)
            ), patch.object(
                scanner, "get_bundle_base", return_value=str(bundled)
            ):
                self.assertEqual(Path(scanner.get_clamav_db_path()), installed / "clamav/db")
                self.assertEqual(Path(scanner.find_yara_rules()), installed / "yara/rules/full.yar")

    def test_python_fallback_with_benign_rule(self):
        with patch.object(scanner, "find_binary", return_value=None):
            if scanner.find_yara() != scanner.YARA_PYTHON:
                self.skipTest("requires yara-python")
            with tempfile.TemporaryDirectory() as tmp:
                rules = Path(tmp) / "test rule.yar"
                target = Path(tmp) / "text file.txt"
                rules.write_text("rule ThreeBytes { condition: filesize == 3 }")
                with patch.object(scanner, "find_yara_rules", return_value=str(rules)):
                    target.write_bytes(b"abc")
                    self.assertEqual(scanner.scan_with_yara(str(target))["signature"], "ThreeBytes")
                    target.write_bytes(b"abcd")
                    self.assertEqual(scanner.scan_with_yara(str(target))["status"], "clean")


if __name__ == "__main__":
    unittest.main()
