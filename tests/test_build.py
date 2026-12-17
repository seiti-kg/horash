"""Check packaging without downloading tools, running Setup or touching the user's install."""
import ast
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SETUPS = ("horash_setup", "horash_setup_offline")
VERSION = runpy.run_path(str(ROOT / "src/version.py"))["__version__"]


def find_iscc():
    if os.name != "nt":
        return None
    compiler = shutil.which("iscc.exe")
    if compiler:
        return compiler
    for base in (os.getenv("ProgramFiles(x86)"), os.getenv("LOCALAPPDATA", "") + r"\Programs"):
        if base:
            candidate = Path(base, "Inno Setup 6", "ISCC.exe")
            if candidate.is_file():
                return str(candidate)
    return None


def setup_workspace(parent):
    """Make non-executable fixtures. ISCC may package them, but nothing launches them."""
    workspace = Path(parent)
    for name in ("tools", "docs"):
        shutil.copytree(ROOT / name, workspace / name)
    for name in ("web/favicon.ico", "yara/fallback.yar", "CHANGELOG.md", "README.md", "LICENSE"):
        dest = workspace / name
        dest.parent.mkdir(exist_ok=True)
        shutil.copyfile(ROOT / name, dest)
    for name in (
        "dist/horash.exe", "clamav/clamscan.exe", "clamav/clamd.exe", "clamav/clamdscan.exe",
        "clamav/freshclam.exe", "clamav/libclamav.dll", "clamav/libfreshclam.dll",
        "clamav/COPYING.txt", "clamav/certs/clamav.crt", "clamav/db/main.cvd", "clamav/db/daily.cld",
        "yara/yara64.exe", "yara/yarac64.exe", "yara/rules/full.yar", "build/full.yarc",
    ):
        path = workspace / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("Package fixture\n", encoding="ascii")
    return workspace


class BuildTests(unittest.TestCase):
    def test_bundle_includes_runtime_files(self):
        spec = ast.parse((ROOT / "horash.spec").read_text(encoding="utf-8"))
        declarations = {
            node.targets[0].id: ast.literal_eval(node.value) for node in spec.body
            if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id in ("assets", "backend")
        }
        assets = set(declarations["assets"])
        self.assertTrue({"hash-pool.js", "hash-worker.js", "sha256.min.js"} <= assets)
        index = (ROOT / "web/index.html").read_text(encoding="utf-8")
        for name in re.findall(r'(?:src|href)="([^"?#]+\.(?:js|css|ico|png))', index):
            self.assertIn(name.lstrip("/"), assets)
        for name in assets:
            self.assertTrue((ROOT / "web" / name).is_file(), name)
        self.assertIn("native_files", declarations["backend"])
        for name in declarations["backend"]:
            self.assertTrue((ROOT / "src" / (name + ".py")).is_file(), name)

    def test_setup_sources_resolve_in_isolated_fixture(self):
        with tempfile.TemporaryDirectory(prefix="horash setup ") as tmp:
            workspace = setup_workspace(tmp)
            for name in SETUPS:
                manifest = (workspace / "tools" / (name + ".iss")).read_text(encoding="utf-8-sig")
                sources = re.findall(r'^Source: "([^"]+)"(.*)$', manifest, re.M)
                self.assertIn(r"{#MyDistDir}\horash.exe", dict(sources))
                if name.endswith("_offline"):
                    self.assertIn("{#MyYarc}", dict(sources))
                    self.assertNotIn("bootstrap.ps1", manifest)
                else:
                    self.assertIn(r"..\yara\fallback.yar", dict(sources))
                    self.assertIn("GetCustomSetupExitCode", manifest)
                for relative, flags in sources:
                    if "skipifsourcedoesntexist" in flags:
                        continue
                    relative = relative.replace("{#MyDistDir}", "../dist").replace("{#MyYarc}", "../build/full.yarc")
                    source = workspace / "tools" / relative.replace("\\", "/")
                    self.assertTrue(any(source.parent.glob(source.name)), relative)

    def test_installers_share_version_and_preserve_other_installations(self):
        batch = (ROOT / "scripts/build_setup.bat").read_text(encoding="utf-8")
        self.assertIn("from src.version import __version__", batch)
        self.assertLess(batch.index('call "%~dp0build.bat" || goto fail'), batch.index('"%ISCC%" "/D'))
        for name in SETUPS:
            source = (ROOT / "tools" / (name + ".iss")).read_text(encoding="utf-8-sig")
            self.assertNotIn("#define MyAppVersion", source)
            self.assertIn("AppVersion={#MyAppVersion}", source)
            self.assertIn("AppId=horash\n", source)
            self.assertIn(r"DefaultDirName={localappdata}\Programs\{#MyAppName}", source)
            self.assertIn(r"{app}\horash.bat", source)
            self.assertNotIn("filesandordirs", source.lower())
            self.assertIn("Chromium", source)

    @unittest.skipUnless(os.name == "nt", "Windows batch preflight")
    def test_missing_offline_assets_stop_before_build_or_reuse(self):
        with tempfile.TemporaryDirectory(prefix="horash preflight ") as tmp:
            workspace = Path(tmp)
            scripts = workspace / "scripts"
            scripts.mkdir()
            shutil.copyfile(ROOT / "scripts/build_setup.bat", scripts / "build_setup.bat")
            (scripts / "build.bat").write_text("@echo unexpected-build\n@exit /b 1\n")
            (workspace / "dist").mkdir()
            (workspace / "dist/horash.exe").write_text("stale fixture")
            # Only 'where iscc.exe' should see this fixture. No compiler is required.
            (workspace / "iscc.exe").write_text("not an executable")
            result = subprocess.run(
                ["cmd.exe", "/d", "/c", r"scripts\build_setup.bat"], cwd=workspace,
                capture_output=True, timeout=10, creationflags=subprocess.CREATE_NO_WINDOW,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"Offline requer", result.stdout)
            self.assertNotIn(b"unexpected-build", result.stdout)

    def test_inno_compiles_both_manifests_when_available(self):
        compiler = find_iscc()
        if not compiler:
            self.skipTest("ISCC.exe absent. Manifest checks still run without Inno Setup.")
        with tempfile.TemporaryDirectory(prefix="horash setup ") as tmp:
            workspace = setup_workspace(tmp)
            for name in SETUPS:
                command = [compiler, "/Q", f"/DMyDistDir={workspace / 'dist'}", f"/DMyAppVersion={VERSION}"]
                if name.endswith("_offline"):
                    command.append(f"/DMyYarc={workspace / 'build/full.yarc'}")
                result = subprocess.run(
                    [*command, f"tools/{name}.iss"], cwd=workspace, stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=90,
                    creationflags=subprocess.CREATE_NO_WINDOW,
                )
                self.assertEqual(result.returncode, 0, result.stdout)
                self.assertGreater((workspace / "dist" / (name + ".exe")).stat().st_size, 0)
