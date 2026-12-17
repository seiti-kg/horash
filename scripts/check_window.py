"""Check the WebView2 bridge with real engines and a controlled file picker on Windows."""
import argparse
import hashlib
from pathlib import Path
import runpy
import tempfile
import time
from unittest.mock import patch

import webview


def check(root):
    errors = []
    closed = []
    create = webview.create_window
    launch = webview.start

    def hidden(*args, **options):
        window = create(*args, hidden=True, focus=False, **options)
        window.create_file_dialog = lambda *args, **kw: [str(sample)]
        return window

    def exercise():
        window = webview.windows[0]
        js = window.evaluate_js

        def wait_for(expression, timeout=30):
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                if js(expression):
                    return
                time.sleep(.25)
            raise RuntimeError("Timeout: " + expression + " — " + str(js("document.body.innerText.slice(-600)")))

        try:
            window.events.loaded.wait(20)
            wait_for("document.getElementById('nativePick')?.hidden === false")
            js("document.getElementById('localOnly').click()")
            if not js("document.getElementById('localOnly').checked"):
                raise RuntimeError("Somente local não ativado")
            js("document.getElementById('nativePick').click()")
            wait_for("files.length===1 && (files[0].local?.complete !== undefined || files[0].local?.error || files[0].error)", 110)
            if js("files[0].hash") != expected:
                raise RuntimeError("SHA-256 divergente")
            if not js("files[0].local.complete && !files[0].local.infected && !files[0].vt && files[0].local.upload_time_ms === 0"):
                raise RuntimeError("Scan direto incompleto: " + str(js("files[0].local")))
            wait_for("activeScans===0")
            sample.write_bytes(b"changed")
            js("void scanAllLocal()")
            wait_for("!!files[0].local.error")
            if "alterado" not in js("files[0].local.error"):
                raise RuntimeError("Alteração não reconhecida")
            js("document.getElementById('clearBtn').click()")
            wait_for("files.length===0")
            print("OK: hash, motores reais, arquivo alterado recusado e bandeja limpa.")
        except BaseException as exc:
            errors.append(exc)
        finally:
            closed.append(time.monotonic())
            window.destroy()

    with tempfile.TemporaryDirectory(prefix="horash-webview-") as tmp:
        sample = Path(tmp) / "amostra local.txt"
        sample.write_bytes(b"horash WebView2 smoke test")
        expected = hashlib.sha256(sample.read_bytes()).hexdigest()
        with patch.object(webview, "create_window", hidden), patch.object(
            webview, "start", lambda: launch(exercise, gui="edgechromium")
        ), patch("webbrowser.open", side_effect=SystemExit("WebView2 indisponível")):
            runpy.run_path(str(root / "src" / "main.py"), run_name="__main__")
    if errors:
        raise errors[0]
    if not closed:
        raise RuntimeError("WebView2 não abriu")
    print(f"Encerramento em {time.monotonic() - closed[0]:.2f} s.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    check(parser.parse_args().root.resolve())
