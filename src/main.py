#!/usr/bin/env python3
"""
main.py - entrypoint horash app (pywebview + fallback browser)
- sobe server.py em thread (porta preferida 8765; fallback efemero)
- tenta abrir janela nativa pywebview (WebView2), fallback para navegador
- uso dev: python src/main.py
- build: pyinstaller horash.spec
"""
import os
import sys
import threading
import time
import webbrowser
import socket

# garante que diretorio do exe/script e o cwd
if hasattr(sys, '_MEIPASS'):
    base = sys._MEIPASS
    os.chdir(base)
    try:
        import server as server_mod
    except ImportError:
        import importlib.util
        server_path = os.path.join(base, "server.py")
        spec = importlib.util.spec_from_file_location("server", server_path)
        server_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(server_mod)
else:
    src_dir = os.path.dirname(os.path.abspath(__file__))
    project_root = os.path.dirname(src_dir)
    os.chdir(project_root)
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    base = src_dir
    import importlib.util
    server_path = os.path.join(src_dir, "server.py")
    spec = importlib.util.spec_from_file_location("server", server_path)
    server_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(server_mod)

PREFERRED_PORT = getattr(server_mod, "PORT", 8765)


def wait_server(host="127.0.0.1", port=PREFERRED_PORT, timeout=10):
    start = time.time()
    while time.time() - start < timeout:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.15)
    return False


def start_server():
    httpd = server_mod.create_server()
    actual_port = httpd.server_address[1]
    print(f"[*] horash - servidor em http://127.0.0.1:{actual_port}")
    try:
        info = server_mod.check_scanners()
        print(f"[*] clamav: {'ok' if info.get('clamav_available') else 'off'} - {info.get('clamav_path') or 'nao encontrado'}")
        print(f"[*] yara: {'ok' if info.get('yara_available') else 'off'} - {info.get('yara_path') or 'nao encontrado'}")
    except Exception as e:
        print(f"[*] scanner check: {e}")
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, actual_port


if __name__ == "__main__":
    try:
        httpd, port = start_server()
    except OSError as e:
        print(f"[!] falha ao subir servidor: {e}")
        sys.exit(1)

    if port != PREFERRED_PORT:
        print(f"[!] porta {PREFERRED_PORT} indisponivel/reservada; usando {port}")

    if not wait_server(port=port):
        print("[!] falha ao subir servidor")
        sys.exit(1)

    url = f"http://127.0.0.1:{port}"

    native = None
    try:
        import webview
        from native_files import NativeFiles
        print("[*] abrindo janela nativa (pywebview/WebView2)...")
        # webview precisa estar no main thread
        window = webview.create_window(
            "horash",
            url,
            width=1120,
            height=760,
            min_size=(900, 600),
            text_select=True,
            zoomable=True,
        )
        native = NativeFiles(url, server_mod.SCAN_SLOTS)
        window.events.before_load += native._reset
        window.expose(native.choose_files, native.hash_file, native.hash_progress,
                      native.scan_file, native.release_file)
        webview.start()
        print("[*] janela fechada, encerrando...")
    except Exception as e:
        print(f"[!] pywebview falhou ({e}), fallback navegador")
        print(f"[*] abrindo {url} no navegador...")
        try:
            webbrowser.open(url)
            print("[*] navegador aberto. feche esta janela para encerrar. ctrl+c para parar.")
        except Exception as e2:
            print(f"[!] falha navegador: {e2}")
            print(f"    abra manualmente {url}")
        # mantem server vivo no main thread
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            print("\n[*] encerrando...")
    finally:
        if native is not None:
            native._shutdown()
        httpd.shutdown()
        httpd.server_close()
        server_mod.stop_clamd()
