# -*- mode: python ; coding: utf-8 -*-
# Mesmo executavel para os dois setups. Motores e bases ficam ao lado do EXE.
from pathlib import Path
from PyInstaller.archive.readers import CArchiveReader

root = Path(SPECPATH)
assets = [
    "index.html", "style.css", "app.js", "hash-pool.js", "hash-worker.js", "sha256.min.js",
    "favicon.ico", "favicon.png", "favicon-32.png",
]
backend = ["server", "scanner", "native_files", "vt_incognito", "vt_scrape", "version"]
# As bibliotecas pywebview e Playwright fornecem seus proprios hooks.
a = Analysis(
    [str(root / "src" / "main.py")],
    pathex=[str(root / "src")],
    datas=[(str(root / "web" / asset), "web") for asset in assets],
    hiddenimports=backend.copy(),
    excludes=[
        "yara", "webview.platforms.android", "webview.platforms.cocoa",
        "webview.platforms.gtk", "webview.platforms.qt",
    ],
)

# Evita embarcar o cache local de navegadores de quem gerou o executavel.
def runtime_files(files):
    return [item for item in files if ".local-browsers" not in Path(item[0]).parts]

exe = EXE(
    PYZ(a.pure),
    a.scripts,
    runtime_files(a.binaries),
    runtime_files(a.datas),
    [],
    name="horash",
    upx=False,
    console=False,
    icon=str(root / "web" / "favicon.ico"),
)

# O PyInstaller pode tratar um hiddenimport ausente como aviso. Falhar antes de
# entregar aos setups um executavel sem a ponte nativa ou com a interface antiga.
archive = CArchiveReader(exe.name)
missing = set(backend).difference(archive.open_embedded_archive("PYZ.pyz").toc)
if missing:
    raise SystemExit(f"Modulos ausentes no EXE: {sorted(missing)}")
for asset in assets:
    relative = Path("web") / asset
    if archive.extract(str(relative)) != (root / relative).read_bytes():
        raise SystemExit(f"Arquivo desatualizado no EXE: {relative}")
