"""Compare one and two hash slots on disk files, offline. Requires Playwright.

Run python scripts/benchmark_hash.py. Optional psutil samples Chromium private
memory on Windows. Three rounds of four 64 MiB files need 256 MiB temporary disk.
"""
import hashlib
import statistics
import tempfile
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

try:
    import psutil
except ImportError:
    psutil = None


WEB = Path(__file__).resolve().parents[1] / "web"
URL = "http://127.0.0.1/"
MIB = 1024 ** 2


def generate(folder):
    files = {}
    for number in range(4):
        path = folder / f"sample-{number}.bin"
        block = bytes([number]) * MIB
        digest = hashlib.sha256()
        with path.open("wb") as out:
            for _ in range(64):
                out.write(block)
                digest.update(block)
        files[path] = digest.hexdigest()
    return files


def serve(route):
    url = route.request.url
    if url == URL:
        route.fulfill(content_type="text/html", body="""
            <input multiple type="file">
            <script src="sha256.min.js"></script>
            <script src="hash-worker.js"></script>
            <script src="hash-pool.js"></script>
            <script>function byScanPriority(a,b){return a.size-b.size}</script>
        """)
    elif url in {URL + name for name in ("sha256.min.js", "hash-worker.js", "hash-pool.js")}:
        route.fulfill(path=WEB / url.removeprefix(URL), content_type="application/javascript")
    else:
        route.abort()


def sample(cdp):
    processes = cdp.send("SystemInfo.getProcessInfo")["processInfo"]
    cpu = sum(p["cpuTime"] for p in processes)
    private = 0
    if psutil and psutil.WINDOWS:
        for process in processes:
            try:
                private += psutil.Process(process["id"]).memory_info().private
            except psutil.NoSuchProcess:
                pass
    return cpu, private / MIB


def measure(browser, files, limit):
    page = browser.new_page()
    page.context.route("**/*", serve)
    page.goto(URL)
    page.set_input_files("input", list(files))
    cdp = browser.new_browser_cdp_session()
    cpu0, base = sample(cdp)
    page.evaluate("""limit=>{
        const pool = new HashPool(limit);
        const files = [...document.querySelector('input').files];
        const t0 = performance.now();
        const promises = files.map(f=>pool.submit(f, signal=>hashInWorker(f,null,signal)));
        window.batch = Promise.all(promises).then(hashes=>[hashes, performance.now()-t0])
            .finally(()=>window.done=true);
    }""", limit)
    deadline = time.monotonic() + 90
    peak = base
    while not page.evaluate("window.done"):
        if time.monotonic() > deadline:
            raise TimeoutError("Benchmark excedeu 90 s")
        peak = max(peak, sample(cdp)[1])
        page.wait_for_timeout(50)
    hashes, elapsed = page.evaluate("window.batch")
    if hashes != list(files.values()):
        raise ValueError("O resultado do Chromium difere do hashlib")
    cpu = sample(cdp)[0] - cpu0
    return elapsed / 1000, cpu, peak - base


def main():
    results = {1: [], 2: []}
    with tempfile.TemporaryDirectory(prefix="horash-hash-") as folder, sync_playwright() as pw:
        files = generate(Path(folder))
        for slots in (1, 2, 2, 1, 1, 2):
            with pw.chromium.launch() as browser:
                run = measure(browser, files, slots)
            results[slots].append(run)
            print(f"{slots} slot(s), {run[0]:.2f} s, CPU {run[1]:.2f} s", flush=True)
    for slots, runs in results.items():
        elapsed, cpu, peak = map(statistics.median, zip(*runs))
        memory = f"{peak:.0f} MiB" if peak else "n/d (psutil para Windows)"
        print(f"Medianas de {slots} slot(s), 4 x 64 MiB, {elapsed:.2f} s, "
              f"CPU {cpu:.2f} s, aumento de pico privado amostrado {memory}")


if __name__ == "__main__":
    main()
