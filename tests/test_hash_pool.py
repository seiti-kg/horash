"""Browser tests of the global hash queue. All requests stay on loopback."""
import hashlib
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import server

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None


@unittest.skipUnless(sync_playwright, "install Playwright and Chromium for hash tests")
class HashPoolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        pw = sync_playwright().start()
        cls.addClassCleanup(pw.stop)
        cls.browser = pw.chromium.launch()
        cls.addClassCleanup(cls.browser.close)
        httpd = server.create_server(port=0)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        cls.addClassCleanup(httpd.server_close)
        cls.addClassCleanup(httpd.shutdown)
        cls.url = f"http://127.0.0.1:{httpd.server_address[1]}"

    def setUp(self):
        page = self.browser.new_page()
        self.addCleanup(page.close)
        page.route("**/*", lambda route: (
            route.fulfill(json={}) if "/health/" in route.request.url
            else route.continue_() if route.request.url.startswith(self.url + "/")
            and route.request.method == "GET" and "/vt-" not in route.request.url
            else route.abort()
        ))
        page.goto(self.url)
        page.set_default_timeout(5000)
        self.js = page.evaluate
        self.wait = page.wait_for_function

    def test_separate_batches_use_one_queue_and_clear_together(self):
        self.js("""()=>{
            localOnly.checked = true;
            hashPool.setLimit(1);
            window.starts = [];
            computeSha256 = (file,cb,signal)=>new Promise((resolve,reject)=>{
                starts.push(file.name);
                signal.addEventListener('abort',()=>reject(signal.reason));
                window.finish = ()=>resolve('1'.repeat(64));
            });
            activeScans = 2;
            window.first = addFiles([new File(['a'],'a'),new File(['bbb'],'b')]);
        }""")
        self.wait("starts.length===1")
        self.js("""()=>{
            const large = Object.defineProperty(new File(['c'],'c'),'size',
                {value:VT_FILE_LIMIT_BYTES + 1});
            window.second = addFiles([new File(['ddd'],'d'),large]);
        }""")
        self.assertEqual(self.js("starts"), ["a"])
        self.js("finish()")
        self.wait("starts.length===2")
        self.assertEqual(self.js("starts"), ["a", "c"])
        self.js("finish()")
        self.wait("starts.length===3")
        self.assertEqual(self.js("starts"), ["a", "c", "b"])
        self.js("clearBtn.click()")
        self.js("Promise.all([first,second])")
        self.assertEqual(self.js("[starts,files.length,scanQueue.length]"), [["a", "c", "b"], 0, 0])

    def test_resize_never_preempts_or_overbooks(self):
        self.js("""()=>{
            window.release = [];
            window.batch = Promise.all([1,2,3].map(size=>hashPool.submit({size},
                ()=>new Promise(resolve=>release.push(()=>resolve(size))))));
        }""")
        self.wait("release.length===1")
        self.js("hashLimit.value='2';hashLimit.dispatchEvent(new Event('change'))")
        self.wait("release.length===2")
        self.js("hashLimit.value='1';hashLimit.dispatchEvent(new Event('change'));release[0]()")
        self.assertEqual(self.js("release.length"), 2)
        self.js("release[1]()")
        self.wait("release.length===3")
        self.js("release[2]()")
        self.assertEqual(self.js("batch"), [1, 2, 3])
        self.assertTrue(self.js("""()=>{
            try{hashPool.setLimit(3)}catch(e){return e instanceof RangeError}
            return false;
        }"""))

    def test_clear_rejects_pending_and_waits_for_non_interruptible_work(self):
        self.js("""()=>{
            window.pool = new HashPool();
            window.starts = [];
            window.batch = Promise.allSettled([1,2].map(size=>pool.submit({size},()=>{
                starts.push(size);
                return new Promise(resolve=>window.release=resolve);
            })));
        }""")
        self.wait("starts.length===1")
        self.js("""()=>{
            pool.clear();
            window.next = pool.submit({size:3},()=>starts.push(3));
        }""")
        self.assertEqual(self.js("batch.then(xs=>xs.map(x=>x.reason.name))"), ["AbortError"] * 2)
        self.assertEqual(self.js("starts"), [1])
        self.js("release()")
        self.js("next")
        self.assertEqual(self.js("starts"), [1, 3])

    def test_cancellation_during_chunk_read_never_reports_stale_progress(self):
        result = self.js("""async()=>{
            const ctrl = new AbortController();
            const file = {size:1, slice:()=>({arrayBuffer:async()=>{
                ctrl.abort();
                return new Uint8Array(1).buffer;
            }})};
            let progress = 0;
            return streamSha256(file,()=>progress++,ctrl.signal)
                .catch(error=>[error.name,progress]);
        }""")
        self.assertEqual(result, ["AbortError", 0])

    def test_missing_worker_and_webcrypto_use_streaming(self):
        result = self.js("""async()=>{
            window.Worker = undefined;
            crypto.subtle.digest = async()=>{throw Error('offline')};
            return computeSha256(new File(['abc'],'a'));
        }""")
        self.assertEqual(result, hashlib.sha256(b"abc").hexdigest())

    def test_worker_is_terminated_without_retry_when_cleared(self):
        result = self.js("""async()=>{
            let stopped = 0, fallback = 0;
            window.Worker = class extends Worker{
                terminate(){stopped++;super.terminate()}
            };
            streamSha256 = ()=>fallback++;
            const file = Object.defineProperty(new File(['abc'],'x'),'size',{value:50*1024**2});
            const job = hashPool.submit(file,signal=>computeSha256(file,null,signal));
            queueMicrotask(()=>hashPool.clear());
            const error = await job.catch(e=>e.name);
            await hashPool.submit(file,()=>true);
            return [error,stopped,fallback];
        }""")
        self.assertEqual(result, ["AbortError", 1, 0])

    def test_failure_releases_slot_for_next_file(self):
        result = self.js("""async()=>{
            const first = hashPool.submit({size:1},()=>{throw Error('I/O')});
            const next = hashPool.submit({size:2},()=>42);
            return [await first.catch(e=>e.message),await next];
        }""")
        self.assertEqual(result, ["I/O", 42])
