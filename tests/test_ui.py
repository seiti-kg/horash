"""Chromium exercises the shipped scripts and HTTP handler, with offline engines."""
import hashlib
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import server

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None


@unittest.skipUnless(sync_playwright, "install Playwright and Chromium for UI tests")
class BrowserTests(unittest.TestCase):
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
        self.page = self.browser.new_page()
        self.addCleanup(self.page.close)
        self.result = {"error": "offline"}
        self.page.route("**/*", lambda route: (
            route.fulfill(json=self.result) if "/vt-scrape?" in route.request.url
            else route.continue_() if route.request.url.startswith(self.url + "/")
            else route.abort()
        ))
        self.scan = self.enterContext(patch.object(server, "scan_file", side_effect=lambda path: {
            "infected": False, "complete": True, "signatures": [], "summary": "Limpo"
        }))
        startup_errors = []
        self.page.on("pageerror", lambda error: startup_errors.append(str(error)))
        self.page.on("requestfailed", lambda req: startup_errors.append(f"{req.url}: {req.failure}")
                     if req.resource_type == "script" else None)
        self.page.goto(self.url)
        self.assertTrue(self.page.evaluate("""() =>
            typeof addFiles === 'function' && typeof hashInWorker === 'function'
            && typeof hashPool !== 'undefined' && typeof vtSession !== 'undefined'
        """), f"Interface incompleta ao carregar a página: {startup_errors}")
        self.assertEqual(startup_errors, [])
        self.clean = {
            "date": int(time.time()),
            "stats": {"undetected": 10},
            "results": {str(i): {"category": "undetected"} for i in range(10)},
        }
        self.page.evaluate("vt=>window.cleanVT=vt", self.clean)
        self.js = self.page.evaluate
        self.page.set_default_timeout(3000)

    def test_native_picker_above_upload_limit_and_manual_rescan(self):
        self.assertTrue(self.page.locator("#nativePick").is_hidden())
        self.page.check("#localOnly")
        self.js("""()=>{
            window.calls = [];
            window.pywebview={api:{
              choose_files:async()=>[{token:"id1",name:"large.iso",size:MAX_LOCAL_UPLOAD_BYTES+1}],
              hash_file:async token=>{calls.push("hash:"+token); return {hash:"b".repeat(64)}},
              scan_file:async token=>{
                calls.push("scan:"+token);
                return {infected:false,complete:false,warnings:["ClamAV: tamanho"],signatures:[]};
              },
              release_file:async token=>calls.push("release:"+token)
            }};
            window.dispatchEvent(new Event("pywebviewready"));
        }""")
        self.page.click("#nativePick")
        self.page.wait_for_function("files[0]?.local?.complete===false && !activeScans")
        self.assertIsNone(self.js("files[0].rawFile"))
        self.assertTrue(self.js("!files[0].vt && priorityScan(files[0])"))
        self.js("scanAllLocal()")
        self.assertEqual(self.scan.call_count, 0)
        self.page.click("#clearBtn")
        self.assertEqual(self.js("calls"), ["hash:id1", "scan:id1", "scan:id1", "release:id1"])

    def test_native_selection_returning_after_clear_is_discarded(self):
        self.js("""async()=>{
          window.released=[];
          window.pywebview={api:{
            choose_files:()=>new Promise(resolve=>window.chosen=resolve),
            release_file:async tokens=>released.push(...tokens),
            hash_file:async()=>({hash:'a'.repeat(64)}), scan_file:async()=>({})
          }};
          nativePick.click();
          clearSession();
          chosen([{name:'a',token:'expired',size:4}]);
          await Promise.resolve();
        }""")
        self.assertEqual(self.js("released"), ["expired"])
        self.assertEqual(self.js("files.length"), 0)

    def test_native_change_rejected_and_clear_cancels_hash(self):
        self.js("""async()=>{
          localOnly.checked=true;
          window.pywebview={api:{
            hash_file:async()=>({hash:'b'.repeat(64)}),
            scan_file:async()=>({error:'Arquivo alterado'}),
            release_file:async()=>true
          }};
          await addFiles([{name:'a',size:3,token:'t'}],true);
        }""")
        self.page.wait_for_function("files[0].local.error==='Arquivo alterado'")
        self.assertFalse(self.js("fileTone(files[0])==='green'"))
        self.js("""async()=>{
          clearSession();
          window.pywebview.api.hash_file=()=>new Promise(resolve=>window.finishHash=resolve);
          const p=addFiles([{name:'b',size:5,token:'s'}],true);
          await Promise.resolve();
          clearSession();
          finishHash({hash:'a'.repeat(64)});
          await p;
        }""")
        self.assertEqual(self.js("files.length"), 0)
        self.assertEqual(self.scan.call_count, 0)

    def test_parallel_hash_config_applies_across_batches(self):
        self.page.click('[data-tab="config"]')
        self.page.select_option("#hashLimit", "2")
        self.page.click('[data-tab="bandeja"]')
        self.js("""async()=>{
          localOnly.checked=true;
          window.busy=window.peak=0;
          computeSha256=async()=>{
            peak=Math.max(peak,++busy);
            await new Promise(r=>setTimeout(r,30));
            busy--;
            return 'a'.repeat(64);
          };
          await Promise.all(['a','b','c','d'].map(x=>addFiles([new File([x],x)])));
        }""")
        self.page.wait_for_function("batchProgress.value===4")
        self.assertEqual(self.js("peak"),2)
        self.assertEqual(self.scan.call_count,4)

    def test_large_scans_use_one_slot_while_small_ones_can_start(self):
        self.js("""()=>{
          window.started=[];
          window.endScan={};
          runLocalScan=id=>new Promise(resolve=>{started.push(id);endScan[id]=resolve});
          files=[1,2200,2300].map(n=>({
            size:n*1024*1024,id:String(n),nativeToken:'token'+n,hash:'b'.repeat(64)
          }));
          window.batch=scanAllLocal();
        }""")
        self.assertEqual(self.js("started"), ["2200", "1"])
        self.js("endScan['1']()")
        self.page.wait_for_function("activeScans===1")
        self.assertEqual(self.js("started.length"), 2)
        self.js("endScan['2200']()")
        self.page.wait_for_function("started.length===3")
        self.js("async()=>{endScan['2300'](); await batch}")
        self.assertFalse(self.js("largeScanActive"))

    def test_automatic_and_manual_upload(self):
        self.js("async()=>{await addFiles([new File(['abc'],'a.txt')]); await vtChain}")
        self.assertEqual(self.js("files[0].hash"), hashlib.sha256(b"abc").hexdigest())
        self.page.wait_for_function("files[0].local?.complete")
        self.assertEqual(self.scan.call_count, 1)
        self.js("scanAllLocal()")
        self.assertEqual(self.scan.call_count, 2)
        self.page.get_by_role("button", name="Scan local", exact=True).last.click()
        self.page.wait_for_function("activeScans===0")
        self.assertEqual(self.scan.call_count, 3)

    def test_no_coverage_and_invalid_results(self):
        for category in ["timeout", "failure", "type-unsupported", "confirmed-timeout",
                         "suspicious", "malicious", "unknown"]:
            self.assertFalse(self.js("""category=>vtPassedClean({
              stats:{[category==='unknown'?'undetected':category]:1},results:{A:{category}}
            })""", category))
        self.assertNotEqual(self.js("fileTone({hash:'abc'})"), "green")

    def test_positive_details_cannot_turn_green(self):
        self.result = {"stats":{"undetected":1},"results":{"A":{"category":"malicious"}}}
        self.js("async()=>{await addFiles([new File(['abc'],'a')]); await vtChain}")
        self.page.wait_for_function("files[0].local?.complete")
        self.assertEqual(self.js("statusText(files[0])"), "detectado")
        self.assertEqual(self.js("fileTone(files[0])"), "yellow")

    def test_clean_and_size_limits(self):
        self.result = self.clean
        self.js("""async()=>{
          computeSha256=async()=> 'a'.repeat(64);
          const sizes=[VT_FILE_LIMIT_BYTES,VT_FILE_LIMIT_BYTES+1,
                       MAX_LOCAL_UPLOAD_BYTES,MAX_LOCAL_UPLOAD_BYTES+1];
          const batch=sizes.map((size,i)=>Object.defineProperty(
            new File(['abc'],i+'.bin'),'size',{value:size}));
          await addFiles(batch);
          await vtChain;
        }""")
        self.page.wait_for_function("activeScans===0")
        self.assertTrue(self.js("files[0].local.skipped && files[3].local.unsupported"))
        self.assertEqual(self.scan.call_count, 2)

    def test_manual_queue_survives_clean_vt(self):
        self.js("""()=>{
          activeScans=2;
          files=[{id:'a',name:'a',hash:'abc',rawFile:new File(['a'],'a'),size:1}];
          scanAllLocal();
          files[0].vt=cleanVT;
          applyVtResult(files[0]);
        }""")
        self.assertTrue(self.js("files[0].local.queued && scanQueue.length===1"))

    def test_late_vt_does_not_repeat_large_upload(self):
        self.js("""async()=>{
          computeSha256=async()=> 'a'.repeat(64);
          fetchVT=()=>new Promise(resolve=>{window.resolveVT=resolve});
          const file=Object.defineProperty(new File(['abc'],'a.bin'),'size',{value:700*1024*1024});
          await addFiles([file]);
        }""")
        self.page.wait_for_function("files[0].local?.complete && activeScans===0")
        self.js("async()=>{resolveVT({error:'offline'});await vtChain}")
        self.page.wait_for_function("activeScans===0")
        self.assertEqual(self.scan.call_count, 1)

    def test_rate_limit_has_only_one_retry(self):
        self.result = {"rate_limited":True, "retry_after":0.01, "error":"limited"}
        calls = []
        self.page.on("request", lambda r: calls.append(r.url) if "/vt-scrape?" in r.url else None)
        self.js("async()=>{await addFiles([new File(['abc'],'a.txt')]); await vtChain}")
        self.page.wait_for_function("activeScans===0")
        self.assertEqual(len(calls), 2)
        self.assertEqual(self.scan.call_count, 1)

    def test_queue_concurrency_and_priority(self):
        self.js("""()=>{
          window.starts=[];
          window.finish=[];
          runLocalScan=id=>new Promise(resolve=>{starts.push(id);finish.push(resolve)});
          files=[1,2,4,3,700,680].map(n=>({id:String(n),name:String(n),
            size:n*1024*1024,hash:'abc',rawFile:{}}));
          scanAllLocal();
        }""")
        self.assertEqual(self.js("starts"), ["680","700"])
        self.js("finish.shift()()")
        self.page.wait_for_function("starts.length===3")
        self.assertEqual(self.js("starts[2]"), "1")
        self.js("document.getElementById('clearBtn').click()")
        self.assertEqual(self.js("scanQueue.length"), 0)

    def test_streaming_at_50_mib_in_worker_and_page(self):
        digest = hashlib.sha256()
        for _ in range(50):
            digest.update(bytes(1024 * 1024))
        result = self.js("""async()=>{
          const file = new File([new Uint8Array(50*1024*1024)], 'zero.bin');
          const progress = [];
          const hash = await hashInWorker(file, (p,n)=>progress.push(n), new AbortController().signal);
          const fallback = await streamSha256(file);
          return [hash, fallback, progress.at(-1)];
        }""")
        self.assertEqual(result, [digest.hexdigest(), digest.hexdigest(), 50*1024*1024])

    def test_clean_result_removes_only_automatic_job(self):
        self.assertTrue(self.js("""()=>{
          activeScans=2;
          files=[{id:'a',name:'a',hash:'abc',rawFile:new File(['a'],'a'),size:1}];
          enqueueScan('a');
          files[0].vt=cleanVT;
          finishVt(files[0]);
          return files[0].local.skipped && !queuedScanIds.size && !scanQueue.length;
        }"""))

    def test_same_hash_shares_pending_query_but_not_manual_rescan(self):
        self.js("""async()=>{
          window.calls=0;
          fetchVT=async()=>{
            calls++;
            await new Promise(resolve=>{window.reply=resolve});
            return cleanVT;
          };
          await addFiles([new File(['abc'],'a'),new File(['abc'],'b')]);
        }""")
        self.js("async()=>{reply(); await vtChain}")
        self.assertEqual(self.js("calls"), 1)
        self.assertTrue(self.js("files.every(f=>f.local?.skipped)"))
        self.js("scanAllLocal()")
        self.assertEqual(self.scan.call_count, 2)

    def test_manual_api_waits_for_scrape(self):
        self.js("""async()=>{
          window.calls=[];
          fetchVT=async(hash,key)=>{
            calls.push(key);
            if(!key) await new Promise(resolve=>{window.reply=resolve});
            return cleanVT;
          };
          await addFiles([new File(['abc'],'a')]);
          apiKeyInput.value='dummy';
          checkAllViaApi();
        }""")
        self.assertEqual(self.js("calls"), [""])
        self.js("async()=>{reply(); await vtChain}")
        self.assertEqual(self.js("calls"), ["", "dummy"])
        self.assertEqual(self.scan.call_count, 0)

    def test_clean_policy_boundaries(self):
        self.assertTrue(self.js("vtPassedClean(cleanVT)"))
        self.assertFalse(self.js("vtPassedClean({...cleanVT,date:null})"))
        self.assertFalse(self.js("vtPassedClean({...cleanVT,date:1})"))
        self.assertFalse(self.js("vtPassedClean({...cleanVT,date:cleanVT.date+3600})"))
        self.assertFalse(self.js("vtPassedClean({...cleanVT,conflict:true})"))
        for valid, total, expected in [(9, 9, False), (1, 70, False), (12, 15, True), (11, 15, False)]:
            self.assertEqual(self.js("""([valid,total])=>vtPassedClean({
              date:cleanVT.date,
              stats:{undetected:valid,timeout:total-valid},
              results:Object.fromEntries(Array.from({length:total},(_,i)=>[i,{
                category:i<valid?'undetected':'timeout'
              }]))
            })""", [valid, total]), expected)

    def test_local_only_scan_and_empty_file(self):
        calls = []
        self.page.on("request", lambda req: calls.append(req.url))
        self.page.check("#localOnly")
        self.js("""async()=>{
          apiKeyInput.value='dummy';
          await addFiles([new File(['abc'],'a'),new File([],'empty')]);
          checkAllViaApi();
          openAllVTIncognito();
          await vtChain;
        }""")
        self.page.wait_for_function("batchProgress.value===2")
        self.assertEqual(self.scan.call_count, 1)
        self.assertTrue(self.js("files[0].local.unsupported"))
        self.assertFalse(any("virustotal" in url or "/vt-scrape" in url or "/open?" in url for url in calls))
        self.assertTrue(self.page.is_disabled("#checkAllApiBtn"))
        self.assertTrue(self.page.is_disabled("#openAllVtBtn"))

    def test_fallback_includes_other_files_during_cooldown(self):
        self.result = {"rate_limited": True, "retry_after": 60, "error": "limited"}
        self.js("addFiles([new File(['abc'],'a'),new File(['def'],'b')])")
        self.page.wait_for_function("files.every(f=>f.local?.complete)")
        self.assertEqual(self.scan.call_count, 2)
        self.assertTrue(self.js("vtCooldownUntil>Date.now()"))
        self.page.check("#localOnly")
        self.page.wait_for_function("batchProgress.value===2")
        self.assertEqual(self.scan.call_count, 2)

    def test_priority_hash_order_never_uploads_above_limit(self):
        self.js("""async()=>{
          window.sizes=[];
          computeSha256=async file=>{sizes.push(file.size);return 'a'.repeat(64)};
          localOnly.checked=true;
          const batch=[MAX_LOCAL_UPLOAD_BYTES+1,1,VT_FILE_LIMIT_BYTES+1].map((size,i)=>
            Object.defineProperty(new File(['abc'],i+'.bin'),'size',{value:size}));
          await addFiles(batch);
        }""")
        self.page.wait_for_function("activeScans===0")
        self.assertEqual(self.js("sizes"), [650 * 1024**2 + 1, 1, 10 * 1024**3 + 1])
        self.assertEqual(self.scan.call_count, 2)

    def test_manual_batch_only_updates_cells(self):
        self.js("""()=>{
          activeScans=2;
          files=Array.from({length:100},(_,i)=>({id:String(i),name:String(i),
            size:i+1,hash:'abc',rawFile:{}}));
          render();
          window.firstRow = tbody.rows[0];
          window.fullRenders=0;
          const original=render;
          render=()=>{fullRenders++;original()};
          scanAllLocal();
        }""")
        self.page.wait_for_function("tbody.rows[99].cells[3].innerText.includes('na fila')")
        self.assertEqual(self.js("fullRenders"), 0)
        self.assertTrue(self.js("firstRow===tbody.rows[0] && scanQueue.length===100"))

    def test_navigation_and_clamav_version_warning(self):
        self.page.click('[data-tab="config"]')
        self.assertTrue(self.page.is_visible("#apiKey"))
        self.page.route("**/health/scan", lambda route: route.fulfill(json={
            "clamav_available": False, "clamav_outdated": True, "clamav_version": "1.5.4"
        }))
        self.js("checkLocalHealth()")
        self.assertIn("Atualize o ClamAV 1.5.4", self.page.inner_text("#localHealthText"))
        self.page.click("#helpBtn")
        self.assertTrue(self.page.is_visible("#helpModal"))
        self.page.keyboard.press("Escape")
        self.assertFalse(self.page.is_visible("#helpModal"))
        self.page.click('[data-tab="bandeja"]')
        self.assertTrue(self.page.is_visible("#dropZone"))
