#!/usr/bin/env python3
"""
vt_scrape.py - Scrape VirusTotal GUI sem API via Playwright headless + network interception
Bypassa CORS, extrai stats X/Y
"""
import re, time, json, asyncio

try:
    from playwright.sync_api import sync_playwright
    PLAYWRIGHT_AVAILABLE = True
except ImportError:
    PLAYWRIGHT_AVAILABLE = False

VT_URL = "https://www.virustotal.com/gui/file/{hash}"
STAT_KEYS = (
    "malicious",
    "suspicious",
    "undetected",
    "harmless",
    "timeout",
    "failure",
    "confirmed-timeout",
    "type-unsupported",
)


def _normalize_stats(stats):
    """Mantem apenas as categorias conhecidas e garante inteiros."""
    return {key: int((stats or {}).get(key, 0) or 0) for key in STAT_KEYS}


def _count_results(results):
    """Conta as categorias a partir de last_analysis_results."""
    counts = {key: 0 for key in STAT_KEYS}
    for value in (results or {}).values():
        if not isinstance(value, dict):
            continue
        category = value.get("category") or "undetected"
        if category not in counts:
            category = "type-unsupported" if "unable" in (value.get("result") or "").lower() else "undetected"
        counts[category] += 1
    return counts


def _stats_from_results(results):
    return _count_results(results)


def _stats_consistent(stats, results):
    """True quando o resumo do VT bate com os detalhes por engine."""
    if not results:
        return False
    return _normalize_stats(stats) == _stats_from_results(results)


def _select_capture(candidates):
    """
    Escolhe/combina capturas do VT.

    O GUI faz varias chamadas e nem sempre stats e results vem do mesmo
    snapshot. Misturar os dois gera o bug "3 maliciosos no resumo, 1 motivo".
    Preferimos o conjunto de results mais completo/consistente e recalculamos
    as estatisticas a partir dele.
    """
    if not candidates:
        return None, {}

    with_results = [c for c in candidates if c.get("results")]
    if not with_results:
        best = max(candidates, key=lambda c: c.get("order", 0))
        return _normalize_stats(best.get("stats")), {}

    def score(candidate):
        results = candidate["results"]
        return (
            1 if _stats_consistent(candidate.get("stats"), results) else 0,
            len(results),
            candidate.get("order", 0),
        )

    best = max(with_results, key=score)
    merged = {}
    # Ordena do pior para o melhor; o melhor sobrescreve engines repetidos.
    for candidate in sorted(with_results, key=score):
        merged.update(candidate["results"])

    if len(merged) >= 10:
        return _stats_from_results(merged), merged
    # Conjunto pequeno/parcial: mantem o resumo, mas devolve todos os motivos capturados.
    return _normalize_stats(best.get("stats")), merged


def scrape_vt(hash_str: str, timeout_ms: int = 18000, headless: bool = True):
    if not PLAYWRIGHT_AVAILABLE:
        return {"error": "playwright não instalado. pip install playwright && playwright install chromium", "available": False}
    if not hash_str or len(hash_str) != 64 or not all(c in "0123456789abcdefABCDEF" for c in hash_str):
        return {"error": f"hash inválido: {hash_str}", "available": False}
    url = VT_URL.format(hash=hash_str)
    start = time.time()
    browser = None
    captured = {"candidates": []}
    blocked = {"status": None, "retry_after": None}
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=headless, args=["--no-sandbox","--disable-blink-features=AutomationControlled","--disable-dev-shm-usage"])
            context = browser.new_context(
                user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
                viewport={"width":1280,"height":900}, locale="en-US",
            )
            context.add_init_script("Object.defineProperty(navigator, 'webdriver', {get: () => undefined})")
            page = context.new_page()
            page.set_default_timeout(timeout_ms)

            def remember(stats, results=None):
                """Guarda stats e results juntos para nao misturar snapshots."""
                if not isinstance(stats, dict) or "malicious" not in stats:
                    return
                captured["candidates"].append({
                    "stats": _normalize_stats(stats),
                    "results": results if isinstance(results, dict) else {},
                    "order": len(captured["candidates"]),
                })

            # Intercepta respostas de API que a GUI faz - filtra pelo hash para pegar stats correto
            def handle_response(resp):
                try:
                    u = resp.url
                    # só captura se URL contém o hash que estamos buscando (evita pegar stats de outro arquivo)
                    if hash_str.lower() not in u.lower():
                        return
                    if resp.status in (403, 429):
                        blocked["status"] = resp.status
                        try:
                            ra = resp.headers.get("retry-after")
                            if ra:
                                blocked["retry_after"] = int(ra)
                        except Exception:
                            pass
                        return
                    if "/api/v3/files/" in u or "/ui/files/" in u or "file_behaviour" in u or "analysis" in u:
                        try:
                            j = resp.json()
                            if isinstance(j, dict):
                                data = j.get("data", j)
                                attrs = data.get("attributes", data) if isinstance(data, dict) else {}
                                stats = attrs.get("last_analysis_stats") or j.get("last_analysis_stats")
                                results = attrs.get("last_analysis_results") or j.get("last_analysis_results") or {}
                                remember(stats, results)
                        except Exception:
                            pass
                        try:
                            txt = resp.text()
                            if '"last_analysis_stats"' in txt:
                                m = re.search(r'"last_analysis_stats"\s*:\s*\{([^}]+)\}', txt)
                                if m:
                                    inner = "{"+m.group(1)+"}"
                                    d={}
                                    for k,v in re.findall(r'"([\w-]+)"\s*:\s*(\d+)', inner):
                                        d[k]=int(v)
                                    remember(d)
                        except (Exception, asyncio.CancelledError):
                            # body indisponível/requisição cancelada na navegação
                            pass
                except (Exception, asyncio.CancelledError):
                    pass
            page.on("response", handle_response)

            resp = page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
            if resp and resp.status in (403,503,429):
                html = page.content()
                retry = 60
                try:
                    retry = int(resp.headers.get("retry-after") or 60)
                except Exception:
                    pass
                if resp.status == 429 or "RecaptchaRequiredError" in html or "Cloudflare" in html or "captcha" in html.lower():
                    return {"error": f"VT bloqueou a consulta (HTTP {resp.status}). Aguarde ~{retry}s ou use API key.", "available": False, "rate_limited": True, "retry_after": retry}

            # Espera até capturar results por engine; stats isolado pode vir de outro snapshot.
            for _ in range(12):  # 12*1.2s = ~14s + navegação
                if any(len(c["results"]) >= 10 for c in captured["candidates"]):
                    break
                # checa texto na página como fallback
                try:
                    txt = page.evaluate("() => document.body.innerText.slice(0,8000)")
                    if "No security vendors" in txt:
                        m = re.search(r'(\d+)\s*security vendors', txt, re.I)
                        total = int(m.group(1)) if m else 72
                        remember({"malicious":0,"undetected":total,"harmless":0,"suspicious":0,"timeout":0})
                        break
                    m = re.search(r'(\d+)\s*/\s*(\d+)', txt)
                    if m and "security vendors" in txt.lower():
                        # tenta confirmar que é detection - procura perto de "flagged"
                        if "flagged" in txt.lower() or "detected" in txt.lower():
                            detected = int(m.group(1)); total=int(m.group(2))
                            # só usa se total ~70 e detected <= total
                            if 30 <= total <= 80 and detected <= total:
                                remember({"malicious":detected,"undetected":total-detected,"harmless":0,"suspicious":0,"timeout":0})
                                break
                except:
                    pass
                page.wait_for_timeout(1200)
                # também tenta parse html direto
                try:
                    html = page.content()
                    m = re.search(r'"last_analysis_stats"\s*:\s*\{([^}]+)\}', html)
                    if m:
                        inner="{"+m.group(1)+"}"
                        d={}
                        for k,v in re.findall(r'"([\w-]+)"\s*:\s*(\d+)', inner):
                            d[k]=int(v)
                        remember(d)
                        break
                except:
                    pass

            elapsed = int((time.time()-start)*1000)
            stats, results = _select_capture(captured["candidates"])
            if stats is not None:
                return {"available": True, "stats": stats, "results": results, "url": url, "time_ms": elapsed, "method": "playwright"}
            if blocked["status"]:
                retry = blocked["retry_after"] or 60
                return {"error": f"VT bloqueou a consulta (HTTP {blocked['status']}). Aguarde ~{retry}s ou use API key.", "available": False, "rate_limited": True, "retry_after": retry, "time_ms": elapsed}
            # Fallback: se VT mostra file not found
            try:
                html = page.content()
                if "File not found" in html:
                    return {"error": "Não encontrado no VT (nunca enviado)", "available": False, "time_ms": elapsed}
                if "RecaptchaRequiredError" in html:
                    return {"error": "VT pediu captcha. Aguarde ~60s ou use API key.", "available": False, "rate_limited": True, "retry_after": 60, "time_ms": elapsed}
            except:
                pass
            return {"error": "Não conseguiu extrair stats (DOM mudou ou Cloudflare). Use API key para confiável.", "available": False, "time_ms": elapsed}
    except Exception as e:
        elapsed = int((time.time()-start)*1000)
        msg=str(e)
        if "Timeout" in msg: msg="Timeout VT (18s) - lento ou Cloudflare"
        return {"error": msg, "available": False, "time_ms": elapsed}
    finally:
        try:
            if browser: browser.close()
        except:
            pass

if __name__ == "__main__":
    import sys
    h = sys.argv[1] if len(sys.argv)>1 else "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    print(json.dumps(scrape_vt(h, headless=True), indent=2))
