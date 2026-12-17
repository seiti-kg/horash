const fileInput = document.getElementById('fileInput');
const dropZone = document.getElementById('dropZone');
const pickBtn = document.getElementById('pickBtn');
const tbody = document.getElementById('tbody');
const inspector = document.getElementById('inspector');
const countEl = document.getElementById('count');
const clearBtn = document.getElementById('clearBtn');
const copyAllBtn = document.getElementById('copyAllBtn');
const openAllVtBtn = document.getElementById('openAllVtBtn');
const checkAllApiBtn = document.getElementById('checkAllApiBtn');
const scanAllLocalBtn = document.getElementById('scanAllLocalBtn');
const localHealthEl = document.getElementById('localHealth');
const localHealthText = document.getElementById('localHealthText');
const localHealthDetail = document.getElementById('localHealthDetail');
const localDot = document.getElementById('localDot');
const apiKeyInput = document.getElementById('apiKey');
const localOnly = document.getElementById('localOnly');
const batchProgress = document.getElementById('batchProgress');
const modeHint = document.getElementById('modeHint');
const VT_MIN_VALID = 10;
const VT_MIN_COVERAGE = 0.8;
const VT_MAX_AGE_DAYS = 30;

const MAX_LOCAL_UPLOAD_BYTES = 10 * 1024 * 1024 * 1024;
const VT_FILE_LIMIT_BYTES = 650 * 1024 * 1024;
let files = [];
let selectedId = null;
let isSelecting = false;
let pendingRender = false;
// Detecta seleção/mouse para pausar re-render e não quebrar seleção do hash
document.addEventListener('mousedown', ()=>{ isSelecting = true; });
document.addEventListener('mouseup', ()=>{ setTimeout(()=>{ isSelecting = false; if(pendingRender){ pendingRender=false; render(); } }, 250); });
document.addEventListener('selectionchange', ()=>{
  const sel = window.getSelection();
  const hasSel = sel && sel.toString().length>0 && document.activeElement && document.activeElement.closest && !document.activeElement.closest('input');
  if(hasSel){ isSelecting = true; }
  else if(!hasSel && isSelecting){
    // só libera após mouseup, mas se seleção foi limpa via teclado, libera em 300ms
    setTimeout(()=>{ if(!window.getSelection() || window.getSelection().toString().length===0){ isSelecting=false; if(pendingRender){pendingRender=false; render();} } }, 300);
  }
});

function formatBytes(b){ if(!b) return '0 B'; const k=1024,s=['B','KiB','MiB','GiB','TiB'], i=Math.min(s.length-1,Math.floor(Math.log(b)/Math.log(k))); return parseFloat((b/Math.pow(k,i)).toFixed(2))+' '+s[i]; }
function escapeHtml(s){ return String(s ?? "").replace(/[&<>"']/g,m=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m])); }
function hashProgressText(f){
  const pct = Math.round((f.progress||0)*100);
  return `⏳ ${pct}%` + (f.size>50*1024*1024 ? ` (${formatBytes(f.hashed||0)} / ${formatBytes(f.size)})` : '');
}

const VT_CATEGORIES = ['malicious','suspicious','undetected','harmless','timeout','failure','confirmed-timeout','type-unsupported'];

function vtCounts(stats){
  const c = {};
  for(const k of VT_CATEGORIES) c[k] = Number.isSafeInteger(stats?.[k]) && stats[k]>0 ? stats[k] : 0;
  return c;
}

function vtTotal(c){
  return VT_CATEGORIES.reduce((n,k)=>n+c[k], 0);
}

function vtCountsFromResults(results){
  const c = vtCounts(null);
  for(const v of Object.values(results || {})){
    const cat = v && v.category;
    if(VT_CATEGORIES.includes(cat)) c[cat]++;
  }
  return c;
}

// Política da triagem local. Ausência de detecções, sozinha, não dispensa o scan.
function vtReason(vt){
  if(!vt?.stats) return vt?.error ? 'VT sem resultado' : 'VT não consultado';
  if(vtHasDetection(vt)) return 'VT acusou detecção';
  if(vt.conflict) return 'capturas do VT divergentes';
  if(!vt.results || Array.isArray(vt.results) || typeof vt.results!=='object') return 'VT sem detalhes por motor';
  if(Object.entries(vt.stats).some(([k,n])=>!VT_CATEGORIES.includes(k) || !Number.isSafeInteger(n) || n<0)
      || Object.values(vt.results).some(v=>!VT_CATEGORIES.includes(v?.category))) return 'categorias ou valores inválidos no VT';
  const stats = vtCounts(vt.stats);
  const details = vtCountsFromResults(vt.results);
  if(VT_CATEGORIES.some(k=>stats[k]!==details[k])) return 'VT sem detalhes por motor ou resumo divergente';
  const valid = stats.undetected + stats.harmless;
  if(valid<VT_MIN_VALID || valid<vtTotal(stats)*VT_MIN_COVERAGE){
    return `cobertura insuficiente para dispensa (mínimo de ${VT_MIN_VALID} análises válidas e ${VT_MIN_COVERAGE*100}%)`;
  }
  if(!Number.isSafeInteger(vt.date) || vt.date<=0 || vt.date*1000>Date.now()) return 'data da análise ausente ou inválida';
  if(Date.now()-vt.date*1000>VT_MAX_AGE_DAYS*86400000) return `análise com mais de ${VT_MAX_AGE_DAYS} dias`;
  return '';
}

function vtPassedClean(vt){
  return !vtReason(vt);
}

function vtHasDetection(vt){
  if(!vt) return false;
  const c = vtCounts(vt.stats);
  if(c.malicious+c.suspicious>0) return true;
  return Object.values(vt.results || {}).some(v=>v?.category==='malicious' || v?.category==='suspicious');
}

function priorityScan(file){
  return file.size>VT_FILE_LIMIT_BYTES && (!!file.nativeToken || file.size<=MAX_LOCAL_UPLOAD_BYTES);
}

function byScanPriority(a,b){
  return Number(priorityScan(b))-Number(priorityScan(a)) || a.size-b.size;
}

function localScanReason(f){
  if(f.localOnly) return 'modo somente local';
  if(priorityScan(f)) return 'acima de 650 MiB';
  if(vtCooldownUntil>Date.now()) return 'limite de consultas do VT';
  return vtReason(f.vt);
}

// Um resultado limpo do VT dispensa o scan local, inclusive se ele já estava na fila.
function applyVtResult(f){
  if(f.localOnly || !vtPassedClean(f.vt) || !f.size || f.size > VT_FILE_LIMIT_BYTES) return;
  if(f.local && (!f.local.queued || f.local.manual)) return;
  if(f.local?.queued){
    const i = scanQueue.findIndex(j=>j.id===f.id);
    if(i < 0) return;
    scanQueue.splice(i,1)[0].resolve();
    queuedScanIds.delete(f.id);
  }
  f.local = { skipped:true, viaVT:true, id:f.id };
  refreshFile(f);
}

function updateRowProgress(entry){
  // Atualiza só a barra do row sem recriar tabela (preserva seleção)
  const row = rowsById.get(entry.id);
  if(!row) return;
  const fill = row.querySelector('.progress-fill');
  if(fill && entry.progress!=null) fill.style.width = Math.round(entry.progress*100)+'%';
  const status = row.querySelector('.hashing-status');
  if(status && entry.progress!=null) status.textContent = hashProgressText(entry);
  if(entry.local?.loading){
    const badge = row.cells[3].firstElementChild;
    if(badge && !entry.local.native) badge.textContent = `⏳ ${Math.round(entry.local.uploadProgress*100)}%`;
  }
  if(entry.id!==selectedId || isSelecting) return;
  if(entry.status==='hashing'){
    const progress = inspector.querySelector('.detail-progress .progress-fill');
    if(progress){
      progress.style.width = Math.round(entry.progress*100)+'%';
      const card = progress.closest('.detail-card');
      card.querySelector('.hashing').textContent = progress.style.width;
      card.querySelector('.detail-stats').textContent = formatBytes(entry.hashed)+' / '+formatBytes(entry.size);
      inspector.querySelector('.detail-meta').innerHTML = rowDot(entry)+formatBytes(entry.size)+' • '+statusText(entry);
    }
  }
  const localFill = inspector.querySelector('.local-progress');
  if(localFill && entry.local?.uploadProgress!=null) localFill.style.width = Math.round(entry.local.uploadProgress*100)+'%';
  const localStatus = inspector.querySelector('.local-status');
  if(localStatus && entry.local?.startTime){
    const elapsed = ((Date.now()-entry.local.startTime)/1000).toFixed(1);
    const pct = Math.round(entry.local.uploadProgress*100);
    const phase = entry.local.native ? 'scan direto' : pct<70 ? 'enviando' : (pct<95 ? 'scan' : 'fim');
    localStatus.textContent = `⏳ ${phase} ${elapsed}s`;
  }
}

function updateToolbar(){
  let hashed = 0, finished = 0;
  for(const f of files){
    if(f.hash) hashed++;
    if(f.status==='error' || (f.local && !f.local.queued && !f.local.loading && !f.pendingQueries)) finished++;
  }
  countEl.textContent = files.length ? `${finished}/${files.length} finalizados • ${hashed} com hash` : 'Nenhum arquivo na bandeja';
  batchProgress.hidden = !files.length;
  batchProgress.max = files.length || 1;
  batchProgress.value = finished;
  clearBtn.disabled = !files.length;
  copyAllBtn.disabled = !hashed;
  openAllVtBtn.disabled = !hashed || localOnly.checked;
  checkAllApiBtn.disabled = !hashed || localOnly.checked;
  scanAllLocalBtn.disabled = !hashed;
}

function vtStatsLine(stats){
  const c = vtCounts(stats);
  return `${c.undetected+c.harmless} limpos • ${c.malicious} mal • ${c.suspicious} sus • ${c.timeout+c.failure+c['confirmed-timeout']} timeout • ${c['type-unsupported']} não suportado`;
}

function vtBadgeCompact(vt){
  const stats = vt?.stats;
  if(!stats) return '<span class="vt-badge vt-unknown">—</span>';
  const c = vtCounts(stats);
  const total = vtTotal(c);
  if(!total) return '<span class="vt-badge vt-unknown">—</span>';
  const detected = c.malicious+c.suspicious;
  if(detected>0) return `<span class="vt-badge ${detected>3?'vt-malicious':'vt-suspicious'}">${detected}/${total}</span>`;
  if(vtHasDetection(vt)) return '<span class="vt-badge vt-suspicious">Detecção nos detalhes</span>';
  if(!vtPassedClean(vt)) return '<span class="vt-badge vt-suspicious">Inconclusivo</span>';
  return `<span class="vt-badge vt-clean">✓ ${c.undetected+c.harmless}/${total}</span>`;
}

function localBadgeCompact(local){
  if(!local) return '<span class="vt-badge vt-unknown">—</span>';
  if(local.queued) return `<span class="vt-badge vt-unknown" title="${escapeHtml(local.reason||'na fila')}">na fila</span>`;
  if(local.unsupported) return '<span class="vt-badge vt-unknown">N/A</span>';
  if(local.skipped) return '<span class="vt-badge vt-unknown">VT</span>';
  if(local.loading){
    if(local.native) return '<span class="vt-badge vt-suspicious">⏳ scan</span>';
    const pct = local.uploadProgress!=null ? Math.round(local.uploadProgress*100) : 30;
    return `<span class="vt-badge vt-suspicious">⏳ ${pct}%</span>`;
  }
  if(local.error) return '<span class="vt-badge vt-suspicious">⚠ erro</span>';
  if(local.infected) return '<span class="vt-badge vt-malicious">⛔ infectado</span>';
  if(local.complete === false) return '<span class="vt-badge vt-suspicious">⚠ parcial</span>';
  return '<span class="vt-badge vt-clean">✓ limpo</span>';
}

function fileTone(f){
  if(f.status==='hashing') return 'hashing';
  if(f.status==='error') return 'red';
  if(f.local?.infected) return 'red';
  if(f.vt?.stats && (f.vt.stats.malicious||0) > 3) return 'red';
  if(f.local?.queued || f.local?.unsupported) return 'yellow';
  if(vtHasDetection(f.vt) || f.vt?.conflict) return 'yellow';
  if(f.local?.error || f.local?.complete === false) return 'yellow';
  if(f.vt?.loading || f.local?.loading) return 'hashing';
  if(f.local?.complete || (f.local?.skipped && vtPassedClean(f.vt))) return 'green';
  return '';
}

function rowDot(f){
  return `<span class="row-dot ${fileTone(f)}"></span>`;
}

function hashCell(f){
  if(f.status==='hashing'){
    const pct = Math.round((f.progress||0)*100);
    return `<div class="status hashing hashing-status">${hashProgressText(f)}</div><div class="progress-bar"><div class="progress-fill" style="width:${pct}%"></div></div>`;
  }
  if(f.status==='error') return `<span class="status">❌ ${escapeHtml(f.error||'erro')}</span>`;
  if(f.hash) return `<code class="hash hash-short" title="${f.hash}">${f.hash.slice(0,18)}…</code>`;
  return '<span class="detail-empty">—</span>';
}

function vtCell(f){
  if(f.localOnly && !f.vt?.stats) return '<span class="vt-badge vt-unknown">Local</span>';
  if(f.vt?.loading) return '<span class="status hashing">⏳</span>';
  if(f.vt?.error) return `<span class="status" title="${escapeHtml(f.vt.error)}">❌</span>`;
  if(f.vt?.stats) return vtBadgeCompact(f.vt);
  return '<span class="vt-badge vt-unknown">—</span>';
}
function vtLogsHtml(stats, results){
  if(!stats) return '';
  const c = vtCounts(stats);
  const mal = c.malicious, susp = c.suspicious;
  const timeout = c.timeout, fail = c.failure, conf = c['confirmed-timeout'], unsup = c['type-unsupported'];
  const total = vtTotal(c);
  const clean = c.undetected+c.harmless;
  let html = `<div style="margin-top:8px;padding:8px 10px;background:var(--bg);border:1px solid var(--border);border-radius:8px;font-family:ui-monospace,Consolas,monospace;font-size:10px;line-height:1.6">`;
  html += `<div style="color:var(--text-2);margin-bottom:6px">Logs VT: <b style="color:var(--text)">${clean}/${total} passaram</b> • ${mal} maliciosos • ${susp} suspeitos • ${timeout+fail+conf} timeout • ${unsup} não suportado</div>`;
  if(results && typeof results==='object'){
    const entries = Object.entries(results).filter(([,v])=>v && typeof v==='object');
    const allMal = entries.filter(([,v])=>v.category==='malicious');
    const allSusp = entries.filter(([,v])=>v.category==='suspicious');
    const allTimeout = entries.filter(([,v])=>v.category==='timeout' || v.category==='confirmed-timeout');
    const allUnsup = entries.filter(([,v])=>v.category==='type-unsupported' || String(v.result||'').toLowerCase().includes('unable to process'));
    const allFail = entries.filter(([,v])=>v.category==='failure');
    const malList = allMal.slice(0,12);
    const suspList = allSusp.slice(0,6);
    const timeoutList = allTimeout.slice(0,8);
    const unsupList = allUnsup.slice(0,10);
    const failList = allFail.slice(0,6);
    const details = vtCountsFromResults(results);
    const mismatch = VT_CATEGORIES.some(k => c[k] !== details[k]);
    if(mismatch){
      const missing = Math.max(0, mal - allMal.length);
      html += `<div style="color:var(--yellow);margin-top:6px">⚠ Resumo e detalhes por engine divergem${missing?` — ${missing} detecção(ões) sem motivo no payload`:''}</div>`;
    }
    if(allMal.length){
      const more = allMal.length>12 ? ` — exibindo 12 de ${allMal.length}` : '';
      html += `<div style="color:var(--red);margin-top:6px">Maliciosos (${allMal.length}${more}):</div>`;
      html += malList.map(([k,v])=>`<div>• ${escapeHtml(k)} → ${escapeHtml(v.result||v.category)}</div>`).join('');
    }
    if(allSusp.length){
      const more = allSusp.length>6 ? ` — exibindo 6 de ${allSusp.length}` : '';
      html += `<div style="color:var(--yellow);margin-top:6px">Suspeitos (${allSusp.length}${more}):</div>`;
      html += suspList.map(([k,v])=>`<div>• ${escapeHtml(k)} → ${escapeHtml(v.result||'')}</div>`).join('');
    }
    if(allTimeout.length){
      const more = allTimeout.length>8 ? ` — exibindo 8 de ${allTimeout.length}` : '';
      html += `<div style="color:var(--text-2);margin-top:6px">Timeout (${allTimeout.length}${more}):</div>`;
      html += timeoutList.map(([k,v])=>`<div>• ${escapeHtml(k)} → ${escapeHtml(v.result||'Timeout')}</div>`).join('');
    }
    if(allUnsup.length){
      const more = allUnsup.length>10 ? ` — exibindo 10 de ${allUnsup.length}` : '';
      html += `<div style="color:var(--muted);margin-top:6px">Não suportado / Unable to process (${allUnsup.length}${more}):</div>`;
      html += unsupList.map(([k,v])=>`<div>• ${escapeHtml(k)} → ${escapeHtml(v.result||'Unable to process file type')}</div>`).join('');
    }
    if(allFail.length){
      const more = allFail.length>6 ? ` — exibindo 6 de ${allFail.length}` : '';
      html += `<div style="color:var(--muted);margin-top:6px">Failure (${allFail.length}${more}):</div>`;
      html += failList.map(([k,v])=>`<div>• ${escapeHtml(k)} → ${escapeHtml(v.result||'failure')}</div>`).join('');
    }
    if(clean>0 && !mismatch && !allMal.length && !allSusp.length && !allTimeout.length && !allUnsup.length && !allFail.length){
      html += `<div style="color:var(--muted)">Nenhum detalhe indica detecção — ${clean} passaram limpos.</div>`;
    }
    const shownKeys = new Set([...malList, ...suspList, ...timeoutList, ...unsupList, ...failList].map(([k])=>k));
    const remaining = entries.filter(([k])=>!shownKeys.has(k));
    if(remaining.length){
      html += `<details style="margin-top:6px;opacity:0.75"><summary style="cursor:pointer;color:var(--muted)">+ ${remaining.length} engines omitidos</summary><div>${remaining.map(([k,v])=>`<div>${escapeHtml(k)}: ${escapeHtml(v.category)} ${escapeHtml(v.result||'')}</div>`).join('')}</div></details>`;
    }
  }
  html += `</div>`;
  return html;
}

function showToast(msg){
  let t=document.getElementById('toast');
  if(!t){ t=document.createElement('div'); t.id='toast'; t.style.cssText='position:fixed;bottom:20px;left:50%;transform:translateX(-50%);background:var(--surface);color:var(--text);border:1px solid var(--border);padding:12px 16px;border-radius:999px;font-family:ui-monospace,Consolas,monospace;font-size:12px;max-width:520px;text-align:center;z-index:9999;box-shadow:0 16px 32px rgba(0,0,0,0.4)'; document.body.appendChild(t); }
  t.innerHTML=msg; t.style.display='block';
  clearTimeout(t._timer); t._timer=setTimeout(()=>t.style.display='none', 4000);
}

function formatMs(ms){
  if(ms==null) return '';
  if(ms<1000) return ms+'ms';
  const s=(ms/1000).toFixed(1);
  return s+'s';
}
function localBadge(local){
  if(!local) return '<span class="vt-badge vt-unknown">—</span>';
  if(local.queued) return `<span class="vt-badge vt-unknown">⏳ na fila</span><div class="vt-detail">Aguardando um dos 2 slots de scan local.${local.reason?` Motivo: ${escapeHtml(local.reason)}.`:''}</div>`;
  if(local.unsupported) return `<span class="vt-badge vt-unknown">— N/A</span><div class="vt-detail">Scan local indisponível para ${escapeHtml(local.reason)}.</div>`;
  if(local && local.skipped) return '<span class="vt-badge vt-unknown" style="opacity:0.7">— VT usado</span><div class="vt-detail">Scan local não necessário (VT OK)</div>';
  if(local.loading){
    const elapsed = local.startTime ? ((Date.now()-local.startTime)/1000).toFixed(1) : '0.0';
    if(local.native) return '<span class="status hashing local-status">⏳ scan direto '+elapsed+'s</span>';
    const pct = local.uploadProgress!=null ? Math.round(local.uploadProgress*100) : 30;
    const phase = pct<70 ? 'enviando' : (pct<95 ? 'scan' : 'fim');
    return `<span class="status hashing local-status">⏳ ${phase} ${elapsed}s</span><div class="progress-bar"><div class="progress-fill local-progress" style="width:${pct}%"></div></div>`;
  }
  if(local.error) return `<span class="status">⚠️ ${escapeHtml(local.error)}</span><div class="vt-detail"><a href="#" onclick="scanLocal('${local.id||''}'); return false;" style="color:var(--accent);text-decoration:underline">tentar novamente</a></div>`;
  const warn = (local.warnings||[]).map(escapeHtml).join(' • ');
  if(local.infected) {
    const t = local.total_time_ms ? ` • ${formatMs(local.total_time_ms)}` : (local.scan_time_ms?` • ${formatMs(local.scan_time_ms)}`:'');
    return `<span class="vt-badge vt-malicious">⛔ Infectado${t}</span><div class="vt-detail" style="color:var(--red)">${escapeHtml(local.summary||local.signatures||'Detectado')}</div>${warn?`<div class="vt-detail">⚠️ ${warn}</div>`:''}<div class="vt-detail">${local.clamav?.time_ms?'ClamAV '+formatMs(local.clamav.time_ms):''} ${local.yara?.time_ms?' + YARA '+formatMs(local.yara.time_ms):''}</div>`;
  }
  if(local.complete === false) {
    return `<span class="vt-badge vt-suspicious">⚠️ Parcial</span><div class="vt-detail">${warn||'cobertura incompleta'}</div><div class="vt-detail">ClamAV ${local.clamav?.status||'?'} • YARA ${local.yara?.status||'?'}</div>`;
  }
  const t = local.total_time_ms ? ` • ${formatMs(local.total_time_ms)}` : (local.scan_time_ms?` • ${formatMs(local.scan_time_ms)}`:'');
  return `<span class="vt-badge vt-clean">✓ Limpo${t}</span><div class="vt-detail">ClamAV ${local.clamav?.time_ms?formatMs(local.clamav.time_ms):''} + YARA ${local.yara?.time_ms?formatMs(local.yara.time_ms):''}`.trim()+'</div>';
}

function statusText(f){
  if(f.status==='hashing') return `hash ${Math.round((f.progress||0)*100)}%`;
  if(f.status==='error') return 'erro no hash';
  if(f.local?.queued) return 'na fila do scan local';
  if(f.local?.infected) return 'infectado';
  if(vtHasDetection(f.vt)) return 'detectado';
  if(f.local?.unsupported) return `scan local indisponível (${f.local.reason})`;
  if(f.local?.error || f.local?.complete === false) return 'parcial';
  if(f.vt?.loading) return 'consultando VT';
  if(f.pendingQueries && f.vt?.rateLimited) return 'nova consulta VT pendente';
  if(f.local?.skipped) return 'VT usado';
  if(f.local?.loading) return 'scan local em andamento';
  if(f.local?.complete) return 'pronto';
  return 'aguardando';
}

function vtDetailBlock(f){
  const stats = f.vt?.stats;
  let body = '';
  if(!f.hash){
    body = `<div class="detail-empty">${f.status==='error'?'Hash não gerado.':'Aguardando hash.'}</div>`;
  } else if(f.localOnly && !stats){
    body = '<div class="detail-empty">Consulta desativada no modo somente local.</div>';
  } else if(f.vt?.loading){
    body = '<div class="status hashing">⏳ consultando VirusTotal…</div>';
  } else if(f.vt?.error){
    const retry = f.pendingQueries && f.vt.rateLimited ? ` Nova tentativa a partir de ${new Date(vtCooldownUntil).toLocaleTimeString("pt-BR")}.` : '';
    body = `<div class="detail-warn">${escapeHtml(f.vt.error)}${retry}</div>`;
  } else if(!stats){
    body = '<div class="detail-empty">Sem resultado do VT.</div>';
  } else {
    const counts = vtCounts(stats);
    const valid = counts.undetected + counts.harmless + counts.suspicious + counts.malicious;
    const total = vtTotal(counts);
    const date = Number.isSafeInteger(f.vt.date) && f.vt.date>0 ? new Date(f.vt.date*1000).toLocaleDateString('pt-BR') : 'sem data';
    const reason = vtReason(f.vt);
    const report = localOnly.checked ? '' : `<a href="https://www.virustotal.com/gui/file/${f.hash}" target="_blank" rel="noopener noreferrer">abrir no VT ↗</a>`;
    body = `<div class="detail-stats">${vtStatsLine(stats)}</div>
      <div class="vt-detail">Cobertura de ${valid}/${total} motores (${total ? Math.floor(valid/total*100) : 0}%) • ${f.vt.via==='api'?'API':'site'} • ${date}</div>
      ${reason ? `<div class="detail-warn">${escapeHtml(reason)}</div>` : ''}
      ${vtLogsHtml(stats, f.vt.results)}
      <div class="vt-detail">${report}</div>`;
  }
  return `<section class="detail-card">
    <div class="detail-card-head"><b>VirusTotal</b>${vtBadgeCompact(f.vt)}</div>
    ${body}
  </section>`;
}

function localDetailBlock(f){
  let body;
  if(f.local) body = localBadge(f.local);
  else if(f.status==='hashing') body = '<div class="detail-empty">Aguardando hash.</div>';
  else body = '<div class="detail-empty">Não executado.</div>';
  const signatures = `
    ${f.local?.clamav?.signature ? `<div class="vt-detail">ClamAV: ${escapeHtml(f.local.clamav.signature)}</div>` : ''}
    ${f.local?.yara?.signature ? `<div class="vt-detail">YARA: ${escapeHtml(f.local.yara.signature)}</div>` : ''}`;
  return `<section class="detail-card">
    <div class="detail-card-head"><b>Scan local${f.nativeToken?" · direto do disco":""}</b>${localBadgeCompact(f.local)}</div>
    ${body}${signatures}
  </section>`;
}

function renderInspector(f){
  if(!f){
    inspector.innerHTML = '<div class="empty-state"><span>⬢</span><b>Nenhum arquivo selecionado</b>Clique em uma linha para ver os detalhes.</div>';
    return;
  }
  const hash = f.hash || '';
  const canVT = !!hash && !localOnly.checked;
  const pct = Math.round((f.progress||0)*100);
  const progress = f.status==='hashing'
    ? `<section class="detail-card">
        <div class="detail-card-head"><b>Hash local</b><span class="status hashing">${pct}%</span></div>
        <div class="detail-stats">${formatBytes(f.hashed||0)} / ${formatBytes(f.size)}</div>
        <div class="progress-bar detail-progress"><div class="progress-fill" style="width:${pct}%"></div></div>
      </section>`
    : '';
  inspector.innerHTML = `
    <div class="detail-head">
      <div>
        <div class="eyebrow">arquivo selecionado</div>
        <h2>${escapeHtml(f.name)}</h2>
        <div class="detail-meta">${rowDot(f)}${formatBytes(f.size)} • ${statusText(f)}</div>
      </div>
      <div class="detail-actions">
        ${hash ? `<button class="btn-sm" onclick="copyHash('${hash}', this)">Copiar</button>` : ''}
        ${canVT ? `<button class="btn-sm" onclick="openVTIncognito('${hash}')">VT anônimo</button>` : ''}
        ${canVT ? `<button class="btn-sm" onclick="checkOne('${f.id}')">API</button>` : ''}
        ${hash ? `<button class="btn-sm primary" onclick="scanLocal('${f.id}')">Scan local</button>` : ''}
      </div>
    </div>
    ${hash ? `<code class="detail-hash">${hash}</code>` : ''}
    ${f.status==='error' ? `<div class="detail-warn">${escapeHtml(f.error||'falha no hash')}</div>` : ''}
    ${progress}
    ${vtDetailBlock(f)}
    ${localDetailBlock(f)}
  `;
}

function selectFile(id){
  if(!files.some(f=>f.id===id)) return;
  selectedId = id;
  tbody.querySelectorAll('tr[data-fid]').forEach(tr=>{
    const selected = tr.dataset.fid === id;
    tr.classList.toggle('selected', selected);
    tr.setAttribute('aria-selected', selected);
  });
  renderInspector(files.find(f=>f.id===id));
}

// Consolida eventos do mesmo quadro. A linha mantém foco e seleção.
const rowsById = new Map();
const changedFiles = new Set();
let refreshFrame = 0;
function refreshFile(file){
  changedFiles.add(file);
  if(refreshFrame) return;
  refreshFrame = requestAnimationFrame(()=>{
    refreshFrame = 0;
    if(isSelecting) pendingRender = true;
    else for(const f of changedFiles){
      const row = rowsById.get(f.id);
      if(!row) continue;
      row.querySelector('.row-dot').className = 'row-dot '+fileTone(f);
      row.cells[1].innerHTML = hashCell(f);
      row.cells[2].innerHTML = vtCell(f);
      row.cells[3].innerHTML = localBadgeCompact(f.local);
      if(selectedId===f.id){
        const expanded = inspector.querySelector('details')?.open;
        renderInspector(f);
        if(expanded) inspector.querySelector('details')?.setAttribute('open','');
      }
    }
    changedFiles.clear();
    updateToolbar();
  });
}

function render(){
  if(isSelecting){ pendingRender=true; updateToolbar(); return; }
  rowsById.clear();
  changedFiles.clear();
  if(files.length===0){
    selectedId = null;
    tbody.innerHTML='<tr><td colspan="5"><div class="empty-state"><span>⬢</span><b>Bandeja vazia</b>Selecione ou solte arquivos para começar.</div></td></tr>';
    renderInspector(null);
    updateToolbar(); return;
  }
  if(!files.some(f=>f.id===selectedId)) selectedId = files[0].id;
  tbody.innerHTML = files.map(f=>{
    const selected = f.id===selectedId;
    return `<tr data-fid="${f.id}" class="${selected?'selected':''}" tabindex="0" aria-selected="${selected}">
      <td>
        <div class="file-name" title="${escapeHtml(f.name)}">${rowDot(f)}${escapeHtml(f.name)}</div>
        <div class="file-size">${formatBytes(f.size)}</div>
      </td>
      <td>${hashCell(f)}</td>
      <td>${vtCell(f)}</td>
      <td>${localBadgeCompact(f.local)}</td>
      <td class="row-chev">›</td>
    </tr>`;
  }).join('');
  tbody.querySelectorAll('tr[data-fid]').forEach(tr=>{
    rowsById.set(tr.dataset.fid,tr);
    const select = () => selectFile(tr.dataset.fid);
    tr.addEventListener('click', select);
    tr.addEventListener('keydown', e => {
      if(e.key==='Enter' || e.key===' '){ e.preventDefault(); select(); }
    });
  });
  renderInspector(files.find(f=>f.id===selectedId));
  updateToolbar();
}

const hashPool = new HashPool(1);
const hashLimit = document.getElementById('hashLimit');
hashLimit.addEventListener('change', ()=>hashPool.setLimit(Number(hashLimit.value)));

const nativePick = document.getElementById('nativePick');
let trayGeneration = 0;
function releaseNative(tokens){
  if(tokens.length) window.pywebview.api.release_file(tokens).catch(()=>{});
}
function enableNativePicker(){
  const api = window.pywebview?.api;
  if(api?.choose_files && api.hash_file && api.scan_file && api.release_file){
    nativePick.hidden = false;
    dropZone.querySelector('.subtitle').textContent = 'Direto do disco evita a cópia temporária e aceita arquivos acima de 10 GiB';
  }
}
window.addEventListener('pywebviewready', enableNativePicker);
enableNativePicker();

nativePick.addEventListener('click', async ()=>{
  const generation = trayGeneration;
  nativePick.disabled = true;
  try{
    const chosen = await window.pywebview.api.choose_files();
    if(generation !== trayGeneration){
      if(Array.isArray(chosen)) releaseNative(chosen.map(file=>file.token));
      return;
    }
    if(chosen?.error) showToast(escapeHtml(chosen.error));
    else if(chosen?.length) addFiles(chosen, true);
  }catch{
    showToast('Falha ao abrir a seleção nativa. Tente Selecionar.');
  }finally{
    nativePick.disabled = false;
  }
});

async function hashNative(entry, progress, signal){
  const api = window.pywebview.api;
  const token = entry.nativeToken;
  let timer;
  let done = false;
  const poll = async ()=>{
    if(signal.aborted || done) return;
    try{
      const n = await api.hash_progress(token);
      if(!signal.aborted && !done && entry.size && n>=0) progress(n/entry.size,n);
    }catch{ /* Progresso indisponível. O hash ainda pode terminar. */ }
    if(!done && !signal.aborted) timer = setTimeout(poll,500);
  };
  if(api.hash_progress) timer = setTimeout(poll,500);
  try{
    const result = await api.hash_file(token);
    if(!/^[a-f0-9]{64}$/.test(result?.hash)) throw new Error(result?.error || 'Hash nativo inválido');
    return result.hash;
  }finally{
    done = true;
    clearTimeout(timer);
  }
}

// VT serial (rate limit); o hash do próximo arquivo roda durante a espera.
let vtChain = Promise.resolve();
let vtCooldownUntil = 0;

let nextApiAt = 0;
let vtSession = new AbortController();


function finishVt(file){
  // Arquivos grandes já receberam a decisão local logo após o hash.
  if(file.localOnly || !file.size || file.size > VT_FILE_LIMIT_BYTES) return;
  if(vtPassedClean(file.vt)) applyVtResult(file);
  else if(!file.local || file.local.skipped) enqueueScan(file.id);
}

function waitForVt(ms, signal){
  if(ms<=0 || signal.aborted) return Promise.resolve();
  return new Promise(resolve=>{
    const timer = setTimeout(done, ms);
    function done(){
      clearTimeout(timer);
      signal.removeEventListener('abort', done);
      resolve();
    }
    signal.addEventListener('abort', done, {once:true});
  });
}

// Compartilha somente consultas pendentes. Uma nova consulta manual após a
// conclusão sempre busca um resultado atualizado.
const pendingVt = new Map();

function fallbackDuringCooldown(targets){
  const eligible = Array.from(targets).filter(f=>f.size<=VT_FILE_LIMIT_BYTES && (!f.local || f.local.skipped));
  if(eligible.length) enqueueScans(eligible);
}

function queueVt(file, key=apiKeyInput.value.trim()){
  if(localOnly.checked) return Promise.resolve();
  file.localOnly = false;
  if(Date.now()<vtCooldownUntil) fallbackDuringCooldown([file]);
  const {signal} = vtSession;
  const existing = pendingVt.get(file.hash);
  if(existing?.key===key && existing.signal===signal){
    if(!existing.targets.has(file)){
      existing.targets.add(file);
      file.pendingQueries = (file.pendingQueries||0)+1;
    }
    return existing.promise;
  }
  const targets = new Set([file]);
  file.pendingQueries = (file.pendingQueries||0)+1;
  refreshFile(file);
  const request = {key, targets, signal};
  pendingVt.set(file.hash, request);
  request.promise = vtChain = vtChain.then(async()=>{
    let result;
    for(let attempt=0; attempt<2; attempt++){
      const ready = Math.max(vtCooldownUntil, key ? nextApiAt : 0);
      await waitForVt(ready-Date.now(), signal);
      if(signal.aborted) return;
      if(key) nextApiAt = Date.now()+16000;
      for(const target of targets){
        target.vt = {loading:true};
        refreshFile(target);
      }
      try{
        result = await fetchVT(file.hash, key, signal);
        break;
      }catch(err){
        if(signal.aborted) return;
        result = {error:err.message, rateLimited:err.rateLimited, retryAfter:err.retryAfter};
        if(!err.rateLimited) break;
        vtCooldownUntil = Date.now()+(err.retryAfter || 60)*1000;
        for(const target of targets){
          target.vt = result;
          refreshFile(target);
        }
        // Não bloquear os scans locais dos demais hashes durante o cooldown.
        fallbackDuringCooldown(files.filter(f=>f.pendingQueries));
      }
    }
    if(signal.aborted) return;
    for(const target of targets){
      target.vt = result;
      finishVt(target);
    }
  }).catch(err=>console.error('VT erro', file.name, err)).finally(()=>{
    if(pendingVt.get(file.hash)===request) pendingVt.delete(file.hash);
    for(const target of targets){
      target.pendingQueries--;
      refreshFile(target);
    }
  });
  return request.promise;
}

async function addFiles(list, native=false){
  const news = Array.from(list, file=>({
    id:crypto.randomUUID(), name:file.name, size:file.size, localOnly:localOnly.checked,
    rawFile:native ? null : file, nativeToken:native ? file.token : null,
    hash:null, status:'hashing', progress:0, hashed:0, vt:null, local:null
  }));
  news.sort(byScanPriority);
  files.push(...news);
  files.sort((a,b)=>a.size-b.size);
  if(!selectedId && news.length) selectedId = files[0].id;
  render();
  await Promise.all(news.map(async e=>{
    const progress = (p,hashed)=>{
      e.progress = p;
      e.hashed = hashed;
      updateRowProgress(e);
    };
    try{
      e.hash = await hashPool.submit(e, signal=>e.nativeToken
        ? hashNative(e,progress,signal) : computeSha256(e.rawFile,progress,signal));
      e.status='done';
      e.progress=1;
      e.hashed=e.size;
    }catch(err){
      if(err.name==='AbortError' && !files.includes(e)) return;
      e.status='error';
      e.error = err.message || 'Falha no cálculo do hash';
    }
    if(!files.includes(e)) return;
    refreshFile(e);
    if(e.status==='done'){
      if(e.localOnly || !e.size || e.size>VT_FILE_LIMIT_BYTES) enqueueScans([e]);
      if(!e.localOnly) queueVt(e);
    }
  }));
}

const SCAN_CONCURRENCY = 2;
// Acima do limite do ClamAV, o YARA pode mapear vários GiB do arquivo.
const LARGE_SCAN_BYTES = 2000 * 1024 * 1024;
const scanQueue = [];
const queuedScanIds = new Set();
let activeScans = 0;
let largeScanActive = false;

function pumpScanQueue(){
  while(activeScans < SCAN_CONCURRENCY && scanQueue.length){
    const index = largeScanActive ? scanQueue.findIndex(job=>job.size<=LARGE_SCAN_BYTES) : 0;
    if(index<0) return;
    const [job] = scanQueue.splice(index,1);
    const large = job.size>LARGE_SCAN_BYTES;
    if(large) largeScanActive = true;
    activeScans++;
    runLocalScan(job.id).catch(err=>console.error("scanLocal erro", err)).finally(()=>{
      activeScans--;
      if(large) largeScanActive = false;
      queuedScanIds.delete(job.id);
      job.resolve();
      pumpScanQueue();
    });
  }
}

function enqueueScan(id, manual=false){
  const file = files.find(f=>f.id===id);
  return file ? enqueueScans([file],manual) : Promise.resolve();
}

function enqueueScans(entries, manual=false){
  const jobs = [];
  for(const entry of entries){
    const {id,size} = entry;
    if(queuedScanIds.has(id)){
      if(manual && entry.local?.queued){
        entry.local.manual = true;
        entry.local.reason = 'solicitação manual';
        refreshFile(entry);
      }
      continue;
    }
    if(!entry.rawFile && !entry.nativeToken){
      showToast(`❌ Arquivo ${escapeHtml(entry.name)} precisa ser re-selecionado`);
      continue;
    }
    if(!size || (!entry.nativeToken && size>MAX_LOCAL_UPLOAD_BYTES)){
      entry.local = {unsupported:true, reason:!size ? 'arquivo vazio' : 'arquivo acima de 10 GiB. Use Direto do disco na janela nativa', id};
      refreshFile(entry);
      continue;
    }
    if(entry.local?.loading) continue;
    queuedScanIds.add(id);
    const reason = manual ? 'solicitação manual' : localScanReason(entry);
    entry.local = {queued:true, manual, reason:size>LARGE_SCAN_BYTES ? reason+' (um scan acima de 2000 MiB por vez)' : reason, id};
    refreshFile(entry);
    jobs.push(new Promise(resolve=>scanQueue.push({id,size,nativeToken:entry.nativeToken,resolve})));
  }
  if(jobs.length){
    scanQueue.sort(byScanPriority);
    pumpScanQueue();
  }
  return Promise.all(jobs);
}

function uploadForScan(entry){
  const file = entry.rawFile;
  const xhr = new XMLHttpRequest();
  return new Promise((resolve, reject)=>{
    xhr.open('POST', '/scan');
    xhr.setRequestHeader('X-Filename', encodeURIComponent(file.name));
    xhr.onload = ()=>{
      if(xhr.status>=200 && xhr.status<300){
        try{ resolve(JSON.parse(xhr.responseText)); } catch(e){ reject(e); }
      } else { reject(new Error(xhr.responseText || `HTTP ${xhr.status}`)); }
    };
    xhr.onerror = ()=> reject(new Error('Falha conexao com server local (rode horash.bat)'));
    xhr.upload.onprogress = (e)=>{
      if(e.lengthComputable){
        entry.local.uploadProgress = e.loaded / e.total * 0.7;
        updateRowProgress(entry);
      }
    };
    xhr.upload.onload = ()=>{
      entry.local.uploadProgress = 0.85;
      updateRowProgress(entry);
    };
    xhr.onabort = ()=>reject(new Error('Upload cancelado'));
    xhr.send(file);
  });
}

async function runLocalScan(id){
  const entry = files.find(x=>x.id===id);
  if(!entry || (!entry.rawFile && !entry.nativeToken) || entry.local?.loading) return;
  entry.local = { loading: true, native: !!entry.nativeToken, uploadProgress: entry.nativeToken ? null : 0, startTime: Date.now(), size: entry.size, id };
  refreshFile(entry);
  const timer = setInterval(()=>updateRowProgress(entry), 200);
  try{
    const result = entry.nativeToken
      ? await window.pywebview.api.scan_file(entry.nativeToken) : await uploadForScan(entry);
    clearInterval(timer);
    if(typeof result?.complete !== 'boolean' || typeof result.infected !== 'boolean'){
      throw new Error(result?.error || 'Resposta de scan incompleta');
    }
    entry.local = {
      loading: false, infected: result.infected, signatures: result.signatures?.join(', '),
      summary: result.summary, clamav: result.clamav, yara: result.yara,
      complete: result.complete, warnings: result.warnings, id: id,
      total_time_ms: result.total_time_ms, scan_time_ms: result.scan_time_ms, upload_time_ms: result.upload_time_ms
    };
    if(result.error) entry.local.error = result.error;
  }catch(err){
    clearInterval(timer); console.error("scanLocal erro", err);
    let msg = err.message || 'erro';
    if(msg.includes('Failed to fetch') || msg.includes('conexao')){ msg = 'Server OFF — rode horash.bat'; }
    entry.local = { loading: false, error: msg, id: id };
  }
  refreshFile(entry);
}

async function scanAllLocal(){
  const targets = files.filter(x=>x.hash && (x.rawFile || x.nativeToken));
  await enqueueScans(targets, true);
}

function openVTIncognito(hash){
  if(localOnly.checked) return;
  const {signal} = vtSession;
  const url = `https://www.virustotal.com/gui/file/${hash}`;
  // Abre fallbackWin SINCRONAMENTE para preservar gesto (popup blocker)
  // Se server responder OK, fechamos o fallback e usamos server (Python --incognito)
  let fallbackWin = null;
  try{ fallbackWin = window.open('about:blank', '_blank'); }catch(e){ fallbackWin=null; }
  // Tenta server
  fetch(`/open?hash=${hash}`, {signal}).then(async res=>{
    if(res.ok){
      const j=await res.json().catch(()=>({}));
      if(fallbackWin && !fallbackWin.closed) try{ fallbackWin.close(); }catch(e){}
      showToast(`Relatório solicitado • ${escapeHtml(j.status||'ok')}`);
      navigator.clipboard.writeText(url).catch(()=>{});
    } else {
      if(fallbackWin && !fallbackWin.closed){ fallbackWin.location.href = url; }
      else { window.open(url, '_blank', 'noopener,noreferrer'); }
      navigator.clipboard.writeText(url).catch(()=>{});
      showToast(`🔗 Aberto VT (fallback)`);
    }
  }).catch(()=>{
    if(signal.aborted){ fallbackWin?.close(); return; }
    if(fallbackWin && !fallbackWin.closed){ fallbackWin.location.href = url; }
    else {
      const win2 = window.open(url, '_blank', 'noopener,noreferrer');
      if(!win2) showToast('⚠️ Popup bloqueado! Permita popups ou copie o hash.');
    }
    navigator.clipboard.writeText(url).catch(()=>{});
  });
}
function openAllVTIncognito(){
  if(localOnly.checked) return;
  const {signal} = vtSession;
  // Para múltiplos, usa server sequencial (não precisa gesto) — abre via Python, não via window
  fetch(`/ping`).then(r=>{
    if(r.ok){
      (async()=>{
        for(const f of files.filter(x=>x.hash)){
          if(signal.aborted) return;
          try{ await fetch(`/open?hash=${f.hash}`, {signal}); }catch(e){}
          await new Promise(rr=>setTimeout(rr, 400));
        }
        if(!signal.aborted) showToast('Relatórios solicitados ao servidor local.');
      })();
    } else { throw new Error(); }
  }).catch(()=>{
    // Fallback: precisa gesto, mas para múltiplos o browser bloqueia de qualquer jeito — copia links
    if(signal.aborted) return;
    const hashes = files.filter(f=>f.hash).map(f=>`https://www.virustotal.com/gui/file/${f.hash}`).join('\n');
    navigator.clipboard.writeText(hashes).catch(()=>{});
    // Tenta abrir um por um com delay para não ser bloqueado
    let i=0;
    const openNext = ()=>{
      if(signal.aborted || i>=files.length) return;
      const f=files.filter(x=>x.hash)[i++];
      if(f) window.open(`https://www.virustotal.com/gui/file/${f.hash}`, '_blank', 'noopener,noreferrer');
      if(i<files.length) setTimeout(openNext, 300);
    };
    openNext();
    showToast(`🔗 Server OFF — links copiados! Cole no VT.`);
  });
}
async function fetchVT(hash, key, signal){
  const controller = new AbortController();
  const abort = ()=>controller.abort();
  signal.addEventListener('abort', abort, {once:true});
  const timer = setTimeout(abort, 55000);
  try{
    const url = key ? `https://www.virustotal.com/api/v3/files/${hash}` : `/vt-scrape?hash=${hash}`;
    const res = await fetch(url, {signal:controller.signal, headers:key ? {'x-apikey':key} : {}});
    const data = await res.json().catch(()=>({}));
    if(res.status===429 || data.rate_limited){
      const delay = Number(res.headers.get('retry-after') || data.retry_after);
      const err = new Error(data.error?.message || (typeof data.error==='string' && data.error) || 'Rate limit do VT');
      err.rateLimited = true;
      err.retryAfter = Number.isFinite(delay) && delay>0 ? delay : 60;
      throw err;
    }
    if(res.status===404) throw new Error('Não encontrado no VT');
    if(res.status===401) throw new Error('API key inválida');
    if(!res.ok || data.error) throw new Error(data.error?.message || data.error || `VT erro ${res.status}`);
    const attrs = data.data?.attributes;
    const result = key ? {stats:attrs?.last_analysis_stats, results:attrs?.last_analysis_results,
      date:attrs?.last_analysis_date, via:'api'} : {...data, via:'playwright'};
    if(!result.stats) throw new Error('VT sem resumo');
    return result;
  }catch(err){
    if(err.name==='AbortError') throw new Error('Tempo de consulta ao VT esgotado');
    throw err;
  }finally{
    clearTimeout(timer);
    signal.removeEventListener('abort', abort);
  }
}

function checkOne(id){
  if(localOnly.checked) return;
  const file = files.find(f=>f.id===id);
  if(!file?.hash) return;
  const key = apiKeyInput.value.trim();
  if(!key){ showToast('Cole API key em Config → VirusTotal'); document.querySelector('[data-tab="config"]').click(); return; }
  return queueVt(file,key);
}

function checkAllViaApi(){
  if(localOnly.checked) return;
  if(!apiKeyInput.value.trim()){ showToast('Cole API key em Config'); return; }
  return Promise.all(files.filter(f=>f.hash).map(f=>checkOne(f.id)));
}

function resetVtSession(){
  vtSession.abort();
  pendingVt.clear();
  vtSession = new AbortController();
}

function updateMode(){
  apiKeyInput.disabled = localOnly.checked;
  modeHint.textContent = localOnly.checked
    ? 'Sem consultas ao VirusTotal. O arquivo é analisado neste computador.'
    : 'O SHA-256 será consultado no VirusTotal. O arquivo fica neste computador.';
  if(localOnly.checked){
    const pending = files.filter(f=>f.pendingQueries || f.status==='hashing');
    resetVtSession();
    for(const f of pending){
      f.localOnly = true;
      if(f.vt?.loading) f.vt = null;
    }
    enqueueScans(pending.filter(f=>f.hash && (!f.local || f.local.skipped)));
  }
  render();
}
localOnly.addEventListener('change', updateMode);

const tabs = document.querySelectorAll('.nav [data-tab]');
for(const tab of tabs){
  tab.addEventListener('click', ()=>{
    for(const item of tabs){
      const active = tab===item;
      item.classList.toggle('active', active);
      item.setAttribute('aria-selected', active);
      document.getElementById('view-'+item.dataset.tab).classList.toggle('active', active);
    }
  });
}

const helpModal = document.getElementById('helpModal');
const helpButton = document.getElementById('helpBtn');
const closeHelp = document.getElementById('closeHelp');
function toggleHelp(open){
  helpModal.classList.toggle('open', open);
  helpModal.setAttribute('aria-hidden', !open);
  document.querySelector('.container').inert = open;
  (open ? closeHelp : helpButton).focus();
}
helpButton.addEventListener('click', ()=>toggleHelp(true));
closeHelp.addEventListener('click', ()=>toggleHelp(false));
helpModal.addEventListener('click', e=>{ if(e.target===helpModal) toggleHelp(false); });
document.addEventListener('keydown', e=>{
  if(e.key==='Escape' && helpModal.classList.contains('open')) toggleHelp(false);
});

// Events
pickBtn.addEventListener('click', ()=>fileInput.click());
dropZone.addEventListener('click', (e)=>{
  if(e.target===dropZone || e.target.closest('.drop-icon') || e.target.closest('.title') || e.target.closest('.subtitle')) fileInput.click();
});
dropZone.addEventListener('keydown', (e)=>{ if(e.target===dropZone && (e.key==='Enter'||e.key===' ')) { e.preventDefault(); fileInput.click(); }});
fileInput.addEventListener('change', ()=>{ if(fileInput.files.length){ addFiles(fileInput.files); fileInput.value=''; }});
['dragenter','dragover'].forEach(ev=>dropZone.addEventListener(ev, e=>{ e.preventDefault(); dropZone.classList.add('dragover'); }));
['dragleave','drop'].forEach(ev=>dropZone.addEventListener(ev, e=>{ e.preventDefault(); dropZone.classList.remove('dragover'); }));
dropZone.addEventListener('drop', e=>{ if(e.dataTransfer.files.length) addFiles(e.dataTransfer.files); });
function clearSession(){
  trayGeneration++;
  hashPool.clear();
  releaseNative(files.map(f=>f.nativeToken).filter(Boolean));
  resetVtSession();
  for(const job of scanQueue.splice(0)){
    queuedScanIds.delete(job.id);
    job.resolve();
  }
  files=[];
  selectedId=null;
  changedFiles.clear();
}
clearBtn.addEventListener('click', ()=>{
  clearSession();
  render();
});
copyAllBtn.addEventListener('click', async ()=>{
  const text = files.filter(f=>f.hash).map(f=>`${f.name}  ${f.hash}`).join('\n');
  await navigator.clipboard.writeText(text);
  const o=copyAllBtn.textContent; copyAllBtn.textContent='✓ Copiado!'; setTimeout(()=>copyAllBtn.textContent=o,1500);
});
openAllVtBtn.addEventListener('click', openAllVTIncognito);
checkAllApiBtn.addEventListener('click', checkAllViaApi);
scanAllLocalBtn.addEventListener('click', scanAllLocal);
window.scanLocal = id => enqueueScan(id, true);
window.scanAllLocal = scanAllLocal;
window.copyHash = async (hash, btn)=>{
  await navigator.clipboard.writeText(hash);
  btn.textContent='✓ Copiado'; btn.classList.add('copied');
  setTimeout(()=>{ btn.textContent='📋 Copiar'; btn.classList.remove('copied'); },1500);
};
window.openVTIncognito = openVTIncognito;
window.checkOne = checkOne;
async function checkServerStatus(){
  const dot = document.getElementById('serverDot');
  const txt = document.getElementById('serverStatusText');
  if(!txt) return;
  try{
    const res = await fetch(`/ping`, { method: 'GET' });
    if(res.ok){
      txt.textContent = 'Servidor local conectado';
      dot.classList.add('on'); dot.classList.remove('off');
    } else { throw new Error(); }
  }catch(e){
    txt.textContent = 'Servidor OFF — rode horash.bat';
    dot.classList.add('off'); dot.classList.remove('on');
  }
}
async function checkLocalHealth(){
  if(!localHealthEl) return;
  try{
    const res = await fetch(`/health/scan`);
    if(!res.ok) throw new Error();
    const j = await res.json();
    const version = j.clamav_version ? ' '+j.clamav_version : '';
    const clam = j.clamav_outdated ? `⚠️ Atualize o ClamAV${version}`
      : !j.clamav_available ? '❌ ClamAV OFF'
      : !j.clamav_daily_mtime ? '⚠️ Verifique o banco ClamAV'
      : `✅ ClamAV${version} OK`;
    const ready = j.clamav_available && !j.clamav_outdated && j.clamav_daily_mtime && j.yara_available && j.yara_rules_available;
    const health = ready ? 'on' : (j.clamav_available || j.yara_available ? 'warn' : 'off');
    const yaraVersion = j.yara_version ? ' '+j.yara_version : '';
    const yara = !j.yara_available ? '❌ YARA OFF' : j.yara_rules_available ? `✅ YARA${yaraVersion} OK` : '⚠️ YARA sem regras';
    localHealthEl.textContent = `${clam} • ${yara}`;
    localHealthEl.style.color = health==='on' ? 'var(--accent)' : health==='warn' ? 'var(--yellow)' : 'var(--red)';
    if(localHealthText){
      const db = j.clamav_db ? `DB: ${j.clamav_db}` : '';
      localHealthText.textContent = `${clam} • ${yara}`;
      const daily = j.clamav_daily_mtime ? new Date(j.clamav_daily_mtime*1000).toLocaleString('pt-BR') : 'não localizado';
      localHealthDetail.textContent = db ? `${db} • Arquivo daily modificado em ${daily}` : '';
      localDot.className = 'status-dot ' + health;
    }
  }catch(e){
    localHealthEl.textContent = '⚠️ Scan Local OFF — rode horash.bat';
    localHealthEl.style.color = 'var(--red)';
    if(localHealthText){ localHealthText.textContent='Servidor OFF'; localDot.className='status-dot off'; }
  }
}
checkServerStatus(); checkLocalHealth();
setInterval(checkServerStatus, 5000);
setInterval(checkLocalHealth, 7000);
window.addEventListener('beforeunload', ()=>{ clearSession(); apiKeyInput.value=''; });
window.addEventListener('paste', e=>{ if(e.target===apiKeyInput || helpModal.classList.contains('open')) return; const fs=e.clipboardData?.files; if(fs?.length) addFiles(fs); });
