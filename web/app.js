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
const serverDot = document.getElementById('serverDot');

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

function formatBytes(b){ if(!b) return '0 B'; const k=1024,s=['B','KB','MB','GB'], i=Math.floor(Math.log(b)/Math.log(k)); return parseFloat((b/Math.pow(k,i)).toFixed(2))+' '+s[i]; }
function escapeHtml(s){ return s.replace(/[&<>"']/g,m=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m])); }
function hashProgressText(f){
  const pct = Math.round((f.progress||0)*100);
  return `⏳ ${pct}%` + (f.size>50*1024*1024 ? ` (${formatBytes(f.hashed||0)} / ${formatBytes(f.size)})` : '');
}

const VT_CATEGORIES = ['malicious','suspicious','undetected','harmless','timeout','failure','confirmed-timeout','type-unsupported'];

function vtCounts(stats){
  const c = {};
  for(const k of VT_CATEGORIES) c[k] = (stats && stats[k]) || 0;
  return c;
}

function vtTotal(c){
  return VT_CATEGORIES.reduce((n,k)=>n+c[k], 0);
}

function vtCountsFromResults(results){
  const c = vtCounts(null);
  for(const v of Object.values(results || {})){
    const cat = v && v.category;
    c[cat in c ? cat : 'undetected']++;
  }
  return c;
}

// VT limpo = resumo e detalhes por engine batem, sem nenhuma detecção.
function vtPassedClean(vt){
  if(!vt?.stats || !vt.results || !Object.keys(vt.results).length) return false;
  const stats = vtCounts(vt.stats);
  if(!vtTotal(stats) || stats.malicious + stats.suspicious > 0) return false;
  const details = vtCountsFromResults(vt.results);
  return VT_CATEGORIES.every(k => stats[k] === details[k]);
}

function localScanReason(f){
  if(f.size > VT_FILE_LIMIT_BYTES) return 'acima de 650 MiB (limite do VT)';
  const s = f.vt?.stats;
  if(s && (s.malicious||0)+(s.suspicious||0) > 0) return 'VT acusou detecção';
  if(!s) return f.vt?.error ? 'VT sem resultado' : 'VT não consultado';
  return 'VT sem detalhes por engine ou resumo divergente';
}

// Um resultado limpo do VT dispensa o scan local, inclusive se ele já estava na fila.
function applyVtResult(f){
  if(!vtPassedClean(f.vt) || f.size > VT_FILE_LIMIT_BYTES) return;
  if(f.local && !f.local.queued) return;
  if(f.local?.queued){
    const i = scanQueue.findIndex(j=>j.id===f.id);
    if(i < 0) return;
    scanQueue.splice(i,1)[0].resolve();
    queuedScanIds.delete(f.id);
  }
  f.local = { skipped:true, viaVT:true, id:f.id };
  if(isSelecting) pendingRender=true; else render();
}

function updateRowProgress(id){
  // Atualiza só a barra do row sem recriar tabela (preserva seleção)
  const entry = files.find(x=>x.id===id);
  if(!entry) return;
  const row = document.querySelector(`tr[data-fid="${id}"]`);
  if(!row) return;
  const fill = row.querySelector('.progress-fill');
  if(fill && entry.progress!=null) fill.style.width = Math.round(entry.progress*100)+'%';
  const status = row.querySelector('.hashing-status');
  if(status && entry.progress!=null) status.textContent = hashProgressText(entry);
  const localFill = row.querySelector('.local-progress');
  if(localFill && entry.local?.uploadProgress!=null) localFill.style.width = Math.round(entry.local.uploadProgress*100)+'%';
  const localStatus = row.querySelector('.local-status');
  if(localStatus && entry.local?.startTime){
    const elapsed = ((Date.now()-entry.local.startTime)/1000).toFixed(1);
    const pct = Math.round(entry.local.uploadProgress*100);
    const phase = pct<70 ? 'enviando' : (pct<95 ? 'scan' : 'fim');
    localStatus.textContent = `⏳ ${phase} ${elapsed}s`;
  }
}

function updateToolbar(){
  const done = files.filter(f=>f.hash).length;
  countEl.textContent = files.length===0 ? 'Nenhum arquivo na custódia' : `${files.length} na bandeja • ${done} com hash`;
  clearBtn.disabled = files.length===0;
  copyAllBtn.disabled = done===0;
  openAllVtBtn.disabled = done===0;
  checkAllApiBtn.disabled = done===0;
  scanAllLocalBtn.disabled = done===0;
}

function vtStatsLine(stats){
  const c = vtCounts(stats);
  return `${c.undetected+c.harmless} limpos • ${c.malicious} mal • ${c.suspicious} sus • ${c.timeout+c.failure+c['confirmed-timeout']} timeout • ${c['type-unsupported']} não suportado`;
}

function vtBadgeCompact(stats){
  if(!stats) return '<span class="vt-badge vt-unknown">—</span>';
  const c = vtCounts(stats);
  const total = vtTotal(c);
  if(!total) return '<span class="vt-badge vt-unknown">—</span>';
  const detected = c.malicious+c.suspicious;
  if(detected>0) return `<span class="vt-badge ${detected>3?'vt-malicious':'vt-suspicious'}">${detected}/${total}</span>`;
  return `<span class="vt-badge vt-clean">✓ ${c.undetected+c.harmless}/${total}</span>`;
}

function localBadgeCompact(local){
  if(!local) return '<span class="vt-badge vt-unknown">—</span>';
  if(local.queued) return `<span class="vt-badge vt-unknown" title="${escapeHtml(local.reason||'na fila')}">na fila</span>`;
  if(local.unsupported) return '<span class="vt-badge vt-unknown">N/A</span>';
  if(local.skipped) return '<span class="vt-badge vt-unknown">VT</span>';
  if(local.loading){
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
  if(f.vt?.stats && ((f.vt.stats.malicious||0) + (f.vt.stats.suspicious||0)) > 0) return 'yellow';
  if(f.local?.error || f.local?.complete === false) return 'yellow';
  if(f.hash) return 'green';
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
  if(f.vt?.loading) return '<span class="status hashing">⏳</span>';
  if(f.vt?.error) return `<span class="status" title="${escapeHtml(f.vt.error)}">❌</span>`;
  if(f.vt?.stats) return vtBadgeCompact(f.vt.stats);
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
    const entries = Object.entries(results);
    const allMal = entries.filter(([,v])=>v.category==='malicious');
    const allSusp = entries.filter(([,v])=>v.category==='suspicious');
    const allTimeout = entries.filter(([,v])=>v.category==='timeout' || v.category==='confirmed-timeout');
    const allUnsup = entries.filter(([,v])=>v.category==='type-unsupported' || (v.result||'').toLowerCase().includes('unable to process'));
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
    if(!allMal.length && !allSusp.length && !allTimeout.length && !allUnsup.length && !allFail.length){
      html += `<div style="color:var(--muted)">Nenhum engine marcou como malicioso — ${clean} passaram limpos.</div>`;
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
  if(local.unsupported) return '<span class="vt-badge vt-unknown">— N/A</span><div class="vt-detail">Scan local não aceita arquivos acima de 10 GiB.</div>';
  if(local && local.skipped) return '<span class="vt-badge vt-unknown" style="opacity:0.7">— VT usado</span><div class="vt-detail">Scan local não necessário (VT OK)</div>';
  if(local.loading){
    const elapsed = local.startTime ? ((Date.now()-local.startTime)/1000).toFixed(1) : '0.0';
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
  if((f.vt?.stats?.malicious||0) + (f.vt?.stats?.suspicious||0) > 0) return 'detectado';
  if(f.local?.unsupported) return 'scan local indisponível (>10 GiB)';
  if(f.local?.error || f.local?.complete === false) return 'parcial';
  if(f.local?.skipped) return 'VT usado';
  if(f.hash) return 'pronto';
  return 'aguardando';
}

function vtDetailBlock(f){
  const stats = f.vt?.stats;
  let body = '';
  if(!f.hash){
    body = `<div class="detail-empty">${f.status==='error'?'Hash não gerado.':'Aguardando hash.'}</div>`;
  } else if(f.vt?.loading){
    body = '<div class="status hashing">⏳ consultando VirusTotal…</div>';
  } else if(f.vt?.error){
    body = `<div class="detail-warn">${escapeHtml(f.vt.error)}</div>`;
  } else if(!stats){
    body = '<div class="detail-empty">Sem resultado do VT.</div>';
  } else {
    body = `<div class="detail-stats">${vtStatsLine(stats)}</div>
      ${vtLogsHtml(stats, f.vt.results)}
      <div class="vt-detail"><a href="https://www.virustotal.com/gui/file/${f.hash}" target="_blank" rel="noopener noreferrer">abrir no VT ↗</a>${f.vt.date ? ` • ${new Date(f.vt.date*1000).toLocaleDateString('pt-BR')}` : ''}</div>`;
  }
  return `<section class="detail-card">
    <div class="detail-card-head"><b>VirusTotal</b>${vtBadgeCompact(stats)}</div>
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
    <div class="detail-card-head"><b>Scan local</b>${localBadgeCompact(f.local)}</div>
    ${body}${signatures}
  </section>`;
}

function renderInspector(f){
  if(!f){
    inspector.innerHTML = '<div class="empty-state"><span>⬢</span><b>Nenhum arquivo selecionado</b>Clique em uma linha para ver os detalhes.</div>';
    return;
  }
  const hash = f.hash || '';
  const canVT = !!hash;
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
        ${hash ? `<button class="btn-sm" onclick="checkOne('${f.id}')">API</button>` : ''}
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

function render(){
  if(isSelecting){ pendingRender=true; updateToolbar(); return; }
  if(files.length===0){
    selectedId = null;
    tbody.innerHTML='<tr><td colspan="5"><div class="empty-state"><span>⬢</span><b>Bandeja vazia</b>Solte arquivos acima. Hash local + VT + ClamAV/YARA. Fechar limpa tudo.<br><span style="font-family:ui-monospace,Consolas,monospace;font-size:11px;color:var(--muted);margin-top:8px;display:inline-block;border:1px dashed var(--border);padding:4px 8px;border-radius:999px">01 Hash → 02 Verify → 03 Scan</span></div></td></tr>';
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
    const select = () => selectFile(tr.dataset.fid);
    tr.addEventListener('click', select);
    tr.addEventListener('keydown', e => {
      if(e.key==='Enter' || e.key===' '){ e.preventDefault(); select(); }
    });
  });
  renderInspector(files.find(f=>f.id===selectedId));
  updateToolbar();
}

async function computeSha256(file, onProgress){
  if(file.size < 50 * 1024 * 1024){
    try{
      const buf = await file.arrayBuffer();
      const hashBuf = await crypto.subtle.digest('SHA-256', buf);
      if(onProgress) onProgress(1, file.size);
      return Array.from(new Uint8Array(hashBuf)).map(b=>b.toString(16).padStart(2,'0')).join('');
    }catch(e){ console.warn("Web Crypto falhou, streaming:", e); }
  }
  const chunkSize = 4 * 1024 * 1024;
  const chunks = Math.ceil(file.size / chunkSize);
  const lib = (typeof window !== 'undefined' && window.sha256) ? window.sha256 : (typeof sha256 !== 'undefined' ? sha256 : null);
  const hasher = (lib && lib.create) ? lib.create() : null;
  if(!hasher) throw new Error("lib sha256 não carregada");
  for(let i=0;i<chunks;i++){
    const start = i * chunkSize;
    const end = Math.min(start + chunkSize, file.size);
    const slice = file.slice(start, end);
    const buf = await slice.arrayBuffer();
    hasher.update(new Uint8Array(buf));
    if(onProgress) onProgress((i+1)/chunks, end);
    if(i % 4 === 0) await new Promise(r=>setTimeout(r, 0));
  }
  return hasher.hex();
}

// VT serial (rate limit); o hash do próximo arquivo roda durante a espera.
let vtChain = Promise.resolve();
let vtCooldownUntil = 0;

async function finishVt(e){
  const key = apiKeyInput.value.trim();
  if(key){ await checkOne(e.id); } else { await scrapeVTOne(e.id); }
  const cur = files.find(x=>x.id===e.id);
  if(!cur) return;
  if(cur.vt?.rateLimited){
    vtCooldownUntil = Date.now() + (cur.vt.retryAfter || 60) * 1000;
    if(!e._vtRetried){
      e._vtRetried = true;
      queueVt(e);
      return;
    }
  }
  const clean = vtPassedClean(cur.vt);
  if(clean && e.size <= VT_FILE_LIMIT_BYTES){
    if(!cur.local){
      cur.local = { skipped:true, viaVT:true, id:e.id };
      if(isSelecting) pendingRender=true; else render();
    }
  } else if(e.size <= MAX_LOCAL_UPLOAD_BYTES){
    enqueueScan(e.id);
  } else {
    cur.local = { unsupported: true, reason: 'acima de 10 GiB', id: e.id };
    if(isSelecting) pendingRender=true; else render();
  }
}

function queueVt(e){
  vtChain = vtChain.then(async ()=>{
    const wait = vtCooldownUntil - Date.now();
    if(wait > 0) await new Promise(r=>setTimeout(r, wait));
    return finishVt(e);
  }).catch(err=>console.error('VT erro', e.name, err));
  return vtChain;
}

async function addFiles(list){
  const news = Array.from(list).map(file=>({ id:Math.random().toString(36).slice(2)+Date.now(), name:file.name, size:file.size, fileObj:file, rawFile: file, hash:null, status:'hashing', progress:0, hashed:0, vt:null, local:null }));
  // >650 MiB primeiro (scan local não pode esperar o VT); o resto do menor para o maior.
  const isBig = f => f.size > VT_FILE_LIMIT_BYTES;
  news.sort((a,b)=> (isBig(b)-isBig(a)) || (a.size-b.size));
  files.push(...news);
  files.sort((a,b)=>a.size-b.size);
  if(!selectedId && news.length) selectedId = files[0].id;
  render();
  for(const e of news){
    try{
      e.hash = await computeSha256(e.fileObj, (p, hashed)=>{
        e.progress = p; e.hashed = hashed;
        if(isSelecting){
          updateRowProgress(e.id);
        } else if(!e._lastRender || Date.now() - e._lastRender > 200){
          e._lastRender = Date.now();
          // se estiver selecionando, não recria tabela
          if(isSelecting) updateRowProgress(e.id); else render();
        } else {
          // atualização leve sem recriar
          updateRowProgress(e.id);
        }
      });
      e.status='done'; e.progress=1;
    }catch(err){ console.error("hash erro", e.name, err); e.status='error'; e.error = err.message || 'falha'; }
    delete e.fileObj;
    if(isSelecting){ pendingRender=true; } else { render(); }
    if(e.status==='done'){
      // Acima do limite do VT, o scan local não espera a consulta ao VT.
      if(e.size > VT_FILE_LIMIT_BYTES && e.size <= MAX_LOCAL_UPLOAD_BYTES) enqueueScan(e.id);
      // O hash do próximo roda enquanto este consulta o VT.
      queueVt(e);
    }
  }
}

const SCAN_CONCURRENCY = 2;
const scanQueue = [];
const queuedScanIds = new Set();
let activeScans = 0;

function pumpScanQueue(){
  while(activeScans < SCAN_CONCURRENCY && scanQueue.length){
    const job = scanQueue.shift();
    activeScans++;
    scanLocal(job.id).catch(err=>console.error("scanLocal erro", err)).finally(()=>{
      activeScans--;
      queuedScanIds.delete(job.id);
      job.resolve();
      pumpScanQueue();
    });
  }
}

function enqueueScan(id){
  if(queuedScanIds.has(id)) return Promise.resolve();
  const entry = files.find(x=>x.id===id);
  if(!entry) return Promise.resolve();
  if(!entry.rawFile){
    showToast(`❌ Arquivo ${entry.name} precisa ser re-selecionado`);
    return Promise.resolve();
  }
  if(entry.size > MAX_LOCAL_UPLOAD_BYTES){
    entry.local = { unsupported: true, reason: 'acima de 10 GiB', id: id };
    if(isSelecting) pendingRender = true; else render();
    return Promise.resolve();
  }
  if(entry.local?.loading) return Promise.resolve();
  queuedScanIds.add(id);
  entry.local = { queued: true, reason: localScanReason(entry), id: id };
  if(isSelecting) pendingRender = true; else render();
  return new Promise(resolve=>{
    const big = entry.size > VT_FILE_LIMIT_BYTES ? 1 : 0;
    scanQueue.push({id, size: entry.size, big, resolve});
    // >650 MiB fura a fila; o resto do menor para o maior.
    scanQueue.sort((a,b)=> (b.big-a.big) || (a.size-b.size));
    pumpScanQueue();
  });
}

async function scanLocal(id){
  const f = files.find(x=>x.id===id);
  if(!f || !f.rawFile) {
    const ff = files.find(x=>x.id===id);
    if(!ff) return;
    if(!ff.rawFile){ showToast(`❌ Arquivo ${ff.name} precisa ser re-selecionado`); return; }
  }
  const file = files.find(x=>x.id===id).rawFile;
  if(!file) return;
  const entry = files.find(x=>x.id===id);
  if(entry.local?.loading) return;
  entry.local = { loading: true, uploadProgress: 0, startTime: Date.now(), size: file.size, id: id };
  if(isSelecting) pendingRender=true; else render();
  const timer = setInterval(()=>{
    if(!entry.local?.loading){ clearInterval(timer); return; }
    if(isSelecting) updateRowProgress(id);
    else render();
  }, 200);
  try{
    const xhr = new XMLHttpRequest();
    const prom = new Promise((resolve, reject)=>{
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
          if(isSelecting) updateRowProgress(id); else render();
        }
      };
      xhr.upload.onload = ()=>{
        entry.local.uploadProgress = 0.85;
        if(isSelecting) updateRowProgress(id); else render();
      };
      xhr.send(file);
    });
    const result = await prom;
    clearInterval(timer);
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
  if(isSelecting) pendingRender=true; else render();
}

async function scanAllLocal(){
  const targets = files.filter(x=>x.hash && x.rawFile);
  await Promise.all(targets.map(f=>enqueueScan(f.id)));
}

function openVTIncognito(hash){
  const url = `https://www.virustotal.com/gui/file/${hash}`;
  // Abre fallbackWin SINCRONAMENTE para preservar gesto (popup blocker)
  // Se server responder OK, fechamos o fallback e usamos server (Python --incognito)
  let fallbackWin = null;
  try{ fallbackWin = window.open('about:blank', '_blank'); }catch(e){ fallbackWin=null; }
  // Tenta server
  fetch(`/open?hash=${hash}`, {method:'GET'}).then(async res=>{
    if(res.ok){
      const j=await res.json().catch(()=>({}));
      if(fallbackWin && !fallbackWin.closed) try{ fallbackWin.close(); }catch(e){}
      showToast(`✅ Anônimo via server!<br><span style="opacity:0.7">${j.status||'ok'}</span>`);
      navigator.clipboard.writeText(url).catch(()=>{});
    } else {
      if(fallbackWin && !fallbackWin.closed){ fallbackWin.location.href = url; }
      else { window.open(url, '_blank', 'noopener,noreferrer'); }
      navigator.clipboard.writeText(url).catch(()=>{});
      showToast(`🔗 Aberto VT (fallback)`);
    }
  }).catch(()=>{
    if(fallbackWin && !fallbackWin.closed){ fallbackWin.location.href = url; }
    else {
      const win2 = window.open(url, '_blank', 'noopener,noreferrer');
      if(!win2) showToast('⚠️ Popup bloqueado! Permita popups ou copie o hash.');
    }
    navigator.clipboard.writeText(url).catch(()=>{});
  });
  // Se fetch demorar >1.2s e fallbackWin ainda em about:blank, assume server OFF e navega
  setTimeout(()=>{
    try{
      if(fallbackWin && !fallbackWin.closed && fallbackWin.location.href==='about:blank'){
        // ainda não navegou e server não respondeu rápido, deixa para fetch resolver
        // mas se fetch já falhou, fallback já navegou
      }
    }catch(e){}
  }, 1200);
}
function openAllVTIncognito(){
  // Para múltiplos, usa server sequencial (não precisa gesto) — abre via Python, não via window
  fetch(`/ping`).then(r=>{
    if(r.ok){
      (async()=>{
        for(const f of files.filter(x=>x.hash)){
          try{ await fetch(`/open?hash=${f.hash}`); }catch(e){}
          await new Promise(rr=>setTimeout(rr, 400));
        }
        showToast(`✅ ${files.filter(f=>f.hash).length} links em anônimo via server!`);
      })();
    } else { throw new Error(); }
  }).catch(()=>{
    // Fallback: precisa gesto, mas para múltiplos o browser bloqueia de qualquer jeito — copia links
    const hashes = files.filter(f=>f.hash).map(f=>`https://www.virustotal.com/gui/file/${f.hash}`).join('\n');
    navigator.clipboard.writeText(hashes).catch(()=>{});
    // Tenta abrir um por um com delay para não ser bloqueado
    let i=0;
    const openNext = ()=>{
      if(i>=files.length) return;
      const f=files.filter(x=>x.hash)[i++];
      if(f) window.open(`https://www.virustotal.com/gui/file/${f.hash}`, '_blank', 'noopener,noreferrer');
      if(i<files.length) setTimeout(openNext, 300);
    };
    openNext();
    showToast(`🔗 Server OFF — links copiados! Cole no VT.`);
  });
}
async function fetchVT(hash, apiKey){
  const res = await fetch(`https://www.virustotal.com/api/v3/files/${hash}`, { headers: { 'x-apikey': apiKey } });
  if(res.status===404){ throw new Error('Não encontrado no VT (nunca enviado)'); }
  if(res.status===429) throw new Error('Rate limit (4/min)');
  if(res.status===401) throw new Error('API key inválida');
  if(!res.ok) throw new Error(`VT erro ${res.status}`);
  const data = await res.json();
  const a = data.data.attributes;
  return { stats: a.last_analysis_stats, results: a.last_analysis_results, date: a.last_analysis_date };
}
async function scrapeVTOne(id){
  const f = files.find(x=>x.id===id);
  if(!f?.hash) return;
  f.vt = { loading:true, via:'playwright' }; render();
  try{
    const res = await fetch(`/vt-scrape?hash=${f.hash}`);
    const data = await res.json();
    if(!res.ok || data.error && !data.stats){
      const err = new Error(data.error || `HTTP ${res.status}`);
      err.rateLimited = !!data.rate_limited;
      err.retryAfter = data.retry_after;
      throw err;
    }
    if(data.stats){
      f.vt = { loading:false, stats: data.stats, results: data.results, date: null, via:'playwright', time_ms: data.time_ms };
      applyVtResult(f);
    } else {
      throw new Error(data.error||'Sem stats');
    }
  }catch(e){
    const base = e.message || 'erro';
    const msg = /API key/i.test(base) ? base : `${base}. Use API key em Config para confiável.`;
    f.vt = { loading:false, error: msg, rateLimited: !!e.rateLimited, retryAfter: e.retryAfter };
  }
  render();
}
async function checkOne(id){
  const f = files.find(x=>x.id===id);
  if(!f?.hash) return;
  const key = apiKeyInput.value.trim();
  if(!key){ showToast('Cole API key em Config → VirusTotal'); document.querySelector('[data-tab="config"]').click(); return; }
  f.vt = { loading:true }; render();
  try{ const r = await fetchVT(f.hash, key); f.vt = { loading:false, stats: r.stats, results: r.results, date: r.date }; applyVtResult(f); }catch(e){ f.vt = { loading:false, error: e.message, rateLimited:/rate limit/i.test(e.message), retryAfter:60 }; }
  render();
}
async function checkAllViaApi(){
  const key = apiKeyInput.value.trim();
  if(!key){ showToast('Cole API key em Config'); document.querySelector('[data-tab="config"]').click(); return; }
  for(const f of files.filter(x=>x.hash)){
    f.vt = { loading:true }; render();
    try{ const r = await fetchVT(f.hash, key); f.vt = { loading:false, stats: r.stats, results: r.results, date: r.date }; applyVtResult(f); }catch(e){
      f.vt = { loading:false, error: e.message };
      if(e.message.includes('Rate limit')){ render(); await new Promise(r=>setTimeout(r, 16000)); continue; }
    }
    render(); await new Promise(r=>setTimeout(r, 16000));
  }
}

// Tabs
document.querySelectorAll('.nav button').forEach(btn=>{
  btn.addEventListener('click', ()=>{
    document.querySelectorAll('.nav button').forEach(b=>{b.classList.remove('active'); b.setAttribute('aria-selected','false')});
    btn.classList.add('active'); btn.setAttribute('aria-selected','true');
    document.querySelectorAll('.view').forEach(v=>v.classList.remove('active'));
    document.getElementById('view-'+btn.dataset.tab).classList.add('active');
  });
});
// Help modal
const helpModal = document.getElementById('helpModal');
document.getElementById('helpBtn').addEventListener('click', ()=>{ helpModal.classList.add('open'); helpModal.setAttribute('aria-hidden','false'); });
document.getElementById('closeHelp').addEventListener('click', ()=>{ helpModal.classList.remove('open'); helpModal.setAttribute('aria-hidden','true'); });
helpModal.addEventListener('click', (e)=>{ if(e.target===helpModal){ helpModal.classList.remove('open'); }});
document.addEventListener('keydown', (e)=>{ if(e.key==='Escape' && helpModal.classList.contains('open')) helpModal.classList.remove('open'); });

// Events
pickBtn.addEventListener('click', ()=>fileInput.click());
dropZone.addEventListener('click', (e)=>{
  if(e.target===dropZone || e.target.closest('.drop-icon') || e.target.closest('.title') || e.target.closest('.subtitle')) fileInput.click();
});
dropZone.addEventListener('keydown', (e)=>{ if(e.key==='Enter'||e.key===' ') { e.preventDefault(); fileInput.click(); }});
fileInput.addEventListener('change', ()=>{ if(fileInput.files.length){ addFiles(fileInput.files); fileInput.value=''; }});
['dragenter','dragover'].forEach(ev=>dropZone.addEventListener(ev, e=>{ e.preventDefault(); dropZone.classList.add('dragover'); }));
['dragleave','drop'].forEach(ev=>dropZone.addEventListener(ev, e=>{ e.preventDefault(); dropZone.classList.remove('dragover'); }));
dropZone.addEventListener('drop', e=>{ if(e.dataTransfer.files.length) addFiles(e.dataTransfer.files); });
clearBtn.addEventListener('click', ()=>{ files=[]; selectedId=null; render(); });
copyAllBtn.addEventListener('click', async ()=>{
  const text = files.filter(f=>f.hash).map(f=>`${f.name}  ${f.hash}`).join('\n');
  await navigator.clipboard.writeText(text);
  const o=copyAllBtn.textContent; copyAllBtn.textContent='✓ Copiado!'; setTimeout(()=>copyAllBtn.textContent=o,1500);
});
openAllVtBtn.addEventListener('click', openAllVTIncognito);
checkAllApiBtn.addEventListener('click', checkAllViaApi);
scanAllLocalBtn.addEventListener('click', scanAllLocal);
window.scanLocal = enqueueScan;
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
      txt.textContent = 'Servidor ON — VT anonimo e Scan Local ativos';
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
    const clam = j.clamav_available ? '✅ ClamAV OK' : '❌ ClamAV OFF';
    const yara = j.yara_available ? (j.yara_rules_available ? '✅ YARA OK' : '⚠️ YARA sem regras') : '❌ YARA OFF';
    localHealthEl.textContent = `${clam} • ${yara} — Scan Local sempre ativo`;
    localHealthEl.style.color = (j.clamav_available || j.yara_available) ? 'var(--accent)' : 'var(--red)';
    if(localHealthText){
      const db = j.clamav_db ? `DB: ${j.clamav_db}` : '';
      localHealthText.textContent = `${clam} • ${yara}`;
      localHealthDetail.textContent = db;
      localDot.className = 'status-dot ' + ((j.clamav_available||j.yara_available)?'on':'off');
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
window.addEventListener('beforeunload', ()=>{ files=[]; selectedId=null; if(apiKeyInput) apiKeyInput.value=''; });
window.addEventListener('paste', e=>{ const fs=e.clipboardData?.files; if(fs?.length) addFiles(fs); });