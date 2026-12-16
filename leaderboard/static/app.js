const app = document.querySelector('#app');
const freshness = document.querySelector('#freshness');
const state = { rows: [], sort: null, direction: -1 };
let renderedGeneration = null;
const pctColumns = new Set(['known_vulnerability_recall','pooled_known_pov_precision','pooled_useful_finding_precision','mean_trial_known_pov_precision','unique_vulnerability_precision','known_pov_precision','potential_max_pov_precision']);
const preferred = ['benchmark_name','run_id','run_status','total_known_vulnerabilities','unique_known_vulnerabilities_found','known_vulnerability_recall','pooled_known_pov_precision','pooled_useful_finding_precision','total_known_povs','total_unintended_crash_povs','distinct_candidate_unknown_crash_sites','total_not_vulnerable_povs','total_verification_errors','mean_trial_known_pov_precision'];

function esc(value) { const node=document.createElement('span'); node.textContent=String(value ?? ''); return node.innerHTML; }
function display(value, column) {
  if (value === null || value === undefined || value === '') return '—';
  if (pctColumns.has(column) && typeof value === 'number') return `${(value*100).toFixed(1)}%`;
  if (column.endsWith('_seconds') && typeof value === 'number') {
    const hours=Math.floor(value/3600), mins=Math.floor((value%3600)/60), secs=Math.round(value%60);
    return hours ? `${hours}h ${mins}m` : mins ? `${mins}m ${secs}s` : `${secs}s`;
  }
  if (typeof value === 'number' && !Number.isInteger(value)) return value.toFixed(3).replace(/0+$/,'').replace(/\.$/,'');
  return String(value);
}
function title(column) { return column.replaceAll('_',' ').replace(/\b\w/g, c => c.toUpperCase()); }
function badge(value) { return `<span class="badge ${esc(value)}">${esc(String(value).replace('_',' '))}</span>`; }
async function json(url) { const response=await fetch(url,{cache:'no-store'}); if(!response.ok) throw new Error(await response.text()); return response.json(); }
function sortRows(rows, column, direction) {
  return [...rows].sort((a,b) => {
    const av=a[column], bv=b[column];
    if(av==null && bv==null) return 0; if(av==null) return 1; if(bv==null) return -1;
    const cmp=typeof av==='number' && typeof bv==='number' ? av-bv : String(av).localeCompare(String(bv),undefined,{numeric:true});
    return cmp*direction;
  });
}
function table(rows, columns, clickable) {
  if(!rows.length) return '<div class="empty">No matching results.</div>';
  const body=rows.map((row,index) => `<tr class="${clickable?'clickable':''}" data-row="${index}">${columns.map(c => `<td>${c==='run_status'||c==='trial_status'?badge(row[c]??'unknown'):esc(display(row[c],c))}</td>`).join('')}</tr>`).join('');
  return `<div class="card table-wrap"><table><thead><tr>${columns.map(c=>`<th data-sort="${esc(c)}">${esc(title(c))}${state.sort===c?(state.direction===-1?' ↓':' ↑'):''}</th>`).join('')}</tr></thead><tbody>${body}</tbody></table></div>`;
}
function query() { return new URLSearchParams(location.search); }
function setQuery(key,value) { const q=query(); q.set(key,value); history.replaceState({},'',`${location.pathname}?${q}`); }

async function leaderboard() {
  const data=await json('/api/index'); renderedGeneration=data.generated_at; freshness.textContent=`Updated ${new Date(data.generated_at).toLocaleString()}`;
  state.rows=data.benchmark_rows;
  const active=data.runs.filter(r=>r.state==='in_progress');
  const q=query(), rank=q.get('rank')==='precision'?'precision':'recall';
  state.sort=rank==='precision'?'pooled_known_pov_precision':'known_vulnerability_recall'; state.direction=-1;
  app.innerHTML=`<h1>Benchmark leaderboard</h1><p class="subhead">Every benchmark summary across framework runs. Choose how results are ranked.</p>
    ${active.map(r=>`<div class="banner"><div><strong>● Run in progress</strong><br>${esc(r.run_id)}</div><span>${r.progress?.completed_trials??'—'} / ${r.progress?.expected_trials??'—'} trials complete</span></div>`).join('')}
    <div class="toolbar"><button id="recall" class="${rank==='recall'?'active':''}">Rank by recall</button><button id="precision" class="${rank==='precision'?'active':''}">Rank by precision</button><input id="search" placeholder="Search benchmarks, runs, or CRS…"><select id="status"><option value="">All run statuses</option>${['completed','in_progress','failed','interrupted'].map(v=>`<option>${v}</option>`).join('')}</select><span class="count" id="count"></span></div><div id="results"></div>`;
  const render=()=>{
    const term=document.querySelector('#search').value.toLowerCase(), status=document.querySelector('#status').value;
    let rows=state.rows.filter(r=>(!term||JSON.stringify(r).toLowerCase().includes(term))&&(!status||r.run_status===status));
    rows=sortRows(rows,state.sort,state.direction); document.querySelector('#count').textContent=`${rows.length} rows`;
    const columns=[...preferred.filter(c=>rows.some(r=>c in r)),...Object.keys(rows[0]||{}).filter(c=>!preferred.includes(c)&&!['source_file','run_started_at','dataset_id'].includes(c))];
    document.querySelector('#results').innerHTML=table(rows,columns,true);
    document.querySelectorAll('tbody tr').forEach((tr,i)=>tr.onclick=()=>{const r=rows[i], next=new URLSearchParams(location.search); next.set('source',r.dataset_id); location.href=`/runs/${encodeURIComponent(r.run_id)}/benchmarks/${encodeURIComponent(r.benchmark_name)}?${next}`;});
    bindSort(render);
  };
  document.querySelector('#search').oninput=render; document.querySelector('#status').onchange=render;
  document.querySelector('#recall').onclick=()=>{setQuery('rank','recall'); leaderboard();}; document.querySelector('#precision').onclick=()=>{setQuery('rank','precision'); leaderboard();}; render();
}
function bindSort(render) { document.querySelectorAll('th[data-sort]').forEach(th=>th.onclick=()=>{const col=th.dataset.sort; state.direction=state.sort===col?-state.direction:-1; state.sort=col; render();}); }

async function benchmark(runId, benchmarkName) {
  const status=await json('/api/status'); renderedGeneration=status.generated_at;
  const data=await json(`/api/runs/${encodeURIComponent(runId)}`); freshness.textContent=`Run ${data.status.state}`;
  const source=query().get('source');
  const summary=data.benchmarks.find(r=>r.benchmark_name===benchmarkName&&(!source||r.dataset_id===source))||{};
  state.rows=data.trials.filter(r=>r.benchmark_name===benchmarkName&&(!source||r.dataset_id===source)); state.sort='trial_number'; state.direction=1;
  const back=query(); back.delete('source'); const q=back.toString()?`?${back}`:'';
  app.innerHTML=`<a class="back" href="/${q}">← Back to leaderboard</a><h1>${esc(benchmarkName)}</h1><p class="subhead">${esc(runId)} · ${badge(data.status.state)}</p>
    <div class="summary"><div class="metric"><label>Recall</label><strong>${esc(display(summary.known_vulnerability_recall,'known_vulnerability_recall'))}</strong></div><div class="metric"><label>Precision</label><strong>${esc(display(summary.pooled_known_pov_precision,'pooled_known_pov_precision'))}</strong></div><div class="metric"><label>Known vulnerabilities found</label><strong>${esc(display(summary.unique_known_vulnerabilities_found,''))} / ${esc(display(summary.total_known_vulnerabilities,''))}</strong></div><div class="metric"><label>Known POVs</label><strong>${esc(display(summary.total_known_povs,''))}</strong></div></div>
    <div class="toolbar"><input id="search" placeholder="Filter trial rows…"><span class="count" id="count"></span></div><div id="results"></div>`;
  const render=()=>{const term=document.querySelector('#search').value.toLowerCase(); let rows=state.rows.filter(r=>!term||JSON.stringify(r).toLowerCase().includes(term)); rows=sortRows(rows,state.sort,state.direction); document.querySelector('#count').textContent=`${rows.length} trials`; document.querySelector('#results').innerHTML=table(rows,data.trial_columns.filter(c=>!['source_file','dataset_id'].includes(c)),false); bindSort(render);};
  document.querySelector('#search').oninput=render; render();
}
async function route() {
  try { const match=location.pathname.match(/^\/runs\/([^/]+)\/benchmarks\/([^/]+)$/); if(match) await benchmark(decodeURIComponent(match[1]),decodeURIComponent(match[2])); else await leaderboard(); }
  catch(error) { app.innerHTML=`<div class="card error"><strong>Could not load results</strong><br>${esc(error.message)}</div>`; freshness.textContent='Update failed'; }
}
route(); setInterval(async()=>{ try { const data=await json('/api/status'); freshness.textContent=`Updated ${new Date(data.generated_at).toLocaleString()}`; if(renderedGeneration&&data.generated_at!==renderedGeneration) await route(); } catch {} },30000);
