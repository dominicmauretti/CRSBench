const app = document.querySelector('#app');
const freshness = document.querySelector('#freshness');
const benchmarkNav = document.querySelector('#benchmark-nav');
const drawerRoot = document.querySelector('#drawer-root');
const tooltip = document.querySelector('#tooltip');

const METRICS = {
  found: 'unique_known_vulnerabilities_found', total: 'total_known_vulnerabilities',
  povs: 'total_povs_discovered', knownPovs: 'known_pov_count', verified: 'verified_non_error_pov_count',
  runtime: 'run_duration_seconds', build: 'build_duration_seconds', first: 'time_to_first_known_vulnerability_seconds'
};
const state = { data: null, filters: {}, systems: [], sort: 'recall', direction: -1, page: 1, pageSize: 25, hidden: new Set() };

const esc = value => { const node=document.createElement('span'); node.textContent=String(value ?? ''); return node.innerHTML; };
const attr = value => esc(value).replaceAll('"','&quot;').replaceAll("'",'&#39;');
const slug = value => String(value||'unknown').toLowerCase().replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'');
const num = value => typeof value === 'number' && Number.isFinite(value) ? value : null;
const sum = (rows,key) => rows.reduce((n,row) => n + (num(row[key]) ?? 0), 0);
const values = (rows,key) => rows.map(row=>num(row[key])).filter(value=>value!==null);
const mean = (rows,key) => { const found=values(rows,key); return found.length ? found.reduce((a,b)=>a+b,0)/found.length : null; };
const ratio = (a,b) => b > 0 ? a/b : null;
const pct = value => value===null ? '—' : `${(value*100).toFixed(1)}%`;
const decimal = (value,digits=2) => value===null ? '—' : value.toFixed(digits).replace(/\.0+$|(?<=\.[0-9])0+$/,'');
const duration = value => {
  if(value===null) return '—'; const rounded=Math.round(value), h=Math.floor(rounded/3600), m=Math.floor((rounded%3600)/60), s=rounded%60;
  return h ? `${h}h ${m}m` : m ? `${m}m ${s}s` : `${s}s`;
};
const title = value => String(value).replaceAll('_',' ').replace(/\b\w/g,c=>c.toUpperCase());
const label = system => `${system.crs} · ${system.model}`;
const statusClass = value => ['completed','failed','timed_out'].includes(value) ? value : 'unknown';

function aggregate(trials) {
  const groups=new Map();
  for(const trial of trials) { const key=trial.system_id; if(!groups.has(key)) groups.set(key,[]); groups.get(key).push(trial); }
  return [...groups.entries()].map(([id,rows]) => {
    const completed=rows.filter(row=>row.trial_status==='completed').length;
    const known=sum(rows,METRICS.knownPovs), verified=sum(rows,METRICS.verified);
    const first=values(rows,METRICS.first);
    return {
      id, crs:rows[0].crs, model:rows[0].model, trials:rows,
      totalTrials:rows.length, completed, failed:rows.filter(r=>r.trial_status==='failed').length,
      timedOut:rows.filter(r=>r.trial_status==='timed_out').length,
      failureRate:ratio(rows.filter(r=>r.trial_status==='failed').length,rows.length), recall:ratio(sum(rows,METRICS.found),sum(rows,METRICS.total)),
      avgKnown:mean(rows,METRICS.found), avgPovs:mean(rows,METRICS.povs), precision:ratio(known,verified),
      avgRuntime:mean(rows,METRICS.runtime), avgBuild:mean(rows,METRICS.build), bestFirst:first.length?Math.min(...first):null,
      benchmarkCount:new Set(rows.map(r=>r.benchmark_name)).size, harnessCount:new Set(rows.map(r=>r.harness_name)).size,
      runCount:new Set(rows.map(r=>r.run_id)).size
    };
  });
}

function compare(a,b) {
  const key=state.sort, direction=state.direction;
  let av=a[key], bv=b[key];
  if(av===null&&bv===null) return label(a).localeCompare(label(b)); if(av===null) return 1; if(bv===null) return -1;
  const result=typeof av==='string'?av.localeCompare(bv,undefined,{numeric:true}):av-bv;
  if(result) return result*direction;
  for(const tie of ['recall','precision']) { const d=(b[tie]??-1)-(a[tie]??-1); if(d) return d; }
  const failures=(a.failureRate??Infinity)-(b.failureRate??Infinity); if(failures)return failures;
  { const d=(b.avgKnown??-1)-(a.avgKnown??-1); if(d)return d; }
  const time=(a.bestFirst??Infinity)-(b.bestFirst??Infinity); return time||label(a).localeCompare(label(b));
}
function rankCompare(a,b) {
  for(const key of ['recall','precision']) {
    const difference=(b[key]??-1)-(a[key]??-1); if(difference)return difference;
  }
  { const difference=(a.failureRate??Infinity)-(b.failureRate??Infinity); if(difference)return difference; }
  { const difference=(b.avgKnown??-1)-(a.avgKnown??-1); if(difference)return difference; }
  const time=(a.bestFirst??Infinity)-(b.bestFirst??Infinity);
  return time||label(a).localeCompare(label(b));
}

function queryFilters() {
  const query=new URLSearchParams(location.search), result={};
  for(const key of ['benchmark','harness','status','crs','model','search']) if(query.get(key)) result[key]=query.get(key);
  return result;
}
function route() {
  if(window.__BENCHMARK_ID__)return {page:'benchmark',benchmark:window.__BENCHMARK_ID__};
  const match=location.pathname.match(/^\/benchmarks\/([^/]+)\/?$/);
  return match ? {page:'benchmark',benchmark:decodeURIComponent(match[1])} : {page:'home',benchmark:null};
}
function benchmarkById(id) { return state.data.benchmarks.find(item=>item.id===id); }
function renderNavigation(current) {
  benchmarkNav.innerHTML=window.__BENCHMARK_ID__?`<span class="offline-label">Offline benchmark snapshot</span>`:`<a href="/" class="${current.page==='home'?'active':''}">Home</a>${state.data.benchmarks.map(item=>`<a href="/benchmarks/${encodeURIComponent(item.id)}" class="${current.benchmark===item.id?'active':''}" title="${attr(item.id)}">${esc(item.display_name)}</a>`).join('')}`;
}
function saveFilters() {
  const query=new URLSearchParams(); Object.entries(state.filters).forEach(([k,v])=>{if(v)query.set(k,v)});
  history.replaceState({},'',query.toString()?`${location.pathname}?${query}`:location.pathname);
}
function filteredTrials() {
  const f=state.filters, current=route(), term=(f.search||'').toLowerCase();
  return state.data.trials.filter(row =>
    (!current.benchmark||row.benchmark_name===current.benchmark)&&(!f.harness||row.harness_name===f.harness)&&
    (!f.status||row.trial_status===f.status)&&(!f.crs||row.crs===f.crs)&&(!f.model||row.model===f.model)&&
    (!term||[row.experiment_name,row.crs_name,row.crs,row.model,row.benchmark_name,row.harness_name].some(v=>String(v||'').toLowerCase().includes(term)))
  );
}
function options(key) { const current=route(); return [...new Set(state.data.trials.filter(row=>!current.benchmark||row.benchmark_name===current.benchmark).map(row=>row[key]).filter(Boolean))].sort((a,b)=>String(a).localeCompare(String(b),undefined,{numeric:true})); }
function select(name,labelText,items) { return `<label class="filter"><span>${labelText}</span><select data-filter="${name}"><option value="">All ${labelText.toLowerCase()}</option>${items.map(v=>`<option value="${attr(v)}" ${state.filters[name]===v?'selected':''}>${esc(v)}</option>`).join('')}</select></label>`; }

function summaryCard(icon,labelText,value,detail,kind='purple') {
  return `<article class="stat-card ${kind}"><div class="stat-icon">${icon}</div><div><span>${labelText}</span><strong>${value}</strong><small>${esc(detail||'')}</small></div></article>`;
}
function safeLink(value) {
  const text=String(value||'');
  if(!text||text==='N/A')return null;
  if(/^https?:\/\//i.test(text))return text;
  const github=text.match(/^git@github\.com:(.+?)(?:\.git)?$/i);
  return github ? `https://github.com/${github[1].replace(/\.git$/,'')}` : null;
}
function benchmarkProfile(benchmark,trials) {
  const repo=safeLink(benchmark.repository), homepage=safeLink(benchmark.homepage);
  const language=String(benchmark.language||'Unknown').toUpperCase(), modes=(benchmark.run_modes||[]).map(v=>title(v)).join(' + ');
  return `<section class="benchmark-profile"><div class="profile-copy"><span class="eyebrow">BENCHMARK PROFILE</span><h1>${esc(benchmark.display_name)}</h1><code>${esc(benchmark.id)}</code><p>${language} ${modes?`· ${esc(modes)}`:''} benchmark evaluated across ${benchmark.trial_count} historical trials.</p><div class="profile-links">${homepage?`<a href="${attr(homepage)}" target="_blank" rel="noopener">Homepage ↗</a>`:''}${repo?`<a href="${attr(repo)}" target="_blank" rel="noopener">Repository ↗</a>`:''}${window.__BENCHMARK_ID__?'':`<button id="download-html" type="button">Download HTML ↓</button>`}</div></div><div class="profile-facts">
    <div><strong>${esc(benchmark.unique_cpvs??'—')}</strong><span>Known CPVs</span></div><div><strong>${esc(benchmark.total_harnesses??benchmark.evaluated_harnesses??'—')}</strong><span>Total harnesses</span></div><div><strong>${esc(benchmark.vulnerable_harnesses??'—')}</strong><span>Vulnerable harnesses</span></div><div><strong>${language}</strong><span>Code type</span></div><div><strong>${esc(benchmark.type??modes??'—')}</strong><span>Benchmark type</span></div><div><strong>${esc(benchmark.patches??'—')}</strong><span>Reference patches</span></div>
  </div></section>`;
}
function renderSummary(systems,trials) {
  const best=[...systems].sort((a,b)=>(b.recall??-1)-(a.recall??-1))[0];
  const precise=[...systems].filter(s=>s.precision!==null).sort((a,b)=>b.precision-a.precision)[0];
  const fastest=[...systems].filter(s=>s.bestFirst!==null).sort((a,b)=>a.bestFirst-b.bestFirst)[0];
  return `<section class="stats-grid">
    ${summaryCard('⌁','Systems',String(systems.length),'CRS + model configurations')}
    ${summaryCard('◆','Best vulnerability finder',best?pct(best.recall):'—',best?label(best):'No matching results','cyan')}
    ${summaryCard('◎','Highest PoV precision',precise?pct(precise.precision):'—',precise?label(precise):'No verified PoVs','green')}
    ${summaryCard('ϟ','Fastest First CPV',fastest?duration(fastest.bestFirst):'—',fastest?label(fastest):'No timed first CPV','amber')}
    ${summaryCard('▦','Benchmarks',String(new Set(trials.map(r=>r.benchmark_name)).size),`${trials.length} filtered trials`,'blue')}
  </section>`;
}

function topCards(systems) {
  const ranked=[...systems].sort(rankCompare).slice(0,3);
  if(!ranked.length) return '';
  return `<section class="leaders"><div class="section-heading"><div><span class="eyebrow">TOP PERFORMERS</span><h2>Leading systems</h2></div><p>Ranked by normalized known-vulnerability recall</p></div><div class="leader-grid">${ranked.map((s,i)=>`
    <button class="leader-card rank-${i+1}" data-system="${attr(s.id)}"><div class="medal">${['1','2','3'][i]}</div><div class="leader-rank">#${i+1}</div>
    <span class="crs-pill">${esc(s.crs)}</span><h3>${esc(s.model)}</h3><strong>${pct(s.recall)}</strong><span>known-vulnerability recall</span>
    <div class="leader-meta"><span>${pct(s.precision)}<small>PoV precision</small></span><span>${pct(s.failureRate)}<small>failure rate</small></span><span>${s.benchmarkCount}<small>benchmarks</small></span></div></button>`).join('')}</div></section>`;
}

const columns=[
  ['rank','#'],['crs','CRS'],['model','Model'],['recall','Vulnerability recall'],['avgKnown','Avg. known vulns'],['avgPovs','Avg. PoVs'],
  ['precision','PoV precision'],['failureRate','Failure rate'],['bestFirst','Fastest First CPV'],['avgRuntime','Avg. runtime'],['benchmarkCount','Benchmarks'],['runCount','Runs']
];
function formatCell(system,key,rank) {
  if(key==='rank') return `<span class="table-rank ${rank<4?'top':''}">${rank}</span>`;
  if(key==='crs') return `<span class="crs-cell"><i class="dot dot-${slug(system.crs)}"></i>${esc(system.crs)}</span>`;
  if(key==='model') return `<strong>${esc(system.model)}</strong><small class="cell-sub">${system.totalTrials} trials · ${system.harnessCount} harnesses</small>`;
  if(['recall','precision','failureRate'].includes(key)) return `<span class="metric-value">${pct(system[key])}</span>${key==='recall'?`<span class="mini-track"><i style="width:${(system[key]??0)*100}%"></i></span>`:''}`;
  if(['bestFirst','avgRuntime'].includes(key)) return duration(system[key]);
  if(['avgKnown','avgPovs'].includes(key)) return decimal(system[key]); return esc(system[key]);
}
function leaderboardTable(systems) {
  const ranks=new Map([...systems].sort(rankCompare).map((system,index)=>[system.id,index+1]));
  const sorted=[...systems].sort(compare), start=(state.page-1)*state.pageSize, shown=sorted.slice(start,start+state.pageSize), pages=Math.max(1,Math.ceil(sorted.length/state.pageSize));
  if(state.page>pages){state.page=pages;return leaderboardTable(systems)}
  return `<section class="table-section"><div class="section-heading table-title"><div><span class="eyebrow">FULL RESULTS</span><h2>Leaderboard</h2></div><div class="column-menu"><button id="columns-button" class="secondary-button">Columns <span>⌄</span></button><div id="column-popover" class="popover">${columns.filter(c=>!['rank','crs','model'].includes(c[0])).map(c=>`<label><input type="checkbox" data-column="${c[0]}" ${state.hidden.has(c[0])?'':'checked'}>${c[1]}</label>`).join('')}</div></div></div>
    <div class="table-card"><div class="table-scroll"><table><thead><tr>${columns.filter(c=>!state.hidden.has(c[0])).map(([key,text])=>`<th data-sort="${key}" class="${state.sort===key?'sorted':''}">${text}${state.sort===key?state.direction===-1?' ↓':' ↑':''}</th>`).join('')}</tr></thead>
    <tbody>${shown.map(s=>`<tr data-system="${attr(s.id)}">${columns.filter(c=>!state.hidden.has(c[0])).map(([key])=>`<td>${formatCell(s,key,ranks.get(s.id))}</td>`).join('')}</tr>`).join('')}</tbody></table></div>
    ${!shown.length?'<div class="empty"><span>⌕</span><strong>No systems match these filters</strong><p>Clear one or more filters to see results.</p></div>':''}
    <footer class="table-footer"><span>Showing ${shown.length?start+1:0}–${Math.min(start+state.pageSize,sorted.length)} of ${sorted.length} systems</span><div><button data-page="prev" ${state.page===1?'disabled':''}>←</button><span>Page ${state.page} of ${pages}</span><button data-page="next" ${state.page===pages?'disabled':''}>→</button></div></footer></div></section>`;
}

function chartCard(titleText,subtitle,content,wide=false) { return `<article class="chart-card ${wide?'wide':''}"><h3>${titleText}</h3><p>${subtitle}</p>${content}</article>`; }
function barChart(systems,key,formatter=pct,horizontal=false) {
  const data=[...systems].filter(s=>s[key]!==null).sort((a,b)=>b[key]-a[key]).slice(0,10), max=Math.max(...data.map(s=>s[key]),0.0001);
  if(!data.length)return '<div class="chart-empty">No data for this view</div>';
  return `<div class="bars ${horizontal?'horizontal':''}">${data.map((s,i)=>`<div class="bar-row" data-tip="${attr(label(s))}: ${formatter(s[key])}"><span>${esc(s.model.replace('Claude ','').replace('GPT-','GPT '))}</span><div><i style="width:${s[key]/max*100}%;--bar:${i}"></i></div><strong>${formatter(s[key])}</strong></div>`).join('')}</div>`;
}
function scatter(systems) {
  const data=systems.filter(s=>s.avgRuntime!==null&&s.avgKnown!==null), maxX=Math.max(...data.map(s=>s.avgRuntime),1), maxY=Math.max(...data.map(s=>s.avgKnown),1);
  return `<div class="scatter"><span class="axis-y">Avg. findings</span><div class="plot">${data.map(s=>`<button data-system="${attr(s.id)}" class="point point-${slug(s.crs)}" style="left:${5+s.avgRuntime/maxX*88}%;bottom:${5+s.avgKnown/maxY*84}%" data-tip="${attr(label(s))}<br>${duration(s.avgRuntime)} · ${decimal(s.avgKnown)} findings"></button>`).join('')}</div><span class="axis-x">Average runtime →</span></div>`;
}
function statusChart(systems) {
  if(!systems.length)return '<div class="chart-empty">No data for this view</div>';
  return `<div class="status-bars">${systems.slice(0,10).map(s=>`<div><span>${esc(s.model)}</span><div class="stack" data-tip="${attr(`${s.completed} completed · ${s.failed} failed · ${s.timedOut} timed out`)}"><i class="completed" style="width:${s.completed/s.totalTrials*100}%"></i><i class="failed" style="width:${s.failed/s.totalTrials*100}%"></i><i class="timed_out" style="width:${s.timedOut/s.totalTrials*100}%"></i></div></div>`).join('')}<footer><span><i class="completed"></i>Completed</span><span><i class="failed"></i>Failed</span><span><i class="timed_out"></i>Timed out</span></footer></div>`;
}
function analytics(systems) { return `<section class="analytics"><div class="section-heading"><div><span class="eyebrow">ANALYTICS</span><h2>Performance insights</h2></div><p>Metrics reflect the active filters</p></div><div class="charts-grid">
  ${chartCard('Vulnerability recall','Normalized across known CPVs',barChart(systems,'recall'))}
  ${chartCard('PoV precision','Verified known PoVs / non-error PoVs',barChart(systems,'precision'))}
  ${chartCard('Runtime vs. findings','Efficiency across systems',scatter(systems),true)}
  ${chartCard('Failure rate','Failed trials only; timeouts are separate',barChart(systems,'failureRate',pct,true))}
  ${chartCard('Trial status distribution','Completed, failed, and timed out',statusChart(systems))}</div></section>`; }

function homePage() {
  const cards=state.data.benchmarks.map(benchmark=>{
    const trials=state.data.trials.filter(row=>row.benchmark_name===benchmark.id), systems=aggregate(trials).sort(rankCompare), winner=systems[0];
    return `<a class="benchmark-card" href="/benchmarks/${encodeURIComponent(benchmark.id)}"><header><div><span>${esc(String(benchmark.language||'—').toUpperCase())}</span><h2>${esc(benchmark.display_name)}</h2><code>${esc(benchmark.id)}</code></div><b>→</b></header><div class="benchmark-facts"><span><strong>${esc(benchmark.unique_cpvs??'—')}</strong> known CPVs</span><span><strong>${esc(benchmark.total_harnesses??benchmark.evaluated_harnesses??'—')}</strong> harnesses</span><span><strong>${trials.length}</strong> trials</span></div>${winner?`<div class="winner"><span>Top performing system</span><div><i class="dot dot-${slug(winner.crs)}"></i><strong>${esc(winner.crs)}</strong><b>${esc(winner.model)}</b></div><footer><strong>${pct(winner.recall)}</strong><span>normalized vulnerability recall</span></footer></div>`:'<div class="winner empty-winner">No evaluated systems</div>'}</a>`;
  }).join('');
  app.innerHTML=`<section class="home-hero"><span class="eyebrow">CRS SYSTEM EVALUATION</span><h1>Benchmarks</h1><p>The best-performing CRS and model from each evaluated benchmark. Select a benchmark to explore its complete results.</p><div class="hero-meta"><span><strong>${state.data.benchmarks.length}</strong> benchmarks</span><i></i><span><strong>${state.data.trials.length}</strong> historical trials</span><i></i><span><strong>${new Set(state.data.trials.map(r=>r.system_id)).size}</strong> systems</span></div></section><section class="benchmark-grid">${cards}</section><footer class="page-footer"><strong>CRS<span>Bench</span></strong><p>Winners use normalized known-vulnerability recall with deterministic tie-breakers.</p></footer>`;
}

function render() {
  const current=route(); renderNavigation(current);
  if(current.page==='home'){homePage();return}
  const benchmark=benchmarkById(current.benchmark);
  if(!benchmark){app.innerHTML=`<div class="load-error"><span>?</span><h1>Benchmark not found</h1><p>No evaluated benchmark matches this URL.</p><a href="/">Return home</a></div>`;return}
  const trials=filteredTrials(); state.systems=aggregate(trials); const systems=state.systems;
  app.innerHTML=`${benchmarkProfile(benchmark,trials)}
  <section class="filter-panel"><div class="search-wrap"><span>⌕</span><input data-filter="search" value="${attr(state.filters.search||'')}" placeholder="Search systems, models, and harnesses…"></div><div class="filters benchmark-filters">${select('harness','Harness',options('harness_name'))}${select('status','Status',options('trial_status'))}${select('crs','CRS',options('crs'))}${select('model','Model',options('model'))}<button id="clear-filters" class="clear-button" ${Object.values(state.filters).some(Boolean)?'':'disabled'}>Clear all</button></div><div class="method-note"><strong>Ranking methodology</strong><span>Recall is trial-weighted across all historical runs for this benchmark and recalculates with active filters.</span></div></section>
  ${renderSummary(systems,trials)}${topCards(systems)}${leaderboardTable(systems)}${analytics(systems)}
  <footer class="page-footer"><strong>CRS<span>Bench</span></strong><p>Results are aggregated from framework-run CSV reports. Rankings recalculate with every filter.</p></footer>`;
  bind();
}

function findingList(system) {
  const found=new Map(); for(const row of system.trials) for(const item of row.cpv_findings||[]) { const key=`${row.benchmark_name}/${row.harness_name}/${item.id}`; if(!found.has(key))found.set(key,{...item,benchmark:row.benchmark_name,harness:row.harness_name}); }
  if(!found.size)return '<div class="drawer-empty">No detailed CPV metadata is available for these trials.</div>';
  return `<div class="findings">${[...found.values()].map(item=>`<article><span>${esc(item.id)}</span><strong>${esc(item.name||'Known vulnerability')}</strong><small>${esc(item.benchmark)} · ${esc(item.harness)}</small>${item.description?`<p>${esc(item.description)}</p>`:''}<div>${(Array.isArray(item.cwes)?item.cwes:[]).map(c=>`<i>${esc(c)}</i>`).join('')}</div></article>`).join('')}</div>`;
}
function openDrawer(id) {
  const system=state.systems.find(s=>s.id===id); if(!system)return;
  const rows=[...system.trials].sort((a,b)=>String(b.run_id).localeCompare(String(a.run_id))||String(a.benchmark_name).localeCompare(String(b.benchmark_name)));
  drawerRoot.innerHTML=`<div class="scrim" data-close></div><aside class="drawer" aria-modal="true" role="dialog"><header><div><span class="crs-pill">${esc(system.crs)}</span><h2>${esc(system.model)}</h2><p>${esc(system.id)}</p></div><button data-close aria-label="Close details">×</button></header><nav class="drawer-tabs"><button class="active" data-tab="overview">Overview</button><button data-tab="trials">Trials <span>${rows.length}</span></button><button data-tab="findings">CPVs found</button><button data-tab="raw">Raw data</button></nav>
  <div class="drawer-body"><section data-panel="overview"><div class="drawer-score"><span>Normalized vulnerability recall</span><strong>${pct(system.recall)}</strong><div><i style="width:${(system.recall??0)*100}%"></i></div></div><div class="drawer-metrics">${[['Failure rate',pct(system.failureRate)],['PoV precision',pct(system.precision)],['Avg. known vulns',decimal(system.avgKnown)],['Avg. PoVs',decimal(system.avgPovs)],['Fastest First CPV',duration(system.bestFirst)],['Avg. runtime',duration(system.avgRuntime)],['Avg. build time',duration(system.avgBuild)],['Contributing runs',system.runCount]].map(x=>`<div><span>${x[0]}</span><strong>${x[1]}</strong></div>`).join('')}</div><h3>Coverage</h3><div class="coverage-list"><span><strong>${system.benchmarkCount}</strong> benchmarks</span><span><strong>${system.harnessCount}</strong> harnesses</span><span><strong>${system.totalTrials}</strong> trials</span></div></section>
  <section data-panel="trials" hidden><div class="drawer-table"><table><thead><tr><th>Run / trial</th><th>Benchmark</th><th>Status</th><th>Found</th><th>Runtime</th></tr></thead><tbody>${rows.map(r=>`<tr><td>${esc(r.run_id.replace('run-',''))}<small>#${esc(r.trial_number)}</small></td><td>${esc(r.benchmark_name)}<small>${esc(r.harness_name)}</small></td><td><span class="status ${statusClass(r.trial_status)}">${esc(String(r.trial_status).replace('_',' '))}</span></td><td>${esc(r[METRICS.found]??'—')}</td><td>${duration(num(r[METRICS.runtime]))}</td></tr>`).join('')}</tbody></table></div></section>
  <section data-panel="findings" hidden>${findingList(system)}</section><section data-panel="raw" hidden><p class="raw-note">All original and derived CSV fields are preserved.</p>${rows.map((r,i)=>`<details><summary>Trial ${esc(r.trial_number)} · ${esc(r.benchmark_name)} <span>${esc(r.run_id)}</span></summary><pre>${esc(JSON.stringify(r,null,2))}</pre></details>`).join('')}</section></div></aside>`;
  document.body.classList.add('drawer-open');
  drawerRoot.querySelectorAll('[data-close]').forEach(el=>el.onclick=closeDrawer);
  drawerRoot.querySelectorAll('[data-tab]').forEach(button=>button.onclick=()=>{drawerRoot.querySelectorAll('[data-tab]').forEach(b=>b.classList.toggle('active',b===button));drawerRoot.querySelectorAll('[data-panel]').forEach(p=>p.hidden=p.dataset.panel!==button.dataset.tab)});
}
function closeDrawer(){drawerRoot.innerHTML='';document.body.classList.remove('drawer-open')}

async function downloadBenchmarkHtml() {
  const current=route(), benchmark=benchmarkById(current.benchmark);
  if(!benchmark)return;
  const button=document.querySelector('#download-html'), original=button.textContent;
  button.disabled=true; button.textContent='Preparing…';
  try {
    const [cssResponse,jsResponse]=await Promise.all([
      fetch('/static/styles.css'),fetch('/static/app.js')
    ]);
    if(!cssResponse.ok||!jsResponse.ok)throw new Error('Could not load snapshot assets');
    const css=await cssResponse.text(), javascript=await jsResponse.text();
    const trials=state.data.trials.filter(row=>row.benchmark_name===benchmark.id);
    const runIds=new Set(trials.map(row=>row.run_id));
    const snapshot={
      generated_at:state.data.generated_at,
      trials,
      trial_columns:state.data.trial_columns,
      runs:state.data.runs.filter(run=>runIds.has(run.run_id)),
      benchmarks:[benchmark],
      warnings:state.data.warnings||[]
    };
    const data=JSON.stringify(snapshot).replaceAll('<','\\u003c');
    const script=javascript.replaceAll('</scr'+'ipt>','<\\/script>');
    const theme=document.documentElement.dataset.theme||'dark';
    const html=`<!doctype html><html lang="en" data-theme="${attr(theme)}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark light"><title>${esc(benchmark.display_name)} · CRSBench Results</title><style>${css}</style></head><body><div class="ambient ambient-one"></div><div class="ambient ambient-two"></div><header class="site-header"><span class="brand"><span class="brand-mark">C</span><span>CRS<span class="accent">Bench</span></span></span><nav id="benchmark-nav" class="benchmark-nav"></nav><div class="header-actions"><span id="freshness" class="freshness"></span><button id="theme-toggle" class="icon-button" type="button" aria-label="Toggle color theme">☼</button></div></header><main id="app" aria-live="polite"></main><div id="drawer-root"></div><div id="tooltip" role="tooltip"></div><script>window.__BENCHMARK_ID__=${JSON.stringify(benchmark.id)};window.__LEADERBOARD_DATA__=${data};</scr`+`ipt><script>${script}</scr`+`ipt></body></html>`;
    const url=URL.createObjectURL(new Blob([html],{type:'text/html;charset=utf-8'}));
    const link=document.createElement('a'); link.href=url; link.download=`crsbench-${slug(benchmark.display_name)}-results.html`; document.body.append(link); link.click(); link.remove(); URL.revokeObjectURL(url);
  } catch(error) {
    button.textContent='Download failed'; console.error(error);
    setTimeout(()=>{button.textContent=original;button.disabled=false},2000); return;
  }
  button.textContent=original; button.disabled=false;
}

function bind() {
  app.querySelectorAll('[data-filter]').forEach(control=>control.addEventListener(control.tagName==='INPUT'?'input':'change',()=>{const search=control.dataset.filter==='search';state.filters[control.dataset.filter]=control.value;state.page=1;saveFilters();render();if(search){const input=app.querySelector('[data-filter="search"]');input.focus();input.setSelectionRange(input.value.length,input.value.length)}}));
  document.querySelector('#clear-filters').onclick=()=>{state.filters={};state.page=1;saveFilters();render()};
  app.querySelectorAll('[data-system]').forEach(el=>el.onclick=()=>openDrawer(el.dataset.system));
  app.querySelectorAll('th[data-sort]').forEach(th=>th.onclick=()=>{const key=th.dataset.sort;if(key==='rank')return;state.direction=state.sort===key?-state.direction:(['crs','model'].includes(key)?1:-1);state.sort=key;render()});
  app.querySelectorAll('[data-page]').forEach(button=>button.onclick=()=>{state.page+=button.dataset.page==='next'?1:-1;render();document.querySelector('.table-section').scrollIntoView({behavior:'smooth'})});
  const columnsButton=document.querySelector('#columns-button'), popover=document.querySelector('#column-popover'); columnsButton.onclick=e=>{e.stopPropagation();popover.classList.toggle('open')};
  popover.querySelectorAll('[data-column]').forEach(box=>box.onchange=()=>{box.checked?state.hidden.delete(box.dataset.column):state.hidden.add(box.dataset.column);render()});
  document.querySelector('#download-html')?.addEventListener('click',downloadBenchmarkHtml);
  bindTooltips();
}
function bindTooltips(){document.querySelectorAll('[data-tip]').forEach(el=>{el.onmouseenter=()=>{tooltip.innerHTML=el.dataset.tip;tooltip.classList.add('show')};el.onmousemove=e=>{tooltip.style.left=`${e.clientX+12}px`;tooltip.style.top=`${e.clientY+12}px`};el.onmouseleave=()=>tooltip.classList.remove('show')})}

document.querySelector('#theme-toggle').onclick=()=>{const next=document.documentElement.dataset.theme==='dark'?'light':'dark';document.documentElement.dataset.theme=next;try{localStorage.setItem('theme',next)}catch{}};
document.addEventListener('click',e=>{if(!e.target.closest('.column-menu'))document.querySelector('#column-popover')?.classList.remove('open')});
document.addEventListener('keydown',e=>{if(e.key==='Escape')closeDrawer()});

async function load() {
  try { if(window.__LEADERBOARD_DATA__){state.data=window.__LEADERBOARD_DATA__}else{const response=await fetch('/api/leaderboard',{cache:'no-store'});if(!response.ok)throw new Error(await response.text());state.data=await response.json()} state.filters=queryFilters(); freshness.textContent=`Updated ${new Date(state.data.generated_at).toLocaleString()}`; render(); }
  catch(error){app.innerHTML=`<div class="load-error"><span>!</span><h1>Could not load benchmark results</h1><p>${esc(error.message)}</p><button onclick="location.reload()">Try again</button></div>`;freshness.textContent='Update failed'}
}
load();
