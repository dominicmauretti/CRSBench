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
const METRIC_HELP = {
  recall: ['Vulnerability recall', 'Known vulnerabilities found divided by known vulnerabilities available, summed across matching trials. Each trial contributes its own known-vulnerability total.'],
  avgKnown: ['Avg. known vulns', 'Mean number of distinct known vulnerabilities found per trial.'],
  avgPovs: ['Avg. PoVs', 'Mean number of proofs of vulnerability (PoVs) reported per trial, before verification.'],
  precision: ['PoV precision', 'Known-vulnerability PoVs divided by all verified PoVs without verification errors, summed across matching trials.'],
  failureRate: ['Failure rate', 'Explicitly failed trials divided by all matching trials. Timeouts do not count as failures.'],
  bestFirst: ['Fastest First CPV', 'Shortest recorded time to find a first known vulnerability across matching trials.'],
  avgRuntime: ['Avg. runtime', 'Mean recorded run duration per trial.'],
  avgBuild: ['Avg. build time', 'Mean recorded build duration per trial.'],
  runCount: ['Runs', 'Number of distinct framework runs that contributed matching trials. A run can contain multiple trials.'],
  harnessCount: ['Harnesses', 'Number of distinct test harness names represented in the matching trials.'],
  totalTrials: ['Trials', 'Number of individual evaluation trials that match the current view.'],
  systemCount: ['Systems', 'Number of distinct CRS and model configurations that match the current view.'],
  status: ['Trial status distribution', 'Share of matching trials that completed, failed, timed out, or have another or unreported status. Each bar uses its own trial total.'],
  knownCpvs: ['Known CPVs', 'Number of distinct known vulnerabilities cataloged for the benchmark.'],
  totalHarnesses: ['Total harnesses', 'Number of test harnesses cataloged for the benchmark, or evaluated harnesses if inventory data is unavailable.'],
  vulnerableHarnesses: ['Vulnerable harnesses', 'Number of benchmark harnesses associated with at least one known vulnerability.'],
  referencePatches: ['Reference patches', 'Number of reference patches cataloged for the benchmark.'],
  found: ['Found', 'Number of distinct known vulnerabilities found in an individual trial.'],
  runtime: ['Runtime', 'Recorded run duration for an individual trial.']
};
const state = { data: null, filters: {}, systems: [], sort: 'recall', direction: -1, page: 1, pageSize: 25, hidden: new Set(), selectedCrs: null, scatterSelection: {crs:null, model:null} };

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

function metricLabel(key, text=METRIC_HELP[key][0], focusable=true) {
  const description=METRIC_HELP[key][1];
  return `<span class="metric-label" ${focusable?'tabindex="0"':''} data-tip="${attr(description)}" aria-label="${attr(`${text}: ${description}`)}">${esc(text)}</span>`;
}

function metricGuide() {
  return `<section class="metric-guide" aria-labelledby="metric-guide-title"><div class="section-heading"><div><span class="eyebrow">REFERENCE</span><h2 id="metric-guide-title">Metric definitions</h2></div></div><p>Averages exclude missing values. A dash means no value was available or a rate had no denominator.</p><dl>${Object.values(METRIC_HELP).map(([name,description])=>`<div><dt>${esc(name)}</dt><dd>${esc(description)}</dd></div>`).join('')}</dl></section>`;
}

function aggregate(trials) {
  const groups=new Map();
  for(const trial of trials) { const key=trial.system_id; if(!groups.has(key)) groups.set(key,[]); groups.get(key).push(trial); }
  return [...groups.entries()].map(([id,rows]) => {
    const known=sum(rows,METRICS.knownPovs), verified=sum(rows,METRICS.verified);
    const first=values(rows,METRICS.first);
    return {
      id, crs:rows[0].crs, model:rows[0].model, trials:rows,
      totalTrials:rows.length,
      failureRate:ratio(rows.filter(r=>r.trial_status==='failed').length,rows.length), recall:ratio(sum(rows,METRICS.found),sum(rows,METRICS.total)),
      avgKnown:mean(rows,METRICS.found), avgPovs:mean(rows,METRICS.povs), precision:ratio(known,verified),
      avgRuntime:mean(rows,METRICS.runtime), avgBuild:mean(rows,METRICS.build), bestFirst:first.length?Math.min(...first):null,
      harnessCount:new Set(rows.map(r=>r.harness_name)).size,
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
    <div><strong>${esc(benchmark.unique_cpvs??'—')}</strong>${metricLabel('knownCpvs')}</div><div><strong>${esc(benchmark.total_harnesses??benchmark.evaluated_harnesses??'—')}</strong>${metricLabel('totalHarnesses')}</div><div><strong>${esc(benchmark.vulnerable_harnesses??'—')}</strong>${metricLabel('vulnerableHarnesses')}</div><div><strong>${language}</strong><span>Code type</span></div><div><strong>${esc(benchmark.type??modes??'—')}</strong><span>Benchmark type</span></div><div><strong>${esc(benchmark.patches??'—')}</strong>${metricLabel('referencePatches')}</div>
  </div></section>`;
}
function renderSummary(systems,trials) {
  const best=[...systems].sort((a,b)=>(b.recall??-1)-(a.recall??-1))[0];
  const precise=[...systems].filter(s=>s.precision!==null).sort((a,b)=>b.precision-a.precision)[0];
  const fastest=[...systems].filter(s=>s.bestFirst!==null).sort((a,b)=>a.bestFirst-b.bestFirst)[0];
  return `<section class="stats-grid">
    ${summaryCard('⌁',metricLabel('systemCount'),String(systems.length),'CRS + model configurations')}
    ${summaryCard('◆',metricLabel('recall','Best vulnerability finder'),best?pct(best.recall):'—',best?label(best):'No matching results','cyan')}
    ${summaryCard('◎',metricLabel('precision','Highest PoV precision'),precise?pct(precise.precision):'—',precise?label(precise):'No verified PoVs','green')}
    ${summaryCard('ϟ',metricLabel('bestFirst'),fastest?duration(fastest.bestFirst):'—',fastest?label(fastest):'No timed first CPV','amber')}
    ${summaryCard('▦',metricLabel('totalTrials'),String(trials.length),'Matching evaluation trials','blue')}
  </section>`;
}

function topCards(systems) {
  const ranked=[...systems].sort(rankCompare).slice(0,3);
  if(!ranked.length) return '';
  return `<section class="leaders"><div class="section-heading"><div><span class="eyebrow">TOP PERFORMERS</span><h2>Leading systems</h2></div><p>Ranked by normalized known-vulnerability recall</p></div><div class="leader-grid">${ranked.map((s,i)=>`
    <button class="leader-card rank-${i+1}" data-system="${attr(s.id)}"><div class="medal">${['1','2','3'][i]}</div><div class="leader-rank">#${i+1}</div>
    <span class="crs-pill">${esc(s.crs)}</span><h3>${esc(s.model)}</h3><strong>${pct(s.recall)}</strong>${metricLabel('recall','Known-vulnerability recall',false)}
    <div class="leader-meta"><span>${pct(s.precision)}<small>${metricLabel('precision',undefined,false)}</small></span><span>${pct(s.failureRate)}<small>${metricLabel('failureRate',undefined,false)}</small></span><span>${s.totalTrials}<small>${metricLabel('totalTrials',undefined,false)}</small></span></div></button>`).join('')}</div></section>`;
}

const columns=[
  ['rank','#'],['crs','CRS'],['model','Model'],['recall','Vulnerability recall'],['avgKnown','Avg. known vulns'],['avgPovs','Avg. PoVs'],
  ['precision','PoV precision'],['failureRate','Failure rate'],['bestFirst','Fastest First CPV'],['avgRuntime','Avg. runtime'],['totalTrials','Trials'],['runCount','Runs']
];
function formatCell(system,key,rank) {
  if(key==='rank') return `<span class="table-rank ${rank<4?'top':''}">${rank}</span>`;
  if(key==='crs') return `<span class="crs-cell"><i class="dot dot-${slug(system.crs)}"></i>${esc(system.crs)}</span>`;
  if(key==='model') return `<strong>${esc(system.model)}</strong><small class="cell-sub">${system.harnessCount} ${metricLabel('harnessCount','harnesses')}</small>`;
  if(['recall','precision','failureRate'].includes(key)) return `<span class="metric-value">${pct(system[key])}</span>${key==='recall'?`<span class="mini-track"><i style="width:${(system[key]??0)*100}%"></i></span>`:''}`;
  if(['bestFirst','avgRuntime'].includes(key)) return duration(system[key]);
  if(['avgKnown','avgPovs'].includes(key)) return decimal(system[key]); return esc(system[key]);
}
function leaderboardTable(systems) {
  const ranks=new Map([...systems].sort(rankCompare).map((system,index)=>[system.id,index+1]));
  const sorted=[...systems].sort(compare), start=(state.page-1)*state.pageSize, shown=sorted.slice(start,start+state.pageSize), pages=Math.max(1,Math.ceil(sorted.length/state.pageSize));
  if(state.page>pages){state.page=pages;return leaderboardTable(systems)}
  return `<section class="table-section"><div class="section-heading table-title"><div><span class="eyebrow">FULL RESULTS</span><h2>Leaderboard</h2></div><div class="column-menu"><button id="columns-button" class="secondary-button">Columns <span>⌄</span></button><div id="column-popover" class="popover">${columns.filter(c=>!['rank','crs','model'].includes(c[0])).map(c=>`<label><input type="checkbox" data-column="${c[0]}" ${state.hidden.has(c[0])?'':'checked'}>${c[1]}</label>`).join('')}</div></div></div>
    <div class="table-card"><div class="table-scroll"><table><thead><tr>${columns.filter(c=>!state.hidden.has(c[0])).map(([key,text])=>`<th data-sort="${key}" class="${state.sort===key?'sorted':''}">${METRIC_HELP[key]?metricLabel(key,text):text}${state.sort===key?state.direction===-1?' ↓':' ↑':''}</th>`).join('')}</tr></thead>
    <tbody>${shown.map(s=>`<tr data-system="${attr(s.id)}">${columns.filter(c=>!state.hidden.has(c[0])).map(([key])=>`<td>${formatCell(s,key,ranks.get(s.id))}</td>`).join('')}</tr>`).join('')}</tbody></table></div>
    ${!shown.length?'<div class="empty"><span>⌕</span><strong>No systems match these filters</strong><p>Clear one or more filters to see results.</p></div>':''}
    <footer class="table-footer"><span>Showing ${shown.length?start+1:0}–${Math.min(start+state.pageSize,sorted.length)} of ${sorted.length} systems</span><div><button data-page="prev" ${state.page===1?'disabled':''}>←</button><span>Page ${state.page} of ${pages}</span><button data-page="next" ${state.page===pages?'disabled':''}>→</button></div></footer></div></section>`;
}

const CRS_SYMBOLS = new Map([['Claude Code','◆'],['Codex','★'],['OpenCode','■'],['Atlantis','▲'],['Discver','●']]);
const MODEL_FAMILIES = [
  [/^(claude|anthropic)\b/i, 26],
  [/^(gpt|openai|o[1-9])\b/i, 204],
  [/^(gemini|google)\b/i, 153],
  [/^(grok|xai)\b/i, 276],
  [/^deepseek\b/i, 233],
  [/^(llama|meta)\b/i, 338],
  [/^(qwen|alibaba)\b/i, 51],
  [/^mistral\b/i, 184],
  [/.*/, null]
];
const TRIAL_STATUSES = [
  ['completed','Completed'], ['failed','Failed'], ['timed_out','Timed out'], ['unknown','Other / unreported']
];
const chartNames = names => [...new Set(names)].sort((a,b)=>a.localeCompare(b,undefined,{numeric:true}));

function chartEncoding(crsNames, modelNames) {
  const symbols = new Map(CRS_SYMBOLS);
  chartNames(crsNames).filter(name=>!symbols.has(name)).forEach((name,index)=>symbols.set(name,String(index+1)));
  const families = new Map();
  for(const model of chartNames(modelNames)) {
    const [,hue]=MODEL_FAMILIES.find(([pattern])=>pattern.test(model));
    if(!families.has(hue)) families.set(hue,[]);
    families.get(hue).push(model);
  }
  const colors = new Map();
  for(const [hue,models] of families) {
    models.forEach((model,index)=>{
      const lightness=models.length===1?54:36+index*35/(models.length-1);
      colors.set(model,`hsl(${hue??0} ${hue===null?0:78}% ${lightness}%)`);
    });
  }
  return {symbols,colors};
}

function crsMarker(symbol,color) {
  return `<span class="crs-marker" aria-hidden="true"${color?` style="--model-color:${color}"`:''}>${esc(symbol)}</span>`;
}
function modelSwatch(color) {
  return `<i class="model-swatch" aria-hidden="true" style="--model-color:${color}"></i>`;
}
function legendGroup(kind,entries) {
  return `<div class="legend-group"><strong>${kind}</strong><ul>${entries.map(([marker,name])=>`<li>${marker}${esc(name)}</li>`).join('')}</ul></div>`;
}
function scatterLegend(data,{symbols,colors}) {
  const groups=[
    ['crs','CRSs',name=>crsMarker(symbols.get(name))],
    ['model','Models',name=>modelSwatch(colors.get(name))]
  ];
  return `<div class="chart-legend scatter-legend">${groups.map(([key,heading,marker])=>{
    const names=chartNames(data.map(system=>system[key]));
    if(!names.includes(state.scatterSelection[key]))state.scatterSelection[key]=null;
    return `<div class="legend-group"><strong>${heading}</strong><ul>${names.map(name=>`<li><button type="button" data-scatter-choice="${key}" value="${attr(name)}" aria-pressed="false" aria-controls="scatter-plot">${marker(name)}<span>${esc(name)}</span></button></li>`).join('')}</ul></div>`;
  }).join('')}<p class="scatter-selection-message" role="status" hidden>No plotted results for this CRS and model.</p></div>`;
}

function chartCard(titleText,subtitle,content,wide=false) {
  return `<article class="chart-card ${wide?'wide':''}"><h3>${titleText}</h3><p>${subtitle}</p>${content}</article>`;
}
function barChart(systems,key,encoding) {
  const data=[...systems].filter(s=>s[key]!==null).sort((a,b)=>b[key]-a[key]).slice(0,10);
  if(!data.length)return '<div class="chart-empty">No data for this view</div>';
  const max=Math.max(...data.map(s=>s[key]),0.0001);
  return `<div class="bars">${data.map(s=>`<div class="bar-row" tabindex="0" data-tip="${attr(`${label(s)}: ${pct(s[key])}`)}"><span>${crsMarker(encoding.symbols.get(s.crs))}${esc(label(s))}</span><div><i style="width:${s[key]/max*100}%;--model-color:${encoding.colors.get(s.model)}"></i></div><strong>${pct(s[key])}</strong></div>`).join('')}</div>`;
}
function plotTicks(max,steps) {
  const step=steps.find(value=>value>=max/4)??Math.ceil(max/4);
  return Array.from({length:Math.ceil(max/step)+1},(_,index)=>index*step);
}

function scatter(systems,encoding) {
  const data=systems.filter(s=>s.avgRuntime!==null&&s.avgKnown!==null);
  if(!data.length) {
    state.scatterSelection={crs:null,model:null};
    return '<div class="chart-empty">No data for this view</div>';
  }
  const xTicks=plotTicks(Math.max(...data.map(s=>s.avgRuntime),1),[1,2,5,10,15,30,60,120,300,600,900,1800,3600,7200,14400,28800,43200,86400]);
  const findingsMax=Math.max(...data.map(s=>s.avgKnown),1);
  const magnitude=10**Math.floor(Math.log10(findingsMax/4));
  const yTicks=plotTicks(findingsMax,[1,2,2.5,5,10].map(value=>value*magnitude));
  const xScale=xTicks.at(-1), yScale=yTicks.at(-1);
  return `<div class="scatter"><span class="axis-y">${metricLabel('avgKnown','Average known findings per trial')}</span>
    <div class="plot" id="scatter-plot"><div class="plot-area">
    <div class="plot-ticks" aria-hidden="true">
      ${yTicks.map(value=>`<span class="plot-tick-y" style="bottom:${value/yScale*100}%"><span>${decimal(value)}</span></span>`).join('')}
      ${xTicks.map(value=>`<span class="plot-tick-x" style="left:${value/xScale*100}%"><span>${duration(value)}</span></span>`).join('')}
    </div>${data.map(system=>{
      const x=system.avgRuntime/xScale*100, y=(1-system.avgKnown/yScale)*100;
      const findings=`${decimal(system.avgKnown)} ${system.avgKnown===1?'finding':'findings'}`;
      const benchmarks=new Set(system.trials.map(trial=>trial.benchmark_name)).size;
      const coverage=`${system.totalTrials} ${system.totalTrials===1?'trial':'trials'} · ${benchmarks} ${benchmarks===1?'benchmark':'benchmarks'}`;
      return `<div class="plot-point${y<50?' label-below':''}" data-scatter-crs="${attr(system.crs)}" data-scatter-model="${attr(system.model)}" style="left:${x}%;top:${y}%">
        <button type="button" class="point-label" data-system="${attr(system.id)}" hidden><strong>${esc(label(system))}</strong><span>${duration(system.avgRuntime)} · ${findings}</span><span>${coverage}</span></button>
        <button type="button" class="point" aria-label="${attr(label(system))}" aria-pressed="false">${crsMarker(encoding.symbols.get(system.crs),encoding.colors.get(system.model))}</button></div>`;
    }).join('')}</div></div>
    <span class="axis-x">${metricLabel('avgRuntime','Average runtime per trial (elapsed time)')}</span></div>${scatterLegend(data,encoding)}
    <dialog class="scatter-chooser" aria-labelledby="scatter-chooser-title"><h3 id="scatter-chooser-title">Choose a system at this spot</h3><ul></ul><form method="dialog"><button type="submit">Cancel</button></form></dialog>`;
}

function bindScatter() {
  const message=app.querySelector('.scatter-selection-message');
  if(!message)return;
  const buttons=app.querySelectorAll('[data-scatter-choice]');
  const points=[...app.querySelectorAll('.plot-point')].map(point=>({
    point, crs:point.dataset.scatterCrs, model:point.dataset.scatterModel,
    icon:point.querySelector('.point'), label:point.querySelector('.point-label')
  }));
  const selection=state.scatterSelection;
  const chooser=app.querySelector('.scatter-chooser');
  const choices=chooser.querySelector('ul');
  function updateHighlight() {
    const complete=selection.crs!==null&&selection.model!==null;
    const hasSelection=selection.crs!==null||selection.model!==null;
    let matched=false;
    points.forEach(({point,crs,model,icon,label})=>{
      const active=hasSelection&&(selection.crs===null||crs===selection.crs)&&
        (selection.model===null||model===selection.model);
      point.classList.toggle('highlighted',active);
      label.hidden=!(active&&complete);
      icon.setAttribute('aria-pressed',String(active));
      if(active)matched=true;
    });
    buttons.forEach(button=>button.setAttribute('aria-pressed',String(selection[button.dataset.scatterChoice]===button.value)));
    message.hidden=!complete||matched;
  }
  buttons.forEach(button=>button.onclick=()=>{
    const key=button.dataset.scatterChoice;
    selection[key]=selection[key]===button.value?null:button.value;
    updateHighlight();
  });
  function selectPoint(point) {
    selection.crs=point.crs;
    selection.model=point.model;
    updateHighlight();
  }
  points.forEach(point=>point.icon.onclick=()=>{
    const hit=point.icon.getBoundingClientRect();
    const overlapping=points.filter(({icon})=>{
      const box=icon.getBoundingClientRect();
      return hit.left<box.right&&hit.right>box.left&&hit.top<box.bottom&&hit.bottom>box.top;
    });
    if(overlapping.length===1){selectPoint(point);return}
    choices.replaceChildren(...overlapping.map(candidate=>{
      const item=document.createElement('li');
      const button=document.createElement('button');
      button.type='button';
      button.textContent=candidate.icon.getAttribute('aria-label');
      button.onclick=()=>{chooser.close();selectPoint(candidate)};
      item.append(button);
      return item;
    }));
    chooser.showModal();
  });
  app.querySelector('#scatter-plot').onclick=event=>{
    if(event.target.closest('button'))return;
    selection.crs=null;
    selection.model=null;
    updateHighlight();
  };
  updateHighlight();
}

function statusGroups(trials,key) {
  const groups=new Map();
  for(const trial of trials) {
    const name=trial[key];
    if(!groups.has(name)) groups.set(name,{total:0,counts:{completed:0,failed:0,timed_out:0,unknown:0}});
    const group=groups.get(name);
    group.total++;
    group.counts[statusClass(trial.trial_status)]++;
  }
  return groups;
}
function statusChart(groups,encoding,crs=null) {
  if(!groups.size)return '<div class="chart-empty">No trials match these filters</div>';
  const names=chartNames(groups.keys());
  const hasOther=[...groups.values()].some(group=>group.counts.unknown>0);
  const statuses=hasOther?TRIAL_STATUSES:TRIAL_STATUSES.slice(0,-1);
  const rows=names.map(name=>{
    const {total,counts}=groups.get(name);
    const summary=statuses.map(([key,text])=>`${text}: ${counts[key]} (${pct(counts[key]/total)})`).join(' · ');
    const detail=attr(`${name} · ${total} ${total===1?'trial':'trials'}\n${summary}`);
    const marker=crs===null?crsMarker(encoding.symbols.get(name)):modelSwatch(encoding.colors.get(name));
    const content=`<span class="status-name">${marker}${esc(name)}</span><span class="stack" aria-hidden="true">${statuses.map(([key])=>`<i class="${key}" style="width:${counts[key]/total*100}%"></i>`).join('')}</span><span class="status-total">${total}</span>`;
    return crs===null
      ? `<button type="button" class="status-row" data-status-crs="${attr(name)}" data-tip="${detail}" aria-label="${detail}" aria-controls="model-status" aria-pressed="${name===state.selectedCrs}">${content}</button>`
      : `<div class="status-row" tabindex="0" data-tip="${detail}" aria-label="${detail}">${content}</div>`;
  }).join('');
  return `<div class="status-bars">${rows}</div><div class="chart-legend">${legendGroup('Trial status',statuses.map(([key,text])=>[`<i class="status-swatch ${key}" aria-hidden="true"></i>`,text]))}</div>`;
}
function modelStatusChart(crs,trials,encoding) {
  if(crs===null)return '<div class="chart-empty">Select a CRS to see its trial status by model.</div>';
  const groups=statusGroups(trials.filter(trial=>trial.crs===crs),'model');
  return `<h3>${metricLabel('status',`${crs} · Trial status by model`)}</h3><p>All matching trials for ${esc(crs)}, grouped by model</p>${statusChart(groups,encoding,crs)}`;
}
function analytics(systems,trials,encoding) {
  const groups=statusGroups(trials,'crs');
  if(!groups.has(state.selectedCrs))state.selectedCrs=null;
  return `<section class="analytics"><div class="section-heading"><div><span class="eyebrow">ANALYTICS</span><h2>Performance insights</h2></div><p>Metrics reflect the active filters</p></div><div class="charts-grid">
  ${chartCard(metricLabel('recall'),'Normalized across known CPVs · up to 10 systems',barChart(systems,'recall',encoding))}
  ${chartCard(metricLabel('precision'),'Known PoVs / verified non-error PoVs · up to 10 systems',barChart(systems,'precision',encoding))}
  ${chartCard('Runtime vs. findings','Select a point, or choose one CRS and one model below.',scatter(systems,encoding),true)}
  <div class="status-charts">
    ${chartCard(metricLabel('status','Trial status by CRS'),'All matching trials across runs · select a CRS to see its models',statusChart(groups,encoding))}
    <article class="chart-card" id="model-status" aria-live="polite">${modelStatusChart(state.selectedCrs,trials,encoding)}</article>
  </div></div></section>`;
}

function homePage() {
  const allTrials=state.data.trials;
  state.systems=aggregate(allTrials);
  const encoding=chartEncoding(options('crs'),options('model'));
  const cards=state.data.benchmarks.map(benchmark=>{
    const trials=allTrials.filter(row=>row.benchmark_name===benchmark.id), systems=aggregate(trials).sort(rankCompare), winner=systems[0];
    return `<a class="benchmark-card" href="/benchmarks/${encodeURIComponent(benchmark.id)}"><header><div><span>${esc(String(benchmark.language||'—').toUpperCase())}</span><h2>${esc(benchmark.display_name)}</h2><code>${esc(benchmark.id)}</code></div><b>→</b></header><div class="benchmark-facts"><span><strong>${esc(benchmark.unique_cpvs??'—')}</strong> known CPVs</span><span><strong>${esc(benchmark.total_harnesses??benchmark.evaluated_harnesses??'—')}</strong> harnesses</span><span><strong>${trials.length}</strong> trials</span></div>${winner?`<div class="winner"><span>Top performing system</span><div><i class="dot dot-${slug(winner.crs)}"></i><strong>${esc(winner.crs)}</strong><b>${esc(winner.model)}</b></div><footer><strong>${pct(winner.recall)}</strong><span>normalized vulnerability recall</span></footer></div>`:'<div class="winner empty-winner">No evaluated systems</div>'}</a>`;
  }).join('');
  app.innerHTML=`<section class="home-hero"><span class="eyebrow">CRS SYSTEM EVALUATION</span><h1>Benchmarks</h1><p>The best-performing CRS and model from each evaluated benchmark. Select a benchmark to explore its complete results. <a href="#metric-guide-title">See metric definitions</a>.</p><div class="hero-meta"><span><strong>${state.data.benchmarks.length}</strong> benchmarks</span><i></i><span><strong>${allTrials.length}</strong> historical trials</span><i></i><span><strong>${state.systems.length}</strong> systems</span></div></section>
  <section class="analytics"><div class="section-heading"><div><span class="eyebrow">ALL RUNS</span><h2>Performance across benchmarks</h2></div></div>
  ${chartCard('Runtime vs. findings','Per-trial averages across all runs and benchmarks. Select a point, or choose one CRS and one model below.',scatter(state.systems,encoding))}</section>
  <section class="benchmark-grid">${cards}</section>${metricGuide()}<footer class="page-footer"><strong>CRS<span>Bench</span></strong><p>Winners use normalized known-vulnerability recall with deterministic tie-breakers.</p></footer>`;
  bindResults();
}

function render() {
  tooltip.classList.remove('show');
  const current=route(); renderNavigation(current);
  if(current.page==='home'){homePage();return}
  const benchmark=benchmarkById(current.benchmark);
  if(!benchmark){app.innerHTML=`<div class="load-error"><span>?</span><h1>Benchmark not found</h1><p>No evaluated benchmark matches this URL.</p><a href="/">Return home</a></div>`;return}
  const trials=filteredTrials(); state.systems=aggregate(trials); const systems=state.systems;
  const encoding=chartEncoding(options('crs'),options('model'));
  app.innerHTML=`${benchmarkProfile(benchmark,trials)}
  <section class="filter-panel"><div class="search-wrap"><span>⌕</span><input data-filter="search" value="${attr(state.filters.search||'')}" placeholder="Search systems, models, and harnesses…"></div><div class="filters benchmark-filters">${select('harness','Harness',options('harness_name'))}${select('status','Status',options('trial_status'))}${select('crs','CRS',options('crs'))}${select('model','Model',options('model'))}<button id="clear-filters" class="clear-button" ${Object.values(state.filters).some(Boolean)?'':'disabled'}>Clear all</button></div><div class="method-note"><strong>Ranking methodology</strong><span>Recall is trial-weighted across all historical runs for this benchmark and recalculates with active filters.</span></div></section>
  ${renderSummary(systems,trials)}${topCards(systems)}${leaderboardTable(systems)}${analytics(systems,trials,encoding)}
  <footer class="page-footer"><strong>CRS<span>Bench</span></strong><p>Results are aggregated from framework-run CSV reports. Rankings recalculate with every filter.</p></footer>`;
  bind(trials,encoding);
}

function findingList(system) {
  const found=new Map(); for(const row of system.trials) for(const item of row.cpv_findings||[]) { const key=`${row.benchmark_name}/${row.harness_name}/${item.id}`; if(!found.has(key))found.set(key,{...item,benchmark:row.benchmark_name,harness:row.harness_name}); }
  if(!found.size)return '<div class="drawer-empty">No detailed CPV metadata is available for these trials.</div>';
  return `<div class="findings">${[...found.values()].map(item=>`<article><span>${esc(item.id)}</span><strong>${esc(item.name||'Known vulnerability')}</strong><small>${esc(item.benchmark)} · ${esc(item.harness)}</small>${item.description?`<p>${esc(item.description)}</p>`:''}<div>${(Array.isArray(item.cwes)?item.cwes:[]).map(c=>`<i>${esc(c)}</i>`).join('')}</div></article>`).join('')}</div>`;
}
function openDrawer(id) {
  const system=state.systems.find(s=>s.id===id); if(!system)return;
  const showBenchmark=route().page==='home';
  const rows=[...system.trials].sort((a,b)=>String(b.run_id).localeCompare(String(a.run_id))||String(a.benchmark_name).localeCompare(String(b.benchmark_name)));
  drawerRoot.innerHTML=`<div class="scrim" data-close></div><aside class="drawer" aria-modal="true" role="dialog"><header><div><span class="crs-pill">${esc(system.crs)}</span><h2>${esc(system.model)}</h2><p>${esc(system.id)}</p></div><button data-close aria-label="Close details">×</button></header><nav class="drawer-tabs"><button class="active" data-tab="overview">Overview</button><button data-tab="trials">Trials <span>${rows.length}</span></button><button data-tab="findings">CPVs found</button><button data-tab="raw">Raw data</button></nav>
  <div class="drawer-body"><section data-panel="overview"><div class="drawer-score">${metricLabel('recall','Normalized vulnerability recall')}<strong>${pct(system.recall)}</strong><div><i style="width:${(system.recall??0)*100}%"></i></div></div><div class="drawer-metrics">${[['failureRate',pct(system.failureRate)],['precision',pct(system.precision)],['avgKnown',decimal(system.avgKnown)],['avgPovs',decimal(system.avgPovs)],['bestFirst',duration(system.bestFirst)],['avgRuntime',duration(system.avgRuntime)],['avgBuild',duration(system.avgBuild)],['runCount',system.runCount]].map(([key,value])=>`<div>${metricLabel(key)}<strong>${value}</strong></div>`).join('')}</div><h3>Coverage</h3><div class="coverage-list"><span><strong>${system.harnessCount}</strong>${metricLabel('harnessCount')}</span><span><strong>${system.totalTrials}</strong>${metricLabel('totalTrials')}</span></div></section>
  <section data-panel="trials" hidden><div class="drawer-table"><table><thead><tr><th>Run / trial</th>${showBenchmark?'<th>Benchmark</th>':''}<th>Harness</th><th>Status</th><th>${metricLabel('found')}</th><th>${metricLabel('runtime')}</th></tr></thead><tbody>${rows.map(r=>`<tr><td>${esc(r.run_id.replace('run-',''))}<small>#${esc(r.trial_number)}</small></td>${showBenchmark?`<td>${esc(r.benchmark_name)}</td>`:''}<td>${esc(r.harness_name)}</td><td><span class="status ${statusClass(r.trial_status)}">${esc(String(r.trial_status).replace('_',' '))}</span></td><td>${esc(r[METRICS.found]??'—')}</td><td>${duration(num(r[METRICS.runtime]))}</td></tr>`).join('')}</tbody></table></div></section>
  <section data-panel="findings" hidden>${findingList(system)}</section><section data-panel="raw" hidden><p class="raw-note">All original and derived CSV fields are preserved.</p>${rows.map((r,i)=>`<details><summary>Trial ${esc(r.trial_number)} · ${esc(r.benchmark_name)} <span>${esc(r.run_id)}</span></summary><pre>${esc(JSON.stringify(r,null,2))}</pre></details>`).join('')}</section></div></aside>`;
  document.body.classList.add('drawer-open');
  drawerRoot.querySelectorAll('[data-close]').forEach(el=>el.onclick=closeDrawer);
  drawerRoot.querySelectorAll('[data-tab]').forEach(button=>button.onclick=()=>{drawerRoot.querySelectorAll('[data-tab]').forEach(b=>b.classList.toggle('active',b===button));drawerRoot.querySelectorAll('[data-panel]').forEach(p=>p.hidden=p.dataset.panel!==button.dataset.tab)});
  bindTooltips(drawerRoot);
}
function closeDrawer(){drawerRoot.innerHTML='';document.body.classList.remove('drawer-open');tooltip.classList.remove('show')}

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

function bindResults() {
  app.querySelectorAll('[data-system]').forEach(el=>el.onclick=()=>openDrawer(el.dataset.system));
  bindScatter();
  bindTooltips(app);
}

function bind(trials,encoding) {
  app.querySelectorAll('[data-filter]').forEach(control=>control.addEventListener(control.tagName==='INPUT'?'input':'change',()=>{const search=control.dataset.filter==='search';state.filters[control.dataset.filter]=control.value;state.page=1;saveFilters();render();if(search){const input=app.querySelector('[data-filter="search"]');input.focus();input.setSelectionRange(input.value.length,input.value.length)}}));
  document.querySelector('#clear-filters').onclick=()=>{state.filters={};state.page=1;saveFilters();render()};
  const crsButtons=app.querySelectorAll('[data-status-crs]'), modelStatus=app.querySelector('#model-status');
  crsButtons.forEach(button=>button.onclick=()=>{
    state.selectedCrs=button.dataset.statusCrs;
    crsButtons.forEach(row=>row.setAttribute('aria-pressed',String(row===button)));
    modelStatus.innerHTML=modelStatusChart(state.selectedCrs,trials,encoding);
    bindTooltips(modelStatus);
  });
  app.querySelectorAll('th[data-sort]').forEach(th=>th.onclick=()=>{const key=th.dataset.sort;if(key==='rank')return;state.direction=state.sort===key?-state.direction:(['crs','model'].includes(key)?1:-1);state.sort=key;render()});
  app.querySelectorAll('[data-page]').forEach(button=>button.onclick=()=>{state.page+=button.dataset.page==='next'?1:-1;render();document.querySelector('.table-section').scrollIntoView({behavior:'smooth'})});
  const columnsButton=document.querySelector('#columns-button'), popover=document.querySelector('#column-popover'); columnsButton.onclick=e=>{e.stopPropagation();popover.classList.toggle('open')};
  popover.querySelectorAll('[data-column]').forEach(box=>box.onchange=()=>{box.checked?state.hidden.delete(box.dataset.column):state.hidden.add(box.dataset.column);render()});
  document.querySelector('#download-html')?.addEventListener('click',downloadBenchmarkHtml);
  bindResults();
}
function bindTooltips(root) {
  function show(el,x,y) {
    tooltip.textContent=el.dataset.tip;
    tooltip.classList.add('show');
    tooltip.style.left=`${Math.max(8,Math.min(x,window.innerWidth-tooltip.offsetWidth-8))}px`;
    tooltip.style.top=`${Math.max(8,Math.min(y,window.innerHeight-tooltip.offsetHeight-8))}px`;
  }
  root.querySelectorAll('[data-tip]').forEach(el=>{
    el.onmouseenter=event=>show(el,event.clientX+12,event.clientY+12);
    el.onmouseleave=()=>tooltip.classList.remove('show');
    el.onfocus=()=>{const bounds=el.getBoundingClientRect();show(el,bounds.left,bounds.bottom+6)};
    el.onblur=()=>tooltip.classList.remove('show');
  });
}

document.querySelector('#theme-toggle').onclick=()=>{const next=document.documentElement.dataset.theme==='dark'?'light':'dark';document.documentElement.dataset.theme=next;try{localStorage.setItem('theme',next)}catch{}};
document.addEventListener('click',e=>{if(!e.target.closest('.column-menu'))document.querySelector('#column-popover')?.classList.remove('open')});
document.addEventListener('keydown',e=>{if(e.key==='Escape')closeDrawer()});

async function load() {
  try { if(window.__LEADERBOARD_DATA__){state.data=window.__LEADERBOARD_DATA__}else{const response=await fetch('/api/leaderboard',{cache:'no-store'});if(!response.ok)throw new Error(await response.text());state.data=await response.json()} state.filters=queryFilters(); freshness.textContent=`Updated ${new Date(state.data.generated_at).toLocaleString()}`; render(); }
  catch(error){app.innerHTML=`<div class="load-error"><span>!</span><h1>Could not load benchmark results</h1><p>${esc(error.message)}</p><button onclick="location.reload()">Try again</button></div>`;freshness.textContent='Update failed'}
}
load();
