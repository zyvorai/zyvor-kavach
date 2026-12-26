
(function () {
  const $ = (id) => document.getElementById(id);
  const pages = ['xdr', 'overview', 'detect', 'detections', 'hunt', 'timeline', 'incidents', 'hosts', 'fleet', 'prevent', 'intel', 'identity', 'spotlight', 'overwatch', 'response', 'ops', 'ai', 'world', 'observe', 'ebpf', 'alerts', 'tokens', 'account', 'risk', 'soc', 'posture', 'finance', 'sectors', 'modules', 'integrations', 'lab', 'feeds', 'evidence', 'fleethealth', 'prevalence', 'canaries', 'governance', 'tuning', 'itdr', 'vulns', 'cases', 'huntpacks', 'ransomware', 'content', 'adversaries', 'rulehealth', 'export', 'search', 'inspector', 'models', 'regulatory', 'advisories', 'provenance', 'ransomware-behaviour', 'ttp', 'coverage', 'huntseq', 'vulnprio', 'feedback', 'chains', 'automation', 'reports', 'versions', 'syslog', 'competitive', 'trend', 'digest', 'auditor'];
  const pageLabels = { xdr: 'XDR (Netra)', overview: 'Overview', detect: 'Detect', detections: 'Detections', hunt: 'Hunt', timeline: 'Timeline', incidents: 'Incidents', hosts: 'Hosts', fleet: 'Fleet', prevent: 'Prevent', intel: 'Intel', identity: 'Identity', spotlight: 'Spotlight', overwatch: 'OverWatch', response: 'Response', ops: 'Ops', ai: 'AI Hub', world: 'World', observe: 'Observe', ebpf: 'eBPF', alerts: 'Alerts', tokens: 'API tokens', account: 'Account', risk: 'Risk', soc: 'SOC', posture: 'Posture', finance: 'Finance', sectors: 'Sectors', modules: 'Modules', integrations: 'Integrations', lab: 'Detection lab', feeds: 'Intel feeds', evidence: 'Evidence', fleethealth: 'Fleet health', prevalence: 'Prevalence', canaries: 'Canaries', governance: 'Governance', tuning: 'Tuning', itdr: 'Identity threats', vulns: 'Vulnerabilities', cases: 'Cases', huntpacks: 'Hunt packs', ransomware: 'Ransomware', content: 'Content library', adversaries: 'Adversaries', rulehealth: 'Rule health', export: 'Export', search: 'Search', inspector: 'Inspector', models: 'Models', regulatory: 'Regulatory clocks', advisories: 'CERT advisories', provenance: 'Provenance', 'ransomware-behaviour': 'Ransomware behaviour', ttp: 'TTP similarity', 'coverage': 'Coverage', 'huntseq': 'Sequence hunt', 'vulnprio': 'Vulnerability priority', 'feedback': 'Feedback', 'chains': 'Attack chains', 'automation': 'Automation', 'reports': 'Reports and SLO', 'versions': 'Content versions', 'syslog': 'Syslog', 'competitive': 'Competitive', 'trend': 'Posture trend', 'digest': 'Executive digest', 'auditor': 'Auditor bundle' };
  let current = 'overview';
  // Theme choice is auto (follow the OS), light or dark; stored with try/catch.
  let themeChoice = 'auto';
  try { const t = localStorage.getItem('kavach-theme'); if (t === 'light' || t === 'dark' || t === 'auto') themeChoice = t; } catch (_) {}
  let theme = 'light';
  const osDark = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
  let cache = { findings: [], incidents: [], fleet: [], process: [], network: [], detections: [], hosts: [] };
  let scoresById = {};
  let scoresAvailable = false;
  let selectedFindingId = '';
  const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  const iconSun = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>';
  const iconMoon = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M21 14.5A8.5 8.5 0 0 1 9.5 3 7 7 0 1 0 21 14.5z"/></svg>';

  function applyTheme(choice) {
    themeChoice = (choice === 'light' || choice === 'dark') ? choice : 'auto';
    theme = themeChoice === 'auto' ? (osDark && osDark.matches ? 'dark' : 'light') : themeChoice;
    document.documentElement.setAttribute('data-theme', theme);
    try { localStorage.setItem('kavach-theme', themeChoice); } catch (_) {}
    const btn = $('theme-toggle');
    if (btn) {
      const label = themeChoice === 'auto' ? 'Theme: follow system (' + theme + '). Activate to use light.' : themeChoice === 'light' ? 'Theme: light. Activate to use dark.' : 'Theme: dark. Activate to follow system.';
      btn.setAttribute('aria-label', label);
      btn.setAttribute('title', label);
      btn.innerHTML = theme === 'dark' ? iconSun : iconMoon;
    }
  }
  function nextThemeChoice() { return themeChoice === 'auto' ? 'light' : themeChoice === 'light' ? 'dark' : 'auto'; }
  if (osDark && osDark.addEventListener) osDark.addEventListener('change', () => { if (themeChoice === 'auto') applyTheme('auto'); });
  applyTheme(themeChoice);

  function el(tag, text, cls) {
    const node = document.createElement(tag);
    node.textContent = String(text ?? '');
    if (cls) node.className = cls;
    return node;
  }

  function tableRow(parent, cells, opts) {
    const tr = document.createElement('tr');
    if (opts && opts.className) tr.className = opts.className;
    if (opts && opts.onClick) {
      tr.classList.add('row-clickable');
      tr.addEventListener('click', opts.onClick);
      tr.tabIndex = 0;
      tr.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          opts.onClick(e);
        }
      });
    }
    for (const cell of cells) {
      const td = document.createElement('td');
      if (cell instanceof Node) td.appendChild(cell);
      else td.textContent = String(cell ?? '');
      tr.appendChild(td);
    }
    parent.appendChild(tr);
    return tr;
  }

  function listEmpty(tbody, cols, title, sentence, actionLabel, actionFn) {
    tbody.replaceChildren();
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = cols;
    const box = document.createElement('div');
    box.className = 'list-empty';
    box.appendChild(el('h3', title));
    box.appendChild(el('p', sentence));
    if (actionLabel && actionFn) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'apple-text-link';
      btn.textContent = actionLabel;
      btn.addEventListener('click', actionFn);
      box.appendChild(btn);
    }
    td.appendChild(box);
    tr.appendChild(td);
    tbody.appendChild(tr);
  }

  function skeletonRows(tbody, cols, n) {
    tbody.replaceChildren();
    for (let i = 0; i < n; i++) {
      const tr = document.createElement('tr');
      tr.className = 'skeleton-rows';
      for (let c = 0; c < cols; c++) {
        const td = document.createElement('td');
        const sk = document.createElement('span');
        sk.className = 'skeleton';
        sk.style.width = (40 + ((c * 17 + i * 11) % 45)) + '%';
        td.appendChild(sk);
        tr.appendChild(td);
      }
      tbody.appendChild(tr);
    }
  }

  // ── Overview visuals (read-only; drawn from the findings, fleet and recent events already loaded) ──
  const SEV_ORDER = ['critical', 'high', 'medium', 'low'];
  const SEV_NAME = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' };
  function svgEl(name, attrs, parent) {
    const n = document.createElementNS('http://www.w3.org/2000/svg', name);
    for (const k in attrs) n.setAttribute(k, String(attrs[k]));
    if (parent) parent.appendChild(n);
    return n;
  }
  function vizSev(s) {
    const k = String(s || '').toLowerCase();
    return SEV_ORDER.includes(k) ? k : 'low';
  }
  function vizTip(html, x, y) {
    const tip = $('viz-tip');
    if (!tip) return;
    if (html == null) { tip.classList.remove('on'); return; }
    tip.innerHTML = html;
    tip.classList.add('on');
    const w = tip.offsetWidth;
    tip.style.left = Math.max(8, Math.min(window.innerWidth - w - 8, x + 14)) + 'px';
    tip.style.top = Math.max(8, y - tip.offsetHeight - 10) + 'px';
  }
  function vizTime(v) {
    const t = Date.parse(v);
    return Number.isFinite(t) ? t : NaN;
  }
  // Smooth path through points with horizontal tangents: never overshoots between samples.
  function vizCurve(pts) {
    let d = 'M' + pts[0][0] + ' ' + pts[0][1];
    for (let i = 1; i < pts.length; i++) {
      const mx = (pts[i - 1][0] + pts[i][0]) / 2;
      d += ' C' + mx + ' ' + pts[i - 1][1] + ' ' + mx + ' ' + pts[i][1] + ' ' + pts[i][0] + ' ' + pts[i][1];
    }
    return d;
  }
  function vizPlural(n, one, many) { return n + ' ' + (n === 1 ? one : many); }
  function vizAgo(ms) {
    const s = Math.max(0, Math.round(ms / 1000));
    if (s < 60) return s + 's ago';
    if (s < 3600) return Math.round(s / 60) + 'm ago';
    if (s < 86400) return Math.round(s / 3600) + 'h ago';
    return Math.round(s / 86400) + 'd ago';
  }
  function openFindingsFor(sev) {
    const f = $('detect-filter');
    if (f) f.value = sev || '';
    showPage('detect');
    renderFindings(cache.findings);
  }

  function renderPulse() {
    const host = $('viz-pulse');
    if (!host) return;
    const now = Date.now();
    const N = 60;
    const counts = new Array(N).fill(0);
    let total = 0;
    const add = (v) => {
      const t = vizTime(v);
      if (!Number.isFinite(t)) return;
      const i = N - 1 - Math.floor((now - t) / 60000);
      if (i >= 0 && i < N) { counts[i]++; total++; }
    };
    (cache.process || []).forEach((e) => add(e.time));
    (cache.network || []).forEach((e) => add(e.time));
    (cache.findings || []).forEach((f) => add(f.time));
    host.replaceChildren();
    const W = 720, H = 64, pad = 6;
    const svg = svgEl('svg', { viewBox: '0 0 ' + W + ' ' + H, role: 'img', 'aria-label': total ? vizPlural(total, 'event', 'events') + ' observed in the last hour' : 'Nothing observed in the last hour', preserveAspectRatio: 'none' }, host);
    const max = Math.max(3, ...counts);
    const pts = counts.map((c, i) => [Math.round((i / (N - 1)) * W), Math.round(H - pad - (c / max) * (H - 2 * pad))]);
    if (!total) {
      svgEl('path', { class: 'line quiet', d: 'M0 ' + (H - pad) + ' L' + W + ' ' + (H - pad) }, svg);
    } else {
      const line = vizCurve(pts);
      svgEl('path', { class: 'fill', d: line + ' L' + W + ' ' + H + ' L0 ' + H + ' Z' }, svg);
      svgEl('path', { class: 'line', d: line }, svg);
      const last = pts[N - 1];
      svgEl('circle', { class: 'ring', cx: last[0] - 3, cy: last[1], r: 4 }, svg);
      svgEl('circle', { class: 'head', cx: last[0] - 3, cy: last[1], r: 4 }, svg);
    }
    const cap = $('viz-pulse-cap');
    if (cap) cap.textContent = total ? 'Events observed, last 60 minutes · ' + total.toLocaleString() : 'Quiet — nothing observed in the last 60 minutes';
  }

  function renderSpark(id, series) {
    const host = $(id);
    if (!host) return;
    host.replaceChildren();
    const W = 120, H = 26, n = series.length;
    const max = Math.max(1, ...series);
    const pts = series.map((v, i) => [Math.round((i / (n - 1)) * W), Math.round(H - 3 - (v / max) * (H - 6))]);
    const line = vizCurve(pts);
    svgEl('path', { class: 'sa', d: line + ' L' + W + ' ' + H + ' L0 ' + H + ' Z' }, host);
    svgEl('path', { d: line }, host);
    const sum = series.reduce((a, b) => a + b, 0);
    host.setAttribute('aria-label', vizPlural(sum, 'finding', 'findings') + ' in the last 7 days');
  }

  function renderActivity() {
    const host = $('viz-activity');
    if (!host) return;
    const now = Date.now();
    const HR = 3600000;
    const end = now;
    const N = 24;
    const layers = { critical: new Array(N).fill(0), high: new Array(N).fill(0), medium: new Array(N).fill(0), low: new Array(N).fill(0) };
    let total = 0;
    (cache.findings || []).forEach((f) => {
      const t = vizTime(f.time);
      if (!Number.isFinite(t)) return;
      const i = N - 1 - Math.floor((end - t) / HR);
      if (i >= 0 && i < N && t <= end) { layers[vizSev(f.severity)][i]++; total++; }
    });
    host.replaceChildren();
    const W = 640, H = 190, L = 30, R = 8, T = 10, B = 24;
    const svg = svgEl('svg', { viewBox: '0 0 ' + W + ' ' + H, role: 'img', 'aria-label': total ? vizPlural(total, 'finding', 'findings') + ' in the last 24 hours' : 'No findings in the last 24 hours' }, host);
    const sums = layers.low.map((_, i) => SEV_ORDER.reduce((a, k) => a + layers[k][i], 0));
    const peak = Math.max(4, ...sums);
    const step = peak <= 8 ? 2 : Math.ceil(peak / 4 / 5) * 5;
    const top = Math.ceil(peak / step) * step;
    const x = (i) => L + (i / (N - 1)) * (W - L - R);
    const y = (v) => T + (1 - v / top) * (H - T - B);
    for (let v = 0; v <= top; v += step) {
      svgEl('line', { class: 'grid-line', x1: L, x2: W - R, y1: y(v), y2: y(v) }, svg);
      const t = svgEl('text', { class: 'axis-label', x: L - 8, y: y(v) + 4, 'text-anchor': 'end' }, svg);
      t.textContent = String(v);
    }
    for (let i = 0; i < N; i += 6) {
      const t = svgEl('text', { class: 'axis-label', x: x(i), y: H - 6, 'text-anchor': i === 0 ? 'start' : 'middle' }, svg);
      t.textContent = (N - i) + 'h ago';
    }
    const nowLabel = svgEl('text', { class: 'axis-label', x: W - R, y: H - 6, 'text-anchor': 'end' }, svg);
    nowLabel.textContent = 'now';
    if (!total) {
      const t = svgEl('text', { class: 'viz-empty', x: W / 2, y: H / 2 - 4 }, svg);
      t.textContent = 'No findings in the last 24 hours';
    } else {
      const order = ['low', 'medium', 'high', 'critical'];
      let base = new Array(N).fill(0);
      order.forEach((k) => {
        const topv = base.map((b, i) => b + layers[k][i]);
        if (topv.some((v, i) => v !== base[i])) {
          const up = topv.map((v, i) => [x(i), y(v)]);
          const down = base.map((v, i) => [x(i), y(v)]).reverse();
          const d = vizCurve(up) + ' L' + down[0][0] + ' ' + down[0][1] + ' ' + vizCurve(down).replace(/^M[^C]*/, '') + ' Z';
          svgEl('path', { class: 'area s-' + k, d }, svg);
        }
        base = topv;
      });
    }
    const guide = svgEl('line', { class: 'guide', y1: T, y2: H - B }, svg);
    const hit = svgEl('rect', { x: L, y: T, width: W - L - R, height: H - T - B, fill: 'transparent' }, svg);
    const hhmm = (ts) => { const d = new Date(ts); return String(d.getHours()).padStart(2, '0') + ':' + String(d.getMinutes()).padStart(2, '0'); };
    // Bucket i covers the hour ending (N-1-i) hours before now: every bucket is a full hour.
    const describe = (i) => {
      const to = end - (N - 1 - i) * HR;
      const rows = SEV_ORDER.filter((k) => layers[k][i]).map((k) => SEV_NAME[k] + ' ' + layers[k][i]);
      return { title: hhmm(to - HR) + '–' + hhmm(to), rows };
    };
    const showAt = (i, cx, cy) => {
      guide.setAttribute('x1', x(i)); guide.setAttribute('x2', x(i));
      guide.classList.add('on');
      const d = describe(i);
      vizTip('<b>' + d.title + '</b><br>' + (d.rows.join('<br>') || 'No findings'), cx, cy);
      const live = $('viz-live');
      if (live) live.textContent = d.title + ': ' + (d.rows.join(', ') || 'no findings');
    };
    const hide = () => { guide.classList.remove('on'); vizTip(null); };
    hit.addEventListener('pointermove', (ev) => {
      const r = svg.getBoundingClientRect();
      const px = ((ev.clientX - r.left) / r.width) * W;
      showAt(Math.max(0, Math.min(N - 1, Math.round(((px - L) / (W - L - R)) * (N - 1)))), ev.clientX, ev.clientY);
    });
    hit.addEventListener('pointerleave', hide);
    // Keyboard: focus the chart, then Left/Right (Home/End) to step through the hours.
    let cur = N - 1;
    svg.setAttribute('tabindex', '0');
    svg.setAttribute('class', 'focusable');
    svg.setAttribute('aria-label', svg.getAttribute('aria-label') + '. Use the left and right arrow keys to read each hour.');
    const kbShow = () => {
      const r = svg.getBoundingClientRect();
      showAt(cur, r.left + (x(cur) / W) * r.width, r.top + (y(0) / H) * r.height - 30);
    };
    svg.addEventListener('keydown', (ev) => {
      const map = { ArrowLeft: cur - 1, ArrowRight: cur + 1, Home: 0, End: N - 1 };
      if (!(ev.key in map)) { if (ev.key === 'Escape') hide(); return; }
      ev.preventDefault();
      cur = Math.max(0, Math.min(N - 1, map[ev.key]));
      kbShow();
    });
    svg.addEventListener('focus', () => { if (svg.matches(':focus-visible')) kbShow(); });
    svg.addEventListener('blur', hide);
    const sub = $('viz-activity-sub');
    if (sub) sub.textContent = total ? vizPlural(total, 'finding', 'findings') + ' by severity, per hour.' : 'Findings by severity, per hour. Nothing yet.';
    const lg = $('viz-activity-legend');
    if (lg) {
      lg.replaceChildren();
      SEV_ORDER.forEach((k) => { const s = document.createElement('span'); s.className = 's-' + k; const i = document.createElement('i'); s.appendChild(i); s.appendChild(document.createTextNode(SEV_NAME[k])); lg.appendChild(s); });
    }
  }

  let ringFirst = true;
  function renderRing() {
    const host = $('viz-ring');
    if (!host) return;
    const counts = { critical: 0, high: 0, medium: 0, low: 0 };
    (cache.findings || []).forEach((f) => { counts[vizSev(f.severity)]++; });
    const total = SEV_ORDER.reduce((a, k) => a + counts[k], 0);
    host.replaceChildren();
    const R = 54, C = 2 * Math.PI * R;
    const svg = svgEl('svg', { viewBox: '0 0 148 148', role: 'img', 'aria-label': total ? vizPlural(total, 'finding', 'findings') + ': ' + SEV_ORDER.map((k) => counts[k] + ' ' + SEV_NAME[k].toLowerCase()).join(', ') : 'No findings' }, host);
    svgEl('circle', { class: 'track', cx: 74, cy: 74, r: R }, svg);
    const segs = {};
    let offset = 0;
    const animate = ringFirst && !reduceMotion;
    SEV_ORDER.forEach((k) => {
      if (!counts[k]) return;
      const len = (counts[k] / total) * C;
      const gap = total > counts[k] ? 3 : 0;
      const seg = svgEl('circle', { class: 'seg s-' + k, cx: 74, cy: 74, r: R, transform: 'rotate(-90 74 74)', 'stroke-dasharray': (animate ? '0 ' : Math.max(0, len - gap) + ' ') + C, 'stroke-dashoffset': -offset, 'stroke-linecap': 'butt' }, svg);
      seg.setAttribute('class', 'seg s-' + k);
      segs[k] = seg;
      if (animate) requestAnimationFrame(() => requestAnimationFrame(() => seg.setAttribute('stroke-dasharray', Math.max(0, len - gap) + ' ' + C)));
      offset += len;
    });
    ringFirst = false;
    const t = svgEl('text', { class: 'total', x: 74, y: 80 }, svg); t.textContent = String(total);
    const s = svgEl('text', { class: 'sub', x: 74, y: 98 }, svg); s.textContent = total === 1 ? 'finding' : 'findings';
    const ul = document.createElement('ul');
    ul.className = 'viz-sevlist';
    SEV_ORDER.forEach((k) => {
      const li = document.createElement('li');
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 's-' + k;
      b.setAttribute('aria-label', SEV_NAME[k] + ': ' + counts[k] + '. Open findings.');
      const left = document.createElement('span'); const dot = document.createElement('i'); left.appendChild(dot); left.appendChild(document.createTextNode(SEV_NAME[k]));
      const n = document.createElement('b'); n.textContent = String(counts[k]);
      b.appendChild(left); b.appendChild(n);
      b.addEventListener('click', () => openFindingsFor(k));
      const hi = (on) => { Object.keys(segs).forEach((kk) => segs[kk].classList.toggle('dim', on && kk !== k)); };
      b.addEventListener('pointerenter', () => hi(true)); b.addEventListener('pointerleave', () => hi(false));
      b.addEventListener('focus', () => hi(true)); b.addEventListener('blur', () => hi(false));
      li.appendChild(b); ul.appendChild(li);
    });
    host.appendChild(ul);
    Object.keys(segs).forEach((k) => {
      segs[k].addEventListener('click', () => openFindingsFor(k));
      segs[k].addEventListener('pointermove', (ev) => vizTip('<b>' + SEV_NAME[k] + '</b><br>' + vizPlural(counts[k], 'finding', 'findings') + ' · ' + Math.round((counts[k] / total) * 100) + '%', ev.clientX, ev.clientY));
      segs[k].addEventListener('pointerleave', () => vizTip(null));
    });
  }

  function renderFleetTiles() {
    const host = $('viz-fleet');
    if (!host) return;
    const fleet = cache.fleet || [];
    host.replaceChildren();
    const sub = $('viz-fleet-sub');
    if (!fleet.length) {
      if (sub) sub.textContent = 'No agents enrolled yet. Enroll a host and it appears here.';
      for (let i = 0; i < 3; i++) {
        const g = document.createElement('div');
        g.className = 'viz-tile ghost';
        g.setAttribute('aria-hidden', 'true');
        const b = document.createElement('b'); b.textContent = 'host-' + (i + 1);
        const sp = document.createElement('span'); sp.textContent = 'waiting for an agent';
        g.appendChild(b); g.appendChild(sp); host.appendChild(g);
      }
      return;
    }
    const online = fleet.filter((a) => String(a.state || '').toLowerCase() === 'online').length;
    if (sub) sub.textContent = online + ' of ' + vizPlural(fleet.length, 'agent', 'agents') + ' online. A tile is online with a heartbeat in the last 90 seconds.';
    const sorted = fleet.slice().sort((a, b) => (String(b.state).toLowerCase() === 'online') - (String(a.state).toLowerCase() === 'online') || String(a.host).localeCompare(String(b.host)));
    const MAX = 48;
    sorted.slice(0, MAX).forEach((a) => {
      const on = String(a.state || '').toLowerCase() === 'online';
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'viz-tile' + (on ? ' online' : '');
      const name = document.createElement('b');
      const dot = document.createElement('span'); dot.className = 'dot';
      name.appendChild(dot); name.appendChild(document.createTextNode(a.host || '—'));
      const seen = vizTime(a.last_seen);
      const sp = document.createElement('span');
      sp.textContent = (on ? 'online' : (a.state || 'offline')) + (Number.isFinite(seen) ? ' · ' + vizAgo(Date.now() - seen) : '');
      b.appendChild(name); b.appendChild(sp);
      b.setAttribute('aria-label', (a.host || 'host') + ', ' + sp.textContent + '. Open fleet.');
      b.addEventListener('click', () => { const f = $('fleet-filter'); if (f) f.value = a.host || ''; showPage('fleet'); renderFleet(cache.fleet); });
      host.appendChild(b);
    });
    if (sorted.length > MAX) {
      const more = document.createElement('span'); more.className = 'viz-more'; more.textContent = '+' + (sorted.length - MAX) + ' more in Fleet';
      host.appendChild(more);
    }
  }

  function renderOverviewViz() {
    renderPulse();
    renderActivity();
    renderRing();
    renderFleetTiles();
    const DAY = 86400000;
    const endDay = Date.now();
    const all = new Array(7).fill(0), high = new Array(7).fill(0);
    (cache.findings || []).forEach((f) => {
      const t = vizTime(f.time);
      if (!Number.isFinite(t)) return;
      const i = 6 - Math.floor((endDay - t) / DAY);
      if (i < 0 || i > 6 || t > endDay) return;
      all[i]++;
      const k = vizSev(f.severity);
      if (k === 'high' || k === 'critical') high[i]++;
    });
    renderSpark('sp-findings', all);
    renderSpark('sp-high', high);
  }
  // ── Host timeline: one lane per host over a window sized to the data ──
  function renderLanes() {
    const host = $('tl-lanes');
    if (!host) return;
    const now = Date.now();
    const P = cache.process || [], N = cache.network || [], F = cache.findings || [];
    const ts = (v) => vizTime(v);
    const times = [];
    P.forEach((e) => times.push(ts(e.time))); N.forEach((e) => times.push(ts(e.time))); F.forEach((f) => times.push(ts(f.time)));
    const valid = times.filter((t) => Number.isFinite(t) && t <= now);
    host.replaceChildren();
    const legend = $('tl-legend');
    if (legend) {
      legend.replaceChildren();
      [['--apple-blue', 'Process events'], ['--viz-low', 'Network flows'], ['--viz-critical', 'Denied flows'], ['--viz-high', 'Finding (dot, coloured by severity)']].forEach((x) => {
        const sp = document.createElement('span'); const i = document.createElement('i'); i.className = 'sw'; i.style.setProperty('--sw', 'var(' + x[0] + ')');
        sp.appendChild(i); sp.appendChild(document.createTextNode(x[1])); legend.appendChild(sp);
      });
    }
    const sub = $('tl-sub');
    if (!valid.length) {
      if (sub) sub.textContent = 'One lane per host. Nothing observed yet; lanes appear as agents report.';
      const svg = svgEl('svg', { viewBox: '0 0 640 90', role: 'img', 'aria-label': 'No events to show yet' }, host);
      svgEl('rect', { class: 'lane-bg', x: 0, y: 18, width: 640, height: 54, rx: 10 }, svg);
      const t = svgEl('text', { class: 'viz-empty', x: 320, y: 50 }, svg); t.textContent = 'No events or findings yet';
      return;
    }
    const spans = [900000, 3600000, 21600000, 86400000, 604800000];
    const earliest = Math.min(...valid);
    const W_MS = spans.find((x) => now - earliest <= x) || spans[spans.length - 1];
    const start = now - W_MS;
    const B = 96;
    const bw = W_MS / B;
    const lanes = new Map();
    const lane = (h) => { const k = h || 'unknown'; if (!lanes.has(k)) lanes.set(k, { host: k, p: new Array(B).fill(0), n: new Array(B).fill(0), d: new Array(B).fill(0), f: [] }); return lanes.get(k); };
    const bi = (t) => Math.min(B - 1, Math.floor((t - start) / bw));
    P.forEach((e) => { const t = ts(e.time); if (t >= start && t <= now) lane(e.host).p[bi(t)]++; });
    N.forEach((e) => { const t = ts(e.time); if (t >= start && t <= now) { const L = lane(e.host); (String(e.verdict || '').toLowerCase() === 'deny' ? L.d : L.n)[bi(t)]++; } });
    F.forEach((f) => { const t = ts(f.time); if (t >= start && t <= now) lane(f.host).f.push({ t, sev: vizSev(f.severity), f }); });
    const score = (L) => L.f.length * 1000 + L.p.reduce((a, b) => a + b, 0) + L.n.reduce((a, b) => a + b, 0) + L.d.reduce((a, b) => a + b, 0);
    const all = [...lanes.values()].sort((a, b) => score(b) - score(a));
    const MAXL = 10;
    const shown = all.slice(0, MAXL);
    const spanLabel = W_MS <= 3600000 ? Math.round(W_MS / 60000) + ' minutes' : W_MS <= 86400000 ? Math.round(W_MS / 3600000) + ' hours' : '7 days';
    if (sub) sub.textContent = 'Last ' + spanLabel + ', ' + vizPlural(all.length, 'host', 'hosts') + (all.length > MAXL ? ' (busiest ' + MAXL + ' shown)' : '') + '. Bars are activity; dots are findings.';
    const LW = 120, RW = 8, LH = 46, GAP = 6, TOP = 4, AX = 22, W = 760;
    const H = TOP + shown.length * (LH + GAP) + AX;
    const px0 = LW, px1 = W - RW;
    const X = (t) => px0 + ((t - start) / W_MS) * (px1 - px0);
    const maxC = Math.max(1, ...shown.flatMap((L) => L.p.map((v, i) => v + L.n[i] + L.d[i])));
    const svg = svgEl('svg', { class: 'tl-svg', viewBox: '0 0 ' + W + ' ' + H, role: 'group', tabindex: 0, 'aria-label': 'Host timeline: ' + vizPlural(shown.length, 'lane', 'lanes') + ' over the last ' + spanLabel + '. Use the left and right arrow keys to move through time, up and down to change host.' }, host);
    const rows = [];
    shown.forEach((L, li) => {
      const y0 = TOP + li * (LH + GAP);
      svgEl('rect', { class: 'lane-bg', x: px0, y: y0, width: px1 - px0, height: LH, rx: 8 }, svg);
      const lab = svgEl('text', { class: 'host-label', x: LW - 10, y: y0 + LH / 2 + 4, 'text-anchor': 'end' }, svg);
      lab.textContent = String(L.host).length > 16 ? String(L.host).slice(0, 15) + '…' : L.host;
      const tt = svgEl('title', {}, lab); tt.textContent = L.host;
      const barW = ((px1 - px0) / B) - 1;
      for (let i = 0; i < B; i++) {
        const tot = L.p[i] + L.n[i] + L.d[i];
        if (!tot) continue;
        let yb = y0 + LH - 4;
        const totH = Math.max(3, (tot / maxC) * (LH - 18));
        [['bar-p', L.p[i]], ['bar-n', L.n[i]], ['bar-d', L.d[i]]].forEach((seg) => {
          if (!seg[1]) return;
          const h = totH * (seg[1] / tot);
          yb -= h;
          svgEl('rect', { class: seg[0], x: px0 + (i * (px1 - px0)) / B, y: yb, width: Math.max(1.5, barW), height: h, rx: 1 }, svg);
        });
      }
      L.f.forEach((d) => {
        const c = svgEl('circle', { class: 'fdot s-' + d.sev, cx: X(d.t), cy: y0 + 9, r: 5.5, tabindex: 0, role: 'button', 'aria-label': (d.f.rule || 'finding') + ' on ' + L.host + ', ' + d.sev + ', ' + fmtTime(d.f.time) + '. Open finding.' }, svg);
        const t = svgEl('title', {}, c); t.textContent = (d.f.rule || 'finding') + ' · ' + d.sev + ' · ' + fmtTime(d.f.time);
        c.addEventListener('click', () => openDrawer(d.f));
        c.addEventListener('keydown', (ev) => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); ev.stopPropagation(); openDrawer(d.f); } });
      });
      rows.push({ L, y0 });
    });
    // time axis
    const fmtAx = (t) => { const d = new Date(t); return W_MS > 86400000 ? (d.getMonth() + 1) + '/' + d.getDate() : String(d.getHours()).padStart(2, '0') + ':' + String(d.getMinutes()).padStart(2, '0'); };
    for (let k = 0; k <= 4; k++) {
      const t = start + (W_MS * k) / 4;
      const tx = svgEl('text', { class: 'axis-label', x: X(t), y: H - 6, 'text-anchor': k === 0 ? 'start' : k === 4 ? 'end' : 'middle' }, svg);
      tx.textContent = k === 4 ? 'now' : fmtAx(t);
    }
    const guide = svgEl('line', { class: 'guide', y1: TOP, y2: H - AX }, svg);
    const hit = svgEl('rect', { x: px0, y: TOP, width: px1 - px0, height: H - AX - TOP, fill: 'transparent' }, svg);
    hit.style.pointerEvents = 'all';
    // Hit area sits under the dots (added first in z-order below them): re-append dots afterwards.
    svg.querySelectorAll('.fdot').forEach((n) => svg.appendChild(n));
    let cb = B - 1, cl = 0;
    const show = (b, l, cx, cy) => {
      const L = rows[l].L;
      const gx = px0 + ((b + 0.5) * (px1 - px0)) / B;
      guide.setAttribute('x1', gx); guide.setAttribute('x2', gx); guide.classList.add('on');
      const from = start + b * bw, to = from + bw;
      const fs = L.f.filter((d) => d.t >= from && d.t < to + (b === B - 1 ? 1 : 0));
      const lines = ['<b>' + L.host + '</b>', fmtAx(from) + '–' + fmtAx(to)];
      if (L.p[b]) lines.push(vizPlural(L.p[b], 'process event', 'process events'));
      if (L.n[b]) lines.push(vizPlural(L.n[b], 'network flow', 'network flows'));
      if (L.d[b]) lines.push(vizPlural(L.d[b], 'denied flow', 'denied flows'));
      fs.slice(0, 3).forEach((d) => lines.push(SEV_NAME[d.sev] + ': ' + (d.f.rule || 'finding')));
      if (fs.length > 3) lines.push('+' + (fs.length - 3) + ' more findings');
      if (lines.length === 2) lines.push('No activity');
      vizTip(lines.join('<br>'), cx, cy);
      const live = $('viz-live'); if (live) live.textContent = L.host + ', ' + lines.slice(1).join(', ').replace(/<[^>]+>/g, '');
    };
    const hide = () => { guide.classList.remove('on'); vizTip(null); };
    hit.addEventListener('pointermove', (ev) => {
      const r = svg.getBoundingClientRect();
      const sx = ((ev.clientX - r.left) / r.width) * W, sy = ((ev.clientY - r.top) / r.height) * H;
      const b = Math.max(0, Math.min(B - 1, Math.floor(((sx - px0) / (px1 - px0)) * B)));
      const l = Math.max(0, Math.min(rows.length - 1, Math.floor((sy - TOP) / (LH + GAP))));
      show(b, l, ev.clientX, ev.clientY);
    });
    hit.addEventListener('pointerleave', hide);
    const kb = () => { const r = svg.getBoundingClientRect(); show(cb, cl, r.left + ((px0 + ((cb + 0.5) * (px1 - px0)) / B) / W) * r.width, r.top + ((TOP + cl * (LH + GAP)) / H) * r.height); };
    svg.addEventListener('keydown', (ev) => {
      if (ev.target !== svg) return;
      const k = ev.key;
      if (k === 'Escape') { hide(); return; }
      if (!['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown', 'Home', 'End'].includes(k)) return;
      ev.preventDefault();
      if (k === 'ArrowLeft') cb = Math.max(0, cb - 1);
      if (k === 'ArrowRight') cb = Math.min(B - 1, cb + 1);
      if (k === 'Home') cb = 0;
      if (k === 'End') cb = B - 1;
      if (k === 'ArrowUp') cl = Math.max(0, cl - 1);
      if (k === 'ArrowDown') cl = Math.min(rows.length - 1, cl + 1);
      kb();
    });
    svg.addEventListener('focus', (ev) => { if (ev.target === svg && svg.matches(':focus-visible')) kb(); });
    svg.addEventListener('blur', hide);
  }
  let vizQueued = false;
  function scheduleViz() {
    if (vizQueued) return;
    vizQueued = true;
    requestAnimationFrame(() => { vizQueued = false; renderOverviewViz(); renderLanes(); });
  }

  function countUp(node, target) {
    const end = Number(target) || 0;
    node.setAttribute('data-count', String(end));
    if (reduceMotion) {
      node.textContent = String(end);
      return;
    }
    const start = Number(node.textContent);
    const from = Number.isFinite(start) ? start : 0;
    const dur = 480;
    const t0 = performance.now();
    function frame(now) {
      const p = Math.min(1, (now - t0) / dur);
      const eased = 1 - Math.pow(1 - p, 3);
      node.textContent = String(Math.round(from + (end - from) * eased));
      if (p < 1) requestAnimationFrame(frame);
    }
    requestAnimationFrame(frame);
  }

  async function request(path, opts = {}) {
    const res = await fetch(path, { credentials: 'same-origin', ...opts });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    if (res.status === 204) return null;
    const ct = res.headers.get('content-type') || '';
    if (!ct.includes('application/json')) return null;
    return res.json();
  }

  const browsePages = new Set(['xdr', 'timeline', 'prevent', 'intel', 'identity', 'spotlight', 'overwatch', 'response', 'ops', 'modules', 'integrations', 'observe', 'ebpf', 'alerts', 'tokens', 'account', 'risk', 'soc', 'posture', 'finance', 'sectors', 'lab', 'feeds', 'evidence', 'fleethealth', 'prevalence', 'canaries', 'governance', 'tuning', 'itdr', 'vulns', 'cases', 'huntpacks', 'ransomware', 'content', 'adversaries', 'rulehealth', 'export', 'search', 'inspector', 'models', 'regulatory', 'advisories', 'provenance', 'ransomware-behaviour', 'ttp', 'coverage', 'huntseq', 'vulnprio', 'feedback', 'chains', 'automation', 'reports', 'versions', 'syslog', 'competitive', 'trend', 'digest', 'auditor']);

  function closeBrowse() {
    const browse = $('nav-browse');
    const toggle = $('nav-browse-toggle');
    const menu = $('nav-browse-menu');
    if (!browse || !toggle || !menu) return;
    browse.classList.remove('open');
    toggle.setAttribute('aria-expanded', 'false');
    menu.hidden = true;
  }

  function showPage(name) {
    current = pages.includes(name) ? name : 'overview';
    for (const p of pages) {
      const sec = $('page-' + p);
      if (sec) sec.hidden = p !== current;
    }
    document.querySelectorAll('.navlinks [data-page], .nav-browse-menu [data-page]').forEach((btn) => {
      const on = btn.getAttribute('data-page') === current;
      btn.classList.toggle('active', on);
      if (btn.getAttribute('role') === 'tab') btn.setAttribute('aria-selected', on ? 'true' : 'false');
    });
    const toggle = $('nav-browse-toggle');
    if (toggle) toggle.classList.toggle('active', browsePages.has(current));
    closeBrowse();
    try { localStorage.setItem('kavach-page', current); } catch (_) {}
    const want = '#/' + current;
    if (location.hash !== want) { try { history.replaceState(null, '', want); } catch (_) { location.hash = want; } }
    document.title = 'Kavach · ' + (pageLabels[current] || current);
    if (typeof enhancePage === 'function') setTimeout(enhancePage, 0);
    if (current === 'xdr' && typeof loadXdr === 'function') loadXdr();
    if (current === 'fleet' && typeof loadK8sAssets === 'function') loadK8sAssets();
    if (current === 'alerts' && typeof loadAlerts === 'function') loadAlerts();
    if (current !== 'tokens' && typeof tokHide === 'function') tokHide();
    if (current === 'tokens' && typeof loadTokens === 'function') loadTokens();
    if (current === 'account' && typeof loadAccount === 'function') loadAccount();
    if (current !== 'account' && typeof acctClear === 'function') acctClear();
    if (current === 'detections' && typeof loadSaved === 'function') loadSaved();
    if (current === 'risk' && typeof loadRisk === 'function') loadRisk();
    if (current === 'soc' && typeof loadSoc === 'function') loadSoc();
    if (current === 'posture' && typeof loadPosture === 'function') loadPosture();
    if (current === 'lab' && typeof loadLab === 'function') loadLab();
    if (current === 'feeds' && typeof loadFeeds === 'function') loadFeeds();
    if (current === 'evidence' && typeof loadEvidence === 'function') loadEvidence();
    if (current === 'fleethealth' && typeof loadFleetHealth === 'function') loadFleetHealth();
    if (current === 'prevalence' && typeof loadPrevalence === 'function') loadPrevalence();
    if (current === 'canaries' && typeof loadCanaries === 'function') loadCanaries();
    if (current === 'governance' && typeof loadGovernance === 'function') loadGovernance();
    if (current === 'tuning' && typeof loadTuning === 'function') loadTuning();
    if (current === 'itdr' && typeof loadItdr === 'function') loadItdr();
    if (current === 'vulns' && typeof loadVulns === 'function') loadVulns();
    if (current === 'cases' && typeof loadCases === 'function') loadCases();
    if (current === 'huntpacks' && typeof loadHuntPacks === 'function') loadHuntPacks();
    if (current === 'ransomware' && typeof loadRansomware === 'function') loadRansomware();
    if (current === 'content' && typeof loadContent === 'function') loadContent();
    if (current === 'adversaries' && typeof loadAdversaries === 'function') loadAdversaries();
    if (current === 'rulehealth' && typeof loadRuleHealth === 'function') loadRuleHealth();
    if (current === 'export' && typeof loadExportPage === 'function') loadExportPage();
    if (current === 'search' && typeof loadSearchPage === 'function') loadSearchPage();
    if (current === 'advisories' && typeof loadAdvisories === 'function') loadAdvisories();
    if (current === 'regulatory' && typeof loadRegulatory === 'function') loadRegulatory();
    if (current === 'models' && typeof loadModels === 'function') loadModels();
    if (current === 'inspector' && typeof loadInspector === 'function') loadInspector();
    if (current === 'provenance' && typeof loadProvenance === 'function') loadProvenance();
    if (current === 'ransomware-behaviour' && typeof loadRansomwareBehaviour === 'function') loadRansomwareBehaviour();
    if (current === 'ttp' && typeof loadTtp === 'function') loadTtp();
    if (current === 'competitive' && typeof loadCompetitive === 'function') loadCompetitive();
    if (current === 'trend' && typeof loadTrend === 'function') loadTrend();
    if (current === 'digest' && typeof loadDigest === 'function') loadDigest();
    if (current === 'auditor' && typeof loadAuditor === 'function') loadAuditor();
    if (current === 'syslog' && typeof loadSyslog === 'function') loadSyslog();
    if (current === 'versions' && typeof loadVersions === 'function') loadVersions();
    if (current === 'reports' && typeof loadReports === 'function') loadReports();
    if (current === 'automation' && typeof loadAutomation === 'function') loadAutomation();
    if (current === 'chains' && typeof loadChains === 'function') loadChains();
    if (current === 'feedback' && typeof loadFeedback === 'function') loadFeedback();
    if (current === 'vulnprio' && typeof loadVulnPrio === 'function') loadVulnPrio();
    if (current === 'huntseq' && typeof loadHuntSeq === 'function') loadHuntSeq();
    if (current === 'coverage' && typeof loadCoverage === 'function') loadCoverage();
  }

  function fmtTime(v) {
    if (!v || String(v).startsWith('0001-01-01')) return '—'; // Go's zero time means "never"
    const d = new Date(v);
    return Number.isNaN(d.getTime()) ? String(v) : d.toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC');
  }

  function fmtLocal(v) {
    if (!v) return 'Never';
    const d = new Date(v);
    return Number.isNaN(d.getTime()) ? String(v) : d.toLocaleString();
  }

  function severityTag(sev) {
    const s = String(sev || '').toLowerCase();
    return el('span', s || '—', 'tag ' + s);
  }

  function statusTag(status) {
    const s = String(status || 'open').toLowerCase();
    return el('span', s.replace(/_/g, ' '), 'tag ' + s);
  }

  function matchFilter(hay, q) {
    if (!q) return true;
    return String(hay).toLowerCase().includes(String(q).toLowerCase());
  }

  function hasXdr(f) {
    const tags = Array.isArray(f.tags) ? f.tags : [];
    if (tags.some((t) => String(t).toLowerCase() === 'xdr')) return true;
    return String(f.rule || '') === 'netra-denied-process';
  }

  function scorePayload(entry) {
    if (!entry) return null;
    if (entry.score && typeof entry.score === 'object') return entry.score;
    if (typeof entry.score === 'number') return entry;
    return entry;
  }

  function findingsCols() {
    return scoresAvailable ? 6 : 5;
  }

  function syncFindingsHead() {
    const head = $('findings-head');
    head.replaceChildren();
    const labels = ['Severity', 'Rule', 'Host / PID', 'Description', 'Time (UTC)'];
    if (scoresAvailable) labels.splice(1, 0, 'Risk');
    for (const label of labels) head.appendChild(el('th', label));
  }

  function setEvidenceText(id, value) {
    const node = $(id);
    if (!node) return;
    const text = value == null || value === '' ? '—' : String(value);
    node.textContent = text;
  }

  function closeDrawer() {
    $('drawer-root').hidden = true;
  }

  // ── Process tree for a finding (drawer): ancestors above, what it started below ──
  let ptToken = 0;
  function ptBase(v) {
    const t = String(v || '').replace(/\\/g, '/').split('/').filter(Boolean).pop() || String(v || '');
    return t.length > 28 ? t.slice(0, 27) + '…' : t;
  }
  async function loadProcessTree(fid) {
    const out = $('ptree-out');
    if (!out) return;
    const my = ++ptToken;
    out.replaceChildren(el('p', 'Tracing…', 'hint'));
    out.setAttribute('aria-busy', 'true');
    let r;
    try { r = await request('/v1/prov/trace?finding_id=' + encodeURIComponent(fid) + '&dir=both&hops=3'); }
    catch (e) { if (my !== ptToken) return; out.removeAttribute('aria-busy'); out.replaceChildren(el('p', 'The process tree could not be loaded (' + e.message + ').', 'hint')); return; }
    if (my !== ptToken) return;
    out.removeAttribute('aria-busy');
    out.replaceChildren();
    r = r || {};
    if (r.attached === false) { out.appendChild(el('p', 'This finding is not attached to an observed process, so there is no tree: ' + (r.reason || 'no reason given') + '.', 'hint')); return; }
    const nodes = r.nodes || [], edges = r.edges || [];
    if (!nodes.length) { out.appendChild(el('p', 'No process history was observed around this finding.', 'hint')); return; }
    const byId = {};
    nodes.forEach((n) => { byId[n.id] = n; });
    const kids = {}, hasParent = {};
    const leaves = {};
    edges.forEach((e) => {
      if (!byId[e.from] || !byId[e.to] || e.from === e.to) return;
      if (e.kind === 'spawn') { (kids[e.from] = kids[e.from] || []).push(e.to); hasParent[e.to] = true; }
      else { (leaves[e.from] = leaves[e.from] || []).push(e); }
    });
    const first = (id) => Date.parse(byId[id].first_seen) || 0;
    Object.keys(kids).forEach((k) => kids[k].sort((a, b) => first(a) - first(b)));
    const roots = nodes.filter((n) => n.kind === 'process' && !hasParent[n.id]).map((n) => n.id).sort((a, b) => first(a) - first(b));
    let drawn = 0;
    const CAP = 80;
    const seen = {};
    const sevOf = (id) => { const f = (cache.findings || []).find((x) => x.id === id); return f ? vizSev(f.severity) : 'low'; };
    function row(n, isStart, edge) {
      const d = el('div', '', 'pt-row' + (isStart ? ' is-start' : ''));
      const dest = n.kind !== 'process';
      d.appendChild(el('span', '', 'pt-ico' + (dest ? (n.kind === 'file' ? ' file' : ' dest') : '')));
      d.appendChild(el('span', dest ? ptBase(n.label || n.id) : ptBase(n.exe || n.command || 'pid ' + n.pid), 'pt-name'));
      const bits = [];
      if (!dest && n.pid) bits.push('pid ' + n.pid);
      if (dest && edge) bits.push(edge.kind === 'connect' ? 'connected' : 'file');
      if (n.first_seen) { const d0 = new Date(n.first_seen); if (!isNaN(d0)) bits.push(d0.toISOString().slice(11, 19)); }
      d.appendChild(el('span', bits.join(' · '), 'pt-meta'));
      if (edge && edge.verdict && String(edge.verdict).toLowerCase() === 'deny') d.appendChild(el('span', 'denied', 'pt-deny'));
      if (isStart) d.appendChild(el('span', 'this finding', 'pt-meta'));
      (n.finding_ids || []).filter((f) => f !== fid).forEach((f) => {
        const k = sevOf(f);
        const b = el('button', k + ' finding', 'pt-chip s-' + k);
        b.type = 'button';
        b.setAttribute('aria-label', 'Open related ' + k + ' finding ' + f);
        b.addEventListener('click', () => { const ff = (cache.findings || []).find((x) => x.id === f); if (ff) openDrawer(ff); });
        d.appendChild(b);
      });
      if (!dest && n.command && n.command !== n.exe) d.appendChild(el('span', n.command, 'pt-cmd mono'));
      return d;
    }
    function build(id, depth) {
      const n = byId[id];
      if (!n || seen[id] || drawn >= CAP) return null;
      seen[id] = true; drawn++;
      const li = document.createElement('li');
      li.setAttribute('role', 'treeitem');
      const isStart = id === r.start;
      const rowEl = row(n, isStart, null);
      const children = (kids[id] || []).slice();
      const lv = leaves[id] || [];
      if (children.length || lv.length) {
        const tog = el('button', '▾', 'pt-tog');
        tog.type = 'button';
        tog.setAttribute('aria-expanded', 'true');
        tog.setAttribute('aria-label', 'Collapse ' + (n.exe || n.command || 'node'));
        rowEl.insertBefore(tog, rowEl.firstChild);
        const ul = document.createElement('ul');
        ul.setAttribute('role', 'group');
        children.forEach((c) => { const x = build(c, depth + 1); if (x) ul.appendChild(x); });
        lv.slice(0, 12).forEach((e) => {
          const t = byId[e.to]; if (!t || seen[t.id]) return; seen[t.id] = true; drawn++;
          const l = document.createElement('li'); l.setAttribute('role', 'treeitem'); l.appendChild(row(t, false, e)); ul.appendChild(l);
        });
        tog.addEventListener('click', () => { const open = tog.getAttribute('aria-expanded') === 'true'; tog.setAttribute('aria-expanded', open ? 'false' : 'true'); tog.textContent = open ? '▸' : '▾'; ul.hidden = open; });
        li.appendChild(rowEl); li.appendChild(ul);
      } else li.appendChild(rowEl);
      return li;
    }
    const tree = document.createElement('ul');
    tree.className = 'pt';
    tree.setAttribute('role', 'tree');
    tree.setAttribute('aria-label', 'Process tree around this finding');
    roots.forEach((id) => { const x = build(id, 0); if (x) tree.appendChild(x); });
    out.appendChild(tree);
    const note = [];
    if (r.truncated) note.push('The server cut the trace at ' + r.node_cap + ' nodes.');
    if (nodes.length > drawn) note.push('Showing ' + drawn + ' of ' + nodes.length + ' nodes.');
    if (note.length) out.appendChild(el('p', note.join(' '), 'hint'));
    const st = tree.querySelector('.is-start');
    if (st) st.scrollIntoView({ block: 'nearest' });
  }
  function openDrawer(finding) {
    if (!finding) return;
    selectedFindingId = finding.id || '';
    const ev = finding.evidence || {};
    $('drawer-title').textContent = finding.rule || 'Finding';
    $('drawer-sub').textContent = [finding.host || '', finding.id || ''].filter(Boolean).join(' · ');
    setEvidenceText('ev-exe', ev.executable || ev.exe);
    setEvidenceText('ev-parent', ev.parent_exe);
    setEvidenceText('ev-cmdline', ev.command || ev.cmdline);
    setEvidenceText('ev-uid', ev.uid != null ? ev.uid : '');
    setEvidenceText('ev-pid', finding.pid != null ? finding.pid : ev.pid);
    const tags = Array.isArray(finding.tags) ? finding.tags.join(', ') : '';
    setEvidenceText('ev-tags', tags);
    setEvidenceText('ev-dest', finding.destination);
    $('ai-score-num').textContent = '…';
    $('ai-score-level').textContent = 'loading';
    $('ai-score-level').className = 'tag';
    $('ai-factors').replaceChildren();
    $('ai-score-msg').textContent = '';
    $('drawer-root').hidden = false;
    if (typeof loadNotes === 'function') loadNotes();
    syncIncidentFindingSelect();
    if (typeof fbDrawerOpen === 'function') fbDrawerOpen(finding.id);
    loadAIScore(finding.id);
    $('inv-out').replaceChildren(); invToken++;
    { const sb = $('ptree-story'); if (sb) sb.hidden = !(finding.host && finding.pid > 0); }
    loadProcessTree(finding.id);
  }

  async function loadAIScore(id) {
    if (!id) {
      $('ai-score-num').textContent = '—';
      $('ai-score-level').textContent = '—';
      $('ai-score-msg').textContent = 'No finding id';
      return;
    }
    try {
      const data = await request('/v1/ai/score?id=' + encodeURIComponent(id));
      const score = scorePayload(data) || data || {};
      $('ai-score-num').textContent = score.score != null ? String(score.score) : '—';
      const level = String(score.level || '—').toLowerCase();
      $('ai-score-level').textContent = level;
      $('ai-score-level').className = 'tag ' + level;
      const factors = Array.isArray(score.factors) ? score.factors : [];
      const list = $('ai-factors');
      list.replaceChildren();
      for (const factor of factors) list.appendChild(el('li', factor));
      if (score.llm_note) {
        $('ai-score-msg').textContent = score.llm_note;
      } else {
        $('ai-score-msg').textContent = score.assistive ? 'Assistive heuristic score' : '';
      }
      if (data) {
        scoresById[id] = data;
        if (!scoresAvailable) {
          scoresAvailable = true;
          syncFindingsHead();
          renderFindings(cache.findings);
        }
      }
    } catch (e) {
      $('ai-score-num').textContent = '—';
      $('ai-score-level').textContent = 'unavailable';
      $('ai-score-level').className = 'tag';
      $('ai-score-msg').textContent = e.message || 'Score unavailable';
    }
  }

  function renderFindings(findings) {
    cache.findings = Array.isArray(findings) ? findings : [];
    scheduleViz();
    syncFindingsHead();
    syncIncidentFindingSelect();
    const q = ($('detect-filter').value || '').trim().toLowerCase();
    const tbody = $('findings-rows');
    const filtered = cache.findings.filter((f) => matchFilter([f.severity, f.rule, f.host, f.pid, f.description, (f.tags || []).join(' ')].join(' '), q));
    if (!filtered.length) {
      listEmpty(
        tbody, findingsCols(),
        cache.findings.length ? 'No matches' : 'No findings yet',
        cache.findings.length ? 'Try a different filter.' : 'When agents report process activity that matches a rule, findings appear here.',
        cache.findings.length ? '' : 'View fleet',
        cache.findings.length ? null : () => showPage('fleet')
      );
      return;
    }
    tbody.replaceChildren();
    for (const f of filtered.slice().reverse().slice(0, 200)) {
      const ruleCell = document.createElement('div');
      ruleCell.className = 'cell-stack';
      ruleCell.appendChild(el('span', f.rule || '—'));
      if (hasXdr(f)) ruleCell.appendChild(el('span', 'xdr', 'tag xdr'));

      const cells = [
        severityTag(f.severity),
        ruleCell,
        (f.host || '—') + ' / ' + (f.pid ?? '—'),
        f.description || '',
        fmtTime(f.time),
      ];
      if (scoresAvailable) {
        const raw = scoresById[f.id];
        const score = scorePayload(raw);
        const risk = document.createElement('div');
        risk.className = 'cell-stack';
        if (score && score.score != null) {
          risk.appendChild(el('span', String(score.score), 'mono'));
          if (score.level) risk.appendChild(el('span', String(score.level).toLowerCase(), 'tag ' + String(score.level).toLowerCase()));
        } else {
          risk.appendChild(el('span', '—', 'mono'));
        }
        cells.splice(1, 0, risk);
      }
      tableRow(tbody, cells, { onClick: () => openDrawer(f) });
    }
  }

  function syncIncidentFindingSelect() {
    const sel = $('incident-finding');
    if (!sel) return;
    const prev = selectedFindingId || sel.value;
    sel.replaceChildren();
    const placeholder = document.createElement('option');
    placeholder.value = '';
    placeholder.textContent = cache.findings.length ? 'Select finding…' : 'No findings';
    sel.appendChild(placeholder);
    for (const f of cache.findings.slice().reverse()) {
      const opt = document.createElement('option');
      opt.value = f.id || '';
      opt.textContent = (f.rule || f.id || 'finding') + ' · ' + (f.host || '') + (f.id ? ' · ' + f.id : '');
      sel.appendChild(opt);
    }
    if (prev && [...sel.options].some((o) => o.value === prev)) sel.value = prev;
  }

  function renderTimeline(processEvents, networkEvents) {
    cache.process = Array.isArray(processEvents) ? processEvents : [];
    cache.network = Array.isArray(networkEvents) ? networkEvents : [];
    scheduleViz();

    const pBody = $('timeline-process-rows');
    if (!cache.process.length) {
      listEmpty(pBody, 5, 'No process events', 'Recent process activity will appear here as agents report.', '', null);
    } else {
      pBody.replaceChildren();
      for (const e of cache.process.slice().reverse().slice(0, 200)) {
        tableRow(pBody, [
          fmtTime(e.time),
          e.host || '—',
          e.pid ?? '—',
          el('span', e.executable || '—', 'mono'),
          el('span', e.command || '', 'mono'),
        ]);
      }
    }

    const nBody = $('timeline-network-rows');
    if (!cache.network.length) {
      listEmpty(nBody, 5, 'No network events', 'Netra-correlated flows will appear when the poller or bridge is active.', '', null);
    } else {
      nBody.replaceChildren();
      for (const e of cache.network.slice().reverse().slice(0, 200)) {
        const verdict = String(e.verdict || '').toLowerCase();
        const deny = verdict === 'deny';
        const verdictNode = el('span', verdict || '—', 'tag ' + (deny ? 'deny' : (verdict || '')));
        tableRow(nBody, [
          fmtTime(e.time),
          e.host || '—',
          e.pid ?? '—',
          el('span', e.destination || '—', 'mono'),
          verdictNode,
        ], { className: deny ? 'row-deny' : '' });
      }
    }
  }

  function renderIncidents(items) {
    cache.incidents = Array.isArray(items) ? items : [];
    const q = ($('incident-filter').value || '').trim().toLowerCase();
    const tbody = $('incident-rows');
    const filtered = cache.incidents.filter((item) => {
      const f = item.finding || {};
      const w = item.workflow || {};
      return matchFilter([w.status, f.rule, f.host, w.actor, w.note, f.id].join(' '), q);
    });
    if (!filtered.length) {
      listEmpty(
        tbody, 6,
        cache.incidents.length ? 'No matches' : 'No incidents yet',
        cache.incidents.length ? 'Try a different filter.' : 'Incident workflow appears when findings are opened for investigation.',
        'Open findings',
        () => showPage('detect')
      );
      return;
    }
    tbody.replaceChildren();
    for (const item of filtered.slice().reverse().slice(0, 200)) {
      const f = item.finding || {};
      const w = item.workflow || {};
      const note = [w.actor, w.note].filter(Boolean).join(' · ') || '—';
      tableRow(tbody, [
        statusTag(w.status || 'open'),
        f.rule || f.id || '—',
        severityTag(f.severity),
        f.host || '—',
        note,
        w.time ? fmtTime(w.time) : '—',
      ], {
        onClick: () => {
          if (f.id) {
            selectedFindingId = f.id;
            syncIncidentFindingSelect();
          }
        },
      });
    }
  }

  // What an agent host is, going by the imported cluster inventory; "host" when the inventory does not name it.
  function fleetKind(host) {
    const a = ((cache.k8s && cache.k8s.assets) || []).find((x) => x.name === host);
    return a ? (a.kind === 'vm' ? 'VM' : a.kind) : 'host';
  }

  async function loadK8sAssets() {
    let data, flows;
    try {
      [data, flows] = await Promise.all([request('/v1/k8s/assets'), request('/v1/k8s/flows?denied=1')]);
    } catch (e) {
      $('k8s-counts').textContent = e.message || 'Cluster inventory unavailable';
      return;
    }
    cache.k8s = data || {};
    renderK8sAssets();
    const ft = $('k8s-flow-rows');
    const edges = (flows && flows.edges) || [];
    if (!edges.length) listEmpty(ft, 5, 'No denied flows', 'Import with kavachctl k8s hubble -file flows.json', '', null);
    else {
      ft.replaceChildren();
      edges.slice(0, 100).forEach((e) => tableRow(ft, [e.source, e.destination, (e.protocol || '') + '/' + (e.port || 0), e.policy_denied, e.forwarded]));
    }
    renderFleet(cache.fleet);
  }

  function renderK8sAssets() {
    const all = (cache.k8s && cache.k8s.assets) || [];
    const kind = $('k8s-kind').value;
    const n = { node: 0, pod: 0, vm: 0 };
    all.forEach((a) => { n[a.kind] = (n[a.kind] || 0) + 1; });
    $('k8s-counts').textContent = n.node + ' nodes, ' + n.pod + ' pods, ' + n.vm + ' VMs';
    const agents = new Set((cache.fleet || []).map((a) => a.host));
    const rows = all.filter((a) => !kind || a.kind === kind);
    const tb = $('k8s-asset-rows');
    if (!rows.length) { listEmpty(tb, 6, 'No cluster assets', 'Import with kavachctl k8s inventory -file inventory.json', '', null); return; }
    tb.replaceChildren();
    rows.slice(0, 500).forEach((a) => tableRow(tb, [a.kind === 'vm' ? 'VM' : a.kind, a.namespace || '—', a.name, a.node || '—', a.phase || '—', agents.has(a.name) ? 'yes' : 'no']));
  }

  function renderFleet(fleet) {
    cache.fleet = Array.isArray(fleet) ? fleet : [];
    scheduleViz();
    const q = ($('fleet-filter').value || '').trim().toLowerCase();
    const tbody = $('fleet-rows');
    let online = 0;
    for (const a of cache.fleet) {
      if (String(a.state || '').toLowerCase() === 'online') online++;
    }
    const filtered = cache.fleet.filter((a) => matchFilter([a.host, a.state, a.sensor, fleetKind(a.host)].join(' '), q));
    if (!filtered.length) {
      listEmpty(
        tbody, 7,
        cache.fleet.length ? 'No matches' : 'No enrolled agents',
        cache.fleet.length ? 'Try a different filter.' : 'Enroll a host above, then run the agent with its host-scoped credential.',
        '',
        null
      );
      return online;
    }
    tbody.replaceChildren();
    for (const a of filtered) {
      const state = String(a.state || '').toLowerCase();
      const revoke = document.createElement('button');
      revoke.type = 'button';
      revoke.className = 'apple-text-link';
      revoke.textContent = 'Revoke';
      revoke.addEventListener('click', (e) => {
        e.stopPropagation();
        revokeHost(a.host);
      });
      tableRow(tbody, [
        a.host || '—',
        fleetKind(a.host),
        el('span', state || '—', 'tag ' + state),
        a.sensor || '—',
        a.queued ?? 0,
        fmtLocal(a.last_seen),
        revoke,
      ]);
    }
    return online;
  }

  function setOverviewStatus(online, fleetLen) {
    const live = $('overview-live');
    const text = $('overview-status-text');
    if (fleetLen > 0 && online > 0) {
      live.classList.add('on');
      text.textContent = online + ' agent' + (online === 1 ? '' : 's') + ' online';
    } else if (fleetLen > 0) {
      live.classList.remove('on');
      text.textContent = 'Agents enrolled — waiting for heartbeat';
    } else {
      live.classList.remove('on');
      text.textContent = 'Waiting for agents';
    }
  }

  function renderDetections(items) {
    cache.detections = Array.isArray(items) ? items : [];
    const q = ($('detections-filter').value || '').trim();
    const tbody = $('detections-rows');
    tbody.innerHTML = '';
    const rows = cache.detections.filter((d) => matchFilter([d.rule, d.host, d.technique_id, d.status, d.severity].join(' '), q));
    if (!rows.length) {
      if (q) listEmpty(tbody, 7, 'No matches', 'Nothing matches "' + q + '".', 'Clear filter', () => { $('detections-filter').value = ''; renderDetections(cache.detections); });
      else listEmpty(tbody, 7, 'No detections', 'Findings become detections with MITRE mapping once agents report.', '', null);
      return;
    }
    rows.forEach((d) => {
      tableRow(tbody, [
        severityTag(d.severity),
        statusTag(d.status || 'new'),
        d.rule || '—',
        (d.technique_id || '') + ' ' + (d.technique || ''),
        d.host || '—',
        String(d.score != null ? d.score : '—'),
        fmtTime(d.time),
      ], { onClick: () => openDrawer(findingForDetection(d)) });
    });
  }

  // A detection maps 1:1 to a finding; fall back to the detection's own fields if the finding is not cached.
  function findingForDetection(d) {
    const id = d.finding_id || '';
    const f = cache.findings.find((x) => x.id === id);
    return f || { id, rule: d.rule, host: d.host, severity: d.severity, description: d.description, time: d.time, evidence: {} };
  }

  function renderHosts(items) {
    cache.hosts = Array.isArray(items) ? items : [];
    const tbody = $('hosts-rows');
    tbody.innerHTML = '';
    if (!cache.hosts.length) {
      listEmpty(tbody, 5, 'No hosts', 'Hosts appear from findings and enrolled agents.', '', null);
      return;
    }
    cache.hosts.forEach((h) => {
      tableRow(tbody, [
        h.hostname || '—',
        h.online ? statusTag('online') : statusTag('offline'),
        String(h.findings != null ? h.findings : 0),
        h.containment_requested ? 'requested' : '—',
        fmtTime(h.last_activity || h.last_seen),
      ]);
    });
  }

  function renderActors(items) {
    const tbody = $('actors-rows');
    tbody.innerHTML = '';
    (items || []).forEach((a) => {
      tableRow(tbody, [a.name || '—', a.motivation || '—', (a.ttps || []).join(', '), a.description || '—']);
    });
  }

  function renderIOCs(items) {
    const tbody = $('ioc-rows');
    tbody.innerHTML = '';
    (items || []).forEach((i) => {
      tableRow(tbody, [i.type || '—', i.value || '—', severityTag(i.severity), i.action || 'detect_only', i.source || '—']);
    });
  }

  function renderIdentity(events, entities, ueba) {
    const tbody = $('identity-rows');
    tbody.innerHTML = '';
    (events || []).forEach((e) => {
      tableRow(tbody, [severityTag(e.severity), e.user || '—', e.host || '—', e.rule || '—', e.detail || '—', fmtTime(e.time)]);
    });
    const et = $('identity-entity-rows');
    et.innerHTML = '';
    (entities || []).forEach((e) => {
      tableRow(et, [e.user || '—', String(e.risk_score != null ? e.risk_score : '—'), e.privileged ? 'yes' : 'no', (e.signals || []).join(', ')]);
    });
    const ut = $('ueba-rows');
    if (ut) {
      ut.innerHTML = '';
      (ueba || []).forEach((u) => {
        tableRow(ut, [u.entity || u.user || u.id || '—', String(u.score != null ? u.score : '—'), String(u.baseline != null ? u.baseline : '—'), u.anomaly || u.reason || '—']);
      });
    }
  }

  function renderSpotlight(vulns, assets, apps) {
    const tbody = $('spotlight-rows');
    tbody.innerHTML = '';
    (vulns || []).forEach((v) => {
      tableRow(tbody, [severityTag(v.severity), v.cve || '—', v.host || '—', v.product || '—', String(v.exprt_score != null ? v.exprt_score : '—'), v.exploited_in_wild ? 'yes' : 'no']);
    });
    const at = $('discover-rows');
    at.innerHTML = '';
    (assets || []).forEach((a) => {
      tableRow(at, [a.hostname || '—', a.platform || '—', a.sensor || '—', a.online ? 'online' : 'offline', (a.tags || []).join(', ')]);
    });
    const ap = $('discover-app-rows');
    if (ap) {
      ap.innerHTML = '';
      (apps || []).forEach((a) => {
        tableRow(ap, [a.name || '—', a.vendor || '—', String(a.hosts != null ? a.hosts : (a.host_count || '—')), a.category || '—']);
      });
    }
  }

  function renderOverWatch(items) {
    const tbody = $('overwatch-rows');
    tbody.innerHTML = '';
    (items || []).forEach((a) => {
      tableRow(tbody, [severityTag(a.severity), a.title || '—', a.host || '—', a.actor_hint || '—', a.technique_id || '—', statusTag(a.status || 'open')]);
    });
  }

  function renderFusion(items, runs, commands) {
    const tbody = $('fusion-rows');
    tbody.innerHTML = '';
    (items || []).forEach((p) => {
      tableRow(tbody, [p.name || '—', p.trigger || '—', (p.actions || []).join(', '), p.enabled ? 'yes' : 'no']);
    });
    const rt = $('fusion-run-rows');
    if (rt) {
      rt.innerHTML = '';
      (runs || []).forEach((r) => tableRow(rt, [r.playbook_id || r.playbook || r.name || '—', statusTag(r.status || '—'), r.trigger_ref || r.trigger || '—', fmtTime(r.time || r.created_at)]));
    }
    const ct = $('rtr-cmd-rows');
    if (ct) {
      ct.innerHTML = '';
      (commands || []).forEach((c) => {
        if (typeof c === 'string') tableRow(ct, [c, '—']);
        else tableRow(ct, [c.command || c.name || '—', c.description || c.note || '—']);
      });
    }
  }

  function renderModules(items) {
    const tbody = $('modules-rows');
    tbody.innerHTML = '';
    (items || []).forEach((m) => {
      tableRow(tbody, [m.name || '—', statusTag(m.status || 'active'), m.note || '—']);
    });
  }

  function renderSectors(summary, railways, portals, airports, flights, defence, govFleet, buses, taxis, oems, isro, mfg, events) {
    if ($('sec-modules')) $('sec-modules').textContent = summary && summary.modules != null ? String(summary.modules) : '—';
    if ($('sec-public-vehicles')) $('sec-public-vehicles').textContent = summary && summary.public_vehicles != null ? String(summary.public_vehicles) : '—';
    if ($('sec-city-buses')) $('sec-city-buses').textContent = summary && summary.city_buses != null ? String(summary.city_buses) : '—';
    if ($('sec-isro')) $('sec-isro').textContent = summary && summary.isro_centers != null ? String(summary.isro_centers) : '—';
    if ($('sec-events-count')) $('sec-events-count').textContent = summary && summary.events != null ? String(summary.events) : '—';
    const gf = $('sec-govfleet-rows');
    if (gf) {
      gf.innerHTML = '';
      (govFleet || []).filter((g) => g.fleet).forEach((g) => tableRow(gf, [g.fleet || '—', g.org || '—', g.vehicles_observe != null ? String(g.vehicles_observe) : '—', statusTag(g.status || '—')]));
    }
    const bus = $('sec-bus-rows');
    if (bus) {
      bus.innerHTML = '';
      (buses || []).filter((b) => b.fleet).forEach((b) => tableRow(bus, [b.fleet || '—', b.city || '—', b.vehicles_observe != null ? String(b.vehicles_observe) : '—', statusTag(b.status || '—')]));
    }
    const tx = $('sec-taxi-rows');
    if (tx) {
      tx.innerHTML = '';
      (taxis || []).filter((t) => t.fleet).forEach((t) => tableRow(tx, [t.fleet || '—', t.city || '—', t.vehicles_observe != null ? String(t.vehicles_observe) : '—', statusTag(t.status || '—')]));
    }
    const oem = $('sec-oem-rows');
    if (oem) {
      oem.innerHTML = '';
      (oems || []).filter((o) => o.oem).forEach((o) => tableRow(oem, [o.oem || '—', o.plant || '—', (o.systems || []).join(', ') || '—', statusTag(o.status || '—')]));
    }
    const is = $('sec-isro-rows');
    if (is) {
      is.innerHTML = '';
      (isro || []).forEach((c) => tableRow(is, [c.center || '—', c.name || '—', c.city || '—', statusTag(c.status || '—')]));
    }
    const mf = $('sec-mfg-rows');
    if (mf) {
      mf.innerHTML = '';
      (mfg || []).filter((m) => !m.note).forEach((m) => tableRow(mf, [m.host || m.plant || '—', m.role || m.city || '—', statusTag(m.state || m.status || '—')]));
    }
    const ap = $('sec-airport-rows');
    if (ap) {
      ap.innerHTML = '';
      (airports || []).forEach((a) => tableRow(ap, [a.code || '—', a.name || '—', (a.systems || []).join(', ') || '—', statusTag(a.status || '—')]));
    }
    const fl = $('sec-flight-rows');
    if (fl) {
      fl.innerHTML = '';
      (flights || []).filter((f) => f.flight).forEach((f) => tableRow(fl, [f.flight || '—', f.airport || '—', statusTag(f.status || '—'), f.gate || f.belt || '—']));
    }
    const def = $('sec-defence-rows');
    if (def) {
      def.innerHTML = '';
      (defence || []).filter((d) => d.org).forEach((d) => tableRow(def, [d.org || '—', d.system || '—', d.plane || '—', statusTag(d.status || '—')]));
    }
    const rail = $('sec-rail-rows');
    if (rail) {
      rail.innerHTML = '';
      (railways || []).filter((r) => r.system).forEach((r) => tableRow(rail, [r.system || '—', r.org || '—', r.role || '—', statusTag(r.status || '—')]));
    }
    const gov = $('sec-gov-rows');
    if (gov) {
      gov.innerHTML = '';
      (portals || []).forEach((p) => tableRow(gov, [p.portal || '—', p.category || '—', statusTag(p.status || '—')]));
    }
    const ev = $('sec-event-rows');
    if (ev) {
      ev.innerHTML = '';
      (events || []).slice(0, 40).forEach((e) => tableRow(ev, [e.type || '—', severityTag(e.severity), e.sector || '—', e.detail || '—']));
    }
  }

  function renderFinance(summary, exchanges, payments, institutions, insurance, irdai, events) {
    if ($('fin-modules')) $('fin-modules').textContent = summary && summary.modules != null ? String(summary.modules) : '—';
    if ($('fin-institutions')) $('fin-institutions').textContent = summary && summary.institutions != null ? String(summary.institutions) : '—';
    if ($('fin-exchanges')) $('fin-exchanges').textContent = summary && summary.exchanges != null ? String(summary.exchanges) : '—';
    if ($('fin-insurance')) $('fin-insurance').textContent = summary && summary.insurance != null ? String(summary.insurance) : '—';
    if ($('fin-events-count')) $('fin-events-count').textContent = summary && summary.events != null ? String(summary.events) : '—';
    const ex = $('fin-exchange-rows');
    if (ex) {
      ex.innerHTML = '';
      (exchanges || []).forEach((e) => tableRow(ex, [e.name || '—', e.place || '—', (e.segments || []).join(', ') || '—', statusTag(e.status || '—')]));
    }
    const pay = $('fin-payment-rows');
    if (pay) {
      pay.innerHTML = '';
      (payments || []).forEach((p) => tableRow(pay, [p.rail || p.name || '—', p.place || '—', statusTag(p.status || '—'), p.note || p.detail || '—']));
    }
    const inst = $('fin-institution-rows');
    if (inst) {
      inst.innerHTML = '';
      (institutions || []).forEach((i) => tableRow(inst, [i.name || '—', i.type || '—', i.place || '—', i.regulator || '—']));
    }
    const ins = $('fin-insurance-rows');
    if (ins) {
      ins.innerHTML = '';
      (insurance || []).filter((i) => i.insurer).forEach((i) => tableRow(ins, [i.insurer || '—', i.line || '—', i.system || '—', statusTag(i.status || '—')]));
    }
    const ir = $('fin-irdai-rows');
    if (ir) {
      ir.innerHTML = '';
      (irdai || []).forEach((r) => tableRow(ir, [r.circular || '—', r.control || '—', statusTag(r.status || '—')]));
    }
    const ev = $('fin-event-rows');
    if (ev) {
      ev.innerHTML = '';
      (events || []).slice(0, 40).forEach((e) => tableRow(ev, [e.type || '—', severityTag(e.severity), e.place || '—', e.detail || '—']));
    }
  }

  async function finView(india) {
    $('fin-view-all').setAttribute('aria-pressed', String(!india));
    $('fin-view-india').setAttribute('aria-pressed', String(india));
    $('fin-india').hidden = !india;
    // With the India filter on, the general finance tables are hidden.
    Array.from($('page-finance').children).forEach((c) => {
      if (c.tagName !== 'HEADER' && !c.contains($('fin-india'))) c.style.display = india ? 'none' : '';
    });
    if (!india) return;
    const tb = $('fin-india-rows');
    try {
      const [r, m] = await Promise.all([request('/v1/finance/india'), request('/v1/finance/india/mapping')]);
      const list = (r && r.recent) || [];
      if (!list.length) listEmpty(tb, 4, 'No India finance findings', 'Nothing stored matches this filter.', '', null);
      else { tb.replaceChildren(); list.forEach((f) => tableRow(tb, [fmtLocal(f.time), f.host || '—', f.rule, severityTag(f.severity)])); }
      $('fin-india-note').textContent = m.note || '';
      const mt = $('fin-india-map');
      mt.replaceChildren();
      (m.references || []).forEach((x) => {
        const a = el('a', x.publisher + ': ' + x.title);
        a.href = x.source; a.target = '_blank'; a.rel = 'noopener noreferrer';
        tableRow(mt, [a, x.date, x.theme, (x.rules || []).join(', ')]);
      });
    } catch (e) { listEmpty(tb, 4, 'India view unavailable', e.message || 'Request failed', '', null); }
  }

  function renderEBPF(status, health, features, events) {
    if ($('ebpf-score')) $('ebpf-score').textContent = health && health.score != null ? String(health.score) : '—';
    if ($('ebpf-backend')) $('ebpf-backend').textContent = (status && status.backend) || '—';
    if ($('ebpf-events-count')) $('ebpf-events-count').textContent = status && status.event_count != null ? String(status.event_count) : '—';
    if ($('ebpf-lost')) $('ebpf-lost').textContent = status && status.lost_events != null ? String(status.lost_events) : '—';
    if ($('ebpf-attach')) {
      const ok = status && status.attachments_ok != null ? status.attachments_ok : '—';
      const miss = status && status.attachments_miss != null ? status.attachments_miss : '—';
      $('ebpf-attach').textContent = ok + '/' + (typeof ok === 'number' && typeof miss === 'number' ? ok + miss : miss);
    }
    const ft = $('ebpf-feature-rows');
    if (ft) {
      ft.innerHTML = '';
      (features || []).forEach((f) => tableRow(ft, [f.name || f.id || '—', f.hook || '—', f.mode || '—', statusTag(f.status || '—')]));
    }
    const et = $('ebpf-event-rows');
    if (et) {
      et.innerHTML = '';
      (events || []).slice(0, 40).forEach((e) => tableRow(et, [e.type || '—', e.host || '—', e.comm || '—', e.path || e.detail || '—']));
    }
  }

  function renderWorld(payload) {
    const mods = (payload && payload.modules) || payload || [];
    const tbody = $('world-rows');
    tbody.innerHTML = '';
    (mods || []).forEach((m) => {
      tableRow(tbody, [m.name || '—', (m.vendors || []).join(', '), statusTag(m.status || 'active'), m.note || '—']);
    });
  }

  function renderPrevent(ioas, policies, exclusions) {
    const it = $('ioa-rows'); it.innerHTML = '';
    (ioas || []).forEach((r) => tableRow(it, [r.name || '—', r.pattern || '—', severityTag(r.severity), r.technique_id || '—', r.enabled ? 'yes' : 'no']));
    const pt = $('policy-rows'); pt.innerHTML = '';
    (policies || []).forEach((p) => tableRow(pt, [p.name || '—', p.mode || '—', p.ml_sensitivity || '—', p.script_control ? 'on' : 'off', p.ransomware_guard ? 'on' : 'off', p.note || '—']));
    const et = $('exclusion-rows'); et.innerHTML = '';
    (exclusions || []).forEach((e) => tableRow(et, [e.id || '—', e.pattern || '—', e.reason || '—']));
  }

  function renderOps(bundle) {
    const ct = $('cases-rows'); ct.innerHTML = '';
    (bundle.cases || []).forEach((c) => tableRow(ct, [c.title || '—', severityTag(c.severity), statusTag(c.status || 'open'), c.assignee || '—', fmtTime(c.updated_at || c.created_at)]));
    const at = $('audit-rows'); at.innerHTML = '';
    (bundle.audit || []).slice(0, 50).forEach((a) => tableRow(at, [fmtTime(a.time || a.ts), a.action || '—', a.detail || a.resource || '—', a.actor || '—']));
    const dt = $('device-rows'); dt.innerHTML = '';
    (bundle.devices || []).forEach((d) => tableRow(dt, [d.host || '—', d.vendor || '—', d.product || '—', d.action || '—', fmtTime(d.time)]));
    const ft = $('firewall-rows'); ft.innerHTML = '';
    (bundle.firewall || []).forEach((f) => tableRow(ft, [f.name || '—', f.direction || '—', f.proto || '—', String(f.port || '—'), f.action || '—']));
    $('graph-out').textContent = JSON.stringify(bundle.graph || {}, null, 2);
    const cl = $('cloud-rows'); cl.innerHTML = '';
    (bundle.cloud || []).forEach((c) => tableRow(cl, [c.control || c.name || '—', statusTag(c.status || '—'), severityTag(c.severity), c.resource || c.note || '—']));
    const mt = $('mobile-rows'); mt.innerHTML = '';
    (bundle.mobile || []).forEach((m) => tableRow(mt, [m.id || '—', m.platform || '—', m.owner || '—', statusTag(m.status || '—')]));
    const cn = $('connector-rows'); cn.innerHTML = '';
    (bundle.connectors || []).forEach((c) => tableRow(cn, [c.name || '—', c.type || '—', statusTag(c.status || '—'), c.note || '—']));
    const hg = $('hostgroup-rows'); hg.innerHTML = '';
    (bundle.hostGroups || []).forEach((g) => tableRow(hg, [g.name || '—', (g.hosts || []).join(', ') || '—', g.policy || g.prevention_policy || '—']));
  }

  async function runWorldKQL() {
    const query = ($('world-kql').value || '').trim();
    try {
      const res = await request('/v1/hunt/kql', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query }),
      });
      $('world-out').hidden = false;
      $('world-out').textContent = JSON.stringify(res, null, 2);
      $('world-msg').className = 'work-msg is-ok';
      $('world-msg').textContent = (res.count || 0) + ' rows';
    } catch (e) {
      $('world-msg').className = 'work-msg is-error';
      $('world-msg').textContent = e.message || 'KQL failed';
    }
  }

  async function loadStoryline() {
    try {
      const id = (cache.findings[0] && cache.findings[0].id) || '';
      const res = await request('/v1/storyline' + (id ? ('?id=' + encodeURIComponent(id)) : ''));
      $('world-out').hidden = false;
      $('world-out').textContent = JSON.stringify(res, null, 2);
      $('world-msg').className = 'work-msg is-ok';
      $('world-msg').textContent = 'Storyline loaded';
    } catch (e) {
      $('world-msg').className = 'work-msg is-error';
      $('world-msg').textContent = e.message || 'Storyline failed';
    }
  }

  async function loadWorldDomain() {
    const path = $('world-domain').value;
    try {
      const res = await request(path);
      $('world-out').hidden = false;
      $('world-out').textContent = JSON.stringify(res, null, 2);
      $('world-msg').className = 'work-msg is-ok';
      $('world-msg').textContent = path + ' loaded';
    } catch (e) {
      $('world-msg').className = 'work-msg is-error';
      $('world-msg').textContent = e.message || 'Domain load failed';
    }
  }

  async function loadAIExtras(kind) {
    try {
      let res;
      if (kind === 'agents') {
        res = await request('/v1/ai/agents/run', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ agent: 'triage' }) });
      } else if (kind === 'whatif') {
        res = await request('/v1/ai/what-if', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ scenario: 'ransomware' }) });
      } else if (kind === 'xdr') {
        res = await request('/v1/ai/xdr-fusion');
      } else {
        res = await request('/v1/ai/guardian');
      }
      $('ai-chat-out').hidden = false;
      $('ai-chat-out').textContent = JSON.stringify(res, null, 2);
      $('ai-chat-msg').className = 'work-msg is-ok';
      $('ai-chat-msg').textContent = kind + ' ready';
    } catch (e) {
      $('ai-chat-msg').className = 'work-msg is-error';
      $('ai-chat-msg').textContent = e.message || 'AI extra failed';
    }
  }

  function renderAICaps(payload) {
    const caps = (payload && payload.capabilities) || payload || [];
    const tbody = $('ai-cap-rows');
    tbody.innerHTML = '';
    (caps || []).forEach((c) => {
      tableRow(tbody, [c.name || '—', c.beyond || c.beyond_falcon || c.place || '—', c.mode || '—', c.note || '—']);
    });
  }

  function renderAIClusters(items) {
    const tbody = $('ai-cluster-rows');
    tbody.innerHTML = '';
    if (!(items || []).length) {
      listEmpty(tbody, 5, 'No clusters', 'Findings will cluster by rule and severity.', '', null);
      return;
    }
    (items || []).forEach((c) => {
      tableRow(tbody, [c.label || c.id || '—', severityTag(c.severity), String(c.count || 0), (c.hosts || []).join(', '), c.summary || '—']);
    });
  }

  function renderAIForecast(fc) {
    const tbody = $('ai-forecast-rows');
    tbody.innerHTML = '';
    if (!fc) return;
    const drivers = (fc.drivers || []).join('; ');
    tableRow(tbody, ['now', String(fc.breach_risk_score != null ? fc.breach_risk_score : '—'), severityTag(fc.level), drivers]);
    (fc.forecast || []).forEach((row) => {
      tableRow(tbody, [String(row.hours) + 'h', String(row.score), '—', drivers]);
    });
  }

  async function sendAIChat() {
    const message = ($('ai-chat-input').value || '').trim();
    if (!message) return;
    try {
      const res = await request('/v1/ai/chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ message }),
      });
      $('ai-chat-out').hidden = false;
      $('ai-chat-out').textContent = (res.reply && res.reply.content) || JSON.stringify(res, null, 2);
      $('ai-chat-msg').className = 'work-msg is-ok';
      $('ai-chat-msg').textContent = 'Copilot replied';
      $('ai-chat-input').value = '';
    } catch (e) {
      $('ai-chat-msg').className = 'work-msg is-error';
      $('ai-chat-msg').textContent = e.message || 'Chat failed';
    }
  }

  async function loadAINext() {
    const tb = $('ai-next-rows');
    const host = $('ai-next-host').value.trim();
    let r;
    try { r = await request('/v1/ai/next' + (host ? '?host=' + encodeURIComponent(host) : '')); }
    catch (e) { listEmpty(tb, 3, 'Suggestions unavailable', e.message || 'Request failed', '', null); return; }
    const list = (r && r.suggestions) || [];
    if (!list.length) { listEmpty(tb, 3, 'Nothing to suggest', 'No findings are stored for this selection.', '', null); return; }
    tb.replaceChildren();
    list.forEach((s) => {
      const b = el('button', s.kind === 'query' ? 'Open query' : 'Open finding', 'apple-text-link');
      b.type = 'button';
      b.addEventListener('click', () => {
        if (s.kind === 'query') { showPage('huntseq'); $('hs-query').value = s.query; hsRun(); return; }
        const f = (cache.findings || []).find((x) => x.id === s.finding_id);
        if (f) openDrawer(f);
        else { showPage('detect'); }
      });
      tableRow(tb, [s.title, s.reason, b]);
    });
  }

  async function loadAIHostBrief() {
    const host = $('ai-next-host').value.trim();
    const out = $('ai-next-out');
    out.hidden = false;
    try {
      const b = await request('/v1/ai/brief' + (host ? '?host=' + encodeURIComponent(host) : ''));
      out.textContent = ((b.brief && b.brief.summary) || '') + '\n\n' + JSON.stringify(b.context || {}, null, 2);
    } catch (e) { out.textContent = e.message || 'Brief failed'; }
  }

  async function loadAIBriefing() {
    try {
      const b = await request('/v1/ai/briefing');
      $('ai-chat-out').hidden = false;
      $('ai-chat-out').textContent = (b.headline || '') + '\n\n' + JSON.stringify(b, null, 2);
      $('ai-chat-msg').className = 'work-msg is-ok';
      $('ai-chat-msg').textContent = 'Briefing ready';
    } catch (e) {
      $('ai-chat-msg').className = 'work-msg is-error';
      $('ai-chat-msg').textContent = e.message || 'Briefing failed';
    }
  }

  async function runAIAutopilot() {
    try {
      const res = await request('/v1/ai/autopilot', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
      $('ai-chat-out').hidden = false;
      $('ai-chat-out').textContent = JSON.stringify(res, null, 2);
      $('ai-chat-msg').className = 'work-msg is-ok';
      $('ai-chat-msg').textContent = 'Suggestions only — nothing auto-applied';
    } catch (e) {
      $('ai-chat-msg').className = 'work-msg is-error';
      $('ai-chat-msg').textContent = e.message || 'Autopilot failed';
    }
  }

  async function runAINLHunt() {
    const text = ($('ai-nl-input').value || '').trim();
    try {
      const res = await request('/v1/ai/nl-hunt', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text }),
      });
      $('ai-nl-msg').className = 'work-msg is-ok';
      $('ai-nl-msg').textContent = 'Translated: ' + (res.translated_query || '(free text)') + ' · ' + (res.count || 0) + ' hits';
      $('ai-chat-out').hidden = false;
      $('ai-chat-out').textContent = JSON.stringify(res.findings || [], null, 2);
    } catch (e) {
      $('ai-nl-msg').className = 'work-msg is-error';
      $('ai-nl-msg').textContent = e.message || 'NL hunt failed';
    }
  }

  async function runHunt() {
    const q = ($('hunt-query').value || '').trim();
    $('hunt-msg').className = 'work-msg';
    $('hunt-msg').textContent = 'Running…';
    try {
      const res = await request('/v1/hunt/query', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query: q }),
      });
      const tbody = $('hunt-rows');
      tbody.innerHTML = '';
      (res.findings || []).forEach((f) => tableRow(tbody, ['finding', f.host, f.rule + ' — ' + f.description, fmtTime(f.time)]));
      (res.processes || []).forEach((e) => tableRow(tbody, ['process', e.host, (e.executable || '') + ' ' + (e.command || ''), fmtTime(e.time)]));
      (res.network || []).forEach((n) => tableRow(tbody, ['network', n.host, n.destination || '', fmtTime(n.time)]));
      if (!tbody.children.length) listEmpty(tbody, 4, 'No hunt hits', 'Try a broader FQL-lite query.', '', null);
      $('hunt-msg').className = 'work-msg is-ok';
      $('hunt-msg').textContent = 'Done';
    } catch (e) {
      $('hunt-msg').className = 'work-msg is-error';
      $('hunt-msg').textContent = e.message || 'Hunt failed';
    }
  }

  async function requestContainment() {
    try {
      await request('/v1/containment', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          host: ($('contain-host').value || '').trim(),
          action: $('contain-action').value,
          note: ($('contain-note').value || '').trim(),
          actor: 'console',
        }),
      });
      $('contain-msg').className = 'work-msg is-ok';
      $('contain-msg').textContent = 'Request recorded (not enforced)';
      const hosts = await request('/v1/hosts');
      renderHosts(hosts);
    } catch (e) {
      $('contain-msg').className = 'work-msg is-error';
      $('contain-msg').textContent = e.message || 'Failed';
    }
  }

  async function runRTR() {
    const host = ($('rtr-host').value || '').trim();
    const command = $('rtr-cmd').value;
    try {
      const sess = await request('/v1/rtr/sessions', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ host, actor: 'console' }),
      });
      const out = await request('/v1/rtr/execute', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ session_id: sess.id, command }),
      });
      $('rtr-out').hidden = false;
      $('rtr-out').textContent = out.output || JSON.stringify(out, null, 2);
      $('rtr-msg').className = 'work-msg is-ok';
      $('rtr-msg').textContent = 'Read-only diagnostic complete';
    } catch (e) {
      $('rtr-msg').className = 'work-msg is-error';
      $('rtr-msg').textContent = e.message || 'RTR failed';
    }
  }

  function renderIntegrations(siem, sensor) {
    const on = !!(siem && siem.enabled);
    $('siem-enabled').textContent = on ? 'Yes' : 'No';
    $('siem-webhook').textContent = siem && siem.webhook_set ? 'Configured' : 'Not set';
    $('siem-syslog').textContent = siem && siem.syslog_set ? 'Configured' : 'Not set';
    $('siem-ok').textContent = siem && siem.ok_count != null ? String(siem.ok_count) : '0';
    $('siem-err').textContent = siem && siem.err_count != null ? String(siem.err_count) : '0';
    const tags = $('siem-tags');
    tags.replaceChildren();
    tags.appendChild(el('span', on ? 'export armed' : 'idle', 'tag ' + (on ? 'online' : 'offline')));
    if (siem && siem.webhook_set) tags.appendChild(el('span', 'webhook', 'tag low'));
    if (siem && siem.syslog_set) tags.appendChild(el('span', 'syslog', 'tag low'));
    if (siem && Number(siem.err_count) > 0) tags.appendChild(el('span', 'errors', 'tag high'));

    $('sensor-product').textContent = (sensor && sensor.product) || 'kavach';
    $('sensor-backend').textContent = (sensor && sensor.backend) || '—';

    const netra = (sensor && sensor.netra) || {};
    const configured = !!netra.configured;
    $('netra-configured').textContent = configured ? 'Yes' : 'No';
    $('netra-url').textContent = netra.url || '—';
    $('netra-last-ok').textContent = netra.last_ok ? fmtTime(netra.last_ok) : '—';
    $('netra-last-err').textContent = netra.last_error || '—';
    const ntags = $('netra-tags');
    ntags.replaceChildren();
    ntags.appendChild(el('span', configured ? 'configured' : 'idle', 'tag ' + (configured ? 'online' : 'offline')));
    if (netra.last_error) ntags.appendChild(el('span', 'error', 'tag high'));
    else if (netra.last_ok) ntags.appendChild(el('span', 'ok', 'tag online'));
  }

  async function loadScores() {
    try {
      const rows = await request('/v1/ai/scores');
      scoresById = {};
      if (Array.isArray(rows) && rows.length) {
        for (const row of rows) {
          if (row && row.finding_id) scoresById[row.finding_id] = row;
        }
        scoresAvailable = Object.keys(scoresById).length > 0;
      } else {
        scoresAvailable = false;
      }
    } catch (_) {
      scoresAvailable = false;
      scoresById = {};
    }
  }

  async function transitionIncident() {
    const msg = $('incident-work-msg');
    msg.className = 'work-msg';
    msg.textContent = '';
    const findingId = $('incident-finding').value || selectedFindingId;
    const status = $('incident-status').value;
    const note = ($('incident-note').value || '').trim();
    if (!findingId) {
      msg.className = 'work-msg is-error';
      msg.textContent = 'Select a finding_id';
      return;
    }
    const btn = $('incident-transition');
    btn.disabled = true;
    try {
      const body = { finding_id: findingId, status: status };
      if (note) body.note = note;
      await request('/v1/incidents/transition', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      msg.className = 'work-msg is-ok';
      msg.textContent = 'Transitioned to ' + status;
      $('incident-note').value = '';
      const incidents = await request('/v1/incidents');
      renderIncidents(Array.isArray(incidents) ? incidents : []);
    } catch (e) {
      msg.className = 'work-msg is-error';
      msg.textContent = e.message || 'Transition failed';
    } finally {
      btn.disabled = false;
    }
  }

  async function enrollAgent() {
    const msg = $('enroll-msg');
    msg.className = 'work-msg';
    msg.textContent = '';
    const host = ($('enroll-host').value || '').trim();
    if (!host) {
      msg.className = 'work-msg is-error';
      msg.textContent = 'Enter a host';
      return;
    }
    const btn = $('enroll-btn');
    btn.disabled = true;
    try {
      const out = await request('/v1/agents/enroll', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ host: host }),
      });
      const token = out && out.token ? String(out.token) : '';
      $('enroll-token').textContent = token;
      $('enroll-token-box').hidden = !token;
      msg.className = 'work-msg is-ok';
      msg.textContent = token ? 'Enrolled — copy the token now' : 'Enrolled';
      const fleet = await request('/v1/fleet');
      const online = renderFleet(Array.isArray(fleet) ? fleet : []);
      setOverviewStatus(online, Array.isArray(fleet) ? fleet.length : 0);
      countUp($('m-online'), online);
    } catch (e) {
      msg.className = 'work-msg is-error';
      msg.textContent = e.message || 'Enroll failed';
    } finally {
      btn.disabled = false;
    }
  }

  async function revokeHost(host) {
    if (!host) return;
    try {
      await request('/v1/agents/revoke', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ host: host }),
      });
      const fleet = await request('/v1/fleet');
      const online = renderFleet(Array.isArray(fleet) ? fleet : []);
      setOverviewStatus(online, Array.isArray(fleet) ? fleet.length : 0);
      countUp($('m-online'), online);
      $('enroll-msg').className = 'work-msg is-ok';
      $('enroll-msg').textContent = 'Revoked ' + host;
    } catch (e) {
      $('enroll-msg').className = 'work-msg is-error';
      $('enroll-msg').textContent = e.message || 'Revoke failed';
    }
  }

  function renderObserve(matrix, score) {
    const m = matrix || {}, sc = score || {};
    if ($('obs-cov')) $('obs-cov').textContent = m.coverage_pct != null ? m.coverage_pct + '%' : '—';
    if ($('obs-hits')) $('obs-hits').textContent = m.observed_hits != null ? String(m.observed_hits) : '—';
    if ($('obs-grade')) $('obs-grade').textContent = sc.grade ? sc.grade + ' · ' + sc.overall : '—';
    const grid = $('obs-matrix');
    if (grid) {
      grid.replaceChildren();
      let maxHits = 1;
      for (const t of (m.tactics || [])) for (const x of (t.techniques || [])) if (x.hits > maxHits) maxHits = x.hits;
      let legend = $('obs-heat-legend');
      if (!legend) {
        legend = el('div', '', 'heat-legend');
        legend.id = 'obs-heat-legend';
        const mk = (cls, txt) => { const sp = document.createElement('span'); const t = el('span', 'T1059', 'heat-tile ' + cls); sp.appendChild(t); sp.appendChild(document.createTextNode(' ' + txt)); return sp; };
        legend.appendChild(mk('gap', 'No rule yet'));
        legend.appendChild(mk('covered', 'Covered, none observed'));
        const ramp = document.createElement('span'); ramp.appendChild(el('i', '', 'heat-ramp')); ramp.appendChild(document.createTextNode(' Observed: deeper means more hits'));
        legend.appendChild(ramp);
        grid.before(legend);
      }
      for (const t of (m.tactics || [])) {
        const card = el('div', '', 'obs-tactic' + (t.covered ? ' covered' : '') + (t.hits ? ' hit' : ''));
        const h = el('h4', t.tactic);
        if (t.hits) h.appendChild(el('em', t.hits + (t.hits === 1 ? ' hit' : ' hits')));
        card.appendChild(h);
        const wrap = el('div', '', 'heat-wrap');
        for (const x of (t.techniques || [])) {
          const b = el('button', '', 'heat-tile' + (x.covered ? ' covered' : '') + (x.hits ? ' hit' : ''));
          b.type = 'button';
          b.appendChild(document.createTextNode(x.id));
          if (x.hits) { b.appendChild(el('b', String(x.hits))); b.style.setProperty('--heat', String(Math.max(0.15, Math.sqrt(x.hits / maxHits)))); }
          const desc = x.id + ' ' + x.name + (x.hits ? ', ' + x.hits + (x.hits === 1 ? ' observed hit' : ' observed hits') : (x.covered ? ', covered, none observed' : ', no rule yet'));
          b.title = desc;
          b.setAttribute('aria-label', desc + '. Filter detections.');
          b.addEventListener('click', () => { $('detections-filter').value = x.id; renderDetections(cache.detections); showPage('detections'); $('detections-filter').focus(); });
          wrap.appendChild(b);
        }
        if ((t.techniques || []).length) card.appendChild(wrap);
        if (!(t.techniques || []).length) card.appendChild(el('span', 'No rule yet', 'obs-tech'));
        grid.appendChild(card);
      }
    }
    const g = $('obs-gauges');
    if (g) {
      g.replaceChildren();
      for (const f of (sc.frameworks || [])) {
        const c = el('div', '', 'obs-gauge');
        c.appendChild(el('span', f.framework));
        c.appendChild(el('b', f.grade + ' · ' + f.score));
        const bar = el('div', '', 'obs-bar'); const fill = document.createElement('i'); fill.style.width = Math.max(0, Math.min(100, f.score)) + '%'; bar.appendChild(fill); c.appendChild(bar);
        g.appendChild(c);
      }
    }
  }

  let obsStream = null;
  function startObserveStream() {
    if (obsStream || typeof EventSource === 'undefined') return;
    try {
      obsStream = new EventSource('/v1/stream');
      obsStream.onopen = () => { if ($('obs-live')) $('obs-live').textContent = 'live'; };
      obsStream.onerror = () => { if ($('obs-live')) $('obs-live').textContent = 'reconnecting'; };
      obsStream.addEventListener('finding', (ev) => {
        let d; try { d = JSON.parse(ev.data); } catch (_) { return; }
        const feed = $('obs-feed'); if (!feed) return;
        const empty = $('obs-empty'); if (empty) empty.remove();
        const li = document.createElement('li');
        li.append(severityTag(d.severity), ' ', d.host + ' — ' + d.rule + ' (' + (d.technique_id || '') + ') ');
        feed.prepend(li);
        while (feed.children.length > 50) feed.lastChild.remove();
        loadObserve();
      });
    } catch (_) { /* optional */ }
  }

  function obsError(on) {
    let box = $('obs-error');
    if (!on) { if (box) box.remove(); return; }
    if (box) return;
    box = document.createElement('div');
    box.id = 'obs-error';
    box.className = 'state-error';
    box.setAttribute('role', 'alert');
    box.appendChild(el('h3', 'Could not load posture data'));
    box.appendChild(el('p', 'The controller did not answer. Check the connection and try again.'));
    const b = el('button', 'Retry', 'primary');
    b.type = 'button';
    b.addEventListener('click', () => { b.disabled = true; b.textContent = 'Retrying…'; loadObserve(); });
    box.appendChild(b);
    $('obs-matrix').before(box);
  }

  async function loadObserve() {
    const mx = $('obs-matrix');
    if (mx && !mx.children.length) { mx.setAttribute('aria-busy', 'true'); mx.replaceChildren(el('span', 'Loading…', 'obs-tech')); }
    try {
      const [matrix, score] = await Promise.all([request('/v1/attack/matrix'), request('/v1/compliance/score')]);
      if (mx) mx.removeAttribute('aria-busy');
      renderObserve(matrix, score);
      obsError(false);
    } catch (_) {
      if (mx) { mx.removeAttribute('aria-busy'); mx.replaceChildren(); }
      renderObserve({}, {});
      obsError(true);
    }
  }

  async function load() {
    skeletonRows($('findings-rows'), findingsCols(), 4);
    skeletonRows($('incident-rows'), 6, 3);
    skeletonRows($('fleet-rows'), 6, 3);
    skeletonRows($('timeline-process-rows'), 5, 3);
    skeletonRows($('timeline-network-rows'), 5, 3);
    try {
      const [summary, fleet] = await Promise.all([
        request('/v1/summary'),
        request('/v1/fleet'),
      ]);
      $('login').hidden = true;
      $('app').hidden = false;

      const online = renderFleet(Array.isArray(fleet) ? fleet : []);
      setOverviewStatus(online, Array.isArray(fleet) ? fleet.length : 0);
      countUp($('m-findings'), summary && summary.findings != null ? summary.findings : 0);
      countUp($('m-high'), (summary && summary.severities && summary.severities.high) || 0);
      countUp($('m-online'), online);

      const findings = await request('/v1/findings');
      await loadScores();
      renderFindings(Array.isArray(findings) ? findings : []);
      $('detect-updated').textContent = 'Updated ' + new Date().toLocaleTimeString();

      const incidents = await request('/v1/incidents');
      renderIncidents(Array.isArray(incidents) ? incidents : []);

      try {
        const recent = await request('/v1/recent-events');
        renderTimeline(recent && recent.process, recent && recent.network);
      } catch (_) {
        renderTimeline([], []);
      }

      const [siem, sensor, detections, hosts, actors, iocs, indicators, idEvents, idEntities, ueba, vulns, assets, apps, ow, fusion, fusionRuns, rtrCmds, modules, report, aiCaps, aiClusters, aiForecast, world, ioas, policies, exclusions, cases, audit, devices, firewall, graph, cloud, mobile, connectors, hostGroups] = await Promise.all([
        request('/v1/siem/status'),
        request('/v1/sensor'),
        request('/v1/detections'),
        request('/v1/hosts'),
        request('/v1/intel/actors'),
        request('/v1/ioc'),
        request('/v1/intel/indicators'),
        request('/v1/identity/events'),
        request('/v1/identity/entities'),
        request('/v1/ueba'),
        request('/v1/spotlight/vulnerabilities'),
        request('/v1/discover/assets'),
        request('/v1/discover/apps'),
        request('/v1/overwatch/alerts'),
        request('/v1/fusion/playbooks'),
        request('/v1/fusion/runs'),
        request('/v1/rtr/commands'),
        request('/v1/modules'),
        request('/v1/reports/summary'),
        request('/v1/ai/capabilities'),
        request('/v1/ai/cluster'),
        request('/v1/ai/forecast'),
        request('/v1/world/modules'),
        request('/v1/ioa'),
        request('/v1/prevention/policies'),
        request('/v1/exclusions'),
        request('/v1/cases'),
        request('/v1/audit'),
        request('/v1/device-control'),
        request('/v1/firewall/rules'),
        request('/v1/threat-graph'),
        request('/v1/cloud/posture'),
        request('/v1/mobile/devices'),
        request('/v1/connectors'),
        request('/v1/host-groups'),
      ]);
      renderIntegrations(siem || {}, sensor || {});
      renderDetections(detections);
      renderHosts(hosts);
      renderActors(actors);
      renderIOCs(iocs);
      const ind = $('indicator-rows');
      if (ind) {
        ind.innerHTML = '';
        (indicators || []).forEach((i) => tableRow(ind, [i.type || '—', i.value || '—', i.actor || i.source || '—', String(i.confidence != null ? i.confidence : '—')]));
      }
      renderIdentity(idEvents, idEntities, ueba);
      renderSpotlight(vulns, assets, apps);
      renderOverWatch(ow);
      renderFusion(fusion, fusionRuns, rtrCmds);
      renderPrevent(ioas, policies, exclusions);
      renderOps({ cases, audit, devices, firewall, graph, cloud, mobile, connectors, hostGroups });
      renderModules(modules);
      renderAICaps(aiCaps);
      renderAIClusters(aiClusters);
      renderAIForecast(aiForecast);
      renderWorld(world);
      loadObserve();
      startObserveStream();
      try {
        const [ebpfStatus, ebpfHealth, ebpfFeatures, ebpfEvents] = await Promise.all([
          request('/v1/ebpf/status'),
          request('/v1/ebpf/health'),
          request('/v1/ebpf/features'),
          request('/v1/ebpf/events'),
        ]);
        renderEBPF(ebpfStatus, ebpfHealth, ebpfFeatures, Array.isArray(ebpfEvents) ? ebpfEvents : []);
      } catch (_) {
        renderEBPF({}, {}, [], []);
      }
      try {
        const [finSum, finEx, finPay, finInst, finIns, finIrdai, finEv] = await Promise.all([
          request('/v1/finance/summary'),
          request('/v1/finance/exchanges'),
          request('/v1/finance/payment-rails'),
          request('/v1/finance/institutions'),
          request('/v1/finance/insurance'),
          request('/v1/finance/irdai'),
          request('/v1/finance/events'),
        ]);
        renderFinance(finSum, finEx, finPay, finInst, finIns, finIrdai, Array.isArray(finEv) ? finEv : []);
      } catch (_) {
        renderFinance({}, [], [], [], [], [], []);
      }
      try {
        const [secSum, secRail, secGov, secAir, secFl, secDef, secFleet, secBus, secTaxi, secOem, secIsro, secMfg, secEv] = await Promise.all([
          request('/v1/sectors/summary'),
          request('/v1/sectors/railways'),
          request('/v1/sectors/gov-portals'),
          request('/v1/sectors/airports'),
          request('/v1/sectors/flights'),
          request('/v1/sectors/defence'),
          request('/v1/sectors/gov-vehicles'),
          request('/v1/sectors/city-buses'),
          request('/v1/sectors/taxis-cabs'),
          request('/v1/sectors/vehicle-oem'),
          request('/v1/sectors/isro-centers'),
          request('/v1/sectors/manufacturing'),
          request('/v1/sectors/events'),
        ]);
        renderSectors(secSum, secRail, secGov, secAir, secFl, secDef, secFleet, secBus, secTaxi, secOem, secIsro, secMfg, Array.isArray(secEv) ? secEv : []);
      } catch (_) {
        renderSectors({}, [], [], [], [], [], [], [], [], [], [], [], []);
      }
      if (report) {
        countUp($('m-ow'), report.overwatch_open || 0);
        countUp($('m-cve'), report.critical_cves || 0);
      }
    } catch (e) {
      if (e.message === 'HTTP 401') {
        $('app').hidden = true;
        $('login').hidden = false;
        closeDrawer();
      } else {
        const err = $('error');
        if (err) err.textContent = e.message || 'Load failed';
      }
    }
  }

  $('login-host').textContent = location.host || location.hostname || 'localhost';
  document.querySelectorAll('[data-copy]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText($(btn.getAttribute('data-copy')).textContent);
        btn.textContent = 'Copied';
      } catch (_) {
        btn.textContent = 'Select and copy';
      }
      setTimeout(() => { btn.textContent = 'Copy'; }, 1500);
    });
  });

  document.querySelectorAll('.navlinks [data-page], .nav-browse-menu [data-page]').forEach((btn) => {
    btn.addEventListener('click', () => showPage(btn.getAttribute('data-page')));
  });
  document.querySelectorAll('[data-goto]').forEach((btn) => {
    btn.addEventListener('click', () => showPage(btn.getAttribute('data-goto')));
  });
  $('nav-browse-toggle').addEventListener('click', (e) => {
    e.stopPropagation();
    const browse = $('nav-browse');
    const menu = $('nav-browse-menu');
    const open = menu.hidden;
    browse.classList.toggle('open', open);
    $('nav-browse-toggle').setAttribute('aria-expanded', open ? 'true' : 'false');
    menu.hidden = !open;
  });
  document.addEventListener('click', (e) => {
    if (!$('nav-browse').contains(e.target)) closeBrowse();
  });
  $('cta-findings').addEventListener('click', () => showPage('detect'));
  $('cta-fleet').addEventListener('click', () => showPage('fleet'));
  $('brand-home').addEventListener('click', () => showPage('overview'));
  $('theme-toggle').addEventListener('click', () => applyTheme(nextThemeChoice()));
  $('refresh').addEventListener('click', load);
  $('logout').addEventListener('click', async () => {
    try { await request('/v1/logout', { method: 'POST' }); } catch (_) {}
    location.reload();
  });
  $('detect-filter').addEventListener('input', () => renderFindings(cache.findings));
  $('detections-filter').addEventListener('input', () => renderDetections(cache.detections));
  $('incident-filter').addEventListener('input', () => renderIncidents(cache.incidents));
  $('fin-view-all').addEventListener('click', () => finView(false));
  $('fin-view-india').addEventListener('click', () => finView(true));
  $('fleet-filter').addEventListener('input', () => renderFleet(cache.fleet));
  $('k8s-kind').addEventListener('change', renderK8sAssets);
  $('hunt-run').addEventListener('click', runHunt);
  $('contain-btn').addEventListener('click', requestContainment);
  $('rtr-run').addEventListener('click', runRTR);
  $('ai-chat-send').addEventListener('click', sendAIChat);
  $('ai-brief-btn').addEventListener('click', loadAIBriefing);
  $('ai-next-run').addEventListener('click', loadAINext);
  $('ai-next-brief').addEventListener('click', loadAIHostBrief);
  $('ai-autopilot-btn').addEventListener('click', runAIAutopilot);
  $('ai-nl-run').addEventListener('click', runAINLHunt);
  $('ai-chat-input').addEventListener('keydown', (e) => { if (e.key === 'Enter') sendAIChat(); });
  $('world-kql-run').addEventListener('click', runWorldKQL);
  $('world-story-btn').addEventListener('click', loadStoryline);
  $('world-domain-btn').addEventListener('click', loadWorldDomain);
  $('ai-agents-btn').addEventListener('click', () => loadAIExtras('agents'));
  $('ai-whatif-btn').addEventListener('click', () => loadAIExtras('whatif'));
  $('ai-xdr-btn').addEventListener('click', () => loadAIExtras('xdr'));
  $('ai-guardian-btn').addEventListener('click', () => loadAIExtras('guardian'));
  $('incident-transition').addEventListener('click', transitionIncident);
  $('incident-finding').addEventListener('change', () => {
    selectedFindingId = $('incident-finding').value || '';
  });
  $('enroll-btn').addEventListener('click', enrollAgent);
  $('enroll-copy').addEventListener('click', async () => {
    const token = $('enroll-token').textContent || '';
    if (!token) return;
    try {
      await navigator.clipboard.writeText(token);
      $('enroll-msg').className = 'work-msg is-ok';
      $('enroll-msg').textContent = 'Copied';
    } catch (_) {
      $('enroll-msg').className = 'work-msg is-error';
      $('enroll-msg').textContent = 'Copy failed';
    }
  });
  $('drawer-close').addEventListener('click', closeDrawer);
  $('drawer-backdrop').addEventListener('click', closeDrawer);
  $('drawer-to-incident').addEventListener('click', () => {
    syncIncidentFindingSelect();
    closeDrawer();
    showPage('incidents');
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && !$('drawer-root').hidden) closeDrawer();
  });

  function bearerCandidates(username, password) {
    if (username !== 'admin' || !password) return [];
    const out = [];
    if (password === 'Admin@321') {
      out.push('Admin@321');
      out.push('Admin@321Admin@321'); // legacy lab token
    }
    if (!out.includes(password)) out.push(password);
    return out;
  }

  $('loginform').addEventListener('submit', async (e) => {
    e.preventDefault();
    $('error').textContent = '';
    const btn = $('login-btn');
    const user = ($('username').value || '').trim();
    const pass = $('password').value || '';
    // "admin" with the console token as the password is the shared-token sign-in, as it has always been. Any other
    // name, or "admin" when that did not work, is a console user signing in with their own password.
    const attempts = bearerCandidates(user, pass).map((token) => ({ token }));
    if (user && pass) attempts.push({ username: user, password: pass });
    btn.disabled = true;
    if (!attempts.length) {
      $('error').textContent = 'Wrong username or password.';
      btn.disabled = false;
      return;
    }
    let ok = false;
    for (const body of attempts) {
      try {
        await request('/v1/session', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
        });
        ok = true;
        break;
      } catch (_) { /* try the next way of signing in */ }
    }
    if (ok) {
      $('password').value = '';
      try {
        await load();
        showPage(initialPage());
      } catch (_) {
        $('error').textContent = 'Signed in, but the console failed to load data.';
      }
    } else {
      $('error').textContent = 'Wrong username or password.';
    }
    btn.disabled = false;
  });

  // --- Alerts: rules and deliveries (observe only; notifications) ---
  let alertConfirmId = '';
  let alertRules = [];
  function maskAlertURL(raw) {
    try {
      const u = new URL(String(raw));
      return u.protocol + '//' + u.host + (u.pathname.length > 1 || u.search || u.hash ? '/\u2022\u2022\u2022' : '');
    } catch (_) { return '\u2022\u2022\u2022'; }
  }
  function alertMsg(text, bad) {
    const m = $('alert-msg');
    m.textContent = text || '';
    m.classList.toggle('is-error', !!bad); m.classList.toggle('is-ok', !bad && !!text);
  }
  async function alertFetch(path, opts) {
    const res = await fetch(path, { credentials: 'same-origin', ...opts });
    if (!res.ok) {
      let t = '';
      try { t = (await res.text()).trim(); } catch (_) {}
      throw new Error(t && t.length < 200 ? t : 'HTTP ' + res.status);
    }
    const ct = res.headers.get('content-type') || '';
    return ct.includes('application/json') ? res.json() : null;
  }
  function renderAlertRules() {
    const tbody = $('alert-rule-rows');
    if (!alertRules.length) {
      listEmpty(tbody, 7, 'No alert rules', 'Add a rule above to be notified when findings match.', '', null);
      return;
    }
    tbody.replaceChildren();
    for (const r of alertRules) {
      const act = document.createElement('div');
      act.className = 'alert-confirm';
      if (alertConfirmId === r.id) {
        const yes = el('button', 'Delete', 'danger');
        yes.type = 'button';
        yes.addEventListener('click', async () => {
          yes.disabled = true;
          try {
            await alertFetch('/v1/alerts/rules?id=' + encodeURIComponent(r.id), { method: 'DELETE' });
            alertConfirmId = '';
            alertMsg('Rule deleted.', false);
          } catch (e) { alertMsg('Delete failed: ' + e.message, true); }
          loadAlerts();
        });
        const no = el('button', 'Cancel', 'secondary');
        no.type = 'button';
        no.addEventListener('click', () => { alertConfirmId = ''; renderAlertRules(); });
        act.append(el('span', 'Delete this rule?'), yes, no);
      } else {
        const del = el('button', 'Delete', 'secondary');
        del.type = 'button';
        del.setAttribute('aria-label', 'Delete rule ' + r.id);
        del.addEventListener('click', () => { alertConfirmId = r.id; renderAlertRules(); });
        act.appendChild(del);
      }
      tableRow(tbody, [
        el('span', r.min_severity, 'tag ' + String(r.min_severity)),
        r.type, r.rule_contains || '\u2014', r.host_contains || '\u2014',
        el('span', maskAlertURL(r.url), 'alert-url'), fmtTime(r.created), act,
      ]);
    }
  }
  function renderAlertDeliveries(list) {
    const tbody = $('alert-delivery-rows');
    if (!list.length) {
      listEmpty(tbody, 7, 'No deliveries yet', 'Notification attempts appear here once a rule matches a finding.', '', null);
      return;
    }
    tbody.replaceChildren();
    for (const d of list) {
      const detail = [d.http_status ? 'HTTP ' + d.http_status : '', d.error || ''].filter(Boolean).join(' \u00b7 ') || '\u2014';
      tableRow(tbody, [
        el('span', d.status, 'tag ' + (d.status === 'delivered' ? 'delivered' : 'failed')),
        fmtTime(d.time), d.rule_id, d.finding_id, d.destination_host || '\u2014', d.attempts, detail,
      ]);
    }
  }
  async function loadAlerts() {
    try {
      const [rules, dl] = await Promise.all([alertFetch('/v1/alerts/rules'), alertFetch('/v1/alerts/deliveries')]);
      alertRules = Array.isArray(rules) ? rules : (rules && rules.rules) || [];
      renderAlertRules();
      renderAlertDeliveries((dl && dl.deliveries) || []);
      $('alert-refresh').textContent = 'updated ' + new Date().toLocaleTimeString() + ' \u00b7 refreshes every 10s';
    } catch (e) {
      alertMsg('Could not load alerts: ' + e.message, true);
    }
  }
  $('alert-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const url = $('alert-url').value.trim();
    const rc = $('alert-rule').value.trim();
    const hc = $('alert-host').value.trim();
    const kind = $('alert-type').value;
    const to = $('alert-to').value.split(',').map((x) => x.trim()).filter(Boolean);
    if (kind === 'email') {
      if (!to.length) { alertMsg('At least one recipient is required.', true); $('alert-to').focus(); return; }
    } else if (!url && kind !== 'pagerduty') { alertMsg('Destination URL is required.', true); $('alert-url').focus(); return; }
    if (rc.length > 128 || hc.length > 128) { alertMsg('filter too long', true); return; }
    const btn = $('alert-add');
    btn.disabled = true;
    try {
      await alertFetch('/v1/alerts/rules', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ min_severity: $('alert-sev').value, type: kind, rule_contains: rc, host_contains: hc, url, to }),
      });
      $('alert-url').value = '';
      $('alert-to').value = '';
      $('alert-rule').value = '';
      $('alert-host').value = '';
      alertMsg('Rule added.', false);
      loadAlerts();
    } catch (err) {
      alertMsg(err.message, true);
    }
    btn.disabled = false;
  });
  // The destination fields depend on the kind: email takes recipients, PagerDuty needs no URL (the routing key is
  // set on the server), the rest take a URL.
  function alertKindFields() {
    const kind = $('alert-type').value;
    $('alert-url-field').hidden = kind === 'email';
    $('alert-to-field').hidden = kind !== 'email';
    $('alert-url').placeholder = kind === 'pagerduty' ? 'Optional: the PagerDuty Events API URL' : 'https://hooks.example.com/...';
    $('alert-url-hint').textContent = kind === 'pagerduty'
      ? 'Leave empty for the default. The routing key is read from KAVACH_PAGERDUTY_ROUTING_KEY on the Kavach server and is never entered here.'
      : '';
  }
  $('alert-type').addEventListener('change', alertKindFields);
  alertKindFields();
  setInterval(() => { if (current === 'alerts' && !document.hidden && appVisible()) loadAlerts(); }, 10000);

  // --- API tokens: personal tokens with a role and an expiry (the secret is shown once, never stored here) ---
  let tokConfirmId = '';
  let tokList = [];
  function tokMsg(text, bad) {
    const m = $('tok-msg');
    m.textContent = text || '';
    m.classList.toggle('is-error', !!bad); m.classList.toggle('is-ok', !bad && !!text);
  }
  function tokHide() {
    const v = $('tok-value');
    if (v) v.value = '';
    const box = $('tok-reveal');
    if (box) box.hidden = true;
  }
  function renderTokens() {
    const tbody = $('tok-rows');
    $('tok-count').textContent = tokList.length ? tokList.length + (tokList.length === 1 ? ' token' : ' tokens') : '';
    if (!tokList.length) {
      listEmpty(tbody, 8, 'No personal tokens', 'Create one above to give a person their own credential instead of the shared token.', '', null);
      return;
    }
    tbody.replaceChildren();
    const now = Date.now();
    for (const t of tokList) {
      const act = document.createElement('div');
      act.className = 'alert-confirm';
      if (tokConfirmId === t.id) {
        const yes = el('button', 'Revoke', 'danger');
        yes.type = 'button';
        yes.addEventListener('click', async () => {
          yes.disabled = true;
          try {
            await wsFetch('/v1/tokens?id=' + encodeURIComponent(t.id), { method: 'DELETE' });
            tokConfirmId = '';
            tokMsg('Token revoked. It stops working immediately.', false);
          } catch (e) { tokMsg('Revoke failed: ' + e.message, true); }
          loadTokens();
        });
        const no = el('button', 'Cancel', 'secondary');
        no.type = 'button';
        no.addEventListener('click', () => { tokConfirmId = ''; renderTokens(); });
        act.append(el('span', 'Revoke this token?'), yes, no);
      } else {
        const rv = el('button', 'Revoke', 'secondary');
        rv.type = 'button';
        rv.setAttribute('aria-label', 'Revoke the token for ' + t.user + ' (' + t.id + ')');
        rv.addEventListener('click', () => { tokConfirmId = t.id; renderTokens(); });
        act.appendChild(rv);
      }
      const exp = Date.parse(t.expires);
      const expCell = el('span', fmtTime(t.expires));
      if (Number.isFinite(exp)) {
        if (exp <= now) { expCell.className = 'tok-exp-past'; expCell.textContent += ' (expired)'; }
        else if (exp - now < 7 * 864e5) { expCell.className = 'tok-exp-soon'; expCell.textContent += ' (soon)'; }
      }
      tableRow(tbody, [t.user, el('span', t.role, 'tag ' + (t.role === 'viewer' ? 'low' : 'medium')), t.label || '\u2014',
        fmtTime(t.created), expCell, t.last_used ? fmtTime(t.last_used) : 'never', el('code', t.id), act]);
    }
  }
  async function loadTokens() {
    try {
      const r = await wsFetch('/v1/tokens');
      tokList = (r && r.tokens) || [];
      renderTokens();
    } catch (e) {
      tokMsg('Could not load tokens: ' + e.message, true);
    }
  }
  $('tok-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const user = $('tok-user').value.trim();
    if (!user) { tokMsg('Enter the person this token is for.', true); $('tok-user').focus(); return; }
    const btn = $('tok-add');
    btn.disabled = true;
    tokHide();
    try {
      const r = await wsFetch('/v1/tokens', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ user, role: $('tok-role').value, label: $('tok-label').value.trim(), expires_in_days: Number($('tok-days').value) }),
      });
      $('tok-value').value = r.token;
      $('tok-reveal').hidden = false;
      $('tok-value').focus();
      $('tok-value').select();
      $('tok-user').value = '';
      $('tok-label').value = '';
      tokMsg('Token created for ' + user + '. Copy it now.', false);
      loadTokens();
    } catch (err) {
      tokMsg(err.message, true);
    }
    btn.disabled = false;
  });
  $('tok-copy').addEventListener('click', async () => {
    const v = $('tok-value');
    try { await navigator.clipboard.writeText(v.value); tokMsg('Copied.', false); }
    catch (_) { v.focus(); v.select(); tokMsg('Press the copy shortcut to copy the selected token.', false); }
  });
  $('tok-done').addEventListener('click', () => { tokHide(); tokMsg('', false); });

  // --- Account: change the password, see and end your own sign-ins ---
  let acctEndId = '';
  let acctList = [];
  function acctMsg(text, bad) {
    const m = $('acct-msg');
    m.textContent = text || '';
    m.classList.toggle('is-error', !!bad); m.classList.toggle('is-ok', !bad && !!text);
  }
  function acctClear() {
    for (const id of ['acct-cur', 'acct-new', 'acct-new2']) { const f = $(id); if (f) f.value = ''; }
  }
  function acctBrowser(ua) {
    if (!ua) return '\u2014';
    const m = ua.match(/(Edg|Firefox|Chrome|Safari|curl)\/[\d.]+/);
    const os = /Windows/.test(ua) ? 'Windows' : /Android/.test(ua) ? 'Android' : /iPhone|iPad/.test(ua) ? 'iOS' : /Mac OS X/.test(ua) ? 'macOS' : /Linux/.test(ua) ? 'Linux' : '';
    return (m ? m[1].replace('Edg', 'Edge') : 'Unknown') + (os ? ' on ' + os : '');
  }
  function renderAccount() {
    const tbody = $('acct-rows');
    $('acct-count').textContent = acctList.length ? acctList.length + (acctList.length === 1 ? ' sign-in' : ' sign-ins') : '';
    $('acct-others').disabled = acctList.length < 2;
    tbody.replaceChildren();
    for (const s of acctList) {
      const act = document.createElement('div');
      act.className = 'alert-confirm';
      if (acctEndId === s.id) {
        const yes = el('button', s.current ? 'Sign out' : 'End it', 'danger');
        yes.type = 'button';
        yes.addEventListener('click', async () => {
          yes.disabled = true;
          try {
            await wsFetch('/v1/account/sessions?id=' + encodeURIComponent(s.id), { method: 'DELETE' });
            acctEndId = '';
            if (s.current) { location.reload(); return; }
            acctMsg('Sign-in ended. It stops working immediately.', false);
          } catch (e) { acctMsg('Could not end it: ' + e.message, true); }
          loadAccount();
        });
        const no = el('button', 'Cancel', 'secondary');
        no.type = 'button';
        no.addEventListener('click', () => { acctEndId = ''; renderAccount(); });
        act.append(el('span', s.current ? 'Sign out of this browser?' : 'End this sign-in?'), yes, no);
      } else {
        const b = el('button', s.current ? 'Sign out' : 'End', 'secondary');
        b.type = 'button';
        b.setAttribute('aria-label', (s.current ? 'Sign out of this browser' : 'End the sign-in from ' + (s.addr || 'an unknown address')));
        b.addEventListener('click', () => { acctEndId = s.id; renderAccount(); });
        act.appendChild(b);
      }
      const here = s.current ? el('span', 'this browser', 'tag low') : '';
      tableRow(tbody, [fmtTime(s.created), fmtTime(s.expires), s.addr || '\u2014', acctBrowser(s.agent), (function () {
        const box = document.createElement('div');
        box.className = 'alert-confirm';
        if (here) box.appendChild(here);
        box.appendChild(act);
        return box;
      })()]);
    }
  }
  async function loadAccount() {
    $('acct-shared').hidden = true;
    try {
      const r = await wsFetch('/v1/account/sessions');
      $('acct-work').hidden = false; $('acct-sessions-wrap').hidden = false;
      acctList = (r && r.sessions) || [];
      renderAccount();
    } catch (e) {
      if (/HTTP 403|forbidden/i.test(e.message)) {
        $('acct-shared').hidden = false; $('acct-work').hidden = true; $('acct-sessions-wrap').hidden = true;
      } else {
        acctMsg('Could not load your sign-ins: ' + e.message, true);
      }
    }
  }
  $('acct-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const cur = $('acct-cur').value, nw = $('acct-new').value;
    if (!cur) { acctMsg('Enter your current password.', true); $('acct-cur').focus(); return; }
    if (nw.length < 12) { acctMsg('The new password must be at least 12 characters.', true); $('acct-new').focus(); return; }
    if (nw !== $('acct-new2').value) { acctMsg('The two new passwords are not the same.', true); $('acct-new2').focus(); return; }
    const btn = $('acct-save');
    btn.disabled = true;
    try {
      const r = await wsFetch('/v1/account/password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ current_password: cur, new_password: nw }),
      });
      acctClear();
      const n = (r && r.signed_out_elsewhere) || 0;
      acctMsg('Password changed.' + (n ? ' Signed out of ' + n + (n === 1 ? ' other session.' : ' other sessions.') : ''), false);
      loadAccount();
    } catch (err) {
      acctMsg(err.message, true);
    }
    btn.disabled = false;
  });
  $('acct-others').addEventListener('click', async () => {
    try {
      const r = await wsFetch('/v1/account/sessions?others=1', { method: 'DELETE' });
      acctMsg('Signed out of ' + ((r && r.revoked) || 0) + ' other sessions.', false);
    } catch (e) { acctMsg('Could not sign out the others: ' + e.message, true); }
    loadAccount();
  });

  // --- Risk, trends, export, notes, saved searches ---
  async function wsFetch(path, opts) {
    const res = await fetch(path, { credentials: 'same-origin', ...opts });
    if (!res.ok) {
      let t = '';
      try { t = (await res.text()).trim(); } catch (_) {}
      throw new Error(t && t.length < 200 ? t : 'HTTP ' + res.status);
    }
    const ct = res.headers.get('content-type') || '';
    return ct.includes('application/json') ? res.json() : null;
  }
  function setMsg(id, text, bad) {
    const m = $(id);
    m.textContent = text || '';
    m.classList.toggle('is-error', !!bad); m.classList.toggle('is-ok', !bad && !!text);
  }
  let trendDays = 7, trendBucket = 'day';
  function renderTrend(t) {
    const buckets = (t && t.buckets) || [];
    const sevs = ['critical', 'high', 'medium', 'low'];
    const rows = $('trend-rows');
    const chart = $('trend-chart');
    chart.replaceChildren();
    if (!buckets.length) {
      listEmpty(rows, 6, 'No trend data', 'Findings will appear here as they are observed.', '', null);
      $('trend-summary').textContent = '';
      $('trend-rules').textContent = '';
      return;
    }
    rows.replaceChildren();
    const delta = t.delta > 0 ? '+' + t.delta : String(t.delta);
    $('trend-summary').textContent = t.total + ' findings in the last ' + t.days + ' days (' + delta + (t.previous_total ? ', ' + t.delta_pct + '%' : '') + ' vs previous period).';
    $('trend-rules').textContent = (t.top_rules || []).length ? 'Top rules: ' + t.top_rules.map((r) => r.rule + ' (' + r.count + ')').join(', ') : '';
    const NS = 'http://www.w3.org/2000/svg';
    const W = 640, H = 200, L = 32, B = 20, T = 8;
    const max = Math.max(1, ...buckets.map((b) => b.total || 0));
    const svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('viewBox', '0 0 ' + W + ' ' + H);
    svg.setAttribute('class', 'trend-chart');
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', 'Findings per ' + t.bucket + ' over ' + t.days + ' days, ' + t.total + ' total. A table follows.');
    const mk = (tag, attrs, text) => { const n = document.createElementNS(NS, tag); for (const k in attrs) n.setAttribute(k, attrs[k]); if (text != null) n.textContent = text; return n; };
    svg.appendChild(mk('line', { x1: L, y1: H - B, x2: W, y2: H - B, class: 'tc-axis' }));
    svg.appendChild(mk('line', { x1: L, y1: T, x2: L, y2: H - B, class: 'tc-axis' }));
    svg.appendChild(mk('text', { x: L - 4, y: T + 8, 'text-anchor': 'end' }, String(max)));
    svg.appendChild(mk('text', { x: L - 4, y: H - B, 'text-anchor': 'end' }, '0'));
    const slot = (W - L) / buckets.length;
    const bw = Math.max(1, slot * 0.7);
    const plotH = H - B - T;
    buckets.forEach((b, i) => {
      const x = L + i * slot + (slot - bw) / 2;
      let y = H - B;
      const sv = b.severity || {};
      const g = mk('g', {});
      g.appendChild(mk('title', {}, fmtTime(b.start) + ': ' + (b.total || 0) + ' findings'));
      let drawn = 0;
      for (const sev of sevs) {
        const n = sv[sev] || 0;
        if (!n) continue;
        const h = n / max * plotH;
        y -= h; drawn += n;
        g.appendChild(mk('rect', { x: x, y: y, width: bw, height: h, class: 'tc-' + sev }));
      }
      if (!drawn && b.total) {
        const h = b.total / max * plotH;
        g.appendChild(mk('rect', { x: x, y: H - B - h, width: bw, height: h, class: 'tc-low' }));
      }
      svg.appendChild(g);
      tableRow(rows, [fmtTime(b.start), b.total || 0, sv.critical || 0, sv.high || 0, sv.medium || 0, sv.low || 0]);
    });
    const lbl = (i) => { const d = new Date(buckets[i].start); return Number.isNaN(d.getTime()) ? '' : (t.bucket === 'hour' ? d.toISOString().slice(11, 16) : d.toISOString().slice(5, 10)); };
    svg.appendChild(mk('text', { x: L, y: H - 4 }, lbl(0)));
    svg.appendChild(mk('text', { x: W, y: H - 4, 'text-anchor': 'end' }, lbl(buckets.length - 1)));
    chart.appendChild(svg);
  }
  async function loadTrends() {
    try { renderTrend(await wsFetch('/v1/trends?days=' + trendDays + '&bucket=' + trendBucket)); }
    catch (e) { setMsg('risk-msg', 'Could not load trends: ' + e.message, true); }
  }
  async function loadRisk() {
    setMsg('risk-msg', '', false);
    try {
      const [sum, hosts] = await Promise.all([wsFetch('/v1/risk/summary'), wsFetch('/v1/risk/hosts')]);
      $('rk-index').textContent = sum ? sum.fleet_risk_index + (sum.band ? ' · ' + sum.band : '') : '—';
      const b = (sum && sum.bands) || {};
      for (const k of ['critical', 'high', 'medium', 'low']) $('rk-' + k).textContent = String(b[k] || 0);
      const list = (hosts && hosts.hosts) || [];
      renderRiskGauges(sum, list);
      const tbody = $('risk-rows');
      if (!list.length) listEmpty(tbody, 7, 'No hosts scored', 'Hosts appear here once findings are observed.', '', null);
      else {
        tbody.replaceChildren();
        for (const h of list) {
          const bar = el('span', '', 'risk-bar');
          const fill = el('i', '', h.band);
          fill.style.width = Math.max(0, Math.min(100, h.risk)) + '%';
          bar.appendChild(fill);
          bar.setAttribute('role', 'img');
          bar.setAttribute('aria-label', 'Risk ' + h.risk + ' of 100');
          const risk = document.createElement('span');
          risk.append(bar, String(h.risk));
          tableRow(tbody, [h.rank, h.host, risk, el('span', h.band, 'tag ' + h.band), h.findings,
            (h.top_rules || []).map((r) => r.rule + ' (' + r.count + ')').join(', ') || '—', fmtTime(h.last_seen)]);
        }
      }
    } catch (e) { setMsg('risk-msg', 'Could not load risk: ' + e.message, true); }
    loadTrends();
  }
  document.querySelectorAll('[data-trend-days]').forEach((b) => b.addEventListener('click', () => {
    trendDays = Number(b.getAttribute('data-trend-days'));
    document.querySelectorAll('[data-trend-days]').forEach((x) => x.setAttribute('aria-pressed', x === b ? 'true' : 'false'));
    loadTrends();
  }));
  document.querySelectorAll('[data-trend-bucket]').forEach((b) => b.addEventListener('click', () => {
    trendBucket = b.getAttribute('data-trend-bucket');
    document.querySelectorAll('[data-trend-bucket]').forEach((x) => x.setAttribute('aria-pressed', x === b ? 'true' : 'false'));
    loadTrends();
  }));
  document.querySelectorAll('[data-export]').forEach((b) => b.addEventListener('click', async () => {
    const fmt = b.getAttribute('data-export');
    b.disabled = true;
    try {
      const res = await fetch('/v1/export/findings?format=' + encodeURIComponent(fmt), { credentials: 'same-origin' });
      if (!res.ok) {
        let t = ''; try { t = (await res.text()).trim(); } catch (_) {}
        throw new Error(t && t.length < 200 ? t : 'HTTP ' + res.status);
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url; a.download = 'kavach-findings.' + fmt;
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      setMsg('export-msg', 'Downloaded kavach-findings.' + fmt + '.', false);
    } catch (e) { setMsg('export-msg', 'Export failed: ' + e.message, true); }
    b.disabled = false;
  }));
  $('export-report').addEventListener('click', () => { window.open('/v1/export/report?format=html', '_blank', 'noopener'); });

  // Analyst notes (drawer)
  let noteConfirmId = '';
  async function loadNotes() {
    const fid = selectedFindingId;
    const box = $('note-list');
    box.replaceChildren();
    setMsg('note-msg', '', false);
    if (!fid) return;
    try {
      const r = await wsFetch('/v1/notes?finding_id=' + encodeURIComponent(fid));
      if (fid !== selectedFindingId) return;
      const notes = (r && r.notes) || [];
      if (!notes.length) { box.appendChild(el('p', 'No notes yet.', 'hint')); return; }
      for (const n of notes) {
        const item = el('div', '', 'note-item');
        const meta = el('div', '', 'note-meta');
        meta.append(el('strong', n.author || 'unknown'), el('span', fmtTime(n.created)));
        if (noteConfirmId === n.id) {
          const yes = el('button', 'Delete', 'danger'); yes.type = 'button';
          yes.addEventListener('click', async () => {
            yes.disabled = true;
            try { await wsFetch('/v1/notes?id=' + encodeURIComponent(n.id), { method: 'DELETE' }); noteConfirmId = ''; setMsg('note-msg', 'Note deleted.', false); }
            catch (e) { setMsg('note-msg', 'Delete failed: ' + e.message, true); }
            loadNotes();
          });
          const no = el('button', 'Cancel', 'secondary'); no.type = 'button';
          no.addEventListener('click', () => { noteConfirmId = ''; loadNotes(); });
          meta.append(el('span', 'Delete this note?'), yes, no);
        } else {
          const del = el('button', 'Delete', 'secondary'); del.type = 'button';
          del.setAttribute('aria-label', 'Delete note by ' + (n.author || 'unknown'));
          del.addEventListener('click', () => { noteConfirmId = n.id; loadNotes(); });
          meta.appendChild(del);
        }
        item.append(meta, el('p', n.text, 'note-text'));
        box.appendChild(item);
      }
    } catch (e) { setMsg('note-msg', 'Could not load notes: ' + e.message, true); }
  }
  $('note-add').addEventListener('click', async () => {
    const text = $('note-text').value.trim();
    if (!selectedFindingId) return;
    if (!text) { setMsg('note-msg', 'Note text is required.', true); return; }
    const btn = $('note-add'); btn.disabled = true;
    try {
      await wsFetch('/v1/notes', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ finding_id: selectedFindingId, text }) });
      $('note-text').value = '';
      setMsg('note-msg', 'Note added.', false);
      loadNotes();
    } catch (e) { setMsg('note-msg', e.message, true); }
    btn.disabled = false;
  });

  // Saved searches (detections)
  let savedSearches = [], savedConfirmId = '';
  function renderSaved() {
    const row = $('ss-chips');
    row.replaceChildren();
    const list = savedSearches.filter((x) => x.scope === 'detections');
    for (const s of list) {
      const chip = el('span', '', 'chip');
      const apply = el('button', s.name, 'chip-apply'); apply.type = 'button';
      apply.title = s.query || '';
      apply.setAttribute('aria-label', 'Apply saved search ' + s.name);
      apply.addEventListener('click', () => { $('detections-filter').value = s.query || ''; renderDetections(cache.detections); });
      chip.appendChild(apply);
      if (savedConfirmId === s.id) {
        const yes = el('button', 'Delete', 'danger'); yes.type = 'button';
        yes.addEventListener('click', async () => {
          yes.disabled = true;
          try { await wsFetch('/v1/saved-searches?id=' + encodeURIComponent(s.id), { method: 'DELETE' }); setMsg('ss-msg', 'Saved search deleted.', false); }
          catch (e) { setMsg('ss-msg', 'Delete failed: ' + e.message, true); }
          savedConfirmId = ''; loadSaved();
        });
        const no = el('button', 'Cancel', 'secondary'); no.type = 'button';
        no.addEventListener('click', () => { savedConfirmId = ''; renderSaved(); });
        chip.append(el('span', 'Delete?'), yes, no);
      } else {
        const x = el('button', '×'); x.type = 'button';
        x.setAttribute('aria-label', 'Delete saved search ' + s.name);
        x.addEventListener('click', () => { savedConfirmId = s.id; renderSaved(); });
        chip.appendChild(x);
      }
      row.appendChild(chip);
    }
  }
  async function loadSaved() {
    try { const r = await wsFetch('/v1/saved-searches'); savedSearches = (r && r.saved_searches) || []; renderSaved(); }
    catch (e) { setMsg('ss-msg', 'Could not load saved searches: ' + e.message, true); }
  }
  $('ss-save').addEventListener('click', () => {
    if (!($('detections-filter').value || '').trim()) { setMsg('ss-msg', 'Type a filter first, then save it.', true); return; }
    setMsg('ss-msg', '', false);
    $('ss-form').hidden = false; $('ss-name').focus();
  });
  $('ss-cancel').addEventListener('click', () => { $('ss-form').hidden = true; });
  $('ss-confirm').addEventListener('click', async () => {
    const name = $('ss-name').value.trim();
    const query = ($('detections-filter').value || '').trim();
    if (!name) { setMsg('ss-msg', 'Name is required.', true); return; }
    try {
      await wsFetch('/v1/saved-searches', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name, query, scope: 'detections' }) });
      $('ss-name').value = ''; $('ss-form').hidden = true;
      setMsg('ss-msg', 'Search saved.', false);
      loadSaved();
    } catch (e) { setMsg('ss-msg', e.message, true); }
  });

  // === soc-ops page ===
  let socDays = 30;
  function socHosts() {
    const set = new Set();
    for (const f of (cache.findings || [])) if (f && f.host) set.add(String(f.host));
    return Array.from(set).sort();
  }
  async function fillHostSelect(sel, extra) {
    let hosts = socHosts();
    if (!hosts.length) {
      try { const r = await wsFetch('/v1/risk/hosts'); hosts = ((r && r.hosts) || []).map((h) => String(h.host)); } catch (_) {}
    }
    for (const h of (extra || [])) if (h && !hosts.includes(h)) hosts.push(h);
    const prev = sel.value;
    sel.replaceChildren();
    if (!hosts.length) { const o = el('option', 'No hosts observed yet'); o.value = ''; sel.appendChild(o); return ''; }
    for (const h of hosts) { const o = el('option', h); o.value = h; sel.appendChild(o); }
    if (prev && hosts.includes(prev)) sel.value = prev;
    return sel.value;
  }
  function fmtMin(v) {
    if (v === null || v === undefined) return '—';
    const n = Number(v);
    if (!Number.isFinite(n)) return '—';
    return n >= 120 ? (n / 60).toFixed(1) + ' h' : n.toFixed(1) + ' min';
  }
  function renderSoc(m) {
    $('soc-mtta').textContent = fmtMin(m.mtta_minutes);
    $('soc-mttr').textContent = fmtMin(m.mttr_minutes);
    $('soc-backlog').textContent = String(m.open_backlog || 0);
    const br = m.sla_breaches || {};
    let nb = 0;
    for (const k of Object.keys(br)) nb += (br[k].ack || 0) + (br[k].resolve || 0);
    $('soc-breach').textContent = String(nb);
    const bl = m.backlog_by_severity || {};
    const sevs = ['critical', 'high', 'medium', 'low'];
    Object.keys(bl).forEach((s) => { if (!sevs.includes(s)) sevs.push(s); });
    const tb = $('soc-backlog-rows');
    if (!m.open_backlog) listEmpty(tb, 6, 'No open backlog', 'Open findings appear here by severity and age.', '', null);
    else {
      tb.replaceChildren();
      for (const s of sevs) {
        const b = bl[s] || {}, x = br[s] || {};
        tableRow(tb, [el('span', s, 'tag ' + s), b.lt_1h || 0, b['1h_24h'] || 0, b['1d_7d'] || 0, b.gt_7d || 0, (x.ack || 0) + ' / ' + (x.resolve || 0)]);
      }
    }
    const noisy = m.top_noisy_rules || [];
    const nt = $('soc-noisy-rows');
    if (!noisy.length) listEmpty(nt, 2, 'No findings', 'Rules appear here once findings are observed.', '', null);
    else { nt.replaceChildren(); for (const r of noisy) tableRow(nt, [r.rule, r.total]); }
    const fp = (m.false_positive_rules || []).slice(0, 10);
    const ft = $('soc-fp-rows');
    if (!fp.length) listEmpty(ft, 4, 'No findings', 'False-positive rates appear once findings are triaged.', '', null);
    else { ft.replaceChildren(); for (const r of fp) tableRow(ft, [r.rule, r.false_positives, r.total, r.false_positive_rate + '%']); }
  }
  async function loadSocMetrics() {
    setMsg('soc-msg', '', false);
    try { renderSoc(await wsFetch('/v1/soc/metrics?days=' + socDays)); }
    catch (e) { setMsg('soc-msg', 'Could not load SOC metrics: ' + e.message, true); }
  }
  function renderStory(s) {
    const body = $('story-body');
    body.replaceChildren();
    const steps = (s && s.steps) || [];
    if (!steps.length) { body.appendChild(el('p', 'No activity for this host in the selected window.', 'hint')); return; }
    if ((s.tactics || []).length) body.appendChild(el('p', 'Tactics observed: ' + s.tactics.join(' → '), 'hint'));
    const bursts = new Map();
    for (const st of steps) { if (!bursts.has(st.burst)) bursts.set(st.burst, []); bursts.get(st.burst).push(st); }
    for (const [id, list] of bursts) {
      const meta = (s.bursts || []).find((b) => b.id === id);
      body.appendChild(el('p', 'Burst ' + id + ' · ' + list.length + ' step(s)' + (meta ? ' · ' + fmtTime(meta.start) : ''), 'story-head'));
      const ul = el('ul', '', 'story-burst');
      for (const st of list) {
        const li = document.createElement('li');
        const t = document.createElement('time');
        t.textContent = fmtTime(st.time);
        if (st.time) t.setAttribute('datetime', st.time);
        li.appendChild(t);
        li.appendChild(el('span', st.tactic + (st.phase ? ' (phase ' + st.phase + ')' : ''), 'tag'));
        if (st.technique_id) li.appendChild(el('span', st.technique_id, 'tag'));
        if (st.severity) li.appendChild(el('span', st.severity, 'tag ' + st.severity));
        li.appendChild(el('span', st.kind + (st.rule ? ' · ' + st.rule : ''), 'story-meta'));
        li.appendChild(el('span', st.summary, 'story-sum'));
        ul.appendChild(li);
      }
      body.appendChild(ul);
    }
  }
  async function loadStory() {
    const host = $('story-host').value;
    setMsg('story-msg', '', false);
    if (!host) { $('story-body').replaceChildren(el('p', 'Pick a host once findings are observed.', 'hint')); return; }
    try { renderStory(await wsFetch('/v1/storyline/host?host=' + encodeURIComponent(host) + '&hours=' + encodeURIComponent($('story-hours').value))); }
    catch (e) { setMsg('story-msg', 'Could not load storyline: ' + e.message, true); }
  }
  function shiftList(title, items, empty) {
    const box = document.createElement('div');
    box.appendChild(el('p', title, 'story-head'));
    if (!items.length) { box.appendChild(el('p', empty, 'hint')); return box; }
    const ul = document.createElement('ul');
    for (const t of items) ul.appendChild(el('li', t));
    box.appendChild(ul);
    return box;
  }
  function renderShift(r) {
    const body = $('shift-body');
    body.replaceChildren();
    $('shift-sub').textContent = 'Handoff summary for the last ' + (r.hours || '') + ' hours' + (r.generated_at ? ', generated ' + fmtTime(r.generated_at) : '') + '.';
    const c = r.counts || {};
    const dl = document.createElement('dl');
    for (const k of ['new', 'open', 'closed']) {
      const d = document.createElement('div');
      d.appendChild(el('dt', k === 'new' ? 'New findings' : k === 'open' ? 'Open' : 'Closed'));
      d.appendChild(el('dd', c[k] || 0));
      dl.appendChild(d);
    }
    body.appendChild(dl);
    body.appendChild(shiftList('Highest-risk hosts', (r.highest_risk_hosts || []).map((h) => h.host + ' · risk ' + h.risk + (h.band ? ' (' + h.band + ')' : '')), 'No scored hosts.'));
    body.appendChild(shiftList('Unresolved criticals', (r.unresolved_criticals || []).map((x) => x.host + ' · ' + x.rule + ' · ' + x.state + ' · ' + fmtTime(x.time)), 'No unresolved critical findings.'));
    body.appendChild(shiftList('Recommended questions', r.recommended_questions || [], 'None.'));
  }
  async function loadShift() {
    setMsg('shift-msg', '', false);
    try { renderShift(await wsFetch('/v1/soc/shift-report?hours=' + encodeURIComponent($('shift-hours').value))); }
    catch (e) { setMsg('shift-msg', 'Could not load shift report: ' + e.message, true); }
  }
  async function loadSoc() {
    loadSocMetrics();
    loadShift();
    await fillHostSelect($('story-host'));
    loadStory();
  }
  document.querySelectorAll('[data-soc-days]').forEach((b) => b.addEventListener('click', () => {
    socDays = Number(b.getAttribute('data-soc-days'));
    document.querySelectorAll('[data-soc-days]').forEach((o) => o.setAttribute('aria-pressed', o === b ? 'true' : 'false'));
    loadSocMetrics();
  }));
  $('story-host').addEventListener('change', loadStory);
  $('story-hours').addEventListener('change', loadStory);
  $('shift-hours').addEventListener('change', loadShift);
  $('shift-print').addEventListener('click', () => {
    document.body.classList.add('print-shift');
    const done = () => { document.body.classList.remove('print-shift'); window.removeEventListener('afterprint', done); };
    window.addEventListener('afterprint', done);
    window.print();
  });

  // === posture page ===
  let postureConfirm = '';
  const pvOpen = new Set();
  let pvItems = [];
  // ── Gauges (Risk and Posture): drawn from the summaries those pages already load ──
  const BANDS = ['critical', 'high', 'medium', 'low'];
  function bandOf(b) { const k = String(b || '').toLowerCase(); return BANDS.includes(k) ? k : 'low'; }
  // A 0-100 gauge: half dial when half is true, full ring otherwise. pathLength makes the dash a percentage.
  function gaugeSvg(host, value, opts) {
    const half = !!opts.half, v = Math.max(0, Math.min(100, Number(value) || 0));
    const svg = svgEl('svg', { viewBox: half ? '0 0 200 124' : '0 0 160 160', role: 'img', 'aria-label': opts.label }, host);
    const g = svgEl('g', { class: opts.cls || '' }, svg);
    let d;
    if (half) d = 'M20 104 A80 80 0 0 1 180 104';
    else d = 'M80 16 A64 64 0 1 1 79.99 16';
    svgEl('path', { class: 'g-track', d, pathLength: 100 }, g);
    const val = svgEl('path', { class: 'g-val', d, pathLength: 100, 'stroke-dasharray': (reduceMotion ? v : 0) + ' 100' }, g);
    if (!reduceMotion) requestAnimationFrame(() => requestAnimationFrame(() => val.setAttribute('stroke-dasharray', v + ' 100')));
    const cx = half ? 100 : 80, cy = half ? 98 : 88;
    const t = svgEl('text', { class: 'g-num', x: cx, y: cy }, svg); t.textContent = opts.text != null ? opts.text : String(Math.round(v));
    if (opts.sub) { const u = svgEl('text', { class: 'g-sub', x: cx, y: cy + (half ? 18 : 20) }, svg); u.textContent = opts.sub; }
    if (half) { const a = svgEl('text', { class: 'g-end', x: 20, y: 120, 'text-anchor': 'middle' }, svg); a.textContent = '0'; const b = svgEl('text', { class: 'g-end', x: 180, y: 120, 'text-anchor': 'middle' }, svg); b.textContent = '100'; }
    return svg;
  }
  function renderRiskGauges(sum, hosts) {
    const dial = $('rk-dial'), bandsEl = $('rk-bands'), top = $('rk-top');
    if (!dial) return;
    dial.replaceChildren(); bandsEl.replaceChildren(); top.replaceChildren();
    const idx = sum && sum.fleet_risk_index != null ? Number(sum.fleet_risk_index) : null;
    const band = bandOf(sum && sum.band);
    const w = el('div', '', 'gg');
    if (idx == null) {
      gaugeSvg(w, 0, { half: true, label: 'No risk index yet', text: '—' });
      w.appendChild(el('p', 'No hosts are scored yet. The dial fills as findings are observed.', 'gg-note'));
    } else {
      const cls = 's-' + band;
      const wrap = el('div', '', cls);
      gaugeSvg(wrap, idx, { half: true, cls: '', label: 'Fleet risk index ' + idx + ' of 100, ' + band, sub: band });
      w.appendChild(wrap);
      w.appendChild(el('p', 'Band: ' + band + '. The index summarises every scored host.', 'gg-note'));
    }
    dial.appendChild(w);
    // band distribution
    const counts = (sum && sum.bands) || {};
    const total = BANDS.reduce((a, k) => a + (Number(counts[k]) || 0), 0);
    if (!total) { bandsEl.appendChild(el('p', 'No hosts scored yet.', 'hint')); }
    else {
      const bar = el('div', '', 'band-bar'); bar.setAttribute('role', 'img');
      bar.setAttribute('aria-label', BANDS.map((k) => (counts[k] || 0) + ' ' + k).join(', '));
      BANDS.forEach((k) => { const n = Number(counts[k]) || 0; if (!n) return; const i = document.createElement('i'); i.className = 's-' + k; i.style.flexGrow = String(n); i.title = k + ': ' + n; bar.appendChild(i); });
      bandsEl.appendChild(bar);
      const key = document.createElement('ul'); key.className = 'band-key';
      BANDS.forEach((k) => { const li = document.createElement('li'); li.className = 's-' + k; const l = document.createElement('span'); l.appendChild(document.createElement('i')); l.appendChild(document.createTextNode(k[0].toUpperCase() + k.slice(1))); const b = document.createElement('b'); b.textContent = String(counts[k] || 0); li.appendChild(l); li.appendChild(b); key.appendChild(li); });
      bandsEl.appendChild(key);
    }
    // top hosts
    const list = (hosts || []).slice(0, 5);
    if (!list.length) { top.appendChild(el('p', 'Hosts appear here once findings are observed.', 'hint')); return; }
    const ul = document.createElement('ul'); ul.className = 'rk-top';
    list.forEach((h) => {
      const li = document.createElement('li'); li.className = 's-' + bandOf(h.band);
      li.appendChild(el('span', h.host || '—', 'nm'));
      const tr = el('span', '', 'tr'); tr.setAttribute('role', 'img'); tr.setAttribute('aria-label', (h.host || 'host') + ' risk ' + h.risk + ' of 100, ' + h.band);
      const f = document.createElement('i'); tr.appendChild(f);
      li.appendChild(tr); li.appendChild(el('span', String(h.risk), 'vl')); ul.appendChild(li);
      const pct = Math.max(0, Math.min(100, Number(h.risk) || 0));
      if (reduceMotion) f.style.width = pct + '%'; else requestAnimationFrame(() => requestAnimationFrame(() => { f.style.width = pct + '%'; }));
    });
    top.appendChild(ul);
  }
  function renderPostureGauges(s) {
    const v = (s && s.vulnerabilities) || {}, d = (s && s.drift) || {};
    const one = (hostId, subId, n, of, color, zero, nonzeroNote) => {
      const host = $(hostId); if (!host) return;
      host.replaceChildren();
      const w = el('div', '', 'gg');
      const pct = of > 0 ? Math.round((n / of) * 100) : 0;
      const wrap = el('div', '', ''); wrap.style.setProperty('--sev', 'var(' + color + ')');
      gaugeSvg(wrap, pct, { half: false, label: of > 0 ? n + ' of ' + of + ' (' + pct + ' percent)' : 'Nothing to measure yet', text: of > 0 ? pct + '%' : '—', sub: of > 0 ? n + ' of ' + of : '' });
      w.appendChild(wrap);
      w.appendChild(el('p', of > 0 ? (n === 0 ? zero : nonzeroNote) : 'Nothing to measure yet.', 'gg-note'));
      host.appendChild(w);
    };
    one('pg-vuln', 'pg-vuln-sub', Number(v.score_70_plus) || 0, Number(v.total) || 0, '--viz-high', 'None of the prioritised vulnerabilities score 70 or more.', 'These score 70 or more and are worth reading first.');
    one('pg-drift', 'pg-drift-sub', (d.hosts_with_drift || []).length, Number(d.baselined_hosts) || 0, '--viz-medium', 'No baselined host has drifted.', 'Baselined hosts whose configuration no longer matches the baseline.');
  }
  function renderPosture(s) {
    const a = (s && s.assets) || {}, v = (s && s.vulnerabilities) || {}, d = (s && s.drift) || {};
    $('ps-assets').textContent = String(a.registered || 0);
    $('ps-vulns').textContent = String(v.total || 0);
    $('ps-high').textContent = String(v.score_70_plus || 0);
    $('ps-base').textContent = String(d.baselined_hosts || 0);
    $('ps-drift').textContent = String((d.hosts_with_drift || []).length);
    renderPostureGauges(s);
  }
  function renderVulns() {
    const tb = $('pv-rows');
    if (!pvItems.length) { listEmpty(tb, 7, 'No vulnerabilities', 'Prioritised vulnerabilities appear here once they are observed.', '', null); return; }
    tb.replaceChildren();
    for (const v of pvItems) {
      const open = pvOpen.has(v.id);
      const btn = el('button', open ? 'Hide' : 'Score', 'secondary');
      btn.type = 'button';
      btn.setAttribute('aria-expanded', open ? 'true' : 'false');
      btn.setAttribute('aria-label', (open ? 'Hide' : 'Show') + ' score breakdown for ' + (v.cve || v.id));
      btn.addEventListener('click', () => { if (pvOpen.has(v.id)) pvOpen.delete(v.id); else pvOpen.add(v.id); renderVulns(); });
      tableRow(tb, [v.rank, v.cve || v.id, v.host, v.product || '—', el('span', v.severity, 'tag ' + String(v.severity).toLowerCase()), Number(v.score).toFixed(1), btn]);
      if (open) {
        const tr = document.createElement('tr');
        tr.className = 'pv-detail';
        const td = document.createElement('td');
        td.colSpan = 7;
        if (v.description) td.appendChild(el('p', v.description, 'hint'));
        const t = document.createElement('table');
        t.className = 'pv-break';
        const th = document.createElement('thead');
        const hr = document.createElement('tr');
        for (const h of ['Factor', 'Points', 'Detail']) hr.appendChild(el('th', h));
        th.appendChild(hr);
        t.appendChild(th);
        const bd = document.createElement('tbody');
        for (const c of (v.breakdown || [])) tableRow(bd, [c.factor, c.points + ' / ' + c.max, c.detail || '—']);
        t.appendChild(bd);
        td.appendChild(t);
        tr.appendChild(td);
        tb.appendChild(tr);
      }
    }
  }
  let postureAssets = [];
  function renderAssets() {
    const tb = $('asset-rows');
    const dl = $('asset-host-list');
    dl.replaceChildren();
    for (const h of socHosts()) { const o = document.createElement('option'); o.value = h; dl.appendChild(o); }
    if (!postureAssets.length) { listEmpty(tb, 6, 'No assets rated', 'Add a host above to weight its vulnerabilities by criticality.', '', null); return; }
    tb.replaceChildren();
    for (const a of postureAssets) {
      const act = document.createElement('div');
      act.className = 'confirm-inline';
      if (postureConfirm === a.host) {
        const yes = el('button', 'Delete', 'danger');
        yes.type = 'button';
        yes.addEventListener('click', async () => {
          yes.disabled = true;
          try { await wsFetch('/v1/posture/assets?host=' + encodeURIComponent(a.host), { method: 'DELETE' }); postureConfirm = ''; setMsg('asset-msg', 'Asset removed.', false); }
          catch (e) { setMsg('asset-msg', 'Delete failed: ' + e.message, true); }
          loadPosture();
        });
        const no = el('button', 'Cancel', 'secondary');
        no.type = 'button';
        no.addEventListener('click', () => { postureConfirm = ''; renderAssets(); });
        act.append(el('span', 'Delete this asset?'), yes, no);
      } else {
        const del = el('button', 'Delete', 'secondary');
        del.type = 'button';
        del.setAttribute('aria-label', 'Delete asset ' + a.host);
        del.addEventListener('click', () => { postureConfirm = a.host; renderAssets(); });
        act.appendChild(del);
      }
      tableRow(tb, [a.host, a.criticality + ' / 5', a.owner || '—', (a.tags || []).join(', ') || '—', fmtTime(a.updated), act]);
    }
  }
  function driftList(title, items) {
    const box = document.createElement('div');
    box.appendChild(el('p', title + ' (' + items.length + ')', 'story-head'));
    if (!items.length) { box.appendChild(el('p', 'None.', 'hint')); return box; }
    const ul = document.createElement('ul');
    for (const it of items) {
      const li = document.createElement('li');
      li.appendChild(el('span', it.severity_hint || 'low', 'tag ' + (it.severity_hint || 'low')));
      li.appendChild(el('span', ' ' + it.domain + ' · ' + it.key));
      const ch = it.before && it.after ? it.before + ' → ' + it.after : (it.after || it.before || '');
      if (ch) li.appendChild(el('div', ch, 'story-meta'));
      if (it.reason) li.appendChild(el('div', it.reason, 'story-meta'));
      ul.appendChild(li);
    }
    box.appendChild(ul);
    return box;
  }
  function renderDrift(d) {
    const body = $('drift-body');
    body.replaceChildren();
    if (!d || !d.has_baseline) { body.appendChild(el('p', 'No baseline yet for this host. Use Take baseline to record its current state.', 'hint')); return; }
    body.appendChild(el('p', 'Baseline taken ' + fmtTime(d.baseline_at) + ' · ' + d.total + ' difference(s)' + (d.highest_severity ? ' · highest ' + d.highest_severity : ''), 'hint'));
    const g = document.createElement('div');
    g.className = 'drift-grid';
    g.append(driftList('Added', d.added || []), driftList('Removed', d.removed || []), driftList('Changed', d.changed || []));
    body.appendChild(g);
  }
  async function loadDrift() {
    const host = $('drift-host').value;
    setMsg('drift-msg', '', false);
    $('drift-baseline').disabled = !host;
    if (!host) { $('drift-body').replaceChildren(el('p', 'Pick a host once findings are observed.', 'hint')); return; }
    try { renderDrift(await wsFetch('/v1/posture/drift?host=' + encodeURIComponent(host))); }
    catch (e) { setMsg('drift-msg', 'Could not load drift: ' + e.message, true); }
  }
  async function loadPosture() {
    setMsg('posture-msg', '', false);
    try {
      const [sum, vp, assets] = await Promise.all([wsFetch('/v1/posture/summary'), wsFetch('/v1/posture/vuln-priority'), wsFetch('/v1/posture/assets')]);
      renderPosture(sum);
      $('pv-model').textContent = (vp && vp.model) ? 'Model: ' + vp.model : '';
      pvItems = (vp && vp.items) || [];
      renderVulns();
      postureAssets = Array.isArray(assets) ? assets : [];
      renderAssets();
    } catch (e) { setMsg('posture-msg', 'Could not load posture: ' + e.message, true); }
    await fillHostSelect($('drift-host'), postureAssets.map((a) => a.host));
    loadDrift();
  }
  $('drift-host').addEventListener('change', loadDrift);
  $('drift-baseline').addEventListener('click', async () => {
    const host = $('drift-host').value;
    if (!host) return;
    const btn = $('drift-baseline');
    btn.disabled = true;
    try { await wsFetch('/v1/posture/baseline?host=' + encodeURIComponent(host), { method: 'POST' }); setMsg('drift-msg', 'Baseline saved for ' + host + '.', false); loadPosture(); }
    catch (e) { setMsg('drift-msg', 'Baseline failed: ' + e.message, true); }
    btn.disabled = false;
  });
  $('asset-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const host = $('asset-host').value.trim();
    if (!host) { setMsg('asset-msg', 'Host is required.', true); $('asset-host').focus(); return; }
    const tags = $('asset-tags').value.split(',').map((t) => t.trim()).filter(Boolean);
    const btn = $('asset-add');
    btn.disabled = true;
    try {
      await wsFetch('/v1/posture/assets', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ host, criticality: Number($('asset-crit').value), owner: $('asset-owner').value.trim(), tags }) });
      $('asset-host').value = ''; $('asset-owner').value = ''; $('asset-tags').value = '';
      setMsg('asset-msg', 'Asset saved.', false);
      loadPosture();
    } catch (err) { setMsg('asset-msg', err.message, true); }
    btn.disabled = false;
  });


  // --- Global search page (GET /v1/search) ---
  const gsLabels = { finding: 'Findings', host: 'Hosts', rule: 'Rules', huntpack: 'Hunt packs', query: 'Queries', guidance: 'Guidance', technique: 'Techniques', cve: 'CVEs', ioc: 'IOCs', case: 'Cases', saved: 'Saved searches' };
  let gsTimer = 0, gsSeq = 0, gsPending = '', gsPendingType = '';
  function gsOpen(r) {
    const page = String(r.route || '').replace(/^#\/?/, '');
    if (!pages.includes(page)) return;
    showPage(page);
    if (r.type === 'finding') {
      const f = (cache.findings || []).find((x) => x.id === r.id);
      if (f) openDrawer(f);
    }
  }
  function gsRender(data, q) {
    const box = $('gs-results');
    box.replaceChildren();
    const rs = (data && data.results) || [];
    if (!rs.length) { box.appendChild(el('div', 'No results for "' + q + '".', 'gs-empty')); $('gs-status').textContent = 'No results.'; return; }
    $('gs-status').textContent = rs.length + ' result' + (rs.length === 1 ? '' : 's') + '. Arrow keys to move, Enter to open.';
    const groups = {};
    rs.forEach((r) => { (groups[r.type] = groups[r.type] || []).push(r); });
    Object.keys(gsLabels).filter((t) => groups[t]).forEach((t) => {
      const g = document.createElement('section');
      g.className = 'gs-group';
      g.appendChild(el('h3', gsLabels[t]));
      const ul = document.createElement('ul');
      ul.className = 'gs-list';
      groups[t].forEach((r) => {
        const li = document.createElement('li');
        const b = document.createElement('button');
        b.type = 'button';
        b.className = 'gs-item';
        b.appendChild(el('span', r.id, 'gs-id'));
        if (r.title && r.title !== r.id) b.appendChild(el('span', r.title, 'gs-title'));
        if (r.subtitle) b.appendChild(el('span', r.subtitle, 'gs-sub'));
        b.addEventListener('click', () => gsOpen(r));
        li.appendChild(b);
        ul.appendChild(li);
      });
      g.appendChild(ul);
      box.appendChild(g);
    });
  }
  async function gsRun() {
    const q = $('gs-q').value.trim();
    const box = $('gs-results');
    if (q.length < 2) { box.replaceChildren(); $('gs-status').textContent = 'Type at least 2 characters. Use the arrow keys to move through results, Enter to open.'; return; }
    const seq = ++gsSeq;
    $('gs-status').textContent = 'Searching…';
    box.setAttribute('aria-busy', 'true');
    try {
      const t = $('gs-type').value;
      const data = await pgApi('/v1/search?q=' + encodeURIComponent(q) + (t ? '&types=' + t : '') + '&limit=50');
      if (seq !== gsSeq) return;
      gsRender(data, q);
    } catch (err) {
      if (seq !== gsSeq) return;
      box.replaceChildren();
      const d = document.createElement('div');
      d.className = 'state-error';
      d.appendChild(el('h3', 'Search failed'));
      d.appendChild(el('p', String(err && err.message ? err.message : err)));
      const retry = el('button', 'Retry');
      retry.type = 'button';
      retry.addEventListener('click', gsRun);
      d.appendChild(retry);
      box.appendChild(d);
      $('gs-status').textContent = 'Search failed.';
    } finally { if (seq === gsSeq) box.removeAttribute('aria-busy'); }
  }
  function loadSearchPage() {
    if (gsPending) { $('gs-q').value = gsPending; $('gs-type').value = gsPendingType; gsPending = ''; gsPendingType = ''; gsRun(); }
    $('gs-q').focus();
  }
  $('gs-q').addEventListener('input', () => { clearTimeout(gsTimer); gsTimer = setTimeout(gsRun, 250); });
  $('gs-type').addEventListener('change', gsRun);
  function gsMove(dir) {
    const items = Array.from(document.querySelectorAll('#gs-results .gs-item'));
    if (!items.length) return;
    const i = items.indexOf(document.activeElement);
    const next = i < 0 ? (dir > 0 ? 0 : items.length - 1) : i + dir;
    if (next < 0) { $('gs-q').focus(); return; }
    if (next < items.length) items[next].focus();
  }
  $('page-search').addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown') { e.preventDefault(); gsMove(1); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); gsMove(-1); }
    else if (e.key === 'Enter' && e.target === $('gs-q')) { e.preventDefault(); clearTimeout(gsTimer); gsRun(); }
  });

  /* === shared helpers for inspector/models/regulatory/advisories === */
  function uiLoading(box, text) {
    box.replaceChildren(el('p', text || 'Loading…', 'hint'));
    box.setAttribute('aria-busy', 'true');
  }
  function uiEmpty(box, title, sentence) {
    box.removeAttribute('aria-busy');
    const d = el('div', '', 'list-empty');
    d.appendChild(el('h3', title));
    d.appendChild(el('p', sentence));
    box.replaceChildren(d);
  }
  function uiError(box, what, err, retry) {
    box.removeAttribute('aria-busy');
    const d = el('div', '', 'state-error');
    d.setAttribute('role', 'alert');
    d.appendChild(el('h3', 'Could not load ' + what));
    d.appendChild(el('p', err && err.message ? err.message : String(err)));
    if (retry) d.appendChild(pgBtn('Retry', 'secondary', retry));
    box.replaceChildren(d);
  }
  function uiTable(parent, headers) {
    const wrap = el('div', '', 'table-wrap nx-scroll');
    const t = document.createElement('table');
    const thead = document.createElement('thead');
    const tr = document.createElement('tr');
    headers.forEach((h) => tr.appendChild(el('th', h)));
    thead.appendChild(tr);
    const tbody = document.createElement('tbody');
    t.appendChild(thead);
    t.appendChild(tbody);
    wrap.appendChild(t);
    parent.appendChild(wrap);
    return tbody;
  }
  function uiMeta(parent, items) {
    const m = el('div', '', 'nx-meta');
    items.filter((x) => x).forEach((x) => m.appendChild(el('span', x)));
    parent.appendChild(m);
  }
  function uiNote(parent, text, warn) {
    const n = el('p', text, 'nx-note' + (warn ? ' nx-warn' : ''));
    parent.appendChild(n);
    return n;
  }
  function uiTag(text, cls) { return el('span', text, 'tag ' + (cls || String(text))); }
  function uiList(parent, items, ordered) {
    const ul = document.createElement(ordered ? 'ol' : 'ul');
    ul.className = 'ui-list';
    items.forEach((x) => ul.appendChild(el('li', x)));
    parent.appendChild(ul);
    return ul;
  }
  async function uiCopy(text, btn) {
    const old = btn.textContent;
    try {
      await navigator.clipboard.writeText(String(text));
      btn.textContent = 'Copied';
    } catch (_) { btn.textContent = 'Copy failed'; }
    setTimeout(() => { btn.textContent = old; }, 1500);
  }
  function uiCopyBtn(text, label, aria) {
    const b = el('button', label || 'Copy', 'secondary ui-copy');
    b.type = 'button';
    b.setAttribute('aria-label', aria || 'Copy');
    b.addEventListener('click', () => uiCopy(text, b));
    return b;
  }
  function uiTabs(rootId, attr, onSelect) {
    const root = $(rootId);
    const btns = Array.from(root.querySelectorAll('[' + attr + ']'));
    const sel = (name, focus) => {
      btns.forEach((b) => {
        const on = b.getAttribute(attr) === name;
        b.setAttribute('aria-selected', on ? 'true' : 'false');
        b.tabIndex = on ? 0 : -1;
        if (on && focus) b.focus();
      });
      onSelect(name);
    };
    btns.forEach((b, i) => {
      b.addEventListener('click', () => sel(b.getAttribute(attr), false));
      b.addEventListener('keydown', (e) => {
        if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
        e.preventDefault();
        const n = btns[(i + (e.key === 'ArrowRight' ? 1 : btns.length - 1)) % btns.length];
        sel(n.getAttribute(attr), true);
      });
      b.tabIndex = b.getAttribute('aria-selected') === 'true' ? 0 : -1;
    });
    return sel;
  }
  function uiFmtSecs(sec) {
    const neg = sec < 0;
    let s = Math.abs(Math.round(sec));
    const d = Math.floor(s / 86400); s -= d * 86400;
    const h = Math.floor(s / 3600); s -= h * 3600;
    const m = Math.floor(s / 60);
    const txt = (d ? d + 'd ' : '') + h + 'h ' + m + 'm';
    return neg ? txt + ' overdue' : txt + ' left';
  }
  // Like pgApi, but returns {status, body} for any HTTP status that carries JSON.
  async function uiFetchAny(path, opts) {
    const res = await fetch(path, { credentials: 'same-origin', ...opts });
    let body = null;
    try { body = await res.json(); } catch (_) {}
    return { status: res.status, ok: res.ok, body };
  }
  /* === end shared helpers === */

  /* === inspector page === */
  const IN_DEFAULT_MAX = 32 * 1024 * 1024;
  let inMax = IN_DEFAULT_MAX, inMode = 'file', inFile = null, inReports = [], inBusy = false;
  const inLevelCls = { clean: 'clean', low: 'low', suspicious: 'suspicious', 'malicious-likely': 'malicious-likely' };
  function inFmtBytes(n) {
    if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MiB';
    if (n >= 1024) return (n / 1024).toFixed(1) + ' KiB';
    return n + ' bytes';
  }
  function inRenderConfig(box, rep) {
    const a = (rep.meta || {})['config-assess.summary'] || {};
    const v = el('div', '', 'work-panel');
    v.appendChild(el('h3', 'Configuration assessment'));
    const row = el('div', '', 'ui-row');
    row.appendChild(uiTag('no verdict', 'not_enough_data'));
    row.appendChild(el('span', 'A configuration check reports each policy, not whether the file is malicious. There is no overall score.', 'hint'));
    v.appendChild(row);
    uiMeta(v, ['Format: ' + (a.format || rep.format || 'not identified'), 'Size: ' + inFmtBytes(rep.size || 0), rep.name ? 'Name: ' + rep.name : '', 'Time: ' + fmtTime(rep.time)]);
    if (!a.format) { uiNote(v, 'The configuration format was not recognised, so no policy was applied. Try giving a file name such as sshd_config.', true); box.appendChild(v); return; }
    if (a.parse_error) uiNote(v, 'The file could not be fully parsed: ' + a.parse_error, true);
    const c = a.counts || {};
    uiMeta(v, ['Pass: ' + (c.pass ?? 0), 'Fail: ' + (c.fail ?? 0), 'Unknown: ' + (c.unknown ?? 0), 'Not applicable: ' + (c.not_applicable ?? 0), 'Compliance: ' + (typeof a.compliance_pct === 'number' ? a.compliance_pct + '% of pass and fail only' : 'unknown (nothing passed or failed)'), 'Policies for this format: ' + (a.policies_for_format ?? '?'), 'Policies for other formats: ' + (a.policies_other_formats ?? '?')]);
    if (a.note) uiNote(v, a.note, true);
    (a.parse_notes || []).forEach((n) => uiNote(v, 'Parse note: ' + n));
    const rs = a.results || [];
    if (!rs.length) v.appendChild(el('p', 'No policy results were returned.', 'hint'));
    else {
      const tb = uiTable(v, ['Status', 'Severity', 'Policy', 'Area', 'Why', 'Remediation (advice only)']);
      rs.forEach((r) => {
        const why = el('div', '');
        why.appendChild(el('span', r.reason || (r.status === 'unknown' ? 'Not determinable from this file.' : '')));
        (r.evidence || []).forEach((e) => why.appendChild(el('div', e, 'hint')));
        if (r.absence_note) why.appendChild(el('div', r.absence_note, 'hint'));
        tableRow(tb, [uiTag(r.status, r.status), r.severity, r.title + ' (' + r.policy_id + ')', r.area || '', why, r.remediation || '—']);
      });
    }
    box.appendChild(v);
  }
  function inRender(box, rep) {
    box.removeAttribute('aria-busy');
    box.replaceChildren();
    if (rep.kind === 'config') { inRenderConfig(box, rep); return; }
    const v = el('div', '', 'work-panel');
    v.appendChild(el('h3', 'Verdict'));
    const row = el('div', '', 'ui-row');
    row.appendChild(el('p', (rep.score ?? 0) + ' / 100', 'px-score'));
    row.appendChild(uiTag(rep.level || 'unknown', inLevelCls[rep.level] || ''));
    v.appendChild(row);
    v.appendChild(el('h4', 'Why this score'));
    if ((rep.factors || []).length) uiList(v, rep.factors);
    else v.appendChild(el('p', 'No finding contributed to the score.', 'hint'));
    uiMeta(v, ['Kind: ' + (rep.kind || '-'), 'Format: ' + (rep.format || 'not identified'), 'Size: ' + inFmtBytes(rep.size || 0), rep.name ? 'Name: ' + rep.name : '', 'Time: ' + fmtTime(rep.time), 'Mode: ' + (rep.mode || '-')]);
    const h = el('div', '', 'ui-row');
    h.appendChild(el('span', 'sha256: '));
    h.appendChild(el('span', rep.sha256 || '-', 'ui-hash'));
    if (rep.sha256) h.appendChild(uiCopyBtn(rep.sha256, 'Copy', 'Copy sha256'));
    v.appendChild(h);
    if ((rep.analyzers || []).length) uiMeta(v, ['Analyzers run: ' + rep.analyzers.join(', ')]);
    uiNote(v, rep.note || 'Static analysis only; a low score is not proof of safety.');
    box.appendChild(v);

    const lim = (rep.limits_hit || []), errs = (rep.errors || []);
    const p = el('div', '', 'work-panel');
    p.appendChild(el('h3', 'Limits and errors'));
    if (!lim.length && !errs.length) p.appendChild(el('p', 'No analysis limits were hit and no analyzer reported an error.', 'hint'));
    if (lim.length) { p.appendChild(el('h4', 'Limits hit (analysis may be incomplete)')); uiList(p, lim); }
    if (errs.length) { p.appendChild(el('h4', 'Analyzer errors')); uiList(p, errs); }
    box.appendChild(p);

    const k = el('div', '', 'work-panel');
    k.appendChild(el('h3', 'Known IOC matches'));
    if ((rep.known_iocs || []).length) { k.appendChild(el('p', 'These ids in the IOC store matched the sha256 or an extracted indicator.', 'hint')); uiList(k, rep.known_iocs); }
    else k.appendChild(el('p', 'No match in the IOC store. That only means it is not a known indicator.', 'hint'));
    box.appendChild(k);

    const f = el('div', '', 'work-panel');
    f.appendChild(el('h3', 'Findings (' + (rep.findings || []).length + ')'));
    if (!(rep.findings || []).length) f.appendChild(el('p', 'No findings.', 'hint'));
    else {
      const tb = uiTable(f, ['Severity', 'Id', 'Title', 'Technique', 'Weight', 'Analyzer']);
      rep.findings.forEach((x) => tableRow(tb, [uiTag(x.severity || 'info'), x.id, x.title + (x.evidence ? '  [' + x.evidence + ']' : ''), x.technique || '-', x.weight, x.analyzer || '-']));
    }
    box.appendChild(f);

    const io = el('div', '', 'work-panel');
    io.appendChild(el('h3', 'Extracted indicators (' + (rep.iocs || []).length + ')'));
    if (!(rep.iocs || []).length) io.appendChild(el('p', 'No indicators were extracted.', 'hint'));
    const groups = {};
    (rep.iocs || []).forEach((x) => { (groups[x.type] = groups[x.type] || []).push(x.value); });
    Object.keys(groups).sort().forEach((t) => {
      const g = el('div', '', 'in-ioc-group');
      const head = el('div', '', 'ui-row');
      head.appendChild(el('h4', t + ' (' + groups[t].length + ')'));
      head.appendChild(uiCopyBtn(groups[t].join('\n'), 'Copy all', 'Copy all ' + t + ' indicators'));
      g.appendChild(head);
      groups[t].forEach((val) => {
        const r = el('div', '', 'in-ioc');
        r.appendChild(el('code', val));
        r.appendChild(uiCopyBtn(val, 'Copy', 'Copy ' + t + ' indicator'));
        g.appendChild(r);
      });
      io.appendChild(g);
    });
    box.appendChild(io);

    const ly = el('div', '', 'work-panel');
    ly.appendChild(el('h3', 'Decoding layers (' + (rep.layers || []).length + ')'));
    if (!(rep.layers || []).length) ly.appendChild(el('p', 'No decoding or unpacking steps were needed.', 'hint'));
    else {
      const ol = document.createElement('ol');
      ol.className = 'ui-list';
      rep.layers.forEach((l) => {
        const li = document.createElement('li');
        li.className = 'in-layer';
        li.appendChild(el('span', 'depth ' + l.depth + ' · ' + l.method + ' · ' + l.bytes + ' bytes'));
        if (l.preview) li.appendChild(el('pre', l.preview, 'px-pre'));
        ol.appendChild(li);
      });
      ly.appendChild(ol);
    }
    box.appendChild(ly);

    if (rep.meta && Object.keys(rep.meta).length) {
      const d = document.createElement('details');
      d.appendChild(el('summary', 'Analyzer metadata'));
      d.appendChild(el('pre', JSON.stringify(rep.meta, null, 2), 'px-pre'));
      box.appendChild(d);
    }
    inSimilar(box, rep);
  }
  function inSimilar(box, rep) {
    const p = el('div', '', 'work-panel');
    p.appendChild(el('h3', 'Similar submissions'));
    p.appendChild(el('p', 'Nearest earlier reports by Kavach-native digests (not compatible with ssdeep or TLSH). A match never proves maliciousness, and no match never proves safety.', 'nx-note'));
    const out = el('div', '', '');
    p.appendChild(out);
    box.appendChild(p);
    if (!rep.sha256) { out.appendChild(el('p', 'This report has no sha256, so there is nothing to compare.', 'hint')); return; }
    const run = () => {
      uiLoading(out, 'Looking for similar reports…');
      uiFetchAny('/v1/inspect/similar?sha256=' + encodeURIComponent(rep.sha256)).then((r) => {
        out.removeAttribute('aria-busy');
        out.replaceChildren();
        if (r.status === 404) { out.appendChild(el('p', 'This sha256 is not in the digest index (the content may not have produced a digest, or it has aged out of the capped in-memory index). No comparison is possible.', 'hint')); return; }
        if (!r.ok) { uiError(out, 'similar submissions', new Error('HTTP ' + r.status), run); return; }
        const b = r.body || {};
        const ms = b.matches || [];
        const th = b.thresholds || {};
        uiMeta(out, ['Candidates returned: ' + (b.count ?? ms.length), th.ctph_min_score !== undefined ? 'Similar if CTPH score >= ' + th.ctph_min_score : '', th.lsh_max_distance !== undefined ? 'or LSH distance <= ' + th.lsh_max_distance : '']);
        if (!ms.length) { out.appendChild(el('p', 'No earlier submission is comparable. Only previously analyzed content can match.', 'hint')); return; }
        const tb = uiTable(out, ['Report', 'Time', 'CTPH score (0-100)', 'LSH distance', 'Import / symbol hash', 'Similar', 'Basis', 'sha256']);
        ms.forEach((m) => tableRow(tb, [m.name || m.report_id || '-', fmtTime(m.time), m.ctph_score >= 0 ? m.ctph_score : 'not comparable', m.lsh_distance >= 0 ? m.lsh_distance : 'not comparable', (m.imphash_match ? 'same imphash' : '') + (m.symhash_match ? (m.imphash_match ? ', ' : '') + 'same symhash' : '') || '-', m.similar ? uiTag('similar', 'suspicious') : 'below threshold', m.basis || '-', el('span', (m.sha256 || '').slice(0, 16) + '…', 'ui-hash')]));
        if (b.note) out.appendChild(el('p', b.note, 'hint'));
      }).catch((e) => uiError(out, 'similar submissions', e, run));
    };
    run();
  }
  function inSetBusy(b) {
    inBusy = b;
    $('in-run').disabled = b;
  }
  async function inPost(path, init, label) {
    const box = $('in-result');
    inSetBusy(true);
    setMsg('in-msg', 'Analyzing ' + label + '…', false);
    uiLoading(box, 'Analyzing ' + label + '…');
    try {
      const rep = await pgApi(path, init);
      if (!rep) throw new Error('empty response');
      inRender(box, rep);
      setMsg('in-msg', 'Analysis complete.', false);
      inReports = [];
    } catch (e) {
      uiError(box, 'the report', e);
      setMsg('in-msg', 'Inspection failed: ' + e.message, true);
    }
    inSetBusy(false);
  }
  function inReadFile(f) {
    return new Promise((resolve, reject) => {
      const r = new FileReader();
      r.onload = () => resolve(r.result);
      r.onerror = () => reject(r.error || new Error('could not read the file'));
      r.readAsArrayBuffer(f);
    });
  }
  function inPick(f) {
    inFile = null;
    if (!f) return;
    if (f.size === 0) { setMsg('in-msg', 'That file is empty.', true); return; }
    if (f.size > inMax) { setMsg('in-msg', f.name + ' is ' + inFmtBytes(f.size) + ', over the ' + inFmtBytes(inMax) + ' limit. It was not read or sent.', true); $('in-drop-title').textContent = 'File too large: ' + f.name; return; }
    inFile = f;
    setMsg('in-msg', '', false);
    $('in-drop-title').textContent = f.name + ' (' + inFmtBytes(f.size) + ')';
  }
  async function inRun() {
    if (inBusy) return;
    if (inMode === 'file') {
      if (!inFile) { setMsg('in-msg', 'Choose or drop a file first.', true); return; }
      let buf;
      try { buf = await inReadFile(inFile); } catch (e) { setMsg('in-msg', 'Could not read the file: ' + e.message, true); return; }
      await inPost('/v1/inspect/file?name=' + encodeURIComponent(inFile.name), { method: 'POST', headers: { 'Content-Type': 'application/octet-stream' }, body: buf }, inFile.name);
      return;
    }
    const id = { script: 'in-script', cmdline: 'in-cmdline', domain: 'in-domain', config: 'in-config', lockfile: 'in-lockfile', url: 'in-url', email: 'in-email' }[inMode];
    const text = $(id).value;
    if (!text.trim()) { setMsg('in-msg', 'Enter something to analyze.', true); $(id).focus(); return; }
    if (new Blob([text]).size > 4 * 1024 * 1024) { setMsg('in-msg', 'Text is over the 4 MiB limit.', true); return; }
    const cfgName = inMode === 'config' ? $('in-config-name').value.trim() : (inMode === 'lockfile' ? $('in-lock-name').value.trim() : '');
    await inPost('/v1/inspect/' + inMode + (cfgName ? '?name=' + encodeURIComponent(cfgName) : ''), pgJSON({ text }), inMode);
  }
  async function inLoadReports() {
    const tb = $('in-rep-rows');
    skeletonRows(tb, 7, 3);
    try {
      const r = await pgApi('/v1/inspect/reports?limit=50');
      inReports = (r && r.reports) || [];
      $('in-rep-count').textContent = inReports.length + ' recent report' + (inReports.length === 1 ? '' : 's') + '. Reports hold results only, never the submitted bytes. Select a row to open it.';
      pxFill('in-rep-rows', 7, inReports, 'No reports yet', 'Analyze something and its report will appear here.', (b, x) => tableRow(b, [fmtTime(x.time), x.kind, x.name || '-', uiTag(x.level === 'not_scored' ? 'no verdict' : x.level, inLevelCls[x.level] || ''), x.score, (x.sha256 || '').slice(0, 16) + '…', (x.findings || []).length], { onClick: () => { inTabSel('analyze'); inRender($('in-result'), x); } }));
    } catch (e) { pxFail('in-rep-rows', 7, 'reports', e); $('in-rep-count').textContent = ''; }
  }
  async function inLoadLimits() {
    try {
      const a = await pgApi('/v1/inspect/analyzers');
      if (a && a.max_bytes) inMax = a.max_bytes;
      const names = (a && a.analyzers) || {};
      $('in-limit').textContent = 'Largest file accepted: ' + inFmtBytes(inMax) + '. Analyzers: ' + Object.keys(names).map((k) => k + ' ' + (names[k] || []).length).join(', ') + '.';
    } catch (e) {
      $('in-limit').textContent = 'Could not read the server limit (' + e.message + '). Assuming ' + inFmtBytes(IN_DEFAULT_MAX) + '; the server enforces its own limit.';
    }
  }
  function loadInspector() { inLoadLimits(); }
  const inModeSel = uiTabs('in-modes', 'data-in-mode', (m) => {
    inMode = m;
    ['file', 'script', 'cmdline', 'domain', 'config', 'lockfile', 'url', 'email'].forEach((k) => { $('in-mode-' + k).hidden = k !== m; });
  });
  const inTabSel = uiTabs('in-tabs', 'data-in-tab', (t) => {
    $('in-pane-analyze').hidden = t !== 'analyze';
    $('in-pane-reports').hidden = t !== 'reports';
    if (t === 'reports') inLoadReports();
  });
  $('in-run').addEventListener('click', inRun);
  $('in-clear').addEventListener('click', () => {
    inFile = null; $('in-file').value = ''; $('in-script').value = ''; $('in-cmdline').value = ''; $('in-domain').value = ''; $('in-config').value = ''; $('in-config-name').value = ''; $('in-lockfile').value = ''; $('in-lock-name').value = ''; $('in-url').value = ''; $('in-email').value = '';
    $('in-drop-title').textContent = 'Drop a file here, or press Enter to choose one';
    $('in-result').replaceChildren(); setMsg('in-msg', '', false);
  });
  $('in-rep-refresh').addEventListener('click', inLoadReports);
  $('in-drop').addEventListener('click', () => $('in-file').click());
  $('in-drop').addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); $('in-file').click(); } });
  $('in-file').addEventListener('change', () => inPick($('in-file').files[0]));
  ['dragenter', 'dragover'].forEach((ev) => $('in-drop').addEventListener(ev, (e) => { e.preventDefault(); $('in-drop').classList.add('is-over'); }));
  ['dragleave', 'drop'].forEach((ev) => $('in-drop').addEventListener(ev, (e) => { e.preventDefault(); $('in-drop').classList.remove('is-over'); }));
  $('in-drop').addEventListener('drop', (e) => {
    const fs = e.dataTransfer && e.dataTransfer.files;
    if (!fs || !fs.length) return;
    inPick(fs[0]);
    if (fs.length > 1) setMsg('in-msg', 'Only the first file is analyzed (' + fs[0].name + ').', false);
  });
  /* === end inspector page === */

  /* === ttp similarity page === */
  let tpMode = 'host';
  const tpConfCls = { not_enough_evidence: 'not_enough_data', low: 'suspicious', moderate: 'unverified', hint_only: 'not_enough_data' };
  const tpTechRe = /^T\d{4}(\.\d{3})?$/;
  function tpCaveats(list) {
    if ((list || []).length) bhCaveat($('tp-caveat'), 'Similarity is not attribution (always applies)', list);
  }
  function tpObserved(box, obs, source) {
    box.appendChild(el('h3', 'Observed techniques (' + obs.length + ', from ' + (source || '-') + ')'));
    if (!obs.length) { box.appendChild(el('p', 'No techniques were observed for this input. For a host, that means no finding on it maps to an ATT&CK technique.', 'hint')); return; }
    const tb = uiTable(box, ['Technique', 'Name', 'Tactic', 'Findings', 'First seen']);
    obs.forEach((o) => tableRow(tb, [o.technique, o.name || '-', o.tactic || '-', o.findings || '-', pxTime(o.first_seen)]));
  }
  function tpSimilar(box, r) {
    box.appendChild(el('h3', 'Similar public profiles'));
    const conf = r.confidence || 'unknown';
    const row = el('div', '', 'ui-row');
    row.appendChild(el('span', 'Confidence: '));
    row.appendChild(uiTag(conf, tpConfCls[conf] || ''));
    row.appendChild(el('span', 'Distinct techniques after roll-up: ' + (r.distinct_techniques ?? '-')));
    box.appendChild(row);
    box.appendChild(el('p', 'Reason: ' + (r.confidence_reason || 'none given'), 'nx-note'));
    if (r.method) box.appendChild(el('p', 'Method: ' + r.method, 'hint'));
    const ms = r.matches || [];
    if (conf === 'not_enough_evidence') { uiNote(box, 'not_enough_evidence: fewer than 3 distinct techniques, so no profiles are ranked. Collect more observations rather than reading anything into this input.', true); return; }
    if (!ms.length) { box.appendChild(el('p', 'No profile shares a technique with this input.', 'hint')); return; }
    const tb = uiTable(box, ['Profile', 'Kind', 'Score', 'TF-IDF cosine', 'Weighted Jaccard', 'Overlapping techniques', 'Techniques in profile but not observed']);
    ms.forEach((m) => {
      const bar = el('div', '', 'tp-bar');
      bar.setAttribute('role', 'img');
      bar.setAttribute('aria-label', 'Score ' + bhNum(m.score, 3));
      const fill = el('span', ''); fill.style.width = Math.max(0, Math.min(100, (m.score || 0) * 100)) + '%';
      bar.appendChild(fill);
      const sc = el('div', '', 'cell-stack'); sc.appendChild(el('span', bhNum(m.score, 3))); sc.appendChild(bar);
      const miss = m.missing_techniques || [];
      tableRow(tb, [(m.name || m.id) + ' (' + m.id + ')', m.kind || '-', sc, bhNum(m.tfidf_cosine, 3), bhNum(m.weighted_jaccard, 3), (m.overlap || []).join(', ') || '-', miss.length ? miss.slice(0, 12).join(', ') + (miss.length > 12 ? ' … +' + (miss.length - 12) + ' more' : '') : '-']);
    });
    box.appendChild(el('p', 'Overlap is weak evidence: many actors, criminals and red teams share techniques, and profiles are summaries of public reporting.', 'hint'));
  }
  function tpNext(box, r) {
    box.appendChild(el('h3', 'Hints to hunt for'));
    box.appendChild(el('p', r.label || 'Hints to hunt for, derived from co-occurrence in similar public profiles. Not a prediction.', 'hint'));
    if (r.confidence === 'not_enough_evidence') { uiNote(box, 'not_enough_evidence: too few distinct techniques to derive hints.', true); return; }
    const hs = r.hints || [];
    if (!hs.length) { box.appendChild(el('p', 'No hints were produced.', 'hint')); return; }
    if (r.hint_basis) box.appendChild(el('p', 'Basis: ' + r.hint_basis, 'hint'));
    const tb = uiTable(box, ['Technique', 'Tactic', 'Supporting profiles', 'Weight', 'Common to most profiles']);
    hs.forEach((h) => tableRow(tb, [h.technique, h.tactic || '-', h.supporting_profiles, bhNum(h.weight, 3), h.commodity ? 'yes (weak signal)' : 'no']));
  }
  function tpChains(box, r) {
    box.appendChild(el('h3', 'Kill-chain progression'));
    const seq = r.sequence || [];
    if (!seq.length) { box.appendChild(el('p', 'No observed techniques for this host, so there is no progression to show.', 'hint')); return; }
    uiMeta(box, ['Observed techniques: ' + (r.observed_techniques ?? seq.length), r.earliest_tactic ? 'Earliest tactic: ' + r.earliest_tactic : '', r.latest_tactic ? 'Latest tactic: ' + r.latest_tactic : '']);
    box.appendChild(el('h4', 'Tactics reached, in kill-chain order'));
    if ((r.tactics_reached || []).length) bhChips(box, r.tactics_reached, true); else box.appendChild(el('p', 'None.', 'hint'));
    if (r.killchain_order_check) box.appendChild(el('p', r.killchain_order_check, 'hint'));
    const gaps = r.gaps_worth_hunting || [];
    box.appendChild(el('h4', 'Gaps worth hunting'));
    if (r.gap_note) box.appendChild(el('p', r.gap_note, 'nx-note'));
    if (!gaps.length) box.appendChild(el('p', 'No gaps between the earliest and latest tactic reached.', 'hint'));
    else {
      const tb = uiTable(box, ['Tactic with no observed technique', 'Techniques to hunt for']);
      gaps.forEach((g) => tableRow(tb, [g.tactic, (g.hunt_techniques || []).join(', ') || '-']));
    }
  }
  function tpRun() {
    const out = $('tp-out');
    let qs, host = '';
    if (tpMode === 'host') {
      host = $('tp-host').value.trim();
      if (!host) { setMsg('tp-msg', 'Enter a host name.', true); $('tp-host').focus(); return; }
      qs = 'host=' + encodeURIComponent(host);
    } else {
      const ids = $('tp-techs').value.split(',').map((x) => x.trim().toUpperCase()).filter((x) => x);
      if (!ids.length) { setMsg('tp-msg', 'Enter at least one technique id, such as T1059, T1003.', true); $('tp-techs').focus(); return; }
      const bad = ids.find((x) => !tpTechRe.test(x));
      if (bad) { setMsg('tp-msg', 'Not a technique id: ' + bad.slice(0, 20) + '. Use T1234 or T1234.001, separated by commas.', true); $('tp-techs').focus(); return; }
      if (ids.length > 100) { setMsg('tp-msg', 'At most 100 techniques.', true); return; }
      qs = 'techniques=' + encodeURIComponent(ids.join(','));
    }
    setMsg('tp-msg', '', false);
    uiLoading(out, 'Comparing…');
    const calls = [pgApi('/v1/ttp/similar?' + qs), pgApi('/v1/ttp/next?' + qs)];
    if (tpMode === 'host') calls.push(pgApi('/v1/ttp/chains?host=' + encodeURIComponent(host)));
    Promise.allSettled(calls).then((res) => {
      out.removeAttribute('aria-busy');
      out.replaceChildren();
      const [sim, nxt, chn] = res;
      if (sim.status === 'rejected') { uiError(out, 'the similarity result', sim.reason, tpRun); return; }
      const r = sim.value || {};
      tpCaveats(r.caveats);
      const a = el('div', '', 'work-panel');
      uiMeta(a, ['Mode: ' + (r.mode || 'observe-only'), 'Profiles compared: ' + (r.profiles ?? '-')]);
      tpObserved(a, r.observed || [], r.source);
      out.appendChild(a);
      const b = el('div', '', 'work-panel');
      tpSimilar(b, r);
      out.appendChild(b);
      const c = el('div', '', 'work-panel');
      if (nxt.status === 'rejected') c.appendChild(el('p', 'Hints could not be loaded: ' + nxt.reason.message, 'hint')); else tpNext(c, nxt.value || {});
      out.appendChild(c);
      const d = el('div', '', 'work-panel');
      if (tpMode !== 'host') { d.appendChild(el('h3', 'Kill-chain progression')); d.appendChild(el('p', 'Progression needs a host, because it uses the time order of that host\'s findings. A technique list has no times.', 'hint')); }
      else if (chn.status === 'rejected') d.appendChild(el('p', 'Progression could not be loaded: ' + chn.reason.message, 'hint'));
      else tpChains(d, chn.value || {});
      out.appendChild(d);
    });
  }
  const tpModeSel = uiTabs('tp-modes', 'data-tp-mode', (m) => {
    tpMode = m;
    $('tp-in-host').hidden = m !== 'host';
    $('tp-in-techs').hidden = m !== 'techniques';
  });
  function loadTtp() {
    pgApi('/v1/ttp/similar?techniques=T1059').then((r) => tpCaveats(r && r.caveats)).catch(() => {});
  }
  $('tp-go').addEventListener('click', tpRun);
  $('tp-host').addEventListener('keydown', (e) => { if (e.key === 'Enter') tpRun(); });
  $('tp-techs').addEventListener('keydown', (e) => { if (e.key === 'Enter') tpRun(); });
  /* === end ttp similarity page === */

  /* === ransomware behaviour page === */
  let rbThr = null;
  const rbLevelCls = { none: 'clean', watch: 'suspicious', alert: 'malicious-likely' };
  function rbFactors(parent, list) {
    if (!(list || []).length) { parent.appendChild(el('p', 'No factor contributed.', 'hint')); return; }
    const tb = uiTable(parent, ['Factor', 'Kind', 'Value', 'Trigger', 'Triggered', 'Points', 'Detail']);
    list.forEach((f) => tableRow(tb, [f.name, f.kind, bhNum(f.value, 2), bhNum(f.trigger, 2), f.triggered ? uiTag('yes', 'medium') : 'no', f.points, f.detail || '-']));
  }
  function rbStatus() {
    const box = $('rb-status-out');
    uiLoading(box);
    return pgApi('/v1/ransom/status').then((r) => {
      r = r || {};
      box.removeAttribute('aria-busy');
      box.replaceChildren();
      rbThr = r.thresholds || null;
      if ((r.cannot_see || []).length) bhCaveat($('rb-caveat'), 'This detector cannot see (always apply)', r.cannot_see.concat(['It sees only file path, size and event rate. It has known evasions (see below).']));
      if (r.method) box.appendChild(el('p', 'Method: ' + r.method, 'nx-note'));
      uiMeta(box, ['Window: ' + (r.window || '-'), 'Stride: ' + (r.stride || '-'), 'Report only: ' + (r.report_only ? 'yes' : 'no'), r.alert_rule ? 'Alert rule: ' + r.alert_rule : '']);
      if (r.note) uiNote(box, r.note, true);
      const a = el('div', '', 'work-panel');
      a.appendChild(el('h3', 'Indicators'));
      a.appendChild(el('h4', 'Primary'));
      uiList(a, r.primary || []);
      a.appendChild(el('h4', 'Secondary'));
      uiList(a, r.secondary || []);
      box.appendChild(a);
      const b = el('div', '', 'work-panel');
      b.appendChild(el('h3', 'Cannot see'));
      if ((r.cannot_see || []).length) uiList(b, r.cannot_see); else b.appendChild(el('p', 'The server listed nothing.', 'hint'));
      if (r.recommended_agent_change) b.appendChild(el('p', 'Recommended agent change: ' + r.recommended_agent_change, 'hint'));
      box.appendChild(b);
      const t = r.thresholds || {};
      const keys = Object.keys(t).filter((k) => k !== 'window_ns' && k !== 'stride_ns');
      const c = el('div', '', 'work-panel');
      c.appendChild(el('h3', 'Thresholds'));
      c.appendChild(el('p', 'Literature-guided heuristics tuned on synthetic traces, not fitted to this fleet.', 'hint'));
      if (keys.length) {
        const tb = uiTable(c, ['Threshold', 'Value']);
        keys.forEach((k) => tableRow(tb, [k.replace(/_/g, ' '), t[k]]));
      } else c.appendChild(el('p', 'The server listed no thresholds.', 'hint'));
      box.appendChild(c);
    }).catch((e) => uiError(box, 'the detector status', e, rbStatus));
  }
  function rbLoadHosts() {
    const box = $('rb-hosts-out');
    $('rb-detail').hidden = true;
    uiLoading(box, 'Loading hosts…');
    return pgApi('/v1/ransom/hosts').then((r) => {
      r = r || {};
      const hs = r.hosts || [];
      box.removeAttribute('aria-busy');
      box.replaceChildren();
      if (!hs.length) { uiEmpty(box, 'No hosts scored', 'No file events have been received, so there is nothing to score. This does not show that a host is safe: the detector cannot see contents.'); return; }
      uiMeta(box, ['Hosts: ' + hs.length, 'Ranked by peak window score, highest first', 'Report only: nothing is blocked or quarantined']);
      const tb = uiTable(box, ['Host', 'Peak score', 'Level', 'Peak window', 'Primary / secondary triggered', 'Windows', 'Alert windows', 'Factors that fired']);
      hs.forEach((h) => {
        const p = h.peak || {};
        const fired = (p.factors || []).filter((f) => f.triggered).map((f) => f.name + ' (' + f.points + ')');
        tableRow(tb, [h.host, p.score ?? '-', uiTag(p.level || 'none', rbLevelCls[p.level] || ''), pxTime(p.start), (p.primary_triggered ?? '-') + ' / ' + (p.secondary_triggered ?? '-'), h.windows, h.alert_windows, fired.join(', ') || 'none'], { onClick: () => rbOpen(h.host) });
      });
      box.appendChild(el('p', 'Select a row (Enter or Space on the keyboard) to see that host over time.', 'hint'));
    }).catch((e) => uiError(box, 'ransomware behaviour hosts', e, rbLoadHosts));
  }
  function rbChart(ws) {
    const W = 600, H = 170, L = 30, B = 20, T = 8;
    const svg = bhSvg('svg', { viewBox: '0 0 ' + W + ' ' + H, class: 'bh-svg', role: 'img', 'aria-label': 'Bar chart of ' + ws.length + ' window scores over time, oldest on the left. The values are in the table below.' });
    svg.style.maxWidth = '720px';
    const max = Math.max(10, ...ws.map((w) => w.score || 0), (rbThr && rbThr.alert_score) || 0);
    const ph = H - B - T, pw = W - L;
    const y = (v) => T + ph - (v / max) * ph;
    svg.appendChild(bhSvg('line', { x1: L, y1: H - B, x2: W, y2: H - B, class: 'rb-axis', stroke: 'currentColor', 'stroke-width': 1 }));
    svg.appendChild(bhSvg('text', { x: L - 4, y: T + 8, 'text-anchor': 'end' }, Math.round(max)));
    svg.appendChild(bhSvg('text', { x: L - 4, y: H - B, 'text-anchor': 'end' }, '0'));
    const bw = pw / ws.length;
    ws.forEach((w, i) => {
      const h = Math.max(w.score ? 1 : 0, ph - (y(w.score || 0) - T));
      const r = bhSvg('rect', { x: L + i * bw + Math.min(0.5, bw * 0.1), y: H - B - h, width: Math.max(1, bw - Math.min(1, bw * 0.2)), height: h, class: 'rb-bar' + (w.level === 'alert' ? ' rb-bar-alert' : w.level === 'watch' ? ' rb-bar-watch' : '') });
      r.appendChild(bhSvg('title', {}, pxTime(w.start) + ': score ' + w.score + ', ' + (w.level || 'none')));
      svg.appendChild(r);
    });
    if (rbThr && rbThr.alert_score) {
      svg.appendChild(bhSvg('line', { x1: L, y1: y(rbThr.alert_score), x2: W, y2: y(rbThr.alert_score), class: 'rb-thr', 'stroke-width': 1 }));
      svg.appendChild(bhSvg('text', { x: W - 2, y: y(rbThr.alert_score) - 3, 'text-anchor': 'end' }, 'alert ' + rbThr.alert_score));
    }
    svg.appendChild(bhSvg('text', { x: L, y: H - 5 }, pxTime(ws[0].start)));
    svg.appendChild(bhSvg('text', { x: W, y: H - 5, 'text-anchor': 'end' }, pxTime(ws[ws.length - 1].end)));
    return svg;
  }
  function rbOpen(host) {
    const d = $('rb-detail'), out = $('rb-detail-out');
    d.hidden = false;
    $('rb-detail-title').textContent = 'Host ' + host;
    uiLoading(out, 'Loading windows…');
    d.scrollIntoView({ block: 'nearest' });
    d.focus();
    pgApi('/v1/ransom/host?host=' + encodeURIComponent(host)).then((r) => {
      const ws = (r && r.windows) || [];
      out.removeAttribute('aria-busy');
      out.replaceChildren();
      if (!ws.length) { uiEmpty(out, 'No windows', 'This host has no scored windows.'); return; }
      uiMeta(out, ['Windows shown: ' + ws.length + ' (most recent 500 at most)', 'Alert windows: ' + ws.filter((w) => w.level === 'alert').length, 'Watch windows: ' + ws.filter((w) => w.level === 'watch').length]);
      out.appendChild(rbChart(ws));
      const lg = el('div', '', 'bh-legend');
      ['Grey bar: none', 'Amber bar: watch', 'Red bar: alert', 'Dashed line: alert score threshold'].forEach((t) => lg.appendChild(el('span', t)));
      out.appendChild(lg);
      const peak = ws.reduce((a, w) => ((w.score || 0) > ((a && a.score) || 0) ? w : a), null) || ws[0];
      out.appendChild(el('h4', 'Factors in the peak window (' + pxTime(peak.start) + ', score ' + peak.score + ')'));
      rbFactors(out, peak.factors);
      const det = document.createElement('details');
      det.appendChild(el('summary', 'All windows (' + ws.length + ')'));
      const tb = uiTable(det, ['Start', 'Events', 'Score', 'Level', 'Primary', 'Secondary']);
      ws.slice().reverse().forEach((w) => tableRow(tb, [pxTime(w.start), w.events, w.score, uiTag(w.level || 'none', rbLevelCls[w.level] || ''), w.primary_triggered, w.secondary_triggered]));
      out.appendChild(det);
    }).catch((e) => uiError(out, 'the host timeline', e, () => rbOpen(host)));
  }
  function loadRansomwareBehaviour() { rbStatus().then(rbLoadHosts); }
  $('rb-refresh').addEventListener('click', loadRansomwareBehaviour);
  $('rb-host-go').addEventListener('click', () => {
    const h = $('rb-host').value.trim();
    if (!h) { setMsg('rb-msg', 'Enter a host name.', true); $('rb-host').focus(); return; }
    setMsg('rb-msg', '', false);
    rbOpen(h);
  });
  $('rb-host').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('rb-host-go').click(); });
  $('rb-detail-close').addEventListener('click', () => { $('rb-detail').hidden = true; });
  $('rb-detail').addEventListener('keydown', (e) => { if (e.key === 'Escape') $('rb-detail').hidden = true; });
  /* === end ransomware behaviour page === */

  /* === provenance page === */
  let prvStories = [];
  function bhSvg(tag, attrs, text) {
    const n = document.createElementNS('http://www.w3.org/2000/svg', tag);
    Object.keys(attrs || {}).forEach((k) => n.setAttribute(k, String(attrs[k])));
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }
  function bhNum(v, d) { return typeof v === 'number' && isFinite(v) ? String(Math.round(v * Math.pow(10, d)) / Math.pow(10, d)) : '-'; }
  function bhCaveat(box, title, items) {
    box.replaceChildren(el('strong', title));
    const ul = document.createElement('ul');
    items.forEach((x) => ul.appendChild(el('li', x)));
    box.appendChild(ul);
  }
  function bhChips(parent, items, arrows) {
    const row = el('div', '', 'bh-chips');
    items.forEach((t, i) => {
      if (i && arrows) row.appendChild(el('span', '→', 'bh-arrow'));
      row.appendChild(uiTag(t, 'not_enough_data'));
    });
    parent.appendChild(row);
  }
  function prvStatus() {
    const box = $('prv-status-out');
    uiLoading(box);
    return pgApi('/v1/prov/status').then((r) => {
      r = r || {};
      box.removeAttribute('aria-busy');
      box.replaceChildren();
      const sel = $('prv-host'), cur = sel.value;
      sel.replaceChildren();
      const all = el('option', 'All hosts'); all.value = ''; sel.appendChild(all);
      (r.hosts || []).forEach((h) => { const o = el('option', h); o.value = h; sel.appendChild(o); });
      sel.value = (r.hosts || []).includes(cur) ? cur : '';
      const psel = $('prv-proc-host'), pcur = psel.value;
      psel.replaceChildren();
      const pnone = el('option', 'Choose a host'); pnone.value = ''; psel.appendChild(pnone);
      (r.hosts || []).forEach((h) => { const o = el('option', h); o.value = h; psel.appendChild(o); });
      psel.value = (r.hosts || []).includes(pcur) ? pcur : '';
      if ((r.limitations || []).length) bhCaveat($('prv-limits'), 'Limitations (always apply)', r.limitations);
      if (r.method) box.appendChild(el('p', 'Method: ' + r.method, 'nx-note'));
      const inp = r.inputs || {};
      uiMeta(box, Object.keys(inp).map((k) => k.replace(/_/g, ' ') + ': ' + inp[k]));
      const a = el('div', '', 'work-panel');
      a.appendChild(el('h3', 'What the graph includes'));
      if ((r.includes || []).length) uiList(a, r.includes); else a.appendChild(el('p', 'The server listed nothing.', 'hint'));
      box.appendChild(a);
      const b = el('div', '', 'work-panel');
      b.appendChild(el('h3', 'What it lacks'));
      if ((r.lacks || []).length) uiList(b, r.lacks); else b.appendChild(el('p', 'The server listed nothing.', 'hint'));
      box.appendChild(b);
      const meta = [r.state ? 'State: ' + r.state : '', r.lineage_source ? 'Lineage source: ' + r.lineage_source : ''];
      const caps = r.caps || {};
      Object.keys(caps).forEach((k) => meta.push(k.replace(/_/g, ' ') + ': ' + caps[k]));
      uiMeta(box, meta);
    }).catch((e) => uiError(box, 'the provenance status', e, prvStatus));
  }
  function prvLoadStories() {
    const box = $('prv-stories-out');
    const host = $('prv-host').value;
    const min = $('prv-min').value.trim();
    if (min !== '' && !(Number(min) >= 0)) { setMsg('prv-msg', 'Minimum score must be a number of 0 or more.', true); $('prv-min').focus(); return; }
    setMsg('prv-msg', '', false);
    $('prv-detail').hidden = true;
    uiLoading(box, 'Loading stories…');
    const qs = [];
    if (host) qs.push('host=' + encodeURIComponent(host));
    if (min !== '') qs.push('min_score=' + encodeURIComponent(min));
    return pgApi('/v1/prov/stories' + (qs.length ? '?' + qs.join('&') : '')).then((r) => {
      r = r || {};
      prvStories = r.stories || [];
      box.removeAttribute('aria-busy');
      box.replaceChildren();
      if (!prvStories.length) { uiEmpty(box, 'No stories', 'No group of findings reached a score of ' + (r.min_score ?? min) + (host ? ' on ' + host : '') + '. That can mean nothing suspicious, or only that the graph could not link the findings (see the limitations above).'); return; }
      uiMeta(box, ['Stories: ' + prvStories.length, 'Rarity source: ' + (r.rarity_source || '-'), 'Ranked by score, highest first']);
      const tb = uiTable(box, ['Score', 'Host', 'Tactics reached (kill-chain order)', 'Findings', 'Ordered steps', 'First seen', 'Last seen']);
      prvStories.forEach((s) => tableRow(tb, [bhNum(s.score, 2), s.host, (s.tactics || []).join(' → ') || '-', (s.hits || []).length, s.kill_chain_ordered_steps ?? '-', pxTime(s.first), pxTime(s.last)], { onClick: () => prvOpen(s) }));
      box.appendChild(el('p', 'Select a row (Enter or Space on the keyboard) to open the story.', 'hint'));
    }).catch((e) => uiError(box, 'stories', e, prvLoadStories));
  }
  function prvOpen(s) {
    const d = $('prv-detail'), out = $('prv-detail-out');
    d.hidden = false;
    $('prv-detail-title').textContent = 'Story ' + s.id + ' on ' + s.host;
    out.replaceChildren();
    uiMeta(out, ['Score: ' + bhNum(s.score, 2), 'Findings: ' + (s.hits || []).length, 'Graph nodes in story: ' + (s.nodes || []).length, 'Kill-chain ordered steps: ' + (s.kill_chain_ordered_steps ?? '-'), 'Max path rarity: ' + bhNum(s.max_path_rarity_bits, 2) + ' bits', 'First: ' + pxTime(s.first), 'Last: ' + pxTime(s.last)]);
    out.appendChild(el('h4', 'Tactics reached, in kill-chain order'));
    if ((s.tactics || []).length) bhChips(out, s.tactics, true); else out.appendChild(el('p', 'No finding in this story maps to a tactic.', 'hint'));
    out.appendChild(el('h4', 'Member findings'));
    const hits = s.hits || [];
    if (!hits.length) out.appendChild(el('p', 'No findings recorded.', 'hint'));
    else {
      const tb = uiTable(out, ['Time', 'Rule', 'Tactic', 'Severity', 'Finding', 'Graph']);
      hits.forEach((h) => tableRow(tb, [pxTime(h.time), h.rule, h.tactic || '-', uiTag(h.severity || 'info'), el('span', h.finding_id, 'ui-hash'), pgBtn('Show graph', 'secondary', () => prvGraph(h.finding_id), 'Show the graph around finding ' + h.finding_id)]));
    }
    const rp = s.rare_paths || [];
    out.appendChild(el('h4', 'Rare transitions on the story path'));
    if (!rp.length) out.appendChild(el('p', 'No unusually rare transition was found. Rarity is only as good as the retained history.', 'hint'));
    else uiList(out, rp.map((p) => bhNum(p.rarity_bits, 2) + ' bits: ' + (p.steps || []).join(' → ')));
    out.appendChild(el('h4', 'Sub-graph around a finding'));
    const ctl = el('div', '', 'bh-fields');
    const lab = el('label', 'Hops either side', 'hint'); lab.setAttribute('for', 'prv-hops');
    const sel = document.createElement('select'); sel.id = 'prv-hops'; sel.className = 'input-field';
    [1, 2, 3, 4, 5, 6].forEach((n) => { const o = el('option', String(n)); o.value = String(n); sel.appendChild(o); });
    sel.value = '3';
    ctl.appendChild(lab); ctl.appendChild(sel);
    out.appendChild(ctl);
    const g = el('div', '', ''); g.id = 'prv-graph-out'; g.setAttribute('aria-live', 'polite');
    out.appendChild(g);
    if (hits.length) prvGraph(hits[0].finding_id); else uiEmpty(g, 'No graph', 'A story without findings has no starting point.');
    d.scrollIntoView({ block: 'nearest' });
    d.focus();
  }
  const PRV_DRAW_CAP = 40;
  function prvLabel(n) {
    const t = n.kind === 'process' ? (n.exe || n.command || 'pid ' + n.pid) : (n.label || n.id);
    const base = String(t).replace(/\\/g, '/').split('/').filter(Boolean).pop() || String(t);
    return base.length > 20 ? base.slice(0, 19) + '…' : base;
  }
  function prvGraph(fid) {
    const box = $('prv-graph-out');
    uiLoading(box, 'Tracing finding ' + fid + '…');
    const hops = $('prv-hops') ? $('prv-hops').value : '3';
    pgApi('/v1/prov/trace?finding_id=' + encodeURIComponent(fid) + '&dir=both&hops=' + encodeURIComponent(hops)).then((r) => {
      r = r || {};
      box.removeAttribute('aria-busy');
      box.replaceChildren();
      if (r.attached === false) { uiNote(box, 'Finding ' + fid + ' is not attached to a process in the graph: ' + (r.reason || 'no reason given') + '. No sub-graph can be drawn.', true); return; }
      const nodes = r.nodes || [], edges = r.edges || [];
      if (!nodes.length) { uiEmpty(box, 'Empty sub-graph', 'The trace returned no nodes.'); return; }
      uiMeta(box, ['Finding: ' + fid, 'Nodes: ' + nodes.length, 'Edges: ' + edges.length, 'Hops: ' + (r.hops ?? hops), r.truncated ? 'Truncated by the server node cap (' + r.node_cap + ')' : '']);
      const byId = {};
      nodes.forEach((n) => { byId[n.id] = n; });
      const order = [], seen = {};
      const push = (n) => { if (n && !seen[n.id]) { seen[n.id] = 1; order.push(n); } };
      push(byId[r.start]);
      nodes.filter((n) => (n.finding_ids || []).length).forEach(push);
      nodes.forEach(push);
      const drawn = order.slice(0, PRV_DRAW_CAP);
      const inDrawn = {};
      drawn.forEach((n) => { inDrawn[n.id] = 1; });
      if (nodes.length > drawn.length) uiNote(box, 'Showing ' + drawn.length + ' of ' + nodes.length + ' nodes (the start node and finding nodes first). The full list is in the table below.', true);
      const W = 420, H = 340, cx = W / 2, cy = H / 2, R = 135;
      const pos = {};
      drawn.forEach((n, i) => {
        if (i === 0) { pos[n.id] = [cx, cy]; return; }
        const a = (2 * Math.PI * (i - 1)) / Math.max(1, drawn.length - 1) - Math.PI / 2;
        pos[n.id] = [cx + R * Math.cos(a), cy + R * Math.sin(a) * 0.85];
      });
      const svg = bhSvg('svg', { viewBox: '0 0 ' + W + ' ' + H, class: 'bh-svg', role: 'img', 'aria-label': 'Provenance sub-graph around finding ' + fid + ': ' + drawn.length + ' nodes drawn of ' + nodes.length + ', ' + edges.length + ' edges. The same data is in the node list below.' });
      const defs = bhSvg('defs', {});
      const mk = bhSvg('marker', { id: 'prv-arrowhead', viewBox: '0 0 10 10', refX: '9', refY: '5', markerWidth: '6', markerHeight: '6', orient: 'auto' });
      mk.appendChild(bhSvg('path', { d: 'M0,0 L10,5 L0,10 z', class: 'prv-arrow' }));
      defs.appendChild(mk);
      svg.appendChild(defs);
      let drawnEdges = 0;
      edges.forEach((e) => {
        if (!inDrawn[e.from] || !inDrawn[e.to] || e.from === e.to) return;
        const a = pos[e.from], b = pos[e.to];
        const dx = b[0] - a[0], dy = b[1] - a[1], len = Math.hypot(dx, dy) || 1, pad = 11;
        const ln = bhSvg('line', { x1: a[0] + dx / len * pad, y1: a[1] + dy / len * pad, x2: b[0] - dx / len * pad, y2: b[1] - dy / len * pad, class: 'prv-e prv-e-' + e.kind, 'marker-end': 'url(#prv-arrowhead)' });
        ln.appendChild(bhSvg('title', {}, e.kind + ' edge ' + pxTime(e.time)));
        svg.appendChild(ln);
        drawnEdges++;
      });
      drawn.forEach((n) => {
        const p = pos[n.id];
        const cls = 'prv-n-' + n.kind + ((n.finding_ids || []).length ? ' prv-n-hit' : '') + (n.id === r.start ? ' prv-n-start' : '');
        let shape;
        if (n.kind === 'destination') shape = bhSvg('rect', { x: p[0] - 8, y: p[1] - 8, width: 16, height: 16, class: cls });
        else if (n.kind === 'file') shape = bhSvg('polygon', { points: [p[0], p[1] - 10, p[0] + 10, p[1], p[0], p[1] + 10, p[0] - 10, p[1]].join(','), class: cls });
        else shape = bhSvg('circle', { cx: p[0], cy: p[1], r: 9, class: cls });
        shape.appendChild(bhSvg('title', {}, n.kind + ': ' + (n.command || n.exe || n.label || n.id) + ((n.finding_ids || []).length ? ' (findings: ' + n.finding_ids.join(', ') + ')' : '')));
        svg.appendChild(shape);
        svg.appendChild(bhSvg('text', { x: p[0], y: p[1] + 21, 'text-anchor': 'middle' }, prvLabel(n)));
      });
      box.appendChild(svg);
      const lg = el('div', '', 'bh-legend');
      ['Circle: process', 'Square: network destination', 'Diamond: file', 'Red outline: has a finding', 'Dark outline: the traced finding', 'Solid line: spawn, dashed: connect, dotted: file', 'Arrow points from cause to effect'].forEach((t) => lg.appendChild(el('span', t)));
      box.appendChild(lg);
      uiMeta(box, ['Edges drawn: ' + drawnEdges + ' of ' + edges.length]);
      const miss = r.missing || {};
      const mk2 = Object.keys(miss).filter((k) => miss[k]);
      if (mk2.length) uiNote(box, 'Unlinked in this host graph: ' + mk2.map((k) => k.replace(/_/g, ' ') + ' ' + miss[k]).join('; ') + '.');
      const det = document.createElement('details');
      det.appendChild(el('summary', 'Node list (' + nodes.length + ')'));
      const tb = uiTable(det, ['Type', 'Name', 'Pid', 'First seen', 'Findings', 'Story']);
      nodes.forEach((n) => tableRow(tb, [n.kind, n.command || n.exe || n.label || n.id, n.pid || '-', pxTime(n.first_seen), (n.finding_ids || []).join(', ') || '-',
        n.kind === 'process' && n.pid && n.host ? pgBtn('Open', 'secondary', () => openProcessStory(n.host, n.pid, n.guid || n.process_start || ''), 'Open the story of process ' + n.pid + ' on ' + n.host) : '-']));
      box.appendChild(det);
    }).catch((e) => uiError(box, 'the sub-graph', e, () => prvGraph(fid)));
  }
  function loadProvenance() { prvStatus().then(prvLoadStories); }
  $('prv-go').addEventListener('click', prvLoadStories);
  $('prv-host').addEventListener('change', prvLoadStories);
  $('prv-detail-close').addEventListener('click', () => { $('prv-detail').hidden = true; });
  $('prv-detail').addEventListener('keydown', (e) => { if (e.key === 'Escape') $('prv-detail').hidden = true; });

  const PS_KIND = { start: 'Started', child: 'Child', connect: 'Network', file: 'File', module: 'Library', exit: 'Stopped', finding: 'Finding' };
  function psLoad(host, pid, instance) {
    const box = $('prv-proc-out');
    uiLoading(box, 'Loading the process story…');
    const qs = 'host=' + encodeURIComponent(host) + '&pid=' + encodeURIComponent(pid) + (instance ? '&instance=' + encodeURIComponent(instance) : '');
    return pgApi('/v1/prov/process?' + qs).then((r) => {
      const st = (r || {}).story || {};
      box.removeAttribute('aria-busy');
      box.replaceChildren();
      const inst = st.instance || {};
      const counts = st.counts || {};
      uiMeta(box, ['Host: ' + host, 'Pid: ' + pid, inst.exe ? 'Program: ' + inst.exe : '', st.ppid ? 'Parent pid: ' + st.ppid + (st.parent_exe ? ' (' + st.parent_exe + ')' : '') : '',
        Object.keys(counts).map((k) => (PS_KIND[k] || k) + ' ' + counts[k]).join(', '), st.exited ? 'Stopped' : 'No stop recorded']);
      const insts = st.instances || [];
      if (insts.length > 1) {
        const ctl = el('div', '', 'bh-fields');
        const lab = el('label', 'This pid was used by several processes. Show', 'hint'); lab.setAttribute('for', 'prv-proc-inst');
        const sel = document.createElement('select'); sel.id = 'prv-proc-inst'; sel.className = 'input-field';
        insts.forEach((i) => { const o = el('option', pxTime(i.first_seen) + ' ' + (i.exe || i.command || 'unknown program')); o.value = i.key || ''; sel.appendChild(o); });
        sel.value = inst.key || '';
        sel.addEventListener('change', () => psLoad(host, pid, sel.value));
        ctl.appendChild(lab); ctl.appendChild(sel);
        box.appendChild(ctl);
      }
      const entries = st.entries || [];
      if (!entries.length) uiEmpty(box, 'Nothing retained', 'No retained event names this process.');
      else {
        const ol = document.createElement('ol');
        ol.className = 'ps-list';
        entries.forEach((e) => {
          const li = document.createElement('li');
          li.className = 'ps-item ps-' + e.kind;
          li.appendChild(el('span', pxTime(e.time), 'ps-time'));
          li.appendChild(uiTag(PS_KIND[e.kind] || e.kind, e.kind === 'finding' ? (e.severity || 'info') : 'not_enough_data'));
          const body = el('span', '', 'ps-body');
          body.appendChild(document.createTextNode(e.title || ''));
          if (e.detail) body.appendChild(el('span', e.detail, 'ps-detail'));
          const at = e.attrs || {};
          const keys = Object.keys(at);
          if (keys.length) body.appendChild(el('span', keys.map((k) => k.replace(/_/g, ' ') + ': ' + at[k]).join(' · '), 'ps-attrs'));
          if (e.kind === 'finding' && e.finding_id) {
            const f = (cache.findings || []).find((x) => x.id === e.finding_id);
            if (f) body.appendChild(pgBtn('Open finding', 'secondary', () => openDrawer(f), 'Open finding ' + e.finding_id));
          }
          li.appendChild(body);
          ol.appendChild(li);
        });
        box.appendChild(ol);
      }
      if (st.truncated) uiNote(box, 'Showing the first ' + (r.entry_cap || entries.length) + ' entries; later ones are not listed.', true);
      (st.notes || []).forEach((n) => uiNote(box, n));
    }).catch((e) => uiError(box, 'the process story', e, () => psLoad(host, pid, instance)));
  }
  function psGo() {
    const host = $('prv-proc-host').value, pid = $('prv-proc-pid').value.trim();
    if (!host) { setMsg('prv-proc-msg', 'Choose a host.', true); $('prv-proc-host').focus(); return; }
    if (!/^[1-9][0-9]*$/.test(pid)) { setMsg('prv-proc-msg', 'Process id must be a whole number above 0.', true); $('prv-proc-pid').focus(); return; }
    setMsg('prv-proc-msg', '', false);
    psLoad(host, pid, '');
  }
  function openProcessStory(host, pid, instance) {
    showPage('provenance');
    prvStatus().then(() => {
      const sel = $('prv-proc-host');
      if (![...sel.options].some((o) => o.value === host)) { const o = el('option', host); o.value = host; sel.appendChild(o); }
      sel.value = host;
      $('prv-proc-pid').value = String(pid);
      setMsg('prv-proc-msg', '', false);
      closeDrawer();
      psLoad(host, pid, instance || '').then(() => { $('prv-proc-out').scrollIntoView({ block: 'start' }); });
    });
  }
  $('prv-proc-go').addEventListener('click', psGo);
  let invToken = 0;
  function invList(parent, title, items, render) {
    if (!items || !items.length) return;
    parent.appendChild(el('h4', title));
    const ul = document.createElement('ul');
    ul.className = 'ui-list';
    items.forEach((x) => ul.appendChild(render(x)));
    parent.appendChild(ul);
  }
  function invStatement(x) {
    const li = document.createElement('li');
    li.appendChild(document.createTextNode(x.text || ''));
    li.appendChild(el('span', ' [' + (x.evidence || []).join(', ') + ']', 'ps-attrs'));
    return li;
  }
  async function runInvestigation() {
    const out = $('inv-out');
    const f = (cache.findings || []).find((x) => x.id === selectedFindingId);
    if (!f) return;
    const my = ++invToken;
    out.replaceChildren(el('p', 'Investigating…', 'hint'));
    out.setAttribute('aria-busy', 'true');
    let r;
    try { r = await request('/v1/ai/investigate', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ finding_id: f.id }) }); }
    catch (e) { if (my !== invToken) return; out.removeAttribute('aria-busy'); out.replaceChildren(el('p', 'The investigation could not run (' + e.message + ').', 'hint')); return; }
    if (my !== invToken) return;
    out.removeAttribute('aria-busy');
    out.replaceChildren();
    const inv = (r || {}).investigation || {};
    invList(out, 'What the evidence shows', inv.observations, invStatement);
    const m = inv.model || {};
    const label = { ok: 'A model was asked once with this evidence only.', not_configured: 'No model is configured on the server, so only the evidence-based observations above are shown.', skipped: 'The model was skipped.', unreachable: 'The model could not be reached; only the observations above are shown.', unparseable: 'The model answered in a form that could not be read; its answer is not shown.' }[m.status] || '';
    if (label) out.appendChild(el('p', label, 'hint'));
    if (m.used) {
      out.appendChild(el('h4', 'Model verdict: ' + (m.verdict || 'unknown') + (m.confidence ? ' (confidence ' + Math.round(m.confidence * 100) + '%)' : '')));
      invList(out, 'Claims with evidence', m.claims, invStatement);
      if (m.dropped_claims) out.appendChild(el('p', m.dropped_claims + ' claim(s) were dropped because they cited no evidence in the bundle. The verdict is a lead, not a determination.', 'hint'));
      // Why claims were dropped (server-built text, but shown as text only; the ids come from the model).
      invList(out, 'Why claims were dropped', m.dropped_reasons, (s) => el('li', String(s)));
      invList(out, 'Things to look at next', m.next_steps, (s) => el('li', s));
    }
    invList(out, 'Not available', inv.not_available, (s) => el('li', s));
    const det = document.createElement('details');
    det.appendChild(el('summary', 'Evidence (' + (inv.evidence || []).length + ')'));
    const tb = uiTable(det, ['Id', 'Time', 'What']);
    (inv.evidence || []).forEach((e) => tableRow(tb, [e.id, pxTime(e.time), e.summary]));
    out.appendChild(det);
  }
  $('inv-go').addEventListener('click', runInvestigation);
  $('prv-proc-pid').addEventListener('keydown', (e) => { if (e.key === 'Enter') psGo(); });
  $('ptree-story').addEventListener('click', () => {
    const f = (cache.findings || []).find((x) => x.id === selectedFindingId);
    if (f && f.pid) openProcessStory(f.host, f.pid, (f.evidence && (f.evidence.guid || f.evidence.process_start)) || '');
  });
  /* === end provenance page === */

  /* === models page === */
  const md = { loaded: {}, tab: 'status', pending: '' };
  function mdMethod(box, r) {
    const t = r && (r.method || [r.model, r.note].filter(Boolean).join('. '));
    if (t) box.appendChild(el('p', 'Method: ' + t, 'nx-note md-method'));
  }
  function mdNum(v, d) { return typeof v === 'number' ? String(Math.round(v * Math.pow(10, d || 2)) / Math.pow(10, d || 2)) : '-'; }
  function mdStatusTag(s) { return uiTag(s === 'ok' ? 'ok' : (s || 'unknown'), s === 'ok' ? 'ok' : 'not_enough_data'); }
  async function mdGet(outId, path, render, retry) {
    const box = $(outId);
    uiLoading(box);
    try {
      const r = await pgApi(path);
      box.removeAttribute('aria-busy');
      box.replaceChildren();
      render(box, r || {});
    } catch (e) { uiError(box, 'this model', e, retry); }
  }
  function mdStatus() {
    mdGet('md-status-out', '/v1/ml/status', (box, r) => {
      mdMethod(box, r);
      uiMeta(box, ['Events learned: ' + (r.learned_events && typeof r.learned_events === 'object' ? (Object.keys(r.learned_events).sort().map((k) => k + ' ' + r.learned_events[k]).join(', ') || '0') : (r.learned_events ?? '-')), 'Last updated: ' + pxTime(r.updated)]);
      const names = { lineage: 'Process lineage', command_similarity: 'Command similarity', baselines: 'Host baselines' };
      const tb = uiTable(box, ['Model', 'State', 'Sample counts and thresholds']);
      Object.keys(r.models || {}).forEach((k) => {
        const m = r.models[k];
        const rest = Object.keys(m).filter((x) => x !== 'status' && x !== 'ready').map((x) => x.replace(/_/g, ' ') + ' ' + m[x]).join(', ');
        tableRow(tb, [names[k] || k, el('span', '', 'cell-stack'), rest]).children[1].replaceChildren(mdStatusTag(m.status), el('span', m.ready ? 'ready' : 'not ready'));
      });
      if (!Object.keys(r.models || {}).length) uiEmpty(box, 'No model status', 'The server returned no models.');
      uiNote(box, 'not_enough_data means the model has not seen enough events to say anything. No score is shown for it.');
    }, mdStatus);
  }
  function mdLineage() {
    const host = $('md-lin-host').value.trim();
    mdGet('md-lineage-out', '/v1/ml/lineage' + (host ? '?host=' + encodeURIComponent(host) : ''), (box, r) => {
      mdMethod(box, r);
      uiMeta(box, ['Scope: ' + r.scope + (r.host ? ' ' + r.host : ''), 'Samples: ' + r.sample_count + ' (needs ' + r.min_samples + ')', 'Fleet samples: ' + r.fleet_sample_count, 'Novel at or above ' + r.surprisal_threshold_bits + ' bits']);
      if (r.status === 'not_enough_data') { uiNote(box, 'not_enough_data: only ' + r.sample_count + ' parent-to-child samples so far; at least ' + r.min_samples + ' are needed before surprisal is reported.', true); return; }
      const tb = uiTable(box, ['Parent', 'Child', 'Count', 'Surprisal (bits)', 'Fleet surprisal (bits)', 'Novel', 'Parent seen']);
      (r.transitions || []).forEach((x) => tableRow(tb, [x.parent, x.child, x.count, mdNum(x.surprisal_bits), mdNum(x.fleet_surprisal_bits), x.novel ? uiTag('novel', 'medium') : 'no', x.parent_seen ? 'yes' : 'no']));
      if (!(r.transitions || []).length) uiEmpty(box, 'No transitions', 'No parent-to-child transitions have been learned.');
    }, mdLineage);
  }
  function mdSimilar() {
    const q = $('md-sim-q').value.trim();
    if (!q) { setMsg('md-msg', 'Enter a command line.', true); $('md-sim-q').focus(); return; }
    setMsg('md-msg', '', false);
    const host = $('md-sim-host').value.trim();
    mdGet('md-similar-out', '/v1/ml/similar?q=' + encodeURIComponent(q) + (host ? '&host=' + encodeURIComponent(host) : ''), (box, r) => {
      mdMethod(box, r);
      uiNote(box, 'A hint, not a verdict. Similarity to a known-bad example does not mean the command is malicious, and a low similarity does not mean it is safe.', true);
      uiMeta(box, ['Method detail: ' + (r.ngram || '-'), 'Threshold: ' + r.threshold, 'Known-bad exemplars: ' + r.exemplar_count, 'Similar to known bad: ' + (r.similar_to_known_bad ? 'yes' : 'no')]);
      const nb = r.exemplar_neighbours || [];
      if (!nb.length) uiEmpty(box, 'No neighbours', 'No known-bad examples are available to compare against.');
      else {
        const tb = uiTable(box, ['Similarity', 'Rule', 'Name', 'Technique', 'Tactic']);
        nb.forEach((x) => tableRow(tb, [mdNum(x.similarity, 3), x.rule_id || '-', x.rule_name || '-', x.technique || '-', x.tactic || '-']));
      }
      const h = r.history || {};
      box.appendChild(el('h4', 'This host\'s own history'));
      if (h.status === 'not_requested') box.appendChild(el('p', h.note || 'Enter a host to compare with its history.', 'hint'));
      else if (h.status === 'not_enough_data') box.appendChild(el('p', 'not_enough_data: ' + h.host + ' has ' + h.sample_count + ' commands recorded; ' + h.min_samples + ' are needed.', 'hint'));
      else box.appendChild(el('p', h.host + ': nearest similarities ' + (h.nearest_similarities || []).join(', ') + '. ' + (h.familiar ? 'This looks like a command the host has run before.' : 'This does not closely match anything the host has run before.'), 'hint'));
    }, mdSimilar);
  }
  function mdBaseline() {
    const host = $('md-base-host').value.trim();
    if (!host) { setMsg('md-msg', 'Enter a host.', true); $('md-base-host').focus(); return; }
    setMsg('md-msg', '', false);
    mdGet('md-baseline-out', '/v1/ml/baseline?host=' + encodeURIComponent(host), (box, r) => {
      mdMethod(box, r);
      uiMeta(box, ['Host: ' + r.host, 'Anomaly threshold: z >= ' + r.z_threshold, 'Needs ' + r.min_closed_hours + ' closed hours and ' + r.min_slot_samples + ' samples per slot']);
      if (r.status === 'not_enough_data') uiNote(box, 'not_enough_data: no baseline has been learned for this host yet.', true);
      const ms = r.metrics || {};
      if (Object.keys(ms).length) {
        const tb = uiTable(box, ['Metric', 'State', 'Closed hours', 'Slot samples', 'Slot mean', 'Slot sd', 'Anomalous hours', 'Last closed hour', 'Current hour (partial)']);
        Object.keys(ms).forEach((k) => {
          const m = ms[k], lc = m.last_closed_hour, op = m.open_hour;
          const z = (x) => !x ? '-' : (x.z !== undefined ? 'count ' + x.count + ', z ' + x.z + (x.anomalous ? ' (anomalous)' : '') : 'count ' + x.count + ', not_enough_data');
          tableRow(tb, [k, mdStatusTag(m.status), m.closed_hours, m.slot_samples, m.status === 'ok' ? m.slot_mean : '-', m.status === 'ok' ? m.slot_sd : '-', m.anomalous_hours, z(lc), z(op)]);
        });
      }
      const fs = r.first_seen_24h;
      if (fs) {
        box.appendChild(el('h4', 'First seen in the last 24 hours (from the prevalence graph)'));
        uiMeta(box, ['New executables: ' + fs.new_executables, 'New destinations: ' + fs.new_destinations]);
        const rows = [].concat((fs.top_new_executables || []).map((x) => JSON.stringify(x)), (fs.top_new_destinations || []).map((x) => JSON.stringify(x)));
        if (rows.length) uiList(box, rows);
      }
    }, mdBaseline);
  }
  function mdHist(bins) {
    const ns = 'http://www.w3.org/2000/svg';
    const W = 240, H = 64;
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 ' + W + ' ' + (H + 14));
    svg.setAttribute('class', 'md-hist');
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', 'Histogram of intervals between connections, ' + bins.length + ' bins');
    const max = Math.max(1, ...bins.map((b) => b.count));
    const bw = W / bins.length;
    bins.forEach((b, i) => {
      const h = Math.max(b.count ? 1 : 0, (b.count / max) * H);
      const r = document.createElementNS(ns, 'rect');
      r.setAttribute('class', 'md-bar');
      r.setAttribute('x', String(i * bw + 0.5));
      r.setAttribute('y', String(H - h));
      r.setAttribute('width', String(Math.max(1, bw - 1)));
      r.setAttribute('height', String(h));
      const t = document.createElementNS(ns, 'title');
      t.textContent = mdNum(b.lo_sec, 1) + 's to ' + mdNum(b.hi_sec, 1) + 's: ' + b.count;
      r.appendChild(t);
      svg.appendChild(r);
    });
    const ax = document.createElementNS(ns, 'line');
    ax.setAttribute('class', 'md-axis');
    ax.setAttribute('x1', '0'); ax.setAttribute('x2', String(W)); ax.setAttribute('y1', String(H)); ax.setAttribute('y2', String(H));
    svg.appendChild(ax);
    [[0, 'start', mdNum(bins[0].lo_sec, 1) + 's'], [W, 'end', mdNum(bins[bins.length - 1].hi_sec, 1) + 's']].forEach(([x, anchor, txt]) => {
      const t = document.createElementNS(ns, 'text');
      t.setAttribute('x', String(x)); t.setAttribute('y', String(H + 11)); t.setAttribute('text-anchor', anchor);
      t.textContent = txt;
      svg.appendChild(t);
    });
    return svg;
  }
  function mdBeacons() {
    const p = new URLSearchParams();
    const host = $('md-bc-host').value.trim(), sc = $('md-bc-score').value.trim();
    if (host) p.set('host', host);
    if (sc) p.set('min_score', sc);
    if ($('md-bc-private').checked) p.set('exclude_private', '1');
    mdGet('md-beacons-out', '/v1/ml/beacons' + (p.toString() ? '?' + p.toString() : ''), (box, r) => {
      mdMethod(box, r);
      uiMeta(box, ['Series scored: ' + r.series_scored, 'Too few events to score (not_enough_data): ' + r.not_enough_data, 'Excluded as benign periodic: ' + r.excluded_benign_periodic, 'Suspect at score ' + r.suspect_score + ', high at ' + r.high_score, 'Minimum events: ' + r.min_events]);
      uiNote(box, 'A regular rhythm is a lead, not proof. Many legitimate agents and updaters connect on a timer.');
      const list = r.suspects || [];
      if (!list.length) { uiEmpty(box, 'No beacon candidates', 'Nothing met the filters. Series with too few events are counted above and are not scored.'); return; }
      list.forEach((s) => {
        const c = el('div', '', 'work-panel md-card');
        const head = el('div', '', 'ui-row');
        head.appendChild(el('h3', s.host + ' to ' + s.destination));
        head.appendChild(uiTag(s.level, s.level === 'high' ? 'high' : (s.level === 'suspect' ? 'medium' : '')));
        c.appendChild(head);
        if (s.status === 'not_enough_data') {
          c.appendChild(el('p', 'not_enough_data: ' + s.events + ' events; no score is given.', 'hint'));
        } else {
          uiMeta(c, ['Score ' + mdNum(s.score, 1) + ' / 100', 'Period ' + mdNum(s.period_sec, 1) + 's', 'Jitter ratio ' + mdNum(s.jitter_ratio, 3), 'Events ' + s.events, 'Mean ' + mdNum(s.mean_sec, 1) + 's', 'Median ' + mdNum(s.median_sec, 1) + 's', 'CV ' + mdNum(s.cv, 3), 'Burstiness ' + mdNum(s.burstiness, 3), 'Autocorrelation ' + mdNum(s.autocorr, 3), 'First ' + pxTime(s.first), 'Last ' + pxTime(s.last)]);
          if ((s.factors || []).length) uiList(c, s.factors.map((f) => f.name + ' (value ' + mdNum(f.value, 2) + ', weight ' + f.weight + '): ' + f.note));
        }
        if ((s.histogram || []).length) { c.appendChild(el('h4', 'Interval histogram')); c.appendChild(mdHist(s.histogram)); }
        box.appendChild(c);
      });
    }, mdBeacons);
  }
  async function mdSynth() {
    const v = $('md-syn-in').value.trim();
    const box = $('md-synth-out');
    if (!v) { setMsg('md-msg', 'Enter a finding id or a command.', true); $('md-syn-in').focus(); return; }
    setMsg('md-msg', '', false);
    uiLoading(box, 'Building a draft rule…');
    try {
      const body = {}; body[$('md-syn-kind').value] = v;
      const res = await uiFetchAny('/v1/ml/synthesize', pgJSON(body));
      const r = res.body || {};
      box.removeAttribute('aria-busy');
      box.replaceChildren();
      if (!res.ok && !r.rule) throw new Error(r.error || 'HTTP ' + res.status);
      uiNote(box, 'Nothing has been saved or enabled. This is only a proposal; no rule exists until you save it yourself.', true);
      mdMethod(box, r);
      const val = r.validation || {};
      const vp = el('div', '', 'work-panel');
      vp.appendChild(el('h3', 'Validation'));
      vp.appendChild(el('p', val.valid ? 'Valid: the draft passed the same checks as the custom content API.' : 'Not valid: ' + (val.error || 'unknown reason') + '. Do not save this draft as it stands.', val.valid ? 'work-msg is-ok' : 'work-msg is-error'));
      if (val.harness) vp.appendChild(el('p', val.harness, 'hint'));
      uiMeta(vp, ['Source event matches the draft: ' + (r.source_event_matches ? 'yes' : 'no'), 'Recommended initial lifecycle: ' + (r.recommended_initial_lifecycle || 'testing')]);
      const bc = r.benign_check || {};
      uiMeta(vp, ['Benign events checked: ' + bc.events_checked, 'Benign events the draft matches: ' + bc.events_matched, 'Sources: ' + Object.keys(bc.sources || {}).map((k) => k + ' ' + bc.sources[k]).join(', ')]);
      box.appendChild(vp);
      if (r.rule) {
        const rp = el('div', '', 'work-panel');
        rp.appendChild(el('h3', 'Proposed rule JSON'));
        const json = JSON.stringify(r.rule, null, 2);
        rp.appendChild(el('pre', json, 'px-pre nx-scroll'));
        const act = el('div', '', 'px-actions');
        act.appendChild(uiCopyBtn(json, 'Copy rule JSON', 'Copy rule JSON'));
        rp.appendChild(act);
        rp.appendChild(el('h4', 'To keep this rule'));
        uiList(rp, ['Review the conditions and the benign check above; widen or tighten as needed.', 'Save it yourself through the custom content API: POST /v1/content/custom with the rule JSON as the body.', 'Set its lifecycle to testing first (PUT /v1/rules/lifecycle/<rule id> with {"state":"testing"}) and watch the Rule health page before promoting it.']);
        box.appendChild(rp);
      }
      if ((r.conditions || []).length) {
        box.appendChild(el('h4', 'Conditions'));
        const tb = uiTable(box, ['Field', 'Pattern', 'Benign events matching this alone', 'Benign events checked']);
        r.conditions.forEach((c) => tableRow(tb, [c.field, c.pattern, c.benign_hits_alone, c.benign_events]));
      }
      if ((r.next_steps || []).length) { box.appendChild(el('h4', 'Server notes')); uiList(box, r.next_steps); }
    } catch (e) { uiError(box, 'a draft rule', e); }
  }
  function mdPriority() {
    const id = $('md-pri-id').value.trim();
    if (!id) { setMsg('md-msg', 'Enter a finding id.', true); $('md-pri-id').focus(); return; }
    setMsg('md-msg', '', false);
    mdGet('md-priority-out', '/v1/ml/priority?finding_id=' + encodeURIComponent(id), (box, r) => {
      mdMethod(box, r);
      const p = r.priority || {};
      const row = el('div', '', 'ui-row');
      row.appendChild(el('p', mdNum(p.score, 1) + ' / 100', 'px-score'));
      row.appendChild(uiTag(p.level || 'unknown', p.level));
      box.appendChild(row);
      uiMeta(box, ['Finding: ' + p.finding_id, 'Host: ' + p.host, 'Rule: ' + p.rule, 'Severity: ' + p.severity, p.destination ? 'Destination: ' + p.destination : '', 'Factor coverage: ' + mdNum(p.coverage, 2) + ' of total weight']);
      box.appendChild(el('h4', 'Factor breakdown'));
      const tb = uiTable(box, ['Factor', 'Value (0 to 1)', 'Nominal weight', 'Note']);
      (p.factors || []).forEach((f) => tableRow(tb, [f.name, mdNum(f.value, 3), f.weight, f.note]));
      if (!(p.factors || []).length) uiEmpty(box, 'No factors', 'No factor could be computed for this finding.');
      box.appendChild(el('h4', 'Omitted factors (no data, weights renormalised)'));
      if ((p.omitted || []).length) uiList(box, p.omitted);
      else box.appendChild(el('p', 'None. Every factor was present.', 'hint'));
    }, mdPriority);
  }
  function mdKV(box, o, keys) {
    uiMeta(box, keys.filter((k) => o[k[0]] !== undefined && o[k[0]] !== null).map((k) => k[1] + ': ' + o[k[0]]));
  }
  function mdTime(u) { return typeof u === 'number' ? pxTime(new Date(u * 1000).toISOString()) : '-'; }
  function mdState(box, r) {
    const row = el('div', '', 'ui-row');
    row.appendChild(mdStatusTag(r.status));
    if (r.sample_count !== undefined) row.appendChild(el('span', r.sample_count + ' samples'));
    box.appendChild(row);
  }
  function mdFactorTable(box, factors, omitted) {
    if ((factors || []).length) {
      const tb = uiTable(box, ['Factor', 'Value (0 to 1)', 'Nominal weight', 'Note']);
      factors.forEach((f) => tableRow(tb, [f.name, mdNum(f.value, 3), f.weight, f.note]));
    }
    if ((omitted || []).length) { box.appendChild(el('h4', 'Omitted factors (no data)')); uiList(box, omitted); }
  }
  function mdDns() {
    const host = $('md-dns-host').value.trim();
    mdGet('md-dns-out', '/v1/ml/dns' + (host ? '?host=' + encodeURIComponent(host) : ''), (box, r) => {
      mdMethod(box, r);
      mdKV(box, r, [['window_seconds', 'Window seconds'], ['min_lookups', 'Minimum lookups'], ['tunnel_min_distinct_subdomains', 'Tunnel min distinct subdomains'], ['tunnel_score_threshold', 'Tunnel score threshold'], ['dga_min_domains', 'DGA min domains'], ['dga_score_threshold', 'DGA score threshold'], ['hosts_tracked', 'Hosts tracked'], ['dropped_hosts', 'Hosts dropped at cap']]);
      if (host) {
        box.appendChild(el('h3', 'Host ' + host));
        mdState(box, r);
        if (r.status !== 'ok') uiNote(box, 'Not enough data: ' + (r.sample_count || 0) + ' lookups seen for this host, ' + r.min_lookups + ' needed. No score is shown.');
        mdKV(box, r, [['windows', 'Windows'], ['late_events_ignored', 'Late events ignored'], ['unscorable_names', 'Unscorable names']]);
        const fl = r.flags || [];
        box.appendChild(el('h4', 'Flagged windows'));
        if (fl.length) {
          const tb = uiTable(box, ['Window start', 'Kind', 'Domain', 'Score', 'Distinct', 'Lookups', 'Reasons']);
          fl.forEach((f) => tableRow(tb, [mdTime(f.window_start_unix), f.kind, f.domain, mdNum(f.score, 1), f.distinct, f.lookups, (f.reasons || []).join('; ')]));
        } else box.appendChild(el('p', 'No flagged windows.', 'hint'));
        if (r.open_window) {
          const o = r.open_window;
          box.appendChild(el('h4', 'Open (partial) window'));
          uiMeta(box, ['Started: ' + mdTime(o.window_start_unix), 'Lookups: ' + o.lookups, 'Domains tracked: ' + o.domains_tracked, o.status ? 'State: ' + o.status : 'Would flag: ' + (o.would_flag ? JSON.stringify(o.would_flag) : 'no')]);
        }
        return;
      }
      const hs = r.hosts || [];
      if (!hs.length) { uiEmpty(box, 'No DNS data yet', 'No host has produced domain or DNS lookups. This model reports not_enough_data until it does.'); return; }
      const tb = uiTable(box, ['Host', 'State', 'Lookups', 'Windows', 'Flagged windows', 'Top score', 'Last flagged']);
      hs.forEach((h) => tableRow(tb, [h.host, mdStatusTag(h.status), h.sample_count, h.windows, h.flagged_windows, h.status === 'ok' ? mdNum(h.top_score, 1) : '-', h.last_flagged ? pxTime(h.last_flagged) : '-']));
      if (r.total > hs.length) uiNote(box, 'Showing ' + hs.length + ' of ' + r.total + ' hosts.');
    }, mdDns);
  }
  function mdUsers() {
    const u = $('md-usr-user').value.trim();
    mdGet('md-users-out', '/v1/ml/users' + (u ? '?user=' + encodeURIComponent(u) : ''), (box, r) => {
      mdMethod(box, r);
      mdKV(box, r, [['users_tracked', 'Users tracked'], ['dropped_users', 'Users dropped at cap'], ['min_logons', 'Minimum logons'], ['min_process_events', 'Minimum process events']]);
      if (r.note) uiNote(box, r.note);
      if (u) {
        box.appendChild(el('h3', 'User ' + (r.user || u)));
        mdState(box, r);
        if (r.status !== 'ok') uiNote(box, 'Not enough data for this user. No baseline is shown.');
        if (r.sub_models) {
          const tb = uiTable(box, ['Sub-model', 'State']);
          Object.keys(r.sub_models).forEach((k) => { const v = r.sub_models[k]; tableRow(tb, [k.replace(/_/g, ' '), typeof v === 'object' && v ? mdStatusTag(v.status || '') : String(v)]); });
        }
        mdKV(box, r, [['failed_logons', 'Failed logons']]);
        if ((r.logon_hours_utc || []).length) {
          box.appendChild(el('h4', 'Logons by hour (UTC)'));
          box.appendChild(el('p', r.logon_hours_utc.map((n, i) => (i < 10 ? '0' : '') + i + 'h:' + n).join('  '), 'hint'));
        }
        if ((r.top_executables || []).length) {
          box.appendChild(el('h4', 'Top executables'));
          const tb = uiTable(box, ['Executable', 'Count']);
          r.top_executables.forEach((x) => tableRow(tb, [x.executable, x.count]));
        }
        const ac = r.anomaly_counts || {};
        if (Object.keys(ac).length) { box.appendChild(el('h4', 'Anomaly counts')); uiMeta(box, Object.keys(ac).map((k) => k.replace(/_/g, ' ') + ': ' + ac[k])); }
        if ((r.recent_anomalies || []).length) {
          box.appendChild(el('h4', 'Recent anomalies'));
          const tb = uiTable(box, ['Time', 'Kind', 'Detail', 'Surprisal bits', 'Host']);
          r.recent_anomalies.forEach((a) => tableRow(tb, [mdTime(a.time_unix), a.kind, a.detail, a.surprisal_bits !== undefined ? mdNum(a.surprisal_bits, 2) : '-', a.host || '-']));
        }
        return;
      }
      const us = r.users || [];
      if (!us.length) { uiEmpty(box, 'No user data yet', 'No logons or per-user process events have been learned. This model reports not_enough_data until they are.'); return; }
      const tb = uiTable(box, ['User', 'State', 'Logons', 'Process events', 'Anomalies']);
      us.forEach((x) => tableRow(tb, [x.user, mdStatusTag(x.status), x.logons, x.process_events, Object.keys(x.anomalies || {}).map((k) => k.replace(/_/g, ' ') + ' ' + x.anomalies[k]).join(', ') || '-']));
      if (r.total > us.length) uiNote(box, 'Showing ' + us.length + ' of ' + r.total + ' users.');
    }, mdUsers);
  }
  function mdPeerViews(box, views) {
    const tb = uiTable(box, ['View', 'State', 'Samples', 'JSD bits', 'Robust z', 'Outlier', 'Most distinct items']);
    (views || []).forEach((v) => tableRow(tb, [v.view, mdStatusTag(v.status), v.sample_count, v.status === 'ok' ? mdNum(v.jsd_bits, 3) : '-', v.status === 'ok' ? mdNum(v.robust_z, 2) : '-', v.status === 'ok' ? (v.outlier ? 'yes' : 'no') : '-', (v.most_distinct_items || []).map((i) => i.item + ' (host ' + mdNum(i.host_share, 2) + ', peers ' + mdNum(i.peer_share, 2) + ')').join('; ') || '-']));
  }
  function mdPeers() {
    const host = $('md-peer-host').value.trim();
    mdGet('md-peers-out', '/v1/ml/peers' + (host ? '?host=' + encodeURIComponent(host) : ''), (box, r) => {
      mdMethod(box, r);
      if (r.peer_group) uiNote(box, 'Peer group: ' + r.peer_group + '. Distance: ' + (r.distance || '-'));
      const pv = r.process_view || {}, dv = r.destination_view || {};
      uiMeta(box, ['Hosts tracked: ' + (r.hosts_tracked ?? '-'), 'Outlier z threshold: ' + (r.z_threshold ?? '-'), 'Process view: ' + (pv.status || '-') + ', ' + (pv.ready_hosts ?? 0) + ' ready hosts, needs ' + (pv.min_hosts ?? '-') + ' with ' + (pv.min_events_per_host ?? '-') + ' events each', 'Destination view: ' + (dv.status || '-') + ', ' + (dv.ready_hosts ?? 0) + ' ready hosts, needs ' + (dv.min_hosts ?? '-') + ' with ' + (dv.min_events_per_host ?? '-') + ' events each']);
      if (host) {
        box.appendChild(el('h3', 'Host ' + host));
        mdState(box, r);
        if (r.status !== 'ok') uiNote(box, 'Not enough hosts or events for a peer comparison. No score is shown.');
        else uiMeta(box, ['Max z: ' + mdNum(r.max_z, 2), 'Score: ' + mdNum(r.score, 1) + ' / 100', 'Outlier: ' + (r.outlier ? 'yes' : 'no')]);
        if ((r.views || []).length) mdPeerViews(box, r.views);
        return;
      }
      const hs = r.hosts || [];
      if (!hs.length) { uiEmpty(box, 'No peer data yet', 'No host has produced process or destination events. This model reports not_enough_data until enough hosts do.'); return; }
      const tb = uiTable(box, ['Host', 'State', 'Max z', 'Score', 'Outlier', 'Views']);
      hs.forEach((h) => tableRow(tb, [h.host, mdStatusTag(h.status), h.status === 'ok' ? mdNum(h.max_z, 2) : '-', h.status === 'ok' ? mdNum(h.score, 1) : '-', h.status === 'ok' ? (h.outlier ? 'yes' : 'no') : '-', (h.views || []).map((v) => v.view + ': ' + v.status + ' (' + v.sample_count + ')').join(', ')]));
      if (r.total > hs.length) uiNote(box, 'Showing ' + hs.length + ' of ' + r.total + ' hosts.');
    }, mdPeers);
  }
  function mdFatRow(box, x) {
    box.appendChild(el('h3', (x.name ? x.name + ' ' : '') + '(' + x.rule + ')'));
    const row = el('div', '', 'ui-row');
    row.appendChild(mdStatusTag(x.status));
    if (x.status === 'ok') { row.appendChild(el('p', mdNum(x.fatigue_score, 1) + ' / 100', 'px-score')); if (x.retune_candidate) row.appendChild(uiTag('retune candidate', 'warn')); }
    box.appendChild(row);
    uiMeta(box, ['Hits 30d: ' + x.hits_30d, 'Hits 7d: ' + x.hits_7d, 'Hosts 30d: ' + x.distinct_hosts_30d, 'Decided verdicts: ' + x.decided_verdicts, x.status === 'ok' ? 'Coverage: ' + mdNum(x.coverage, 2) : '']);
    if (x.note) uiNote(box, x.note);
    mdFactorTable(box, x.factors, x.omitted);
    if ((x.suggestions || []).length) { box.appendChild(el('h4', 'Suggestions (advisory)')); uiList(box, x.suggestions); }
  }
  function mdFatigue() {
    const rule = $('md-fat-rule').value.trim();
    const cand = $('md-fat-cand').checked;
    const qs = [];
    if (rule) qs.push('rule=' + encodeURIComponent(rule));
    if (cand) qs.push('candidates=1');
    mdGet('md-fatigue-out', '/v1/ml/fatigue' + (qs.length ? '?' + qs.join('&') : ''), (box, r) => {
      mdMethod(box, r);
      mdState(box, { status: r.status });
      uiMeta(box, ['Rules evaluated: ' + r.rules_evaluated, 'With enough data: ' + r.rules_with_enough_data, 'Retune candidates: ' + r.retune_candidates, 'Minimum hits (30d): ' + r.min_hits_30d, 'Retune score threshold: ' + r.retune_score_threshold, 'Minimum verdicts: ' + r.min_verdicts]);
      if (r.note) uiNote(box, r.note);
      if (r.status !== 'ok') uiNote(box, 'No rule has enough findings yet (cold start). Rules below the minimum hits show not_enough_data and no score.');
      if (r.rule) { mdFatRow(box, r.rule); return; }
      const rs = r.rules || [];
      if (!rs.length) { uiEmpty(box, cand ? 'No retune candidates' : 'No rules with findings', cand ? 'No rule currently scores at or above the retune threshold.' : 'No rule has produced findings yet.'); return; }
      const tb = uiTable(box, ['Rule', 'State', 'Fatigue score', 'Hits 30d', 'Hits 7d', 'Hosts', 'Verdicts', 'Retune']);
      rs.forEach((x) => tableRow(tb, [x.name ? x.name + ' (' + x.rule + ')' : x.rule, mdStatusTag(x.status), x.status === 'ok' ? mdNum(x.fatigue_score, 1) : '-', x.hits_30d, x.hits_7d, x.distinct_hosts_30d, x.decided_verdicts, x.status === 'ok' ? (x.retune_candidate ? 'yes' : 'no') : '-']));
      uiNote(box, 'Type a rule id above to see its factor breakdown.');
    }, mdFatigue);
  }
  (function mdPriRef() {
    const box = $('md-pri-ref');
    const tb = uiTable(box, ['Factor', 'Nominal weight', 'What it uses']);
    [['severity', '0.30', 'Rule severity'], ['rule_trust', '0.15', 'Rule noisiness and analyst verdict precision'], ['rarity', '0.20', 'Lineage rarity from the similarity model'], ['beaconing', '0.20', 'Beacon score toward the destination'], ['asset_criticality', '0.15', 'Posture asset criticality'],
      ['dns_anomaly', '0.10', 'Tunneling or DGA-burst window near the finding (DNS tunneling tab)'], ['user_behaviour', '0.08', 'Baseline deviations for the account near the finding (Users tab)'], ['peer_outlier', '0.07', 'Divergence from peer hosts (Peers tab)'], ['rule_fatigue', '0.05', 'Inverse of the rule fatigue score (Alert fatigue tab)']]
      .forEach((r) => tableRow(tb, r));
  })();
  const mdLoaders = { status: mdStatus, lineage: mdLineage, beacons: mdBeacons, dns: mdDns, users: mdUsers, peers: mdPeers, fatigue: mdFatigue };
  const mdTabSel = uiTabs('md-tabs', 'data-md-tab', (t) => {
    md.tab = t;
    ['status', 'lineage', 'similar', 'baseline', 'beacons', 'synth', 'priority', 'dns', 'users', 'peers', 'fatigue'].forEach((k) => { $('md-pane-' + k).hidden = k !== t; });
    if (mdLoaders[t] && !md.loaded[t]) { md.loaded[t] = true; mdLoaders[t](); }
  });
  function loadModels() { md.loaded = {}; mdTabSel(md.tab, false); }
  $('md-lin-go').addEventListener('click', mdLineage);
  $('md-lin-host').addEventListener('keydown', (e) => { if (e.key === 'Enter') mdLineage(); });
  $('md-sim-go').addEventListener('click', mdSimilar);
  $('md-sim-q').addEventListener('keydown', (e) => { if (e.key === 'Enter') mdSimilar(); });
  $('md-base-go').addEventListener('click', mdBaseline);
  $('md-base-host').addEventListener('keydown', (e) => { if (e.key === 'Enter') mdBaseline(); });
  $('md-bc-go').addEventListener('click', mdBeacons);
  $('md-syn-go').addEventListener('click', mdSynth);
  $('md-syn-in').addEventListener('keydown', (e) => { if (e.key === 'Enter') mdSynth(); });
  $('md-pri-go').addEventListener('click', mdPriority);
  [['dns-host', 'dns-go', mdDns], ['usr-user', 'usr-go', mdUsers], ['peer-host', 'peer-go', mdPeers], ['fat-rule', 'fat-go', mdFatigue]].forEach((a) => {
    $('md-' + a[1]).addEventListener('click', a[2]);
    $('md-' + a[0]).addEventListener('keydown', (e) => { if (e.key === 'Enter') a[2](); });
  });
  $('md-pri-id').addEventListener('keydown', (e) => { if (e.key === 'Enter') mdPriority(); });
  const mdActions = {
    reset: { path: '/v1/ml/reset', text: 'Reset models? This erases everything the console has learned: process lineage, command history and per-host baselines. Until enough events are seen again every model reports not_enough_data, and lineage, similarity-to-history and baseline hints disappear. Findings, events and rules are not changed.' },
    replay: { path: '/v1/ml/learn/replay', text: 'Rebuild from retained events? This first clears the learned models, then re-learns them only from the events still retained in the store. Anything learned from events that are no longer retained is lost, and models may report not_enough_data until the replay finishes. Findings and rules are not changed.' },
  };
  function mdAsk(kind) {
    md.pending = kind;
    $('md-confirm-text').textContent = mdActions[kind].text;
    $('md-confirm').hidden = false;
    $('md-confirm-no').focus();
  }
  $('md-reset').addEventListener('click', () => mdAsk('reset'));
  $('md-replay').addEventListener('click', () => mdAsk('replay'));
  $('md-confirm-no').addEventListener('click', () => { $('md-confirm').hidden = true; $(md.pending === 'reset' ? 'md-reset' : 'md-replay').focus(); });
  $('md-confirm-yes').addEventListener('click', async () => {
    const a = mdActions[md.pending];
    $('md-confirm').hidden = true;
    setMsg('md-msg', 'Working…', false);
    try {
      const r = await pgApi(a.path, { method: 'POST' });
      setMsg('md-msg', (r && r.status === 'replayed' ? 'Rebuilt from retained events.' : 'Models reset.') + (r && r.method ? ' ' + r.method : ''), false);
      md.loaded = {};
      mdStatus();
    } catch (e) { setMsg('md-msg', 'Action failed: ' + e.message, true); }
  });
  /* === end models page === */

  /* === regulatory clocks page === */
  const rg = { regimes: [], saved: [], tab: 'clocks', gen: 0, genAt: 0 };
  function rgBadge(r) { return uiTag(r.verified ? 'VERIFIED' : 'UNVERIFIED', r.verified ? 'verified' : 'unverified'); }
  function rgStageText(s) {
    const t = s.hours ? s.hours + ' h' : (s.business_days ? s.business_days + ' business days' : 'no fixed duration');
    return s.name + ': ' + t + (s.from_start ? ' from the start event' : '') + ' - ' + s.description;
  }
  function rgLink(url) {
    if (!/^https:\/\//.test(String(url || ''))) return el('span', url ? 'Invalid link: ' + url : '-');
    const a = el('a', url, 'ev-link');
    a.href = url;
    a.target = '_blank';
    a.rel = 'noopener noreferrer';
    return a;
  }
  function rgDisclaimer(t) { if (t) $('rg-disclaimer').textContent = t; }
  function rgRenderProfile() {
    const box = $('rg-profile-list');
    box.replaceChildren();
    if (!rg.regimes.length) { box.appendChild(el('p', 'No regimes are available to choose from.', 'hint')); return; }
    rg.regimes.forEach((r) => {
      const lab = el('label', '', 'rg-opt');
      const cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.value = r.id;
      cb.checked = rg.saved.includes(r.id);
      lab.appendChild(cb);
      const t = document.createElement('span');
      t.appendChild(el('span', r.jurisdiction + ': ' + r.name + ' '));
      t.appendChild(rgBadge(r));
      t.appendChild(el('small', r.regulator));
      lab.appendChild(t);
      box.appendChild(lab);
    });
  }
  function rgChosen() { return Array.from($('rg-profile-list').querySelectorAll('input:checked')).map((c) => c.value); }
  function rgRenderRegimes() {
    pxFill('rg-regime-rows', 7, rg.regimes, 'No regimes', 'The regime catalog is empty.', (tb, r) => {
      const stages = el('div');
      uiList(stages, r.stages.map(rgStageText));
      const note = r.verified ? 'Last verified ' + r.last_verified : 'Not verified against an official source. ' + (r.notes || '');
      tableRow(tb, [el('span', r.name + ' (' + r.id + ')'), r.jurisdiction, r.regulator, (() => { const d = el('div'); d.appendChild(rgBadge(r)); d.appendChild(el('p', note, 'hint')); return d; })(), stages, r.applies_to + ' Start event: ' + r.start_event + '.', rgLink(r.source_url)]);
    });
  }
  async function rgLoadStatic() {
    skeletonRows($('rg-regime-rows'), 7, 3);
    $('rg-profile-list').replaceChildren(el('p', 'Loading regimes…', 'hint'));
    try {
      const [rs, pr] = await Promise.all([pgApi('/v1/regulatory/regimes'), pgApi('/v1/regulatory/profile')]);
      rg.regimes = (rs && rs.regimes) || [];
      rg.saved = (pr && pr.profile && pr.profile.regimes) || [];
      rgDisclaimer(rs && rs.disclaimer);
      const p = pr && pr.profile;
      $('rg-profile-meta').textContent = p && p.updated_at && !String(p.updated_at).startsWith('0001') ? 'Last saved ' + fmtTime(p.updated_at) + ' by ' + (p.updated_by || 'unknown') + '.' : 'No selection has been saved yet.';
      rgRenderProfile();
      rgRenderRegimes();
    } catch (e) {
      $('rg-profile-list').replaceChildren();
      uiError($('rg-profile-list'), 'regimes', e, rgLoadStatic);
      pxFail('rg-regime-rows', 7, 'regimes', e);
    }
  }
  function rgFmtRemaining(row) {
    const live = row.remaining_seconds - Math.round((Date.now() - rg.genAt) / 1000);
    return uiFmtSecs(live);
  }
  async function rgLoadClocks() {
    const box = $('rg-clocks-out');
    uiLoading(box, 'Computing clocks…');
    try {
      const r = await pgApi('/v1/regulatory/clocks');
      rg.genAt = Date.now();
      rgDisclaimer(r.disclaimer);
      $('rg-clocks-meta').textContent = 'Computed ' + fmtTime(r.generated_at) + '. ' + (r.note || '');
      box.removeAttribute('aria-busy');
      box.replaceChildren();
      const list = r.regimes || [];
      if (!list.length) { uiEmpty(box, 'No regimes selected', 'Choose the regimes that apply to you above, then save. Clocks appear here for open high and critical findings.'); return; }
      list.forEach((g) => {
        const p = el('div', '', 'work-panel');
        const head = el('div', '', 'ui-row');
        head.appendChild(el('h3', g.name + ' (' + g.jurisdiction + ')'));
        head.appendChild(rgBadge(g));
        p.appendChild(head);
        p.appendChild(el('p', g.start_proxy || '', 'hint'));
        if (!g.verified) p.appendChild(el('p', 'UNVERIFIED: this regime has not been confirmed against an official source. ' + (g.notes || ''), 'nx-note nx-warn'));
        else if (g.notes) p.appendChild(el('p', g.notes, 'hint'));
        p.appendChild(rgLink(g.source_url));
        (g.stages || []).forEach((s) => {
          const sd = el('div', '', 'rg-stage');
          sd.appendChild(el('h4', s.name + (s.hours ? ' - ' + s.hours + ' h' : (s.business_days ? ' - ' + s.business_days + ' business days' : ''))));
          sd.appendChild(el('p', s.description, 'hint'));
          if (!s.computable) {
            sd.appendChild(el('p', 'Rule text only: this stage has no fixed duration Kavach can count down, so no clock is shown. Read the rule above.', 'rg-text-only'));
          } else if (!(s.incidents || []).length) {
            sd.appendChild(el('p', 'No open high or critical findings are running against this stage.', 'hint'));
          } else {
            const tb = uiTable(sd, ['Finding', 'Host', 'Rule', 'Severity', 'Status', 'First detected', 'Deadline', 'Time']);
            s.incidents.forEach((i) => {
              const tr = tableRow(tb, [i.finding_id, i.host, i.rule, uiTag(i.severity), i.status, fmtTime(i.first_detected), fmtTime(i.deadline), rgFmtRemaining(i)]);
              if (i.overdue) tr.classList.add('rg-overdue');
              tr.dataset.rem = String(i.remaining_seconds);
            });
          }
          p.appendChild(sd);
        });
        box.appendChild(p);
      });
    } catch (e) { uiError(box, 'clocks', e, rgLoadClocks); }
  }
  function loadRegulatory() { rgLoadStatic().then(rgLoadClocks); }
  const rgTabSel = uiTabs('rg-tabs', 'data-rg-tab', (t) => {
    rg.tab = t;
    $('rg-pane-clocks').hidden = t !== 'clocks';
    $('rg-pane-regimes').hidden = t !== 'regimes';
  });
  $('rg-clocks-refresh').addEventListener('click', rgLoadClocks);
  $('rg-save').addEventListener('click', () => {
    const ids = rgChosen();
    const names = ids.map((id) => { const r = rg.regimes.find((x) => x.id === id); return r ? r.name + (r.verified ? '' : ' [UNVERIFIED]') : id; });
    const unv = ids.some((id) => { const r = rg.regimes.find((x) => x.id === id); return r && !r.verified; });
    $('rg-confirm-text').textContent = (ids.length ? 'Set your regimes to: ' + names.join('; ') + '.' : 'Clear your regime selection so no clocks are shown.') + ' This is your own statement of which regimes apply; Kavach does not check it and does not file anything.' + (unv ? ' At least one selected regime is UNVERIFIED: confirm its rules with the regulator or counsel.' : '');
    $('rg-confirm').hidden = false;
    $('rg-confirm-no').focus();
  });
  $('rg-confirm-no').addEventListener('click', () => { $('rg-confirm').hidden = true; $('rg-save').focus(); });
  $('rg-confirm-yes').addEventListener('click', async () => {
    $('rg-confirm').hidden = true;
    setMsg('rg-msg', 'Saving…', false);
    try {
      const r = await pgApi('/v1/regulatory/profile', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ regimes: rgChosen() }) });
      rg.saved = (r && r.profile && r.profile.regimes) || [];
      rgDisclaimer(r && r.disclaimer);
      setMsg('rg-msg', 'Selection saved.', false);
      rgLoadStatic().then(rgLoadClocks);
    } catch (e) { setMsg('rg-msg', 'Could not save: ' + e.message, true); }
    $('rg-save').focus();
  });
  setInterval(() => { if (current === 'regulatory' && !document.hidden && appVisible()) document.querySelectorAll('#rg-clocks-out tr[data-rem]').forEach((tr) => { const rem = Number(tr.dataset.rem) - Math.round((Date.now() - rg.genAt) / 1000); tr.lastChild.textContent = uiFmtSecs(rem); tr.classList.toggle('rg-overdue', rem < 0); }); }, 30000);
  /* === end regulatory clocks page === */

  /* === cert advisories page === */
  let adFeedsOn = false, adSources = [];
  async function adLoadFeeds() {
    const box = $('ad-feed-out');
    try {
      const f = await pgApi('/v1/advisories/feeds/status');
      const enabled = f.enabled || [];
      adFeedsOn = enabled.length > 0;
      box.replaceChildren();
      if (!adFeedsOn) {
        const n = el('p', '', 'nx-note');
        n.appendChild(el('span', 'CERT advisory feeds are off. They are opt-in: set '));
        n.appendChild(el('code', 'KAVACH_CERT_FEEDS', 'ad-env'));
        n.appendChild(el('span', ' (for example cisa,ncsc-uk) on the server and restart it. Until then no network traffic is made and the list below stays empty.'));
        box.appendChild(n);
      }
      if (f.note) box.appendChild(el('p', f.note, 'hint'));
      uiMeta(box, ['Enabled: ' + (enabled.join(', ') || 'none'), 'Available: ' + ((f.available || []).join(', ') || 'none'), 'Last refresh: ' + (f.last_refresh && !String(f.last_refresh).startsWith('0001') ? fmtTime(f.last_refresh) : 'never')]);
      if (enabled.length) {
        const tb = uiTable(box, ['Feed', 'Advisories cached', 'Last fetched']);
        enabled.forEach((id) => tableRow(tb, [id, (f.counts || {})[id] ?? 0, (f.fetched || {})[id] && !String((f.fetched || {})[id]).startsWith('0001') ? fmtTime(f.fetched[id]) : 'never']));
      }
      (f.feed_errors || []).forEach((e) => box.appendChild(el('p', String(e), 'ad-feed-err')));
      adSources = f.available || [];
      const sel = $('ad-source'), cur = sel.value;
      while (sel.options.length > 1) sel.remove(1);
      adSources.forEach((s) => { const o = document.createElement('option'); o.value = s; o.textContent = s; sel.appendChild(o); });
      sel.value = cur;
      $('ad-refresh').disabled = !adFeedsOn;
      $('ad-refresh-hint').textContent = adFeedsOn ? '' : 'Disabled: no feeds are enabled (KAVACH_CERT_FEEDS is not set).';
    } catch (e) {
      uiError(box, 'feed status', e, adLoadFeeds);
      $('ad-refresh').disabled = true;
    }
  }
  async function adLoad() {
    const tb = $('ad-rows');
    skeletonRows(tb, 6, 4);
    const p = new URLSearchParams();
    [['source', 'ad-source'], ['cve', 'ad-cve'], ['since', 'ad-since'], ['q', 'ad-q']].forEach(([k, id]) => { const v = $(id).value.trim(); if (v) p.set(k, v); });
    if ($('ad-matched').checked) p.set('matched', 'true');
    try {
      const r = await pgApi('/v1/advisories' + (p.toString() ? '?' + p.toString() : ''));
      const list = (r && r.advisories) || [];
      $('ad-count').textContent = 'Showing ' + r.count + ' of ' + r.total + ' advisories' + (r.total > r.count ? ' (the server caps the list; narrow the filters)' : '') + '.';
      const empty = adFeedsOn ? ['No advisories', 'Nothing matches these filters, or the feeds have not been refreshed yet.'] : ['No advisories', 'Feeds are off, so there is nothing to show. Set KAVACH_CERT_FEEDS on the server to opt in.'];
      pxFill('ad-rows', 6, list, empty[0], empty[1], (b, a) => {
        let title;
        if (/^https:\/\//.test(a.url || '')) { title = el('a', a.title || a.id, 'ev-link'); title.href = a.url; title.target = '_blank'; title.rel = 'noopener noreferrer'; }
        else title = el('span', a.title || a.id);
        const t = el('div'); t.appendChild(title); t.appendChild(el('div', a.id, 'mono'));
        const exp = el('div');
        if (a.matched) {
          exp.appendChild(uiTag('matches your inventory', 'medium'));
          exp.appendChild(el('p', 'CVEs: ' + (a.matched_cves || []).join(', '), 'hint'));
          exp.appendChild(el('p', 'Hosts: ' + (a.matched_hosts || []).join(', '), 'hint'));
        } else exp.appendChild(el('span', 'no match'));
        const tr = tableRow(b, [a.source, t, a.published ? fmtTime(a.published) : '-', a.severity || '-', (a.cves || []).join(', ') || '-', exp]);
        if (a.matched) tr.classList.add('ad-matched');
      });
    } catch (e) { pxFail('ad-rows', 6, 'advisories', e); $('ad-count').textContent = ''; }
  }
  function loadAdvisories() { adLoadFeeds().then(adLoad); }
  $('ad-apply').addEventListener('click', adLoad);
  ['ad-cve', 'ad-since', 'ad-q'].forEach((id) => $(id).addEventListener('keydown', (e) => { if (e.key === 'Enter') adLoad(); }));
  $('ad-source').addEventListener('change', adLoad);
  $('ad-matched').addEventListener('change', adLoad);
  $('ad-refresh').addEventListener('click', async () => {
    if (!adFeedsOn) return;
    $('ad-refresh').disabled = true;
    setMsg('ad-msg', 'Refreshing feeds. This can take a while…', false);
    try {
      const res = await uiFetchAny('/v1/advisories/feeds/refresh', { method: 'POST' });
      if (res.status === 409) setMsg('ad-msg', 'Feeds are disabled on the server: set KAVACH_CERT_FEEDS to opt in.', true);
      else if (!res.ok) setMsg('ad-msg', 'Refresh failed: ' + ((res.body && res.body.error) || 'HTTP ' + res.status), true);
      else setMsg('ad-msg', 'Feeds refreshed.', false);
    } catch (e) { setMsg('ad-msg', 'Refresh failed: ' + e.message, true); }
    await adLoadFeeds();
    adLoad();
  });
  /* === end cert advisories page === */

  /* === coverage page === */
  const cvSegs = ['detected', 'partial', 'missed', 'not_testable', 'untested'];
  function cvPct(v) { return typeof v === 'number' ? v.toFixed(1) + '%' : 'unknown'; }
  function cvTactics(box, rows) {
    const W = 720, rowH = 22, labW = 150, barW = W - labW - 190;
    const svg = bhSvg('svg', { viewBox: '0 0 ' + W + ' ' + (rows.length * rowH + 6), class: 'cv-svg', role: 'img', 'aria-label': 'Per-tactic measured results for claimed techniques' });
    rows.forEach((t, i) => {
      const y = i * rowH + 3;
      svg.appendChild(bhSvg('text', { x: 0, y: y + 12 }, t.tactic));
      let x = labW;
      const total = Math.max(1, t.claimed || 0);
      cvSegs.forEach((k) => {
        const n = t[k] || 0;
        if (!n) return;
        const w = barW * n / total;
        const r = bhSvg('rect', { x: x, y: y, width: w, height: 14, class: 'cv-seg-' + k });
        r.appendChild(bhSvg('title', {}, t.tactic + ': ' + k.replace('_', ' ') + ' ' + n + ' of ' + t.claimed));
        svg.appendChild(r);
        x += w;
      });
      svg.appendChild(bhSvg('text', { x: labW + barW + 6, y: y + 12 }, (t.claimed || 0) + ' claimed, ' + cvPct(t.measured_pct) + ' detected'));
    });
    box.appendChild(svg);
    const lg = el('div', '', 'bh-legend');
    cvSegs.forEach((k) => {
      const s = el('span', '');
      const sw = bhSvg('svg', { width: 10, height: 10, 'aria-hidden': 'true' });
      sw.appendChild(bhSvg('rect', { width: 10, height: 10, class: 'cv-seg-' + k }));
      s.appendChild(sw);
      s.appendChild(document.createTextNode(' ' + k.replace('_', ' ')));
      lg.appendChild(s);
    });
    box.appendChild(lg);
  }
  function cvTechList(box, title, list, hint) {
    const d = document.createElement('details');
    d.className = 'cv-details';
    d.appendChild(el('summary', title + ' (' + (list || []).length + ')'));
    if (hint) d.appendChild(el('p', hint, 'hint'));
    if (!(list || []).length) d.appendChild(el('p', 'None.', 'hint'));
    else {
      const tb = uiTable(d, ['Technique', 'Name', 'Tactics', 'Status', 'Reason / scenarios']);
      list.forEach((s) => tableRow(tb, [s.id, s.name || '', (s.tactics || []).join(', '), uiTag(s.status || 'unknown', s.status), s.reason || (s.scenarios || []).join(', ') || '—']));
    }
    box.appendChild(d);
  }
  function cvLoadValidation() {
    const box = $('cv-val-out');
    uiLoading(box, 'Replaying scenarios…');
    return pgApi('/v1/validate/coverage' + ($('cv-custom').checked ? '?include_custom=true' : '')).then((r) => {
      r = r || {};
      box.removeAttribute('aria-busy');
      box.replaceChildren();
      const lim = ['Mode: ' + (r.mode || 'observe-only') + (r.synthetic ? ', synthetic data replayed in memory.' : '.')];
      if (r.note) lim.unshift(r.note);
      bhCaveat($('cv-note'), 'Limitations (always apply)', lim);
      const c = r.counts || {};
      uiMeta(box, [
        'Claimed techniques: ' + (r.claimed_techniques ?? 'unknown'),
        'Claimed tactic coverage: ' + cvPct(r.claimed_tactic_coverage_pct),
        'Measured detected: ' + cvPct(r.measured_detected_pct),
        'Detected or partial: ' + cvPct(r.measured_detected_or_partial_pct),
        'Tested: ' + (r.tested_techniques ?? 'unknown') + ' (detection rate ' + cvPct(r.tested_detection_rate_pct) + ')'
      ]);
      uiMeta(box, cvSegs.map((k) => k.replace('_', ' ') + ': ' + (c[k] ?? 0)));
      const sc = r.scenarios || {};
      uiMeta(box, [
        'Scenarios passed: ' + (sc.passed ?? '?') + ' of ' + (sc.non_benign ?? '?') + ' (floor ' + (typeof sc.floor === 'number' ? Math.round(sc.floor * 100) + '%' : 'unknown') + ')',
        'Benign controls: ' + (sc.benign_controls ?? '?') + ', false positives: ' + (sc.benign_false_positives ?? '?')
      ]);
      if ((sc.failing || []).length) uiNote(box, 'Failing scenarios: ' + sc.failing.join(', '), true);
      if ((sc.false_positive_ids || []).length) uiNote(box, 'Benign scenarios that fired: ' + sc.false_positive_ids.join(', '), true);
      if (!(r.by_tactic || []).length) uiEmpty(box, 'No tactics scored', 'No claimed technique maps to a tactic yet.');
      else cvTactics(box, r.by_tactic);
      cvTechList(box, 'Missed', r.missed, 'Claimed, replayed, and not detected.');
      cvTechList(box, 'Partial', r.partial, 'Some expectations detected, others not.');
      cvTechList(box, 'Not testable', r.not_testable, 'No synthetic scenario can exercise these; they are not measured.');
      cvTechList(box, 'Claimed, not measured (untested)', r.claimed_not_measured, 'Claimed by a rule but no scenario covers it. Not evidence of coverage.');
      if ((r.tested_but_unclaimed || []).length) uiNote(box, 'Tested but not claimed: ' + r.tested_but_unclaimed.join(', '));
    }).catch((e) => uiError(box, 'validation coverage', e, cvLoadValidation));
  }
  function cvLoadBlind() {
    const box = $('cv-blind-out');
    uiLoading(box, 'Loading telemetry state…');
    return Promise.all([pgApi('/v1/coverage/blindspots'), pgApi('/v1/coverage/telemetry')]).then((rs) => {
      const b = rs[0] || {}, t = rs[1] || {};
      box.removeAttribute('aria-busy');
      box.replaceChildren();
      if (b.caveat) uiNote(box, b.caveat, true);
      uiMeta(box, ['Stale after: ' + (b.stale_after_hours ?? t.stale_after_hours ?? 'unknown') + ' h', 'Techniques claimed by content rules: ' + (b.techniques_claimed ?? 'unknown'), 'Unobservable now: ' + (b.techniques_unobservable_count ?? 'unknown')]);
      const ef = el('div', '', 'work-panel');
      ef.appendChild(el('h3', 'Enable first'));
      if ((b.enable_first || []).length) uiList(ef, b.enable_first.map((p) => '#' + p.rank + ' ' + p.category + ': ' + p.advice), true);
      else ef.appendChild(el('p', 'Nothing to enable: no never-seen category blocks a claimed technique.', 'hint'));
      box.appendChild(ef);
      box.appendChild(el('h3', 'Telemetry categories'));
      const cats = t.categories || b.telemetry || [];
      if (!cats.length) box.appendChild(el('p', 'The server reported no telemetry categories.', 'hint'));
      else {
        const tb = uiTable(box, ['Category', 'State', 'Events held', 'Last seen', 'Age (h)']);
        cats.forEach((c) => tableRow(tb, [c.category, uiTag(c.state || 'unknown', c.state), c.count ?? 0, c.last_seen ? fmtTime(c.last_seen) : 'never', c.age_hours ?? '—']));
      }
      box.appendChild(el('h3', 'Collection gaps'));
      if (!(b.collection_gaps || []).length) box.appendChild(el('p', 'No gaps reported. Every category has recent events.', 'hint'));
      else {
        const tb = uiTable(box, ['Category', 'State', 'Rules that cannot fire', 'Techniques lost', 'Degraded', 'Message']);
        b.collection_gaps.forEach((g) => tableRow(tb, [g.category, uiTag(g.state || 'unknown', g.state), g.rules_cannot_fire ?? 0, g.techniques_cannot_fire ?? 0, g.techniques_degraded ?? 0, g.message || '']));
      }
      const un = b.techniques_unobservable || [], ar = b.techniques_at_risk_stale || [];
      [['Techniques that cannot fire here', un], ['Techniques at risk (stale telemetry)', ar]].forEach((p) => {
        const d = document.createElement('details');
        d.className = 'cv-details';
        d.appendChild(el('summary', p[0] + ' (' + p[1].length + ')'));
        if (!p[1].length) d.appendChild(el('p', 'None.', 'hint'));
        else { const tb = uiTable(d, ['Technique', 'Needs', 'Rules', 'Why']); p[1].forEach((x) => tableRow(tb, [x.technique, (x.categories_required || []).join(', '), (x.rule_ids || []).join(', '), x.reason || ''])); }
        box.appendChild(d);
      });
      const v = b.validation || {};
      if (v.available === false) uiNote(box, 'Validation lab results were not included in this view.');
      else if (v.note) uiNote(box, v.note);
    }).catch((e) => uiError(box, 'blind spots', e, cvLoadBlind));
  }
  function cvRun() {
    const box = $('cv-run-out');
    const btn = $('cv-run');
    btn.disabled = true;
    setMsg('cv-msg', 'Running scenarios (read-only compute)…', false);
    uiLoading(box, 'Replaying scenarios…');
    pgApi('/v1/validate/run', pgJSON({ all: true, include_custom: $('cv-custom').checked })).then((r) => {
      r = r || {};
      box.removeAttribute('aria-busy');
      box.replaceChildren();
      setMsg('cv-msg', 'Ran ' + (r.count ?? 0) + ' scenarios. Nothing was recorded.', false);
      box.appendChild(el('h3', 'Scenario results'));
      if (r.note) uiNote(box, r.note);
      if (!(r.results || []).length) { box.appendChild(el('p', 'The server returned no results.', 'hint')); return; }
      const tb = uiTable(box, ['Scenario', 'Kind', 'Result', 'Rules fired', 'Detail']);
      r.results.forEach((x) => {
        const res = x.benign ? (x.false_positive ? 'false positive' : 'clean') : (x.pass ? 'detected' : 'missed');
        tableRow(tb, [x.name || x.id, (x.kind || '') + (x.benign ? ' (benign control)' : ''), uiTag(res, res === 'false positive' ? 'missed' : res === 'clean' ? 'detected' : res), (x.fired || []).map((f) => f.rule).join(', ') || 'none', x.detail || '']);
      });
    }).catch((e) => { box.replaceChildren(); setMsg('cv-msg', 'Run failed: ' + e.message, true); }).finally(() => { btn.disabled = false; });
  }
  function loadCoverage() { cvLoadValidation(); cvLoadBlind(); }
  $('cv-reload').addEventListener('click', loadCoverage);
  $('cv-run').addEventListener('click', cvRun);
  $('cv-custom').addEventListener('change', cvLoadValidation);
  /* === end coverage page === */

  /* === kavach-seq hunt page === */
  let hsExamples = [], hsLoaded = false;
  function hsClearErr() {
    $('hs-err').textContent = '';
    $('hs-caret').hidden = true;
    $('hs-query').classList.remove('is-bad');
  }
  // Offset of (line, col), both 1-based, in the textarea text.
  function hsOffset(text, line, col) {
    const lines = text.split('\n');
    let off = 0;
    for (let i = 0; i < Math.min(line - 1, lines.length); i++) off += lines[i].length + 1;
    return Math.min(text.length, off + Math.max(0, col - 1));
  }
  function hsShowErr(r, text) {
    const ta = $('hs-query');
    const msg = r.error || 'The query was rejected.';
    $('hs-err').textContent = msg + (r.line ? ' (line ' + r.line + ', col ' + r.col + ')' : '');
    ta.classList.add('is-bad');
    if (r.line) {
      const src = text.split('\n')[r.line - 1] || '';
      const c = $('hs-caret');
      c.textContent = src + '\n' + ' '.repeat(Math.max(0, r.col - 1)) + '^ ' + msg;
      c.hidden = false;
      const off = hsOffset(text, r.line, r.col);
      ta.focus();
      try { ta.setSelectionRange(off, Math.min(text.length, off + 1)); } catch (_) {}
    }
  }
  function hsProblems(box, list) {
    if (!(list || []).length) return;
    const p = el('div', '', 'work-panel');
    p.appendChild(el('h3', 'Fields that are not collected'));
    const tb = uiTable(p, ['Line:col', 'Category', 'Field', 'Reason']);
    list.forEach((x) => tableRow(tb, [x.line + ':' + x.col, x.category, x.field, x.reason]));
    box.appendChild(p);
  }
  function hsRunMeta(box, r) {
    const flags = [];
    if (r.truncated) flags.push(uiTag('truncated: more matches than the limit', 'partial'));
    if (r.timed_out) flags.push(uiTag('timed out: results are incomplete', 'failed'));
    if (r.scan_capped) flags.push(uiTag('scan capped: only the newest events were scanned', 'partial'));
    if (flags.length) { const row = el('div', '', 'bh-chips'); flags.forEach((f) => row.appendChild(f)); box.appendChild(row); }
  }
  function hsRender(box, r) {
    box.removeAttribute('aria-busy');
    box.replaceChildren();
    box.appendChild(el('h3', (r.count ?? 0) + ' match' + (r.count === 1 ? '' : 'es') + (r.kind ? ' (' + r.kind + ')' : '')));
    uiMeta(box, ['Scanned: ' + (r.scanned ?? '?') + ' of ' + (r.scanned_total ?? '?') + ' events', 'Elapsed: ' + (r.elapsed_ms ?? '?') + ' ms']);
    hsRunMeta(box, r);
    if (r.semantics) uiNote(box, 'Semantics: ' + r.semantics);
    if (r.kind === 'aggregate') {
      const cols = (r.by || []).concat([r.distinct ? 'distinct ' + r.distinct : 'count']);
      const tb = uiTable(box, cols);
      (r.rows || []).forEach((row) => tableRow(tb, (r.by || []).map((f) => row.group[f] || '—').concat([row.count])));
      if (!(r.rows || []).length) box.appendChild(el('p', 'No group matched (' + (r.matched_events || 0) + ' events before the count filter).', 'hint'));
      return;
    }
    if (!(r.matches || []).length) { box.appendChild(el('p', 'No events matched. Absence of a match is not proof that nothing happened: the scan is bounded by the time window and the in-memory event cap.', 'hint')); return; }
    r.matches.forEach((m, i) => {
      const p = el('div', '', 'work-panel hs-match');
      p.appendChild(el('h3', 'Match ' + (i + 1) + (m.key ? ' · key ' + m.key : '') + (m.span_ms !== undefined ? ' · span ' + m.span_ms + ' ms' : '')));
      const tb = uiTable(p, ['Step', 'Category', 'Time', 'Event id', 'Fields']);
      (m.events || []).forEach((e) => tableRow(tb, [e.step, e.category, fmtTime(e.time), e.id, el('div', JSON.stringify(e.fields || {}, null, 1), 'hs-fields')]));
      box.appendChild(p);
    });
  }
  function hsBody() {
    const lim = parseInt($('hs-limit').value, 10);
    const b = { query: $('hs-query').value, since: $('hs-since').value.trim() };
    if (lim > 0) b.limit = lim;
    return b;
  }
  async function hsRun() {
    const b = hsBody();
    hsClearErr();
    setMsg('hs-msg', '', false);
    if (!b.query.trim()) { $('hs-err').textContent = 'Enter a query first.'; $('hs-query').focus(); return; }
    const box = $('hs-out');
    uiLoading(box, 'Running…');
    $('hs-run').disabled = true;
    try {
      const r = await uiFetchAny('/v1/hunt/seq', pgJSON(b));
      if (r.status === 400 && r.body) {
        box.removeAttribute('aria-busy'); box.replaceChildren();
        if ((r.body.problems || []).length) {
          $('hs-err').textContent = r.body.error || 'The query uses fields that are not collected.';
          hsProblems(box, r.body.problems);
          const f = r.body.problems[0];
          hsShowErr({ error: f.reason, line: f.line, col: f.col }, b.query);
        } else hsShowErr(r.body, b.query);
        return;
      }
      if (!r.ok) throw new Error((r.body && r.body.error) || 'HTTP ' + r.status);
      hsRender(box, r.body || {});
    } catch (e) { uiError(box, 'hunt results', e, hsRun); }
    finally { $('hs-run').disabled = false; }
  }
  function hsTree(n, depth) {
    if (!n) return '';
    const pad = '  '.repeat(depth);
    let s = pad + n.op + (n.field ? ' ' + n.field : '') + (n.values ? ' ' + JSON.stringify(n.values) : '') + '\n';
    (n.args || []).forEach((c) => { s += hsTree(c, depth + 1); });
    return s;
  }
  async function hsExplain() {
    const b = hsBody();
    hsClearErr();
    if (!b.query.trim()) { $('hs-err').textContent = 'Enter a query first.'; $('hs-query').focus(); return; }
    const box = $('hs-out');
    uiLoading(box, 'Explaining…');
    try {
      const r = await pgApi('/v1/hunt/seq/explain', pgJSON(b));
      box.removeAttribute('aria-busy'); box.replaceChildren();
      if (r.ok === false && r.error) { hsShowErr(r, b.query); }
      box.appendChild(el('h3', 'Explain' + (r.kind ? ' (' + r.kind + ')' : '')));
      if (r.ok === false && r.error) { box.appendChild(el('p', 'The query did not parse. No data was scanned.', 'hint')); return; }
      hsProblems(box, r.unavailable_fields);
      if (r.tree) {
        const t = r.tree;
        const p = el('div', '', 'work-panel');
        p.appendChild(el('h3', 'Parsed structure'));
        if (t.by) uiMeta(p, ['Joined by: ' + t.by.join(', '), t.maxspan ? 'Max span: ' + t.maxspan : '']);
        (t.steps || []).forEach((s, i) => { p.appendChild(el('p', 'Step ' + (i + 1) + ': ' + s.category, 'hint')); p.appendChild(el('pre', hsTree(s.where, 0), 'hs-tree')); });
        if (t.until) { p.appendChild(el('p', 'Until: ' + t.until.category, 'hint')); p.appendChild(el('pre', hsTree(t.until.where, 0), 'hs-tree')); }
        box.appendChild(p);
      }
      if (r.step_match_counts) {
        uiMeta(box, ['Events matching each step: ' + r.step_match_counts.join(', '), 'Would produce a match: ' + (r.has_match ? 'yes' : 'no'), 'Scanned: ' + (r.scanned ?? '?') + ' of ' + (r.scanned_total ?? '?')]);
        hsRunMeta(box, r);
      }
      if (r.semantics) uiNote(box, 'Semantics: ' + r.semantics);
    } catch (e) { uiError(box, 'the explanation', e, hsExplain); }
  }
  function hsRenderCatalogue(r) {
    const box = $('hs-cat-out');
    box.removeAttribute('aria-busy');
    box.replaceChildren();
    const lim = r.limits || {};
    const bullets = (r.notes || []).slice();
    if (r.operators) Object.keys(r.operators).forEach((k) => bullets.push('Operators (' + k + '): ' + r.operators[k]));
    if (r.join_keys) bullets.push('Join keys: ' + r.join_keys.join(', '));
    bhCaveat($('hs-sem'), 'Semantics and limits (always apply)', bullets.concat(Object.keys(lim).map((k) => k.replace(/_/g, ' ') + ': ' + lim[k])));
    (r.categories || []).forEach((c) => {
      const d = document.createElement('details');
      d.className = 'hs-cat';
      d.appendChild(el('summary', c.category));
      d.appendChild(el('p', c.source, 'hint'));
      const ul = document.createElement('ul');
      (c.fields || []).forEach((f) => ul.appendChild(el('li', f.name + ' (' + f.type + (f.optional ? ', optional' : '') + (f.joinable ? ', joinable' : '') + ')' + (f.note ? ': ' + f.note : ''))));
      d.appendChild(ul);
      if ((c.absent || []).length) {
        d.appendChild(el('p', 'Not collected', 'hint'));
        const au = document.createElement('ul');
        c.absent.forEach((a) => au.appendChild(el('li', a.name + ': ' + a.reason, 'hs-absent')));
        d.appendChild(au);
      }
      box.appendChild(d);
    });
    if (!(r.categories || []).length) box.appendChild(el('p', 'The server returned no catalogue.', 'hint'));
  }
  function hsLoad() {
    const cat = $('hs-cat-out');
    uiLoading(cat, 'Loading fields…');
    pgApi('/v1/hunt/seq/fields').then(hsRenderCatalogue).catch((e) => uiError(cat, 'the field catalogue', e, hsLoad));
    pgApi('/v1/hunt/seq/examples').then((r) => {
      hsExamples = (r && r.examples) || [];
      const sel = $('hs-example');
      sel.replaceChildren();
      const o0 = el('option', hsExamples.length ? 'Choose an example…' : 'No examples available'); o0.value = ''; sel.appendChild(o0);
      hsExamples.forEach((x, i) => { const o = el('option', x.name + (x.noisy ? ' (noisy)' : '')); o.value = String(i); sel.appendChild(o); });
    }).catch((e) => setMsg('hs-msg', 'Could not load examples: ' + e.message, true));
  }
  function loadHuntSeq() { if (!hsLoaded) { hsLoaded = true; hsLoad(); } }
  $('hs-example').addEventListener('change', () => {
    const x = hsExamples[parseInt($('hs-example').value, 10)];
    if (!x) { $('hs-example-desc').textContent = ''; return; }
    $('hs-query').value = x.query;
    $('hs-example-desc').textContent = [x.technique, x.tactic, x.description, x.noisy ? 'May fire on benign activity.' : ''].filter(Boolean).join(' · ');
    hsClearErr();
  });
  $('hs-run').addEventListener('click', hsRun);
  $('hs-explain').addEventListener('click', hsExplain);
  $('hs-query').addEventListener('keydown', (e) => { if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') { e.preventDefault(); hsRun(); } });
  /* === end kavach-seq hunt page === */

  /* === vulnerability priority page === */
  function vpOutcomeTag(o) { return uiTag(o || 'unknown', String(o || 'unknown').toLowerCase().replace('*', '_star')); }
  function vpPct(v) { return typeof v === 'number' ? (v * 100).toFixed(2) + '%' : 'unknown'; }
  function vpFactors(parent, factors) {
    const tb = uiTable(parent, ['Decision point', 'Value', 'Source', 'Evidence']);
    (factors || []).forEach((f) => {
      const v = el('span', '');
      if (f.known === false || f.value === 'unknown') {
        v.appendChild(uiTag('unknown', 'unknown'));
        if (f.assumed_value) v.appendChild(document.createTextNode(' assumed ' + f.assumed_value));
      } else v.appendChild(document.createTextNode(f.value));
      tableRow(tb, [f.decision_point, v, f.source || '', f.evidence || '']);
    });
  }
  function vpRange(item) {
    const s = item.ssvc || {};
    if (!s.outcome_depends_on_unknowns) return '';
    return 'Outcome depends on unknowns: ' + (s.outcome_if_unknowns_favourable || '?') + ' (favourable) to ' + (s.outcome_if_unknowns_adverse || '?') + ' (adverse)';
  }
  function vpOpenDetail(cve) {
    const p = $('vp-detail'), box = $('vp-detail-out');
    p.hidden = false;
    $('vp-detail-title').textContent = cve;
    uiLoading(box);
    p.focus();
    pgApi('/v1/vulns/priority/' + encodeURIComponent(cve)).then((r) => {
      box.removeAttribute('aria-busy');
      box.replaceChildren();
      uiMeta(box, ['Top outcome: ' + (r.top_outcome || 'unknown'), 'Hosts affected: ' + (r.hosts ?? '?'), 'Decision tree: ' + (r.tree_version || 'unknown')]);
      (r.items || []).forEach((it) => {
        const w = el('div', '', 'work-panel');
        w.appendChild(el('h3', it.host + ' · ' + it.package + ' ' + it.version));
        const row = el('div', '', 'ui-row');
        row.appendChild(vpOutcomeTag(it.ssvc_outcome));
        row.appendChild(el('span', 'EPSS ' + vpPct(it.epss) + (typeof it.epss_percentile === 'number' ? ' (percentile ' + vpPct(it.epss_percentile) + ')' : '') + ' · CVSS ' + (it.cvss || 'unknown') + ' · ' + (it.known_exploited ? 'known exploited (KEV)' : 'not in KEV'), 'hint'));
        w.appendChild(row);
        const rg = vpRange(it);
        if (rg) uiNote(w, rg, true);
        vpFactors(w, it.factors);
        if ((it.explanation || []).length) uiList(w, it.explanation);
        const u = (it.ssvc && it.ssvc.unknown_inputs) || [];
        if (u.length) w.appendChild(el('p', 'Unknown inputs: ' + u.join(', '), 'hint'));
        box.appendChild(w);
      });
      if (r.limitations) bhCaveat($('vp-limits'), 'Limitations (always apply)', r.limitations);
    }).catch((e) => uiError(box, 'CVE detail', e, () => vpOpenDetail(cve)));
  }
  function vpLoadList() {
    const box = $('vp-list-out');
    const host = $('vp-host').value.trim(), lim = parseInt($('vp-limit').value, 10);
    if (!(lim >= 1 && lim <= 500)) { setMsg('vp-msg', 'Show top must be 1 to 500.', true); $('vp-limit').focus(); return; }
    setMsg('vp-msg', '', false);
    $('vp-detail').hidden = true;
    uiLoading(box, 'Loading ranking…');
    pgApi('/v1/vulns/priority?limit=' + lim + (host ? '&host=' + encodeURIComponent(host) : '')).then((r) => {
      box.removeAttribute('aria-busy');
      box.replaceChildren();
      if (r.limitations) bhCaveat($('vp-limits'), 'Limitations (always apply)', r.limitations);
      uiMeta(box, ['Showing ' + (r.count ?? 0) + ' of ' + (r.total ?? 0), 'Decision tree: ' + (r.tree_version || 'unknown'), r.ranking ? 'Ranking: ' + r.ranking : '']);
      if (!(r.items || []).length) { uiEmpty(box, 'No matched CVEs', 'No installed package matched an advisory. The advisory set may be a small sample; see the limitations above.'); return; }
      const tb = uiTable(box, ['#', 'CVE', 'Host', 'Package', 'SSVC', 'EPSS', 'CVSS', 'KEV', 'Unknown inputs']);
      r.items.forEach((it) => {
        const u = ((it.ssvc || {}).unknown_inputs || []);
        const cve = el('button', it.cve, 'secondary');
        cve.type = 'button';
        cve.setAttribute('aria-label', 'Show detail for ' + it.cve + ' on ' + it.host);
        cve.addEventListener('click', () => vpOpenDetail(it.cve));
        tableRow(tb, [it.rank, cve, it.host, it.package + ' ' + it.version, vpOutcomeTag(it.ssvc_outcome), vpPct(it.epss), it.cvss || 'unknown', it.known_exploited ? 'yes' : 'no', u.length ? uiTag(u.length + ' unknown', 'unknown') : 'none']);
      });
    }).catch((e) => uiError(box, 'the vulnerability ranking', e, vpLoadList));
  }
  function vpRenderStatus(box, st) {
    box.removeAttribute('aria-busy');
    box.replaceChildren();
    const f = st.epss_feed || st;
    uiNote(box, f.note || 'No note from the server.', !f.enabled);
    uiMeta(box, ['Enabled: ' + (f.enabled ? 'yes (opt-in)' : 'no'), 'Source: ' + (f.source || 'none'), 'Cached CVEs: ' + (f.cached_cves ?? 0), f.model_version ? 'Model: ' + f.model_version : '', f.score_date ? 'Score date: ' + f.score_date : '', f.last_refresh && f.last_refresh.indexOf('0001-') !== 0 ? 'Last refresh: ' + fmtTime(f.last_refresh) : 'Never refreshed']);
    if ((f.feed_errors || []).length) uiNote(box, 'Feed errors: ' + f.feed_errors.join('; '), true);
    if (f.attribution) box.appendChild(el('p', f.attribution, 'hint'));
    if (st.thresholds) uiMeta(box, Object.keys(st.thresholds).map((k) => k.replace(/_/g, ' ') + ': ' + st.thresholds[k]));
  }
  function vpLoadStatus() {
    const box = $('vp-status-out');
    uiLoading(box);
    return pgApi('/v1/vulns/priority/status').then((st) => vpRenderStatus(box, st)).catch((e) => uiError(box, 'feed status', e, vpLoadStatus));
  }
  async function vpRefresh() {
    const btn = $('vp-refresh');
    btn.disabled = true;
    setMsg('vp-msg', 'Refreshing EPSS from the public file…', false);
    try {
      const r = await uiFetchAny('/v1/vulns/priority/refresh', { method: 'POST' });
      if (r.status === 409) {
        setMsg('vp-msg', (r.body && r.body.error) || 'The EPSS feed is disabled (opt-in).', true);
        if (r.body && r.body.status) vpRenderStatus($('vp-status-out'), { epss_feed: r.body.status });
        return;
      }
      if (!r.ok) throw new Error((r.body && r.body.error) || 'HTTP ' + r.status);
      setMsg('vp-msg', 'EPSS refreshed.', false);
      vpRenderStatus($('vp-status-out'), { epss_feed: r.body });
      vpLoadList();
    } catch (e) { setMsg('vp-msg', 'Refresh failed: ' + e.message, true); }
    finally { btn.disabled = false; }
  }
  function loadVulnPrio() { vpLoadStatus(); vpLoadList(); }
  $('vp-go').addEventListener('click', vpLoadList);
  $('vp-refresh').addEventListener('click', vpRefresh);
  $('vp-detail-close').addEventListener('click', () => { $('vp-detail').hidden = true; });
  $('vp-detail').addEventListener('keydown', (e) => { if (e.key === 'Escape') $('vp-detail').hidden = true; });
  /* === end vulnerability priority page === */

  /* === feedback page and drawer verdicts === */
  const fbVerdictLabel = { true_positive: 'True positive', false_positive: 'False positive', benign_expected: 'Benign, expected', needs_more_data: 'Needs data' };
  function fbPct(v) { return typeof v === 'number' ? (v * 100).toFixed(1) + '%' : 'unknown'; }
  let fbDrawerId = '';
  function fbDrawerHistory(id) {
    const box = $('fb-history');
    if (!id) { box.replaceChildren(); return; }
    pgApi('/v1/feedback?finding_id=' + encodeURIComponent(id) + '&limit=20').then((r) => {
      if (id !== fbDrawerId) return;
      box.replaceChildren();
      const es = (r && r.entries) || [];
      if (!es.length) { box.appendChild(el('p', 'No verdicts recorded for this finding yet.', 'hint')); return; }
      es.forEach((e) => box.appendChild(el('p', fmtTime(e.time) + ' · ' + (fbVerdictLabel[e.verdict] || e.verdict) + ' · ' + e.actor + (e.note ? ' · ' + e.note : ''), 'hint')));
      const latest = es[0].verdict;
      document.querySelectorAll('[data-fb-verdict]').forEach((b) => b.setAttribute('aria-pressed', b.getAttribute('data-fb-verdict') === latest ? 'true' : 'false'));
    }).catch((e) => { if (id === fbDrawerId) { box.replaceChildren(el('p', 'Could not load verdict history: ' + e.message, 'hint')); } });
  }
  function fbDrawerOpen(id) {
    fbDrawerId = id || '';
    $('fb-note').value = '';
    setMsg('fb-msg', '', false);
    document.querySelectorAll('[data-fb-verdict]').forEach((b) => { b.setAttribute('aria-pressed', 'false'); b.disabled = !id; });
    fbDrawerHistory(fbDrawerId);
  }
  async function fbSubmit(verdict) {
    if (!fbDrawerId) return;
    const id = fbDrawerId;
    const btns = document.querySelectorAll('[data-fb-verdict]');
    btns.forEach((b) => { b.disabled = true; });
    setMsg('fb-msg', 'Recording verdict…', false);
    try {
      await pgApi('/v1/feedback', pgJSON({ finding_id: id, verdict: verdict, note: $('fb-note').value.trim() }));
      setMsg('fb-msg', 'Recorded: ' + fbVerdictLabel[verdict] + '.', false);
      $('fb-note').value = '';
      fbDrawerHistory(id);
    } catch (e) { setMsg('fb-msg', 'Could not record verdict: ' + e.message, true); }
    finally { btns.forEach((b) => { b.disabled = false; }); }
  }
  document.querySelectorAll('[data-fb-verdict]').forEach((b) => b.addEventListener('click', () => fbSubmit(b.getAttribute('data-fb-verdict'))));

  function fbInterval(lo, hi) {
    const r = el('div', '', 'fb-range');
    r.setAttribute('role', 'img');
    r.setAttribute('aria-label', '95% interval ' + fbPct(lo) + ' to ' + fbPct(hi));
    const s = document.createElement('span');
    s.style.left = (Math.max(0, lo) * 100) + '%';
    s.style.width = (Math.max(0.01, hi - lo) * 100) + '%';
    r.appendChild(s);
    return r;
  }
  function fbIntervalCell(lo, hi) {
    const d = el('div', '');
    d.appendChild(fbInterval(lo, hi));
    d.appendChild(el('span', fbPct(lo) + ' to ' + fbPct(hi), 'hint'));
    return d;
  }
  function fbLoadSummary() {
    const box = $('fb-sum-out');
    uiLoading(box);
    const days = Math.max(1, Math.min(365, parseInt($('fb-days').value, 10) || 7));
    return pgApi('/v1/feedback/summary?days=' + days).then((r) => {
      box.removeAttribute('aria-busy'); box.replaceChildren();
      if (r.note) bhCaveat($('fb-limits'), 'Limitations (always apply)', [r.note, 'A review candidate is a prompt for a human to look, never an action.']);
      if (!r.entries_total) { uiEmpty(box, 'No verdicts yet', 'Open a finding and record a verdict to start the log.'); return; }
      uiMeta(box, ['Verdict entries: ' + r.entries_total, 'Findings with a verdict: ' + r.findings_with_verdict,
        'Recent findings (' + r.recent_days + 'd): ' + r.recent_findings + ', with a verdict: ' + r.recent_findings_covered,
        'Coverage: ' + (r.verdict_coverage == null ? 'unknown (no recent findings)' : fbPct(r.verdict_coverage)),
        'Mean time to first verdict: ' + (r.mean_seconds_to_first_verdict == null ? 'unknown' : uiFmtSecs(r.mean_seconds_to_first_verdict).replace(' left', ''))]);
      const tb = uiTable(box, ['Verdict', 'All entries', 'Latest per analyst']);
      Object.keys(fbVerdictLabel).forEach((k) => tableRow(tb, [uiTag(fbVerdictLabel[k], k), (r.counts_all_entries || {})[k] ?? 0, (r.counts_latest_per_actor || {})[k] ?? 0]));
      [['Top false-positive rules', r.top_false_positive_rules], ['Top true-positive rules', r.top_true_positive_rules]].forEach((p) => {
        if ((p[1] || []).length) uiMeta(box, [p[0] + ': ' + p[1].map((x) => x.rule + ' (' + x.count + ')').join(', ')]);
      });
    }).catch((e) => uiError(box, 'the feedback summary', e, fbLoadSummary));
  }
  function fbLoadRules() {
    const box = $('fb-rules-out');
    uiLoading(box);
    const minv = Math.max(1, Math.min(1000, parseInt($('fb-minv').value, 10) || 5));
    return pgApi('/v1/feedback/rules?min_verdicts=' + minv).then((r) => {
      box.removeAttribute('aria-busy'); box.replaceChildren();
      const m = r.method || {};
      uiMeta(box, [m.observed ? 'Observed: ' + m.observed : '', m.interval ? 'Interval: ' + m.interval : '', m.shrunk ? 'Shrunk: ' + m.shrunk : '']);
      if (m.review_meaning) uiNote(box, 'Review candidate: ' + m.review_meaning + ' (below ' + fbPct(m.review_below) + ').');
      const ranked = r.ranked_by_shrunk_precision || [], few = r.not_enough_verdicts || [];
      if (!ranked.length && !few.length) { uiEmpty(box, 'No rules have verdicts', 'Precision appears once findings from a rule are labelled.'); return; }
      if (ranked.length) {
        const tb = uiTable(box, ['Rule', 'Decided', 'True positives', 'Observed', '95% interval (Wilson)', 'Shrunk', 'Review']);
        ranked.forEach((x) => tableRow(tb, [x.rule, x.decided_findings, x.true_positives ?? '—', fbPct(x.observed_precision),
          fbIntervalCell(x.wilson95_low, x.wilson95_high),
          fbPct(x.shrunk_precision), x.review_candidate ? uiTag('review candidate', 'review') : 'no']));
      }
      if (few.length) {
        box.appendChild(el('h3', 'Not enough verdicts'));
        const tb = uiTable(box, ['Rule', 'Decided', 'Contested', 'Undecided', 'Status', 'Note']);
        few.forEach((x) => tableRow(tb, [x.rule, x.decided_findings, x.contested_findings, x.undecided_findings, uiTag('not_enough_verdicts', 'not_enough_data'), x.note || 'No point estimate until the minimum is reached.']));
      }
      if ((r.review_candidates || []).length) uiNote(box, 'Review candidates: ' + r.review_candidates.join(', '), true);
    }).catch((e) => uiError(box, 'rule precision', e, fbLoadRules));
  }
  function fbLoadChain() {
    const box = $('fb-chain-out');
    uiLoading(box);
    return pgApi('/v1/feedback/verify').then((r) => {
      box.removeAttribute('aria-busy'); box.replaceChildren();
      const row = el('div', '', 'ui-row');
      row.appendChild(uiTag(r.ok ? 'intact' : 'broken', r.ok ? 'verified' : 'failed'));
      row.appendChild(el('span', r.entries + ' entries checked' + (r.ok ? '.' : '. First broken entry: seq ' + r.first_broken_seq + (r.reason ? ' (' + r.reason + ')' : '') + '.')));
      box.appendChild(row);
      if (!r.ok) uiNote(box, 'The hash chain does not verify. Treat the log as possibly altered and investigate before relying on these numbers.', true);
    }).catch((e) => uiError(box, 'chain integrity', e, fbLoadChain));
  }
  function fbLoadRecent() {
    const box = $('fb-recent-out');
    uiLoading(box);
    return pgApi('/v1/feedback?limit=25').then((r) => {
      box.removeAttribute('aria-busy'); box.replaceChildren();
      const es = (r && r.entries) || [];
      if (!es.length) { uiEmpty(box, 'No verdicts recorded', 'Verdicts appear here, newest first.'); return; }
      const tb = uiTable(box, ['Time', 'Rule', 'Host', 'Verdict', 'Analyst', 'Note']);
      es.forEach((e) => tableRow(tb, [fmtTime(e.time), e.rule, e.host, uiTag(fbVerdictLabel[e.verdict] || e.verdict, e.verdict), e.actor, e.note || '']));
    }).catch((e) => uiError(box, 'recent verdicts', e, fbLoadRecent));
  }
  function loadFeedback() { fbLoadSummary(); fbLoadRules(); fbLoadChain(); fbLoadRecent(); }
  $('fb-go').addEventListener('click', loadFeedback);
  /* === end feedback page === */

  /* === attack chains and case workflow === */
  function chSevTag(s) { return uiTag(s || 'unknown', String(s || 'low').toLowerCase()); }
  function chWhy(c) { return (c.why_summary || []).map((x) => x.reason + ' (' + (typeof x.weight === 'number' ? x.weight.toFixed(2) : '?') + ')').join('; ') || 'no reason recorded'; }
  function chOpenCase(id) { showPage('cases'); if (typeof csShow === 'function') csShow(id); }
  async function chCreateCase(c, btn) {
    btn.disabled = true;
    setMsg('ch-msg', 'Creating case…', false);
    try {
      const r = await pgApi('/v1/chains/' + encodeURIComponent(c.id) + '/case', { method: 'POST' });
      setMsg('ch-msg', (r.created ? 'Case created: ' : 'A case already exists for this chain: ') + (r.case && r.case.id) + '.', false);
      chLoadList();
      if (r.case && r.case.id) chOpenDetail(c.id);
    } catch (e) { setMsg('ch-msg', 'Could not create case: ' + e.message, true); btn.disabled = false; }
  }
  // Graph of one chain: a node per finding (left to right by time, one lane per tactic) and an edge per link.
  function chGraph(r) {
    const all = (r.members || []).slice().sort((a, b) => Date.parse(a.time) - Date.parse(b.time));
    const MAXN = 60;
    const members = all.slice(0, MAXN);
    const wrap = el('div', '', 'cg');
    const head = el('div', '', 'cg-head');
    head.appendChild(el('b', 'How it unfolded'));
    head.appendChild(el('span', members.length + ' findings, oldest on the left' + (all.length > MAXN ? ' (first ' + MAXN + ' of ' + all.length + ')' : '') + '. Arrow width is link strength.'));
    wrap.appendChild(head);
    if (!members.length) { wrap.appendChild(el('p', 'No findings to draw.', 'hint')); return wrap; }
    const lanes = (r.tactics_in_order || []).slice();
    if (members.some((m) => !m.tactic) || !lanes.length) lanes.push('unmapped');
    const laneOf = (m) => { const i = lanes.indexOf(m.tactic || 'unmapped'); return i < 0 ? lanes.length - 1 : i; };
    const LW = 132, LH = 52, PX = 48, PY = 26;
    const n = members.length;
    const gap = n > 1 ? Math.max(44, Math.min(120, 760 / (n - 1))) : 0;
    const W = LW + PX + 70 + Math.max(1, n - 1) * gap, H = PY * 2 + lanes.length * LH - LH + 20;
    const x = (i) => LW + PX + i * gap;
    const y = (l) => PY + l * LH;
    const scroll = el('div', '', 'cg-scroll');
    const svg = svgEl('svg', { viewBox: '0 0 ' + W + ' ' + H, width: W, role: 'group', 'aria-label': 'Attack chain graph: ' + n + ' findings across ' + lanes.length + (lanes.length === 1 ? ' lane' : ' lanes') + '. Each finding is a focusable node.' }, scroll);
    const defs = svgEl('defs', {}, svg);
    const mk = svgEl('marker', { id: 'cg-arrow', viewBox: '0 0 8 8', refX: 7, refY: 4, markerWidth: 9, markerHeight: 9, markerUnits: 'userSpaceOnUse', orient: 'auto' }, defs);
    svgEl('path', { d: 'M0 0 L8 4 L0 8 z', fill: 'context-stroke' }, mk);
    lanes.forEach((name, l) => {
      svgEl('line', { class: 'lane', x1: LW, x2: W - PX / 2, y1: y(l), y2: y(l) }, svg);
      const t = svgEl('text', { class: 'lane-label', x: LW - 12, y: y(l) + 4, 'text-anchor': 'end' }, svg);
      t.textContent = name;
    });
    const pos = {};
    members.forEach((m, i) => { pos[m.id] = { x: x(i), y: y(laneOf(m)), i }; });
    const links = (r.links || []).filter((l) => pos[l.from] && pos[l.to]);
    const maxW = Math.max(0.0001, ...links.map((l) => Number(l.weight) || 0));
    links.forEach((l) => {
      const a = pos[l.from], b = pos[l.to];
      const w = (Number(l.weight) || 0) / maxW;
      const mx = (a.x + b.x) / 2;
      const ax = a.x + 11, bx = b.x - 13;
      const d = 'M' + ax + ' ' + a.y + ' C' + mx + ' ' + a.y + ' ' + mx + ' ' + b.y + ' ' + bx + ' ' + b.y;
      const e = svgEl('path', { class: 'edge' + (reduceMotion ? '' : ' cg-draw'), d, 'stroke-width': (1 + w * 2.5).toFixed(2), 'stroke-opacity': (0.3 + w * 0.5).toFixed(2), 'marker-end': 'url(#cg-arrow)' }, svg);
      const len = Math.hypot(b.x - a.x, b.y - a.y) * 1.3 + 40;
      e.style.setProperty('--len', String(Math.round(len)));
      e.style.animationDelay = (Math.min(a.i, 30) * 40) + 'ms';
      const ti = svgEl('title', {}, e);
      ti.textContent = 'Link ' + (typeof l.weight === 'number' ? l.weight.toFixed(2) : '') + ': ' + (l.reasons || []).map((q) => q.reason).join('; ');
    });
    const openNode = (m) => openDrawer(cache.findings.find((f) => f.id === m.id) || { id: m.id, rule: m.rule, host: m.host, severity: m.severity, time: m.time, description: '', evidence: {} });
    members.forEach((m, i) => {
      const p = pos[m.id];
      const k = vizSev(m.severity);
      const c = svgEl('circle', { class: 'node s-' + k + (reduceMotion ? '' : ' cg-in'), cx: p.x, cy: p.y, r: 9, tabindex: 0, role: 'button', 'aria-label': (m.rule || 'finding') + ' on ' + (m.host || 'host') + ', ' + k + ', ' + fmtTime(m.time) + (m.tactic ? ', ' + m.tactic : '') + '. Open finding.' }, svg);
      if (!reduceMotion) c.style.animationDelay = (Math.min(i, 30) * 40) + 'ms';
      const ti = svgEl('title', {}, c);
      ti.textContent = (m.rule || 'finding') + ' · ' + (m.host || '') + ' · ' + fmtTime(m.time);
      c.addEventListener('click', () => openNode(m));
      c.addEventListener('keydown', (ev) => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); openNode(m); } });
      if (n <= 14) { const t = svgEl('text', { class: 'n-label', x: p.x, y: p.y - 15, 'text-anchor': 'middle' }, svg); t.textContent = String(m.rule || '').slice(0, 24); }
    });
    wrap.appendChild(scroll);
    return wrap;
  }
  function chOpenDetail(id) {
    const p = $('ch-detail'), box = $('ch-detail-out');
    p.hidden = false;
    $('ch-detail-title').textContent = 'Chain ' + id;
    uiLoading(box);
    p.focus();
    pgApi('/v1/chains/' + encodeURIComponent(id)).then((r) => {
      const c = r.chain || {};
      box.removeAttribute('aria-busy'); box.replaceChildren();
      if (r.limitations) bhCaveat($('ch-limits'), 'Limitations (always apply)', r.limitations);
      const row = el('div', '', 'ui-row');
      row.appendChild(chSevTag(c.severity));
      row.appendChild(el('span', 'Score ' + (typeof c.score === 'number' ? c.score.toFixed(2) : '?') + ' · ' + (c.size ?? '?') + ' findings · ' + (c.hosts || []).join(', '), 'hint'));
      box.appendChild(row);
      if ((r.tactics_in_order || []).length) { box.appendChild(el('p', 'Tactics in order', 'hint')); bhChips(box, r.tactics_in_order, true); }
      uiMeta(box, ['First: ' + fmtTime(c.first), 'Last: ' + fmtTime(c.last)]);
      box.appendChild(el('p', 'Why grouped: ' + chWhy(c), 'nx-note'));
      box.appendChild(chGraph(r));
      const act = el('div', '', 'px-actions');
      if (c.case_id) act.appendChild(pgBtn('Open case ' + c.case_id, 'secondary', () => chOpenCase(c.case_id)));
      act.appendChild(pgBtn(c.case_id ? 'Create case again (returns the same case)' : 'Create case', 'secondary', function () { chCreateCase(c, this); }));
      box.appendChild(act);
      box.appendChild(el('h3', 'Timeline'));
      const tb = uiTable(box, ['Time', 'Host', 'Rule', 'Severity', 'Tactic', 'Finding']);
      (r.members || []).forEach((m) => tableRow(tb, [fmtTime(m.time), m.host, m.rule, chSevTag(m.severity), m.tactic || 'unmapped', m.id]));
      box.appendChild(el('h3', 'Links'));
      if (r.links_truncated) uiNote(box, 'Only the strongest ' + (r.links || []).length + ' of ' + c.link_count + ' links are shown.');
      if (!(r.links || []).length) box.appendChild(el('p', 'No links reported.', 'hint'));
      else {
        const lt = uiTable(box, ['From', 'To', 'Weight', 'Reasons']);
        r.links.forEach((l) => tableRow(lt, [l.from, l.to, typeof l.weight === 'number' ? l.weight.toFixed(2) : '?', (l.reasons || []).map((x) => x.reason + ' (' + x.weight + ')').join('; ')]));
      }
      if ((r.suggested_questions || []).length) {
        box.appendChild(el('h3', 'Questions to consider'));
        uiNote(box, r.questions_note || 'Hints only; they are not findings.');
        uiList(box, r.suggested_questions);
      }
    }).catch((e) => uiError(box, 'chain detail', e, () => chOpenDetail(id)));
  }
  function chLoadList() {
    const box = $('ch-list-out');
    const min = $('ch-min').value.trim(), host = $('ch-host').value.trim();
    if (min !== '' && !(Number(min) >= 0)) { setMsg('ch-msg', 'Minimum score must be 0 or more.', true); $('ch-min').focus(); return; }
    setMsg('ch-msg', '', false);
    $('ch-detail').hidden = true;
    uiLoading(box, 'Loading chains…');
    const qs = [];
    if (host) qs.push('host=' + encodeURIComponent(host));
    if (Number(min) > 0) qs.push('min_score=' + encodeURIComponent(min));
    pgApi('/v1/chains' + (qs.length ? '?' + qs.join('&') : '')).then((r) => {
      box.removeAttribute('aria-busy'); box.replaceChildren();
      if (r.limitations) bhCaveat($('ch-limits'), 'Limitations (always apply)', r.limitations);
      if (r.method) box.appendChild(el('p', 'Method: ' + r.method, 'nx-note'));
      uiMeta(box, ['Showing ' + (r.returned ?? 0) + ' of ' + (r.total ?? 0)]);
      if (!(r.chains || []).length) { uiEmpty(box, 'No chains', 'No set of findings is linked strongly enough to form a chain. That does not prove the findings are unrelated.'); return; }
      const tb = uiTable(box, ['Chain', 'Severity', 'Score', 'Findings', 'Hosts', 'Tactics', 'Why grouped', 'Case']);
      r.chains.forEach((c) => {
        const b = el('button', c.id, 'secondary');
        b.type = 'button';
        b.setAttribute('aria-label', 'Show chain ' + c.id);
        b.addEventListener('click', () => chOpenDetail(c.id));
        tableRow(tb, [b, chSevTag(c.severity), typeof c.score === 'number' ? c.score.toFixed(2) : '?', c.size, (c.hosts || []).join(', '), (c.tactics || []).join(' > ') || 'none mapped', chWhy(c), c.case_id ? pgBtn(c.case_id, 'secondary', () => chOpenCase(c.case_id)) : 'none']);
      });
    }).catch((e) => uiError(box, 'attack chains', e, chLoadList));
  }
  function chLoadTemplates() {
    const box = $('ch-tpl-out');
    uiLoading(box);
    pgApi('/v1/case-templates').then((r) => {
      box.removeAttribute('aria-busy'); box.replaceChildren();
      const ts = Array.isArray(r) ? r : [];
      if (!ts.length) { uiEmpty(box, 'No templates', 'The server has no case templates.'); return; }
      const tb = uiTable(box, ['Template', 'Type', 'Default severity', 'Steps', 'Resolve SLA (hours)', 'Source']);
      ts.forEach((t) => tableRow(tb, [t.name, t.case_type, chSevTag(t.default_severity), (t.checklist || []).length, Object.keys(t.sla_hours || {}).map((k) => k + ': ' + t.sla_hours[k]).join(', ') || 'none', t.built_in ? 'built in' : 'custom']));
    }).catch((e) => uiError(box, 'case templates', e, chLoadTemplates));
  }
  function loadChains() { chLoadList(); chLoadTemplates(); }
  $('ch-go').addEventListener('click', chLoadList);
  $('ch-detail-close').addEventListener('click', () => { $('ch-detail').hidden = true; });
  $('ch-detail').addEventListener('keydown', (e) => { if (e.key === 'Escape') $('ch-detail').hidden = true; });

  /* case workflow panel inside the Cases view */
  let cwCase = '', cwTpls = [];
  async function cwLoad(id) {
    cwCase = id;
    const box = $('cw-out');
    uiLoading(box);
    try {
      const [wf, tpls] = await Promise.all([pgApi('/v1/cases/' + encodeURIComponent(id) + '/workflow'), pgApi('/v1/case-templates').catch(() => [])]);
      if (id !== cwCase) return;
      cwTpls = Array.isArray(tpls) ? tpls : [];
      cwRender(box, wf);
    } catch (e) { uiError(box, 'the case workflow', e, () => cwLoad(id)); }
  }
  async function cwAct(path, body, okMsg) {
    try {
      const wf = await pgApi('/v1/cases/' + encodeURIComponent(cwCase) + path, pgJSON(body));
      setMsg('cs-msg', okMsg, false);
      cwRender($('cw-out'), wf);
    } catch (e) { setMsg('cs-msg', 'Workflow update failed: ' + e.message, true); }
  }
  function cwRender(box, wf) {
    box.removeAttribute('aria-busy'); box.replaceChildren();
    const prog = wf.checklist_progress || {};
    uiMeta(box, ['Template: ' + (wf.template_name || 'none applied'), 'Checklist: ' + (prog.done ?? 0) + ' of ' + (prog.total ?? 0) + ' done', 'Assignee: ' + (wf.assignee || 'unassigned')]);
    const sla = wf.template_sla;
    if (sla) {
      const row = el('div', '', 'ui-row');
      row.appendChild(uiTag(sla.overdue ? 'overdue' : 'on track', sla.overdue ? 'overdue-sla' : 'verified'));
      row.appendChild(el('span', 'Resolve due ' + fmtTime(sla.resolve_due) + ' (' + sla.resolve_hours + ' h): ' + uiFmtSecs((sla.remaining_minutes || 0) * 60), 'hint'));
      box.appendChild(row);
    } else if (wf.template_name) box.appendChild(el('p', 'This template has no resolve deadline for severity ' + wf.severity + '.', 'hint'));
    if (wf.builtin_sla) uiMeta(box, ['Built-in SLA: ' + (wf.builtin_sla.resolve_breached ? 'resolve breached' : wf.builtin_sla.respond_breached ? 'respond breached' : (wf.builtin_sla.resolve_remaining_minutes ?? '?') + ' min left to resolve')]);
    // template apply
    const tr = el('div', '', 'toolbar-pill nx-filters bh-fields');
    const sel = document.createElement('select');
    sel.className = 'input-field';
    sel.id = 'cw-tpl';
    sel.setAttribute('aria-label', 'Case template');
    cwTpls.forEach((t) => { const o = el('option', t.name + ' (' + t.case_type + ')'); o.value = t.id; if (t.id === wf.template_id) o.selected = true; sel.appendChild(o); });
    tr.appendChild(sel);
    const ap = pgBtn(wf.template_id ? 'Re-apply template' : 'Apply template', 'secondary', () => { if (sel.value) cwAct('/apply-template', { template_id: sel.value }, 'Template applied. Completed steps with the same text are kept.'); });
    if (!cwTpls.length) { sel.disabled = true; ap.disabled = true; }
    tr.appendChild(ap);
    box.appendChild(tr);
    // checklist
    const items = wf.checklist || [];
    if (!items.length) box.appendChild(el('p', 'No checklist yet. Apply a template to add one.', 'hint'));
    items.forEach((it, i) => {
      const lab = document.createElement('label');
      lab.className = 'cw-check';
      const cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.checked = !!it.done;
      cb.addEventListener('change', () => cwAct('/checklist/' + (i + 1), { done: cb.checked }, 'Checklist step ' + (i + 1) + (cb.checked ? ' done.' : ' reopened.')));
      lab.appendChild(cb);
      lab.appendChild(el('span', it.text + (it.done && it.by ? ' (done by ' + it.by + (it.done_at ? ', ' + fmtTime(it.done_at) : '') + ')' : '')));
      box.appendChild(lab);
    });
    // assign
    const as = el('div', '', 'toolbar-pill nx-filters bh-fields');
    const lbl = el('label', 'Assign to', 'hint'); lbl.setAttribute('for', 'cw-assignee');
    const inp = document.createElement('input');
    inp.className = 'input-field'; inp.id = 'cw-assignee'; inp.maxLength = 80; inp.value = wf.assignee || ''; inp.autocomplete = 'off';
    as.appendChild(lbl); as.appendChild(inp);
    as.appendChild(pgBtn('Assign', 'secondary', () => cwAct('/assign', { assignee: inp.value.trim() }, 'Assignee set.')));
    box.appendChild(as);
    if (wf.assignee_note) box.appendChild(el('p', wf.assignee_note, 'hint'));
  }
  /* === end attack chains and case workflow === */

  /* === automation page === */
  let auEdit = '', auLimits = null;
  function auKindSync() {
    const seq = $('au-kind').value === 'seq';
    $('au-f-ss').hidden = seq;
    $('au-f-since').hidden = !seq;
    $('au-f-q').hidden = !seq;
  }
  function auFormReset() {
    auEdit = '';
    $('au-form-title').textContent = 'New scheduled detection';
    $('au-save').textContent = 'Create detection';
    $('au-cancel').hidden = true;
    ['au-name', 'au-ss', 'au-tech', 'au-query'].forEach((i) => { $(i).value = ''; });
    $('au-since').value = '24h'; $('au-interval').value = '3600'; $('au-sev').value = 'medium'; $('au-state').value = 'draft'; $('au-kind').value = 'seq';
    auKindSync();
  }
  function auFormLoad(d) {
    auEdit = d.id;
    $('au-form-title').textContent = 'Edit ' + d.id;
    $('au-save').textContent = 'Save changes';
    $('au-cancel').hidden = false;
    $('au-name').value = d.name || '';
    $('au-kind').value = (d.source && d.source.kind) || 'seq';
    $('au-ss').value = (d.source && d.source.saved_search_id) || '';
    $('au-query').value = (d.source && d.source.query) || '';
    $('au-since').value = (d.source && d.source.since) || '24h';
    $('au-interval').value = d.interval_sec;
    $('au-sev').value = d.severity;
    $('au-tech').value = d.technique || '';
    $('au-state').value = d.state;
    auKindSync();
    $('au-name').focus();
  }
  async function auSave() {
    const kind = $('au-kind').value;
    const interval = parseInt($('au-interval').value, 10);
    if (!$('au-name').value.trim()) { setMsg('au-msg', 'Name is required.', true); $('au-name').focus(); return; }
    if (!(interval >= 60 && interval <= 86400)) { setMsg('au-msg', 'Interval must be 60 to 86400 seconds.', true); $('au-interval').focus(); return; }
    const source = kind === 'seq' ? { kind: 'seq', query: $('au-query').value, since: $('au-since').value.trim() || '24h' } : { kind: 'saved_search', saved_search_id: $('au-ss').value.trim() };
    if (kind === 'seq' && !source.query.trim()) { setMsg('au-msg', 'A kavach-seq query is required.', true); $('au-query').focus(); return; }
    if (kind === 'saved_search' && !source.saved_search_id) { setMsg('au-msg', 'A saved search id is required.', true); $('au-ss').focus(); return; }
    const body = { name: $('au-name').value.trim(), source: source, interval_sec: interval, severity: $('au-sev').value, technique: $('au-tech').value.trim(), state: $('au-state').value };
    try {
      await pgApi('/v1/detections/scheduled' + (auEdit ? '/' + encodeURIComponent(auEdit) : ''), { method: auEdit ? 'PUT' : 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
      setMsg('au-msg', auEdit ? 'Detection updated.' : 'Detection created.', false);
      auFormReset();
      auLoadSched();
    } catch (e) { setMsg('au-msg', 'Could not save: ' + e.message, true); }
  }
  function auShowRun(res, dry, id) {
    const box = $('au-run-out');
    box.replaceChildren();
    const r = res.run || {};
    box.appendChild(el('h3', (dry ? 'Dry run of ' : 'Run of ') + id));
    if (dry) uiNote(box, res.note || 'Dry run: nothing was recorded. "Would be reported" is what a real run would add.');
    const flags = [];
    if (r.truncated) flags.push(uiTag('truncated', 'partial'));
    if (r.timed_out) flags.push(uiTag('timed out', 'failed'));
    if (flags.length) { const row = el('div', '', 'bh-chips'); flags.forEach((f) => row.appendChild(f)); box.appendChild(row); }
    uiMeta(box, ['Scanned: ' + r.scanned, 'Matched: ' + r.matched, (dry ? 'Would be reported: ' : 'Reported: ') + r.recorded, 'Shadow only: ' + r.shadow, 'Deduplicated: ' + r.deduped, 'Reporting suppressed by exceptions: ' + r.suppressed, 'Took ' + r.duration_ms + ' ms']);
    if ((r.errors || []).length) uiNote(box, 'Errors: ' + r.errors.join('; '), true);
  }
  async function auRun(d, dry) {
    const box = $('au-run-out');
    uiLoading(box, dry ? 'Dry run…' : 'Running…');
    try {
      const res = await pgApi('/v1/detections/scheduled/' + encodeURIComponent(d.id) + (dry ? '/dryrun' : '/run'), { method: 'POST' });
      auShowRun(res || {}, dry, d.id);
      if (!dry) auLoadSched();
    } catch (e) { uiError(box, dry ? 'the dry run' : 'the run', e, () => auRun(d, dry)); }
  }
  async function auHistory(d) {
    const box = $('au-run-out');
    uiLoading(box, 'Loading run history…');
    try {
      const r = await pgApi('/v1/detections/scheduled/' + encodeURIComponent(d.id) + '/history');
      box.removeAttribute('aria-busy'); box.replaceChildren();
      box.appendChild(el('h3', 'Run history for ' + d.id));
      uiMeta(box, ['Retention: ' + (r.retention ?? '?') + ' runs per detection']);
      if (!(r.history || []).length) { box.appendChild(el('p', 'No runs recorded yet.', 'hint')); return; }
      const tb = uiTable(box, ['Time', 'Trigger', 'Scanned', 'Matched', 'Reported (or would be)', 'Shadow', 'Deduped', 'Suppressed', 'Flags']);
      r.history.slice().reverse().forEach((x) => tableRow(tb, [fmtTime(x.time), x.trigger + (x.dry_run ? ' (dry run, nothing recorded)' : ''), x.scanned, x.matched, x.recorded, x.shadow, x.deduped, x.suppressed, [x.truncated ? 'truncated' : '', x.timed_out ? 'timed out' : '', (x.errors || []).join('; ')].filter(Boolean).join(', ') || '—']));
    } catch (e) { uiError(box, 'run history', e, () => auHistory(d)); }
  }
  async function auDelete(d) {
    try {
      await pgApi('/v1/detections/scheduled/' + encodeURIComponent(d.id), { method: 'DELETE' });
      setMsg('au-msg', d.id + ' deleted. Findings it already recorded are kept.', false);
      auLoadSched();
    } catch (e) { setMsg('au-msg', 'Could not delete: ' + e.message, true); }
  }
  function auLoadSched() {
    const box = $('au-sched-out');
    uiLoading(box);
    return pgApi('/v1/detections/scheduled').then((r) => {
      box.removeAttribute('aria-busy'); box.replaceChildren();
      $('au-sched-sem').textContent = r.semantics || '';
      const ds = r.detections || [];
      if (!ds.length) { uiEmpty(box, 'No scheduled detections', 'Create one below. Start in Draft or Testing so findings are not reported until you have checked a dry run.'); return; }
      const tb = uiTable(box, ['ID', 'Name', 'Source', 'Every', 'Severity', 'State', 'Last run', 'Actions']);
      ds.forEach((d) => {
        const acts = el('div', '', 'px-actions');
        acts.appendChild(pgBtn('Edit', 'secondary', () => auFormLoad(d), 'Edit ' + d.id));
        acts.appendChild(pgBtn('Dry run', 'secondary', () => auRun(d, true), 'Dry run ' + d.id));
        acts.appendChild(pxConfirm('Run now', 'Run now? This records real findings.', 'Run now', () => auRun(d, false)));
        acts.appendChild(pgBtn('History', 'secondary', () => auHistory(d), 'Run history for ' + d.id));
        acts.appendChild(pxConfirm('Delete', 'Delete ' + d.id + '? Recorded findings are kept.', 'Delete', () => auDelete(d)));
        tableRow(tb, [d.id, d.name, d.source && d.source.kind === 'seq' ? 'seq: ' + d.source.query : 'saved search ' + ((d.source || {}).saved_search_id || ''), d.interval_sec + 's', d.severity, uiTag(d.state, d.state), pxTime(d.last_run), acts]);
      });
    }).catch((e) => uiError(box, 'scheduled detections', e, auLoadSched));
  }
  function auLoadLimits() {
    const box = $('au-lim-out');
    uiLoading(box);
    return pgApi('/v1/hunts/limits').then((r) => {
      box.removeAttribute('aria-busy'); box.replaceChildren();
      const l = r.limits || {}, u = r.usage || {};
      uiMeta(box, ['Scheduled: ' + (u.scheduled_detections ?? '?') + ' of ' + (l.max_scheduled ?? '?'), 'Runs in the last hour: ' + (u.runs_last_hour ?? '?') + ' of ' + (l.max_runs_per_hour ?? '?'), 'Max matches per run: ' + (l.max_matches_per_run ?? '?'), 'History kept: ' + (l.history_retention ?? '?') + ' runs']);
      if ((r.env || []).length) box.appendChild(el('p', 'Quotas are set by environment variables: ' + r.env.join(', ') + '.', 'hint'));
      const refused = r.refused || {}, counts = refused.counts || {};
      if (Object.keys(counts).length) uiMeta(box, ['Refused by quota: ' + Object.keys(counts).map((k) => k + ' ' + counts[k]).join(', ')]);
      if ((refused.recent || []).length) {
        const tb = uiTable(box, ['Time', 'What', 'Detection', 'Reason']);
        refused.recent.forEach((x) => tableRow(tb, [fmtTime(x.time), x.what, x.id || '—', x.reason]));
      } else box.appendChild(el('p', 'Nothing has been refused by a quota.', 'hint'));
    }).catch((e) => uiError(box, 'hunt quotas', e, auLoadLimits));
  }
  async function auExpire(e) {
    try {
      await pgApi('/v1/exceptions/' + encodeURIComponent(e.id), { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ expire: true }) });
      setMsg('au-msg', e.id + ' expired. Reporting resumes.', false);
      auLoadExceptions();
    } catch (err) { setMsg('au-msg', 'Could not expire: ' + err.message, true); }
  }
  function auLoadExceptions() {
    const box = $('au-exc-out');
    uiLoading(box);
    pgApi('/v1/exceptions').then((r) => {
      box.removeAttribute('aria-busy'); box.replaceChildren();
      if (r.semantics) uiNote(box, r.semantics);
      const ch = r.chain || {};
      uiMeta(box, ['History chain: ' + (ch.ok ? 'intact' : 'BROKEN at seq ' + ch.broken_at_seq), (ch.entries ?? '?') + ' entries', 'Maximum lifetime: ' + (r.max_lifetime_days ?? '?') + ' days']);
      const xs = r.exceptions || [];
      if (!xs.length) { uiEmpty(box, 'No exceptions', 'Nothing is being suppressed. Every finding is reported.'); return; }
      const tb = uiTable(box, ['ID', 'Rule', 'Host', 'Path', 'Owner', 'Reason', 'Expires', 'Status', 'Suppressed', 'Actions']);
      xs.forEach((x) => tableRow(tb, [x.id, x.rule, x.host || 'any', x.path || 'any', x.owner, x.reason, fmtTime(x.expires), uiTag(x.status, x.status === 'active' ? 'production' : 'expired'), x.suppressed_count + ' findings (reporting only)', x.status === 'active' ? pxConfirm('Expire now', 'Expire ' + x.id + '? Reporting resumes.', 'Expire', () => auExpire(x)) : '—']));
    }).catch((e) => uiError(box, 'exceptions', e, auLoadExceptions));
  }
  async function auCreateExc() {
    const exp = $('au-x-exp').value;
    const body = { rule: $('au-x-rule').value.trim(), host: $('au-x-host').value.trim(), path: $('au-x-path').value.trim(), owner: $('au-x-owner').value.trim(), reason: $('au-x-reason').value.trim() };
    if (!body.rule) { setMsg('au-msg', 'Rule is required (a bare * is refused).', true); $('au-x-rule').focus(); return; }
    if (!body.owner || !body.reason) { setMsg('au-msg', 'Owner and reason are required.', true); (body.owner ? $('au-x-reason') : $('au-x-owner')).focus(); return; }
    if (!exp) { setMsg('au-msg', 'An expiry date is required.', true); $('au-x-exp').focus(); return; }
    const t = new Date(exp);
    if (isNaN(t.getTime()) || t.getTime() <= Date.now()) { setMsg('au-msg', 'Expiry must be in the future.', true); $('au-x-exp').focus(); return; }
    body.expires = t.toISOString();
    try {
      const r = await pgApi('/v1/exceptions', pgJSON(body));
      setMsg('au-msg', 'Exception ' + r.id + ' created. It suppresses reporting only.', false);
      ['au-x-rule', 'au-x-host', 'au-x-path', 'au-x-owner', 'au-x-reason', 'au-x-exp'].forEach((i) => { $(i).value = ''; });
      auLoadExceptions(); auLoadSuppressed(); auLoadHistory();
    } catch (e) { setMsg('au-msg', 'Could not create exception: ' + e.message, true); }
  }
  function auLoadSuppressed() {
    const box = $('au-sup-out');
    uiLoading(box);
    pgApi('/v1/exceptions/suppressed').then((r) => {
      box.removeAttribute('aria-busy'); box.replaceChildren();
      uiMeta(box, ['Total suppressed: ' + (r.total_suppressed ?? 0), 'Retained: ' + (r.retained ?? 0) + ' of ' + (r.retained_max ?? '?')]);
      const xs = r.suppressed || [];
      if (!xs.length) { box.appendChild(el('p', 'No findings have been suppressed.', 'hint')); return; }
      const tb = uiTable(box, ['Suppressed at', 'Exception', 'Rule', 'Host', 'Severity', 'Finding']);
      xs.forEach((x) => tableRow(tb, [fmtTime(x.suppressed_at), x.exception_id, (x.finding || {}).rule, (x.finding || {}).host, (x.finding || {}).severity, (x.finding || {}).id]));
    }).catch((e) => uiError(box, 'suppressed findings', e, auLoadSuppressed));
  }
  function auLoadHistory() {
    const box = $('au-hist-out');
    uiLoading(box);
    pgApi('/v1/exceptions/history').then((r) => {
      box.removeAttribute('aria-busy'); box.replaceChildren();
      const row = el('div', '', 'ui-row');
      row.appendChild(uiTag(r.chain_ok ? 'chain intact' : 'chain broken', r.chain_ok ? 'verified' : 'failed'));
      if (!r.chain_ok) row.appendChild(el('span', 'First broken entry: seq ' + r.broken_at_seq, 'hint'));
      box.appendChild(row);
      const hs = (r.history || []).slice().reverse();
      if (!hs.length) { box.appendChild(el('p', 'No changes recorded yet.', 'hint')); return; }
      const tb = uiTable(box, ['Seq', 'Time', 'Actor', 'Action', 'Target', 'Detail']);
      hs.forEach((h) => tableRow(tb, [h.seq, fmtTime(h.time), h.actor, h.action, h.target, h.detail]));
    }).catch((e) => uiError(box, 'exception history', e, auLoadHistory));
  }
  function loadAutomation() { auLoadSched(); auLoadLimits(); auLoadExceptions(); auLoadSuppressed(); auLoadHistory(); }
  $('au-kind').addEventListener('change', auKindSync);
  $('au-save').addEventListener('click', auSave);
  $('au-cancel').addEventListener('click', auFormReset);
  $('au-x-create').addEventListener('click', auCreateExc);
  auKindSync();
  /* === end automation page === */

  /* === reports and fleet SLO page === */
  let rpHostTpls = [];
  function rpFreqSync() {
    const f = $('rp-freq').value;
    $('rp-f-min').hidden = f !== 'hourly';
    $('rp-f-time').hidden = f === 'hourly';
    $('rp-f-wd').hidden = f !== 'weekly';
    $('rp-f-dom').hidden = f !== 'monthly';
  }
  function rpHostWarnSync() {
    const w = $('rp-host-warn');
    w.textContent = rpHostTpls.includes($('rp-tpl').value) ? 'Warning: this template includes host names. Anyone who can fetch the archived report sees them. Host names are masked only where they look like IP addresses.' : '';
    w.classList.toggle('nx-warn', !!w.textContent);
  }
  async function rpDownload(run) {
    try {
      const t = await rxText('/v1/reports/archive/' + encodeURIComponent(run.run_id));
      const ext = run.format === 'json' ? '.json' : run.format === 'csv' ? '.csv' : '.md';
      rxSave(run.run_id + ext, t, run.format === 'json' ? 'application/json' : run.format === 'csv' ? 'text/csv' : 'text/markdown');
      setMsg('rp-msg', 'Downloaded ' + run.run_id + (run.sha256 ? ' (sha256 ' + run.sha256.slice(0, 12) + '…).' : '.'), false);
    } catch (e) { setMsg('rp-msg', 'Could not download the report: ' + e.message, true); }
  }
  async function rpRuns(s) {
    const box = $('rp-runs-out');
    uiLoading(box, 'Loading runs…');
    try {
      const r = await pgApi('/v1/reports/scheduled/' + encodeURIComponent(s.id) + '/runs');
      box.removeAttribute('aria-busy'); box.replaceChildren();
      box.appendChild(el('h3', 'Archive for ' + (s.name || s.id)));
      const runs = (r.runs || []).slice().reverse();
      if (!runs.length) { box.appendChild(el('p', 'No reports have been generated yet.', 'hint')); return; }
      const tb = uiTable(box, ['Run', 'Time', 'Trigger', 'Status', 'Size', 'Redacted', 'Download']);
      runs.forEach((x) => tableRow(tb, [x.run_id, fmtTime(x.generated_at), x.trigger, x.error ? uiTag(x.status, 'failed') : uiTag(x.status, x.status === 'ok' ? 'verified' : 'failed'), x.bytes + ' bytes', x.redacted ? 'yes' : 'no',
        x.status === 'ok' ? pgBtn('Download', 'secondary', () => rpDownload(x), 'Download report ' + x.run_id) : (x.error || 'unavailable')]));
    } catch (e) { uiError(box, 'report runs', e, () => rpRuns(s)); }
  }
  async function rpRunNow(s) {
    setMsg('rp-msg', 'Generating ' + (s.name || s.id) + '…', false);
    try {
      const run = await pgApi('/v1/reports/scheduled/' + encodeURIComponent(s.id) + '/run', { method: 'POST' });
      setMsg('rp-msg', 'Generated ' + run.run_id + ' (' + run.status + ').', run.status !== 'ok');
      rpLoadSched();
      rpRuns(s);
    } catch (e) { setMsg('rp-msg', 'Run failed: ' + e.message, true); }
  }
  async function rpToggle(s) {
    const body = { name: s.name || '', template: s.template, params: s.params || {}, frequency: s.frequency, retention: s.retention, format: s.format, enabled: !s.enabled };
    if (s.frequency === 'hourly') body.minute = s.minute; else body.time = String(s.hour).padStart(2, '0') + ':' + String(s.minute).padStart(2, '0');
    if (s.weekday) body.weekday = s.weekday;
    if (s.day_of_month) body.day_of_month = s.day_of_month;
    try {
      await pgApi('/v1/reports/scheduled/' + encodeURIComponent(s.id), { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
      setMsg('rp-msg', (s.name || s.id) + (s.enabled ? ' paused.' : ' enabled.'), false);
      rpLoadSched();
    } catch (e) { setMsg('rp-msg', 'Could not update schedule: ' + e.message, true); }
  }
  async function rpDelete(s) {
    try {
      await pgApi('/v1/reports/scheduled/' + encodeURIComponent(s.id), { method: 'DELETE' });
      setMsg('rp-msg', 'Schedule deleted.', false);
      $('rp-runs-out').replaceChildren();
      rpLoadSched();
    } catch (e) { setMsg('rp-msg', 'Could not delete: ' + e.message, true); }
  }
  function rpWhen(s) {
    const hhmm = String(s.hour).padStart(2, '0') + ':' + String(s.minute).padStart(2, '0') + ' UTC';
    if (s.frequency === 'hourly') return 'hourly at minute ' + s.minute;
    if (s.frequency === 'weekly') return 'weekly, ' + s.weekday + ' ' + hhmm;
    if (s.frequency === 'monthly') return 'monthly, day ' + s.day_of_month + ' ' + hhmm;
    return 'daily ' + hhmm;
  }
  async function rpLoadSched() {
    const box = $('rp-sched-out');
    uiLoading(box);
    try {
      const [r, tpls] = await Promise.all([pgApi('/v1/reports/scheduled'), pgApi('/v1/reports/templates').catch(() => [])]);
      box.removeAttribute('aria-busy'); box.replaceChildren();
      rpHostTpls = r.templates_with_host_names || [];
      const notes = [r.delivery, r.redaction].filter(Boolean);
      if (rpHostTpls.length) notes.push('Templates that include host names: ' + rpHostTpls.join(', ') + '.');
      if (notes.length) bhCaveat($('rp-notes'), 'Delivery and privacy', notes);
      const sel = $('rp-tpl'), cur = sel.value;
      sel.replaceChildren();
      (Array.isArray(tpls) ? tpls : []).forEach((t) => { const o = el('option', t.title + (rpHostTpls.includes(t.id) ? ' (includes host names)' : '')); o.value = t.id; sel.appendChild(o); });
      if (cur) sel.value = cur;
      $('rp-create').disabled = !sel.options.length;
      rpHostWarnSync();
      const l = r.limits || {};
      uiMeta(box, ['Limits: ' + (l.max_schedules ?? '?') + ' schedules, ' + (l.max_retention ?? '?') + ' reports kept each, ' + (l.run_timeout_seconds ?? '?') + ' s per run']);
      const ss = r.schedules || [];
      if (!ss.length) { uiEmpty(box, 'No scheduled reports', 'Create one below. Reports are stored locally for you to download.'); return; }
      const tb = uiTable(box, ['Name', 'Template', 'When', 'Format', 'Keeps', 'Next run', 'Last run', 'State', 'Actions']);
      ss.forEach((s) => {
        const acts = el('div', '', 'px-actions');
        acts.appendChild(pgBtn('Archive', 'secondary', () => rpRuns(s), 'Show archive for ' + (s.name || s.id)));
        acts.appendChild(pgBtn('Run now', 'secondary', () => rpRunNow(s), 'Run ' + (s.name || s.id) + ' now'));
        acts.appendChild(pgBtn(s.enabled ? 'Pause' : 'Enable', 'secondary', () => rpToggle(s), (s.enabled ? 'Pause ' : 'Enable ') + (s.name || s.id)));
        acts.appendChild(pxConfirm('Delete', 'Delete this schedule?', 'Delete', () => rpDelete(s)));
        tableRow(tb, [s.name || s.id, s.template + (rpHostTpls.includes(s.template) ? ' (host names)' : ''), rpWhen(s), s.format, s.retention, s.enabled ? pxTime(s.next_run) : 'paused', pxTime(s.last_run), s.last_status ? uiTag(s.last_status, s.last_status === 'ok' ? 'verified' : 'failed') : 'never run', acts]);
      });
    } catch (e) { uiError(box, 'scheduled reports', e, rpLoadSched); }
  }
  async function rpCreate() {
    const f = $('rp-freq').value;
    const body = { name: $('rp-name').value.trim(), template: $('rp-tpl').value, frequency: f, format: $('rp-fmt').value, retention: parseInt($('rp-ret').value, 10), params: {} };
    if (!body.template) { setMsg('rp-msg', 'Choose a template.', true); return; }
    if (!(body.retention >= 1 && body.retention <= 100)) { setMsg('rp-msg', 'Reports kept must be 1 to 100.', true); $('rp-ret').focus(); return; }
    if (f === 'hourly') { const m = parseInt($('rp-min').value, 10); if (!(m >= 0 && m <= 59)) { setMsg('rp-msg', 'Minute must be 0 to 59.', true); return; } body.minute = m; }
    else { if (!$('rp-time').value) { setMsg('rp-msg', 'Choose a time.', true); return; } body.time = $('rp-time').value; }
    if (f === 'weekly') body.weekday = $('rp-wd').value;
    if (f === 'monthly') { const d = parseInt($('rp-dom').value, 10); if (!(d >= 1 && d <= 31)) { setMsg('rp-msg', 'Day of month must be 1 to 31.', true); return; } body.day_of_month = d; }
    if ($('rp-since').value.trim()) body.params.since_hours = $('rp-since').value.trim();
    if ($('rp-sev').value) body.params.min_severity = $('rp-sev').value;
    try {
      const s = await pgApi('/v1/reports/scheduled', pgJSON(body));
      setMsg('rp-msg', 'Schedule created: ' + (s.name || s.id) + '.', false);
      $('rp-name').value = '';
      rpLoadSched();
    } catch (e) { setMsg('rp-msg', 'Could not create schedule: ' + e.message, true); }
  }
  function rpPct(v) { return typeof v === 'number' ? v.toFixed(2) + '%' : 'unknown'; }
  function rpIndicatorRow(tb, name, i) {
    tableRow(tb, [name, (i.target_pct ?? '?') + '%', rpPct(i.compliance_pct), uiTag(i.status || 'unknown', i.status || 'unknown'), (i.good_samples ?? 0) + ' of ' + (i.judged_samples ?? 0) + ' judged', typeof i.error_budget_remaining_pct === 'number' ? i.error_budget_remaining_pct.toFixed(1) + '%' : 'unknown', i.note || '']);
  }
  function rpLoadSlo() {
    const box = $('rp-slo-out');
    uiLoading(box);
    return pgApi('/v1/fleet/slo').then((r) => {
      box.removeAttribute('aria-busy'); box.replaceChildren();
      const t = r.targets || {}, f = r.fleet || {};
      uiMeta(box, ['Generated: ' + fmtTime(r.generated_at), 'Window: ' + (t.window_hours ?? '?') + ' h', 'Enrolled active agents: ' + (f.enrolled_active_agents ?? 0), 'Fresh heartbeat now: ' + (f.agents_with_fresh_heartbeat_now ?? 0)]);
      (r.notes || []).forEach((n) => uiNote(box, n));
      if (!(f.enrolled_active_agents > 0)) { uiEmpty(box, 'No enrolled agents', 'There is nothing to measure until an agent enrolls. Targets are shown below.'); }
      box.appendChild(el('h3', 'Fleet indicators vs targets'));
      const tb = uiTable(box, ['Indicator', 'Target', 'Measured', 'Status', 'Samples', 'Error budget left', 'Note']);
      if (f.heartbeat) rpIndicatorRow(tb, 'Heartbeat freshness (within ' + (t.heartbeat_fresh_minutes ?? '?') + ' min)', f.heartbeat);
      if (f.continuity) rpIndicatorRow(tb, 'Telemetry continuity (gap over ' + (t.continuity_gap_minutes ?? '?') + ' min)', f.continuity);
      box.appendChild(el('h3', 'Telemetry coverage'));
      const ct = uiTable(box, ['Category', 'Agents reporting', 'Coverage', 'Target', 'Status']);
      (r.coverage || []).forEach((c) => tableRow(ct, [c.category, c.agents_reporting + ' of ' + c.agents_enrolled, rpPct(c.coverage_pct), (c.target_pct ?? '?') + '%', uiTag(c.status, c.status)]));
      box.appendChild(el('h3', 'Breaches'));
      if (!(r.breaches || []).length) box.appendChild(el('p', 'No breaches in the window.', 'hint'));
      else { const bt = uiTable(box, ['Agent', 'Indicator', 'Kind', 'Detail', 'Value']); r.breaches.forEach((b) => tableRow(bt, [b.agent || 'fleet', b.indicator, b.kind, b.detail, typeof b.value === 'number' ? b.value + '%' : '—'])); }
      box.appendChild(el('h3', 'Agents'));
      if (!(r.agents || []).length) box.appendChild(el('p', 'No agents.', 'hint'));
      else {
        const at = uiTable(box, ['Agent', 'State', 'Heartbeat now', 'Heartbeat SLO', 'Continuity SLO', 'Telemetry', 'Queued', 'Sensor']);
        r.agents.forEach((a) => {
          const cats = Object.keys(a.categories || {}).map((k) => k + ': ' + a.categories[k]).join(', ');
          const fp = a.footprint || {};
          tableRow(at, [a.host, a.state, uiTag(a.heartbeat_current, a.heartbeat_current), rpPct((a.heartbeat || {}).compliance_pct) + ' (' + ((a.heartbeat || {}).status || 'unknown') + ')', rpPct((a.continuity || {}).compliance_pct) + ' (' + ((a.continuity || {}).status || 'unknown') + ')', cats, fp.queued_items ?? '—', fp.sensor || 'not reported by agent']);
        });
      }
      box.appendChild(el('h3', 'Not reported by agent'));
      box.appendChild(el('p', 'These footprint measures are not sent by agents today, so no value is shown or estimated.', 'hint'));
      const nr = el('div', '', 'bh-chips');
      (r.not_reported_by_agent || []).forEach((n) => nr.appendChild(uiTag(n.replace(/_/g, ' ') + ': not reported by agent', 'not_enough_data')));
      box.appendChild(nr);
    }).catch((e) => uiError(box, 'fleet SLO status', e, rpLoadSlo));
  }
  function loadReports() { rpLoadSched(); rpLoadSlo(); }
  $('rp-freq').addEventListener('change', rpFreqSync);
  $('rp-tpl').addEventListener('change', rpHostWarnSync);
  $('rp-create').addEventListener('click', rpCreate);
  $('rp-slo-reload').addEventListener('click', rpLoadSlo);
  rpFreqSync();
  /* === end reports and fleet SLO page === */

  /* === content versions page === */
  function vrShort(h) { return h ? String(h).slice(0, 12) : '—'; }
  function vrChanges(box, title, list, cls) {
    const d = document.createElement('details');
    d.className = 'cv-details';
    d.open = (list || []).length > 0 && (list || []).length <= 25;
    d.appendChild(el('summary', title + ' (' + (list || []).length + ')'));
    if (!(list || []).length) d.appendChild(el('p', 'None.', 'hint'));
    else {
      const tb = uiTable(d, ['Pack', 'Kind', 'Item', 'Fields changed', 'Severity or match affected']);
      list.forEach((c) => tableRow(tb, [c.pack, c.kind, el('span', c.id), (c.fields_changed || []).join(', ') || '—', (c.highlights || []).length ? uiTag((c.highlights || []).join(', '), 'modified') : 'no']));
    }
    box.appendChild(d);
  }
  function vrFillSelects(snaps) {
    const from = $('vr-from'), to = $('vr-to'), pf = from.value, pt = to.value;
    [from, to].forEach((s) => s.replaceChildren());
    snaps.forEach((s) => {
      const label = '#' + s.seq + ' · ' + fmtTime(s.time) + (s.build ? ' · ' + s.build : '');
      [from, to].forEach((sel) => { const o = el('option', label); o.value = String(s.seq); sel.appendChild(o); });
    });
    // newest first: default compare previous (index 1) to latest (index 0)
    if (snaps.length) { to.value = pt || String(snaps[0].seq); from.value = pf || String((snaps[1] || snaps[0]).seq); }
    $('vr-cmp').disabled = snaps.length < 1;
  }
  function vrLoadSnaps() {
    const box = $('vr-snap-out');
    uiLoading(box);
    return pgApi('/v1/content/versions').then((r) => {
      box.removeAttribute('aria-busy'); box.replaceChildren();
      if (r.note) bhCaveat($('vr-note'), 'Limitations (always apply)', [r.note, 'History is capped at ' + (r.history_cap ?? '?') + ' snapshots.']);
      const sn = r.snapshots || [];
      vrFillSelects(sn);
      if (!sn.length) { uiEmpty(box, 'No snapshots recorded', 'A snapshot is recorded at startup. None exists yet on this install.'); return; }
      const tb = uiTable(box, ['Snapshot', 'Time', 'Build', 'Hash', 'Items', 'By kind', 'Packs']);
      sn.forEach((s) => tableRow(tb, ['#' + s.seq, fmtTime(s.time), s.build || 'unknown', vrShort(s.hash), s.total_items, Object.keys(s.items_by_kind || {}).map((k) => k + ' ' + s.items_by_kind[k]).join(', ') || '—', (s.packs || []).length]));
    }).catch((e) => uiError(box, 'content snapshots', e, vrLoadSnaps));
  }
  function vrCompare() {
    const box = $('vr-diff-out');
    const from = $('vr-from').value, to = $('vr-to').value;
    if (!from || !to) { setMsg('vr-msg', 'Choose two snapshots.', true); return; }
    setMsg('vr-msg', '', false);
    uiLoading(box, 'Comparing…');
    pgApi('/v1/content/changes?from=' + encodeURIComponent(from) + '&to=' + encodeURIComponent(to)).then((r) => {
      box.removeAttribute('aria-busy'); box.replaceChildren();
      if (r.message && !r.diff) { box.appendChild(el('p', r.message, 'hint')); return; }
      const d = r.diff || {};
      box.appendChild(el('h3', 'Snapshot #' + d.from_seq + ' to #' + d.to_seq));
      if (d.identical) { box.appendChild(el('p', 'These snapshots are identical. No content changed.', 'hint')); return; }
      uiMeta(box, ['Added: ' + (d.added || []).length, 'Removed: ' + (d.removed || []).length, 'Modified: ' + (d.modified || []).length, 'Packs changed: ' + ((d.packs_changed || []).join(', ') || 'none')]);
      vrChanges(box, 'Added', d.added);
      vrChanges(box, 'Removed', d.removed);
      vrChanges(box, 'Modified', d.modified);
    }).catch((e) => uiError(box, 'the comparison', e, vrCompare));
  }
  function vrLoadLog() {
    const box = $('vr-log-out');
    uiLoading(box);
    return pgApi('/v1/content/changelog').then((r) => {
      box.removeAttribute('aria-busy'); box.replaceChildren();
      if (r.message) box.appendChild(el('p', r.message, 'hint'));
      const es = r.changelog || [];
      if (!es.length) { uiEmpty(box, 'No changelog', 'There are no snapshots to describe.'); return; }
      const tb = uiTable(box, ['Snapshot', 'Time', 'Build', 'Summary', 'With severity or match change']);
      es.forEach((e) => tableRow(tb, ['#' + e.seq, fmtTime(e.time), e.build || 'unknown', e.summary || '', e.modified_with_severity_or_match_change ?? '—']));
    }).catch((e) => uiError(box, 'the changelog', e, vrLoadLog));
  }
  function loadVersions() { vrLoadSnaps().then(vrCompare); vrLoadLog(); }
  $('vr-cmp').addEventListener('click', vrCompare);
  /* === end content versions page === */

  /* === syslog status page === */
  function slCounts(box, title, m, emptyText) {
    box.appendChild(el('h3', title));
    const keys = Object.keys(m || {});
    if (!keys.length) { box.appendChild(el('p', emptyText, 'hint')); return; }
    const tb = uiTable(box, ['Name', 'Count']);
    keys.sort((a, b) => m[b] - m[a]).forEach((k) => tableRow(tb, [k, m[k]]));
  }
  function slLoadStatus() {
    const box = $('sl-status-out');
    uiLoading(box);
    return pgApi('/v1/syslog/status').then((r) => {
      box.removeAttribute('aria-busy'); box.replaceChildren();
      const row = el('div', '', 'ui-row');
      row.appendChild(uiTag(r.enabled ? 'listening' : 'disabled', r.enabled ? 'verified' : 'not_enough_data'));
      if (r.note) row.appendChild(el('span', r.note, 'hint'));
      box.appendChild(row);
      if (r.error) uiNote(box, 'Start error: ' + r.error, true);
      if (r.warning) uiNote(box, r.warning, true);
      if (!r.enabled) { uiEmpty(box, 'Syslog listener is off', 'It is disabled by default. Counters appear once it is enabled by the operator.'); return; }
      uiMeta(box, ['Listeners: ' + ((r.listeners || []).join(', ') || 'none'), 'Allowlist: ' + ((r.allowlist || []).join(', ') || 'none'), 'Received: ' + r.received, 'Unparsed: ' + r.unparsed, 'Parsed without an event: ' + r.parsed_without_event, 'Rate limited: ' + r.rate_limited, 'Queue: ' + r.queue_len]);
      const l = r.limits || {};
      uiMeta(box, Object.keys(l).map((k) => k.replace(/_/g, ' ') + ': ' + l[k]));
      slCounts(box, 'Dropped, by reason', r.dropped_by_reason, 'Nothing has been dropped.');
      slCounts(box, 'Parsed, by format', r.parsed_by_format, 'Nothing has been parsed.');
      slCounts(box, 'Events produced, by type', r.events_by_type, 'No events have been produced.');
      const ls = r.last_message_by_source || {};
      box.appendChild(el('h3', 'Last message by source'));
      if (!Object.keys(ls).length) box.appendChild(el('p', 'No sources have sent anything.', 'hint'));
      else { const tb = uiTable(box, ['Source', 'Last message']); Object.keys(ls).forEach((k) => tableRow(tb, [k, fmtTime(ls[k])])); }
    }).catch((e) => uiError(box, 'syslog status', e, slLoadStatus));
  }
  function slLoadSamples() {
    const box = $('sl-samples-out');
    uiLoading(box);
    return pgApi('/v1/syslog/samples').then((r) => {
      box.removeAttribute('aria-busy'); box.replaceChildren();
      if (r.note) uiNote(box, r.note);
      if (!(r.samples || []).length) { box.appendChild(el('p', 'No unparsed lines held.', 'hint')); return; }
      r.samples.forEach((s) => box.appendChild(el('pre', s, 'sl-pre')));
    }).catch((e) => uiError(box, 'syslog samples', e, slLoadSamples));
  }
  async function slParse() {
    const line = $('sl-line').value;
    const box = $('sl-parse-out');
    if (!line.trim()) { setMsg('sl-msg', 'Paste a syslog line first.', true); $('sl-line').focus(); return; }
    setMsg('sl-msg', '', false);
    uiLoading(box, 'Parsing…');
    $('sl-parse').disabled = true;
    try {
      const r = await pgApi('/v1/syslog/parse', pgJSON({ line: line, sender: $('sl-sender').value.trim() }));
      box.removeAttribute('aria-busy'); box.replaceChildren();
      const row = el('div', '', 'ui-row');
      row.appendChild(uiTag(r.parsed ? 'parsed' : 'not recognised', r.parsed ? 'verified' : 'failed'));
      row.appendChild(el('span', r.note || 'Dry run: nothing was ingested.', 'hint'));
      box.appendChild(row);
      const m = r.message || {};
      uiMeta(box, ['Format: ' + (m.format || 'unknown'), 'Facility: ' + m.facility, 'Severity: ' + m.severity, 'Host: ' + (m.host || 'none'), 'App: ' + (m.app || 'none')]);
      box.appendChild(el('pre', JSON.stringify(m, null, 1), 'sl-pre'));
      box.appendChild(el('h3', 'Events it would produce (' + (r.events || []).length + ')'));
      if (!(r.events || []).length) box.appendChild(el('p', 'No event would be produced from this line.', 'hint'));
      (r.events || []).forEach((e) => { box.appendChild(el('p', e.type + ' (' + e.shape + ')', 'hint')); box.appendChild(el('pre', JSON.stringify(e.telemetry || e.network || {}, null, 1), 'sl-pre')); });
    } catch (e) { uiError(box, 'the parse result', e, slParse); }
    finally { $('sl-parse').disabled = false; }
  }
  function loadSyslog() { slLoadStatus(); slLoadSamples(); }
  $('sl-reload').addEventListener('click', loadSyslog);
  $('sl-parse').addEventListener('click', slParse);
  /* === end syslog status page === */

  /* === competitive page === */
  const cpCls = { 'Has': 'cp-has', 'Partial': 'cp-partial', 'Not documented': 'cp-nd', 'Out of scope by design': 'cp-oos' };
  const cpLabel = { 'Out of scope by design': 'Out of scope' };
  function cpChip(status) { return uiTag(cpLabel[status] || status, cpCls[status] || 'cp-nd'); }
  function cpCell(c, isKavach) {
    const d = el('div', '', 'cp-cell');
    d.appendChild(cpChip(c.status));
    if (!isKavach && !c.verified) { d.appendChild(document.createTextNode(' ')); d.appendChild(uiTag('UNVERIFIED', 'cp-unverified')); }
    if (c.note) d.appendChild(el('span', c.note, 'hint'));
    if ((c.sources || []).length) d.appendChild(el('span', 'Sources: ' + c.sources.join(', '), 'hint'));
    return d;
  }
  function loadCompetitive() {
    const mb = $('cp-matrix-out'), bb = $('cp-backlog-out'), sb = $('cp-src-out');
    [mb, bb, sb].forEach((b) => uiLoading(b));
    pgApi('/v1/world/competitive').then((m) => {
      m = m || {};
      bhCaveat($('cp-note'), 'How to read this (always apply)', [m.note || 'No note from the server.', 'Last researched: ' + (m.last_researched || 'unknown') + '.', 'UNVERIFIED means a competitor cell is not confirmed against a cited public source. Treat it as unconfirmed.', 'Out of scope means Kavach does not do this by design (it is observe-only).']);
      const lg = $('cp-legend');
      lg.replaceChildren();
      (m.status_values || []).forEach((s) => lg.appendChild(cpChip(s)));
      lg.appendChild(uiTag('UNVERIFIED', 'cp-unverified'));
      // matrix
      mb.removeAttribute('aria-busy'); mb.replaceChildren();
      const prods = m.products || [], areas = m.areas || [];
      if (!prods.length || !areas.length) uiEmpty(mb, 'No matrix', 'The server returned no products or areas.');
      else {
        const tb = uiTable(mb, ['Area'].concat(prods.map((p) => p.name)));
        areas.forEach((a) => {
          const row = (m.matrix || {})[a.id] || {};
          tableRow(tb, [a.name].concat(prods.map((p) => row[p.id] ? cpCell(row[p.id], p.id === 'kavach') : 'no data')));
        });
      }
      // backlog
      bb.removeAttribute('aria-busy'); bb.replaceChildren();
      const bl = m.backlog || [];
      if (!bl.length) uiEmpty(bb, 'No backlog', 'The server returned no backlog items.');
      else {
        uiMeta(bb, [bl.length + ' candidate items. Each states whether current telemetry is enough and whether it conflicts with observe-only.']);
        const tb = uiTable(bb, ['#', 'Title', 'What', 'Why', 'Data needed', 'Telemetry sufficient', 'Effort', 'Risk', 'Conflicts with observe-only', 'Competitors']);
        bl.forEach((b) => tableRow(tb, [b.id, b.title, b.what, b.why || '', b.data_needed, b.telemetry_sufficient || 'unknown', b.effort, b.risk || '', b.conflicts_with_observation_only, b.competitors || '']));
      }
      // sources
      sb.removeAttribute('aria-busy'); sb.replaceChildren();
      const ss = m.sources || [];
      if (!ss.length) sb.appendChild(el('p', 'No sources listed.', 'hint'));
      else {
        const tb = uiTable(sb, ['Id', 'Title', 'Link', 'Accessed']);
        ss.forEach((s) => {
          let link = el('span', s.url || '');
          if (/^https?:\/\//i.test(s.url || '')) { link = document.createElement('a'); link.href = s.url; link.textContent = s.url; link.target = '_blank'; link.rel = 'noopener noreferrer'; }
          tableRow(tb, [s.id, s.title, link, s.accessed]);
        });
      }
    }).catch((e) => { [mb, bb, sb].forEach((b, i) => uiError(b, i === 0 ? 'the competitive matrix' : 'this section', e, loadCompetitive)); });
  }
  /* === end competitive page === */

  /* === posture trend / digest / auditor bundle pages === */
  function ptSpark(snaps) {
    const NS = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('class', 'pt-spark');
    svg.setAttribute('viewBox', '0 0 100 40');
    svg.setAttribute('preserveAspectRatio', 'none');
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', 'Compliance score over time, scale 0 to 100');
    const base = document.createElementNS(NS, 'line');
    ['x1', 'y1', 'x2', 'y2'].forEach((a, i) => base.setAttribute(a, ['0', '40', '100', '40'][i]));
    svg.appendChild(base);
    if (snaps.length > 1) {
      const pts = snaps.map((s, i) => (i * 100 / (snaps.length - 1)).toFixed(2) + ',' + (40 - Math.max(0, Math.min(100, s.compliance_score)) * 0.4).toFixed(2));
      const pl = document.createElementNS(NS, 'polyline');
      pl.setAttribute('points', pts.join(' '));
      svg.appendChild(pl);
    }
    return svg;
  }
  function ptDelta(n) {
    if (n == null) return el('span', 'n/a');
    const v = Math.round(n * 100) / 100;
    return el('span', (v > 0 ? '+' : '') + v, v > 0 ? 'pt-up' : (v < 0 ? 'pt-down' : ''));
  }
  async function ptLoad() {
    const box = $('pt-out');
    uiLoading(box);
    const days = Math.max(1, Math.min(400, Number($('pt-days').value) || 30));
    try {
      const r = await pgApi('/v1/posture/trend?days=' + days);
      box.removeAttribute('aria-busy'); box.replaceChildren();
      $('pt-note').textContent = (r.note || '') + ' Every ' + r.interval_hours + ' h' + (r.enabled ? '' : ' (automatic snapshots are turned off)') + '; up to ' + r.history_cap + ' kept.';
      const snaps = r.snapshots || [];
      if (!snaps.length) { uiEmpty(box, 'No snapshots yet', 'The first snapshot is taken shortly after Kavach starts. Check back soon.'); return; }
      box.appendChild(ptSpark(snaps));
      const tb = uiTable(box, ['Time', 'Compliance', 'ATT&CK tactics', 'Findings (crit / high / med / low)', 'Heartbeat budget', 'Rules silent / noisy']);
      snaps.slice().reverse().forEach((s) => {
        const f = s.findings_by_severity || {};
        tableRow(tb, [fmtTime(s.time), s.compliance_score + ' (' + (s.compliance_grade || '-') + ')', s.attack_tactics_covered + ' / ' + s.attack_tactics_total,
          s.findings_total + ' (' + [f.critical || 0, f.high || 0, f.medium || 0, f.low || 0].join(' / ') + ')',
          s.slo_heartbeat_budget_remaining_pct == null ? 'not measured' : s.slo_heartbeat_budget_remaining_pct + '%', s.rules_silent + ' / ' + s.rules_noisy]);
      });
    } catch (e) { uiError(box, 'posture trend', e, ptLoad); }
  }
  async function ptDiff() {
    const box = $('pt-diff-out');
    const from = $('pt-from').value, to = $('pt-to').value;
    if (!from) { setMsg('pt-msg', 'Pick a From date.', true); return; }
    setMsg('pt-msg', '', false);
    uiLoading(box);
    try {
      const r = await pgApi('/v1/posture/trend/diff?from=' + encodeURIComponent(from) + (to ? '&to=' + encodeURIComponent(to) : ''));
      box.removeAttribute('aria-busy'); box.replaceChildren();
      uiMeta(box, ['From snapshot ' + fmtTime(r.from.time), 'To snapshot ' + fmtTime(r.to.time)]);
      const d = r.delta || {};
      const tb = uiTable(box, ['Measure', 'Change']);
      [['Compliance score', d.compliance_score], ['ATT&CK tactics covered', d.attack_tactics_covered], ['Findings total', d.findings_total],
        ['Heartbeat budget (points)', d.slo_heartbeat_budget_remaining_pct], ['Continuity budget (points)', d.slo_continuity_budget_remaining_pct],
        ['Rules silent', d.rules_silent], ['Rules noisy', d.rules_noisy]].forEach((x) => tableRow(tb, [x[0], ptDelta(x[1])]));
      Object.keys(d.findings_by_severity || {}).sort().forEach((k) => tableRow(tb, ['Findings: ' + k, ptDelta(d.findings_by_severity[k])]));
      Object.keys(d.framework_scores || {}).sort().forEach((k) => tableRow(tb, ['Framework score: ' + k, ptDelta(d.framework_scores[k])]));
    } catch (e) { uiError(box, 'the comparison', e, ptDiff); }
  }
  function loadTrend() { ptLoad(); }
  $('pt-refresh').addEventListener('click', ptLoad);
  $('pt-diff-go').addEventListener('click', ptDiff);

  async function dgFetch(fmt) {
    const days = Math.max(1, Math.min(90, Number($('dg-days').value) || 7));
    const res = await fetch('/v1/reports/digest?format=' + fmt + '&days=' + days, { credentials: 'same-origin' });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    return res.text();
  }
  async function dgLoad() {
    const box = $('dg-out');
    uiLoading(box);
    try {
      const d = JSON.parse(await dgFetch('json'));
      box.removeAttribute('aria-busy'); box.replaceChildren();
      uiMeta(box, ['Generated ' + fmtTime(d.generated_at), 'Period ' + d.period_days + ' days', d.baseline_snapshot_time ? 'Baseline ' + fmtTime(d.baseline_snapshot_time) : 'No baseline snapshot yet']);
      const ps = el('div', '', 'work-panel');
      ps.appendChild(el('h3', 'Summary'));
      (d.statements || []).forEach((s) => {
        const w = el('div', '', 'dg-stmt');
        w.appendChild(el('p', s.text));
        const ul = el('ul', '', 'dg-factors');
        (s.factors || []).forEach((f) => ul.appendChild(el('li', f.name + ' = ' + f.value + ' (' + f.source + ')')));
        w.appendChild(ul);
        ps.appendChild(w);
      });
      box.appendChild(ps);
      if ((d.not_assessed || []).length) { const p = el('div', '', 'work-panel'); p.appendChild(el('h3', 'Not assessed')); uiList(p, d.not_assessed); box.appendChild(p); }
      const c = el('div', '', 'nx-note bh-caveat'); bhCaveat(c, 'Caveats', d.caveats || []); box.appendChild(c);
    } catch (e) { uiError(box, 'the digest', e, dgLoad); }
  }
  async function dgDownload(fmt, name, type) {
    try { rxSave(name, await dgFetch(fmt), type); setMsg('dg-msg', 'Downloaded ' + name + '.', false); } catch (e) { setMsg('dg-msg', 'Could not download: ' + e.message, true); }
  }
  function loadDigest() { dgLoad(); }
  $('dg-refresh').addEventListener('click', dgLoad);
  $('dg-md').addEventListener('click', () => dgDownload('md', 'kavach-digest.md', 'text/markdown'));
  $('dg-html').addEventListener('click', () => dgDownload('html', 'kavach-digest.html', 'text/html'));
  $('dg-json').addEventListener('click', () => dgDownload('json', 'kavach-digest.json', 'application/json'));

  async function abLoad() {
    const box = $('ab-out');
    uiLoading(box, 'Building manifest…');
    try {
      const m = await pgApi('/v1/compliance/auditor-bundle?manifest=1');
      box.removeAttribute('aria-busy'); box.replaceChildren();
      bhCaveat($('ab-caveat'), 'Caveats (always apply)', m.caveats || []);
      $('ab-meta').textContent = 'Manifest built ' + fmtTime(m.generated_at) + '. ' + (m.redacted_fields || 0) + ' secret-like fields removed.';
      const tb = uiTable(box, ['File', 'Bytes', 'SHA-256', 'Note']);
      (m.files || []).forEach((f) => tableRow(tb, [f.path, f.bytes, el('span', f.sha256, 'ab-hash'), f.note || '']));
      box.appendChild(el('p', 'The zip also holds MANIFEST.json and MANIFEST.sha256. Verify after unzipping with sha256sum -c MANIFEST.sha256.', 'hint'));
    } catch (e) { uiError(box, 'the bundle manifest', e, abLoad); }
  }
  async function abDownload() {
    setMsg('ab-msg', 'Building bundle…', false);
    try {
      const res = await fetch('/v1/compliance/auditor-bundle', { credentials: 'same-origin' });
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const blob = await res.blob();
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = 'kavach-auditor-bundle.zip';
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
      setMsg('ab-msg', 'Bundle downloaded.', false);
    } catch (e) { setMsg('ab-msg', 'Could not download: ' + e.message, true); }
  }
  function loadAuditor() { abLoad(); }
  $('ab-refresh').addEventListener('click', abLoad);
  $('ab-download').addEventListener('click', abDownload);
  /* === end posture trend / digest / auditor bundle pages === */

  // --- Command palette, shortcuts, help, hash routing ---
  const gKeys = { o: 'overview', d: 'detect', t: 'detections', h: 'hunt', i: 'incidents', s: 'hosts', f: 'fleet', a: 'ai', w: 'world', v: 'observe', e: 'ebpf', n: 'alerts', k: 'risk', x: 'soc', p: 'posture', m: 'modules', l: 'timeline', b: 'lab', u: 'feeds', c: 'evidence', r: 'fleethealth', y: 'prevalence', j: 'canaries', z: 'governance', q: 'tuning', g: 'itdr', 1: 'vulns', 2: 'cases', 3: 'huntpacks', 4: 'ransomware', 5: 'content', 6: 'adversaries', 7: 'rulehealth', 8: 'export', 9: 'inspector', 0: 'models', '-': 'regulatory', '=': 'advisories', '[': 'provenance', ']': 'ransomware-behaviour', ';': 'ttp', ',': 'coverage', '.': 'huntseq', '\'': 'vulnprio', '`': 'feedback', '\\': 'chains', '!': 'automation', '@': 'reports', '#': 'versions', '$': 'syslog', '%': 'competitive', '/': 'search', '^': 'trend', '&': 'digest', '*': 'auditor' };
  /* === lab/feeds/evidence pages: shared helper === */
  // Like wsFetch, but surfaces {"error": "..."} JSON bodies as the message.
  async function pgApi(path, opts) {
    const res = await fetch(path, { credentials: 'same-origin', ...opts });
    const ct = res.headers.get('content-type') || '';
    if (!res.ok) {
      let t = '';
      try { t = (await res.text()).trim(); } catch (_) {}
      try { const j = JSON.parse(t); if (j && typeof j.error === 'string') t = j.error; } catch (_) {}
      throw new Error(t && t.length < 300 ? t : 'HTTP ' + res.status);
    }
    return ct.includes('application/json') ? res.json() : null;
  }
  function pgJSON(body) { return { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: typeof body === 'string' ? body : JSON.stringify(body) }; }
  function pgMask(raw) {
    try {
      const u = new URL(String(raw));
      return u.protocol + '//' + u.host + (u.pathname.length > 1 || u.search || u.hash ? '/•••' : '');
    } catch (_) { return '•••'; }
  }
  function pgBtn(label, cls, fn, aria) {
    const b = el('button', label, cls);
    b.type = 'button';
    if (aria) b.setAttribute('aria-label', aria);
    b.addEventListener('click', fn);
    return b;
  }
  /* === end shared helper === */

  /* === detection-lab page === */
  const LAB_TEMPLATE = {
    id: 'lab-shell-from-web',
    name: 'Shell spawned by web server',
    description: 'Sandbox example: a shell started by a web server process.',
    technique: 'T1059.004',
    enabled: true,
    condition: { all: [
      { field: 'executable', op: 'in', values: ['/bin/sh', '/bin/bash'] },
      { field: 'parent_exe', op: 'contains', value: 'nginx' },
    ] },
  };
  const LAB_SAMPLE_EVENTS = [
    { kind: 'process', time: '2026-01-01T10:00:00Z', host: 'web-01', executable: '/bin/bash', parent_exe: '/usr/sbin/nginx', command: 'bash -c id' },
    { kind: 'process', time: '2026-01-01T10:01:00Z', host: 'web-01', executable: '/usr/bin/ls', parent_exe: '/bin/bash', command: 'ls -la' },
  ];
  let labConfirmId = '';
  let labRules = [];
  function labSet(id, text, bad) { setMsg(id, text, bad); }
  function labParse(id, what) {
    try { return { v: JSON.parse($(id).value) }; }
    catch (e) { return { err: what + ' is not valid JSON: ' + e.message }; }
  }
  function labTraceList(tr) {
    const li = document.createElement('li');
    li.appendChild(el('span', tr.matched ? 'match' : 'no match', tr.matched ? 'lt-yes' : 'lt-no'));
    let line = ' ' + (tr.cond || '');
    if (tr.actual) line += ' (actual: ' + tr.actual + ')';
    if (tr.missing) line += ' (field missing)';
    if (tr.reason) line += ' — ' + tr.reason;
    li.appendChild(document.createTextNode(line));
    if (tr.children && tr.children.length) {
      const ul = document.createElement('ul');
      for (const c of tr.children) ul.appendChild(labTraceList(c));
      li.appendChild(ul);
    }
    return li;
  }
  function labEventSummary(ev) {
    return [ev.host, ev.executable || ev.path || ev.destination || ev.rule, ev.command].filter(Boolean).join(' · ') || ev.kind || 'event';
  }
  function renderLabTest(r, events) {
    const out = $('lab-test-out');
    out.replaceChildren();
    out.appendChild(el('p', r.condition_matched + ' of ' + r.events + ' event(s) matched; ' + ((r.hits || []).length) + ' hit(s) after threshold.', 'hint'));
    (r.results || []).forEach((x) => {
      const d = document.createElement('details');
      d.className = 'lab-event';
      if (x.matched) d.open = true;
      const s = document.createElement('summary');
      s.appendChild(el('span', x.matched ? 'matched' : 'not matched', 'tag ' + (x.matched ? 'pass' : 'not_applicable')));
      s.appendChild(el('span', '#' + (x.index + 1) + ' ' + labEventSummary(events[x.index] || {})));
      d.appendChild(s);
      if (x.trace) {
        const ul = document.createElement('ul');
        ul.className = 'lab-trace';
        ul.appendChild(labTraceList(x.trace));
        d.appendChild(ul);
      }
      out.appendChild(d);
    });
  }
  function labBars(days) {
    const W = 560, H = 140, padL = 28, padB = 22, padT = 8;
    const max = Math.max(1, ...days.map((d) => d.hits));
    const bw = (W - padL) / days.length;
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 ' + W + ' ' + H);
    svg.setAttribute('class', 'lab-chart lab-bars');
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', 'Hits per day, ' + days.length + ' day(s), peak ' + max);
    const mk = (n, a, t) => { const e = document.createElementNS(ns, n); for (const k in a) e.setAttribute(k, a[k]); if (t != null) e.textContent = t; return e; };
    svg.appendChild(mk('line', { x1: padL, y1: H - padB, x2: W, y2: H - padB, class: 'lb-axis' }));
    svg.appendChild(mk('text', { x: 0, y: padT + 8 }, String(max)));
    svg.appendChild(mk('text', { x: 0, y: H - padB }, '0'));
    days.forEach((d, i) => {
      const h = Math.round((d.hits / max) * (H - padB - padT - 10));
      const x = padL + i * bw + bw * 0.15;
      const r = mk('rect', { x, y: H - padB - h, width: Math.max(1, bw * 0.7), height: h, class: 'lb-bar' });
      r.appendChild(mk('title', {}, d.day + ': ' + d.hits));
      svg.appendChild(r);
      if (days.length <= 10 || i % Math.ceil(days.length / 8) === 0) svg.appendChild(mk('text', { x: x, y: H - 6 }, String(d.day).slice(5)));
    });
    return svg;
  }
  function renderLabBacktest(b) {
    $('lab-bt-panel').hidden = false;
    const out = $('lab-bt-out');
    out.replaceChildren();
    const stats = el('div', '', 'lab-stats');
    const stat = (k, v) => { const s = document.createElement('div'); s.appendChild(el('span', k)); s.appendChild(el('b', v)); stats.appendChild(s); };
    stat('Hits', b.hit_count);
    stat('Noise per host per day', (Number(b.noise_per_host_per_day) || 0).toFixed(2));
    stat('Events scanned', b.events_scanned);
    stat('Hosts observed', b.hosts_observed);
    out.appendChild(stats);
    if (b.truncated) out.appendChild(el('p', 'Telemetry was truncated at ' + b.event_cap + ' events; results are partial.', 'hint'));
    const days = b.hits_per_day || [];
    out.appendChild(el('h3', 'Hits per day'));
    if (days.length) {
      out.appendChild(labBars(days));
      const det = document.createElement('details');
      det.appendChild(el('summary', 'Show as table'));
      const wrap = el('div', '', 'table-wrap');
      const tb = document.createElement('tbody');
      const tbl = document.createElement('table');
      const th = document.createElement('thead');
      const trh = document.createElement('tr'); trh.append(el('th', 'Day'), el('th', 'Hits')); th.appendChild(trh);
      tbl.append(th, tb); wrap.appendChild(tbl); det.appendChild(wrap);
      days.forEach((d) => tableRow(tb, [d.day, d.hits]));
      out.appendChild(det);
    } else out.appendChild(el('p', 'No hits in the scanned telemetry.', 'hint'));
    const hosts = b.top_hosts || [];
    out.appendChild(el('h3', 'Top hosts'));
    const ht = document.createElement('table'), hb = document.createElement('tbody');
    const hh = document.createElement('thead'), hr = document.createElement('tr'); hr.append(el('th', 'Host'), el('th', 'Hits')); hh.appendChild(hr);
    ht.append(hh, hb);
    if (hosts.length) hosts.forEach((h) => tableRow(hb, [h.host || '—', h.hits])); else listEmpty(hb, 2, 'No hosts', 'No host produced a hit.', '', null);
    const hw = el('div', '', 'table-wrap'); hw.appendChild(ht); out.appendChild(hw);
    const sample = (b.hit_sample || []).slice(0, 20);
    out.appendChild(el('h3', 'Sample hits (up to 20)'));
    const st = document.createElement('table'), sb = document.createElement('tbody');
    const sh = document.createElement('thead'), sr = document.createElement('tr');
    ['Time', 'Host', 'Event', 'Why', 'Count'].forEach((c) => sr.appendChild(el('th', c))); sh.appendChild(sr);
    st.append(sh, sb);
    if (sample.length) sample.forEach((h) => tableRow(sb, [fmtTime(h.event && h.event.time), (h.event && h.event.host) || '—', labEventSummary(h.event || {}), h.why || '', h.count || '—']));
    else listEmpty(sb, 5, 'No sample hits', 'The rule did not match stored telemetry.', '', null);
    const sw = el('div', '', 'table-wrap'); sw.appendChild(st); out.appendChild(sw);
  }
  function renderLabRules() {
    const tbody = $('lab-rule-rows');
    if (!labRules.length) { listEmpty(tbody, 5, 'No saved lab rules', 'Save a rule from the editor to keep it here. Saved rules stay in the sandbox.', '', null); return; }
    tbody.replaceChildren();
    for (const r of labRules) {
      const act = el('div', '', 'alert-confirm');
      if (labConfirmId === r.id) {
        const yes = pgBtn('Delete', 'danger', async () => {
          yes.disabled = true;
          try { await pgApi('/v1/lab/rules?id=' + encodeURIComponent(r.id), { method: 'DELETE' }); labConfirmId = ''; labSet('lab-list-msg', 'Rule deleted.', false); }
          catch (e) { labSet('lab-list-msg', 'Delete failed: ' + e.message, true); }
          loadLab();
        });
        act.append(el('span', 'Delete this rule?'), yes, pgBtn('Cancel', 'secondary', () => { labConfirmId = ''; renderLabRules(); }));
      } else {
        act.append(
          pgBtn('Load', 'secondary', () => { $('lab-rule').value = JSON.stringify(r, null, 2); labSet('lab-msg', 'Loaded ' + r.id + ' into the editor.', false); $('lab-rule').focus(); }, 'Load rule ' + r.id + ' into editor'),
          pgBtn('Delete', 'secondary', () => { labConfirmId = r.id; renderLabRules(); }, 'Delete rule ' + r.id));
      }
      const en = pgBtn(r.enabled ? 'Enabled' : 'Disabled', 'secondary', async () => {
        try { await pgApi('/v1/lab/rules', pgJSON({ ...r, enabled: !r.enabled })); labSet('lab-list-msg', '', false); }
        catch (e) { labSet('lab-list-msg', 'Update failed: ' + e.message, true); }
        loadLab();
      }, (r.enabled ? 'Disable' : 'Enable') + ' rule ' + r.id + ' (sandbox only)');
      en.setAttribute('aria-pressed', r.enabled ? 'true' : 'false');
      tableRow(tbody, [(r.name ? r.name + ' ' : '') + '(' + r.id + ')', r.technique || '—', en, fmtTime(r.updated), act]);
    }
  }
  async function loadLab() {
    try { const r = await pgApi('/v1/lab/rules'); labRules = (r && r.rules) || []; renderLabRules(); }
    catch (e) { labSet('lab-list-msg', 'Could not load lab rules: ' + e.message, true); }
  }
  $('lab-rule').value = JSON.stringify(LAB_TEMPLATE, null, 2);
  $('lab-events').value = JSON.stringify(LAB_SAMPLE_EVENTS, null, 2);
  $('lab-template').addEventListener('click', () => { $('lab-rule').value = JSON.stringify(LAB_TEMPLATE, null, 2); labSet('lab-msg', 'Starter template loaded.', false); });
  $('lab-validate').addEventListener('click', async () => {
    labSet('lab-msg', 'Validating…', false);
    try { await pgApi('/v1/lab/rules/validate', pgJSON($('lab-rule').value)); labSet('lab-msg', 'Rule is valid (sandbox).', false); }
    catch (e) { labSet('lab-msg', 'Invalid: ' + e.message, true); }
  });
  $('lab-save').addEventListener('click', async () => {
    try { const r = await pgApi('/v1/lab/rules', pgJSON($('lab-rule').value)); labSet('lab-msg', 'Saved to the lab' + (r && r.rule ? ' as ' + r.rule.id : '') + '.', false); loadLab(); }
    catch (e) { labSet('lab-msg', 'Save failed: ' + e.message, true); }
  });
  $('lab-test').addEventListener('click', async () => {
    const rule = labParse('lab-rule', 'Rule'), ev = labParse('lab-events', 'Sample events');
    if (rule.err || ev.err) { labSet('lab-test-msg', rule.err || ev.err, true); return; }
    if (!Array.isArray(ev.v)) { labSet('lab-test-msg', 'Sample events must be a JSON array.', true); return; }
    labSet('lab-test-msg', 'Testing…', false);
    try { const r = await pgApi('/v1/lab/rules/test', pgJSON({ rule: rule.v, events: ev.v })); labSet('lab-test-msg', '', false); renderLabTest(r, ev.v); }
    catch (e) { $('lab-test-out').replaceChildren(); labSet('lab-test-msg', e.message, true); }
  });
  $('lab-backtest').addEventListener('click', async () => {
    const rule = labParse('lab-rule', 'Rule');
    if (rule.err) { labSet('lab-msg', rule.err, true); return; }
    labSet('lab-msg', 'Backtesting…', false);
    try { const b = await pgApi('/v1/lab/rules/backtest', pgJSON({ rule: rule.v })); labSet('lab-msg', 'Backtest complete.', false); renderLabBacktest(b); }
    catch (e) { labSet('lab-msg', 'Backtest failed: ' + e.message, true); }
  });
  /* === end detection-lab page === */

  /* === threat-intel feeds page === */
  let feedConfirmId = '';
  let feedList = [];
  let feedStatus = {};
  function renderFeeds() {
    const tbody = $('feed-rows');
    if (!feedList.length) { listEmpty(tbody, 10, 'No feeds', 'Add a feed above to pull indicators automatically.', '', null); return; }
    tbody.replaceChildren();
    for (const f of feedList) {
      const s = feedStatus[f.id] || { status: 'never' };
      const act = el('div', '', 'alert-confirm');
      if (feedConfirmId === f.id) {
        const yes = pgBtn('Delete', 'danger', async () => {
          yes.disabled = true;
          try { await pgApi('/v1/intel/feeds?id=' + encodeURIComponent(f.id), { method: 'DELETE' }); feedConfirmId = ''; setMsg('feed-msg', 'Feed deleted along with its indicators.', false); }
          catch (e) { setMsg('feed-msg', 'Delete failed: ' + e.message, true); }
          loadFeeds();
        });
        act.append(el('span', 'Delete feed and its indicators?'), yes, pgBtn('Cancel', 'secondary', () => { feedConfirmId = ''; renderFeeds(); }));
      } else {
        const rf = pgBtn('Refresh now', 'secondary', async () => {
          rf.disabled = true;
          try { await pgApi('/v1/intel/feeds/refresh?id=' + encodeURIComponent(f.id), { method: 'POST' }); setMsg('feed-msg', 'Refreshed ' + f.name + '.', false); }
          catch (e) { setMsg('feed-msg', 'Refresh failed: ' + e.message, true); }
          loadFeeds();
        }, 'Refresh feed ' + f.name + ' now');
        if (f.enabled === false) rf.disabled = true;
        act.append(rf, pgBtn('Delete', 'secondary', () => { feedConfirmId = f.id; renderFeeds(); }, 'Delete feed ' + f.name));
      }
      tableRow(tbody, [
        f.name, el('span', s.status || 'never', 'tag ' + (s.status || 'never')),
        el('span', pgMask(f.url), 'alert-url'), f.format + (f.tlp ? ' · TLP:' + f.tlp : ''),
        s.last_fetch && s.last_fetch.indexOf('0001-') !== 0 ? fmtTime(s.last_fetch) : 'Never',
        s.added || 0, s.expired || 0, s.active || 0,
        s.error ? el('span', s.error, 'feed-err') : '—', act,
      ]);
    }
  }
  async function loadFeeds() {
    try {
      const [fl, st] = await Promise.all([pgApi('/v1/intel/feeds'), pgApi('/v1/intel/feeds/status')]);
      feedList = (fl && fl.feeds) || [];
      feedStatus = {};
      ((st && st.status) || []).forEach((x) => { feedStatus[x.id] = x; });
      renderFeeds();
      $('feed-refresh').textContent = 'updated ' + new Date().toLocaleTimeString() + ' · refreshes every 30s';
    } catch (e) { setMsg('feed-msg', 'Could not load feeds: ' + e.message, true); }
  }
  $('feed-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const name = $('feed-name').value.trim(), url = $('feed-url').value.trim();
    if (!name) { setMsg('feed-msg', 'Name is required.', true); $('feed-name').focus(); return; }
    if (!url) { setMsg('feed-msg', 'Feed URL is required.', true); $('feed-url').focus(); return; }
    const btn = $('feed-add');
    btn.disabled = true;
    try {
      await pgApi('/v1/intel/feeds', pgJSON({
        name, url, format: $('feed-format').value, tlp: $('feed-tlp').value,
        interval: parseInt($('feed-interval').value, 10) || 0, ttl_days: parseInt($('feed-ttl').value, 10) || 0,
      }));
      $('feed-name').value = ''; $('feed-url').value = '';
      setMsg('feed-msg', 'Feed added.', false);
      loadFeeds();
    } catch (err) { setMsg('feed-msg', err.message, true); }
    btn.disabled = false;
  });
  setInterval(() => { if (current === 'feeds' && !document.hidden && appVisible()) loadFeeds(); }, 30000);
  /* === end threat-intel feeds page === */

  /* === compliance evidence page === */
  let evClock = [];
  function evFmtRemaining(sec) {
    const neg = sec < 0, a = Math.abs(sec);
    const h = Math.floor(a / 3600), m = Math.floor((a % 3600) / 60), s = a % 60;
    const p = (n) => String(n).padStart(2, '0');
    return (neg ? 'overdue by ' : '') + p(h) + ':' + p(m) + ':' + p(s);
  }
  function evTick() {
    document.querySelectorAll('#ev-clock-rows [data-deadline]').forEach((n) => {
      const sec = Math.floor((Date.parse(n.getAttribute('data-deadline')) - Date.now()) / 1000);
      if (Number.isNaN(sec)) return;
      n.textContent = evFmtRemaining(sec);
      const over = sec < 0;
      n.classList.toggle('is-overdue', over);
      const tr = n.closest('tr');
      if (tr) tr.classList.toggle('ev-overdue', over);
    });
  }
  function renderEvClock() {
    const tbody = $('ev-clock-rows');
    if (!evClock.length) { listEmpty(tbody, 6, 'No open high or critical findings', 'Nothing is running against the 6-hour window right now.', '', null); return; }
    tbody.replaceChildren();
    for (const c of evClock) {
      const t = el('span', '', 'ev-clock');
      t.setAttribute('data-deadline', c.deadline);
      tableRow(tbody, [c.finding_id, c.rule, c.host, el('span', c.severity, 'tag ' + c.severity), c.status, t]);
    }
    evTick();
  }
  function renderEvControls(list) {
    const tbody = $('ev-rows');
    if (!list.length) { listEmpty(tbody, 4, 'No controls', 'This framework has no mapped controls.', '', null); return; }
    tbody.replaceChildren();
    list.forEach((c, i) => {
      const detId = 'ev-det-' + i;
      const btn = el('button', 'Details', 'secondary');
      btn.type = 'button';
      btn.setAttribute('aria-expanded', 'false');
      btn.setAttribute('aria-controls', detId);
      btn.setAttribute('aria-label', 'Show evidence for control ' + c.id);
      const tr = tableRow(tbody, [c.id, c.title, el('span', c.status, 'tag ' + c.status), btn]);
      const dr = document.createElement('tr');
      dr.id = detId; dr.hidden = true;
      const td = document.createElement('td');
      td.colSpan = 4;
      if (c.note) td.appendChild(el('p', c.note, 'hint'));
      if (c.signals && c.signals.length) td.appendChild(el('p', 'Signals: ' + c.signals.join(', '), 'hint'));
      const ev = c.evidence || {};
      const keys = Object.keys(ev).sort();
      if (keys.length) {
        const ul = el('ul', '', 'ev-counts');
        keys.forEach((k) => ul.appendChild(el('li', k + ': ' + ev[k])));
        td.appendChild(ul);
      } else td.appendChild(el('p', 'No automated evidence counts for this control; provide your own evidence.', 'hint'));
      dr.appendChild(td);
      tbody.appendChild(dr);
      btn.addEventListener('click', () => {
        const open = dr.hidden;
        dr.hidden = !open;
        btn.setAttribute('aria-expanded', open ? 'true' : 'false');
      });
      void tr;
    });
  }
  let evFwLoaded = false;
  async function loadEvScore(fw) {
    try {
      const sc = await pgApi('/v1/compliance/score?framework=' + encodeURIComponent(fw));
      if (!evFwLoaded && sc) {
        const all = await pgApi('/v1/compliance/score');
        const sel = $('ev-fw');
        const have = new Set(Array.from(sel.options).map((o) => o.value));
        ((all && all.frameworks) || []).forEach((f) => {
          if (f.id && !have.has(f.id)) { const o = document.createElement('option'); o.value = f.id; o.textContent = f.name || f.id; sel.appendChild(o); }
        });
        evFwLoaded = true;
      }
      const tbody = $('ev-score-rows');
      const list = (sc && sc.controls) || [];
      if (!list.length) { listEmpty(tbody, 5, 'No controls', 'This framework has no scored controls.', '', null); return; }
      tbody.replaceChildren();
      list.forEach((c) => tableRow(tbody, [c.id, c.title, el('span', c.status, 'tag ' + c.status), c.score == null ? 'n/a' : String(c.score), c.reason || '']));
    } catch (e) { setMsg('ev-msg', 'Could not load score: ' + e.message, true); }
  }
  async function loadEvidence() {
    const fw = $('ev-fw').value;
    loadEvScore(fw);
    $('ev-pack').href = '/v1/compliance/evidence?framework=' + encodeURIComponent(fw) + '&format=html';
    setMsg('ev-msg', '', false);
    try {
      const [ctl, clk] = await Promise.all([pgApi('/v1/compliance/controls?framework=' + encodeURIComponent(fw)), pgApi('/v1/compliance/cert-in-clock')]);
      renderEvControls((ctl && ctl.controls) || []);
      evClock = (clk && clk.incidents) || [];
      renderEvClock();
    } catch (e) { setMsg('ev-msg', 'Could not load evidence: ' + e.message, true); }
  }
  $('ev-fw').addEventListener('change', loadEvidence);
  setInterval(() => { if (current === 'evidence') evTick(); }, 1000);
  setInterval(async () => {
    if (current !== 'evidence' || document.hidden || !appVisible()) return;
    try { const clk = await pgApi('/v1/compliance/cert-in-clock'); evClock = (clk && clk.incidents) || []; renderEvClock(); } catch (_) {}
  }, 60000);
  /* === end compliance evidence page === */

  /* === ops-intel pages === */
  function pxFill(tbodyId, cols, list, title, sentence, rowFn) {
    const tbody = $(tbodyId);
    if (!list || !list.length) { listEmpty(tbody, cols, title, sentence, '', null); return; }
    tbody.replaceChildren();
    list.forEach((x) => rowFn(tbody, x));
  }
  function pxFail(tbodyId, cols, what, e) { listEmpty($(tbodyId), cols, 'Could not load ' + what, e.message, '', null); }
  function pxTime(v) { return v && !String(v).startsWith('0001') ? fmtTime(v) : '-'; }
  function pxAge(sec) {
    if (sec === undefined || sec === null) return '-';
    if (sec < 90) return sec + 's';
    if (sec < 5400) return Math.round(sec / 60) + 'm';
    return Math.round(sec / 3600) + 'h';
  }
  // Inline confirm step: swaps a button for Confirm / Cancel.
  function pxConfirm(label, prompt, confirmLabel, fn) {
    const wrap = el('span', '', 'px-confirm');
    const ask = pgBtn(label, 'secondary', () => {
      wrap.replaceChildren(el('span', prompt),
        pgBtn(confirmLabel, 'danger', async () => { wrap.replaceChildren(ask); await fn(); }),
        pgBtn('Cancel', 'secondary', () => wrap.replaceChildren(ask)));
    });
    wrap.appendChild(ask);
    return wrap;
  }
  function pxShow(id, text) { const n = $(id); n.textContent = text; n.hidden = !text; }

  /* fleet health */
  async function fhShowHost() {
    const host = $('fh-host').value.trim();
    const box = $('fh-detail');
    if (!host) { box.hidden = true; return; }
    try {
      const r = await pgApi('/v1/fleet/health/' + encodeURIComponent(host));
      const a = r.agent || {};
      const lines = [host + ' - ' + (r.enrolled ? 'enrolled' : 'not enrolled'), 'State: ' + (a.state || '-') + ', sensor: ' + (a.sensor_kind || '-') + ', findings: ' + (a.findings || 0), 'Heartbeat age: ' + pxAge(a.heartbeat_age_seconds) + ', last event age: ' + pxAge(a.event_age_seconds)];
      (r.recommendations || []).forEach((x) => lines.push('Recommendation: ' + (typeof x === 'string' ? x : JSON.stringify(x))));
      box.textContent = lines.join('\n'); box.className = 'px-pre px-detail'; box.hidden = false;
    } catch (e) { box.textContent = 'Could not load host: ' + e.message; box.className = 'px-pre px-detail'; box.hidden = false; }
  }
  async function loadFleetHealth() {
    setMsg('fh-msg', '', false);
    const mins = Math.max(1, Math.min(10080, parseInt($('fh-stale-min').value, 10) || 60));
    const [h, g, st] = await Promise.allSettled([pgApi('/v1/fleet/health'), pgApi('/v1/fleet/coverage-gaps'), pgApi('/v1/fleet/stale?minutes=' + mins)]);
    if (h.status === 'fulfilled' && h.value) {
      const r = h.value;
      $('fh-score').textContent = String(r.score ?? '-');
      pxFill('fh-factor-rows', 5, r.factors, 'No factors', 'No score factors reported.', (tb, f) => tableRow(tb, [f.name, f.weight, Math.round((f.ratio || 0) * 100) + '%', f.points, f.description]));
      pxFill('fh-agent-rows', 7, r.agents, 'No agents', 'No agents are enrolled yet.', (tb, a) => tableRow(tb, [a.host, el('span', a.state, 'tag ' + a.state), a.sensor_kind, pxAge(a.heartbeat_age_seconds), a.queued, a.findings, (a.flags || []).join(', ') || '-']));
    } else {
      $('fh-score').textContent = '-';
      const e = h.reason || new Error('empty');
      pxFail('fh-factor-rows', 5, 'fleet health', e); pxFail('fh-agent-rows', 7, 'agents', e);
      setMsg('fh-msg', 'Could not load fleet health: ' + e.message, true);
    }
    if (g.status === 'fulfilled' && g.value) {
      const r = g.value, rows = [];
      (r.shadow_hosts || []).forEach((x) => rows.push(['Shadow host (no agent)', x]));
      (r.agents_without_data || []).forEach((x) => rows.push(['Agent never reported events', x]));
      (r.agents_on_polling_sensor || []).forEach((x) => rows.push(['Polling sensor, no eBPF', x]));
      pxFill('fh-gap-rows', 2, rows, 'No coverage gaps', 'Every enrolled host reports data.', (tb, c) => tableRow(tb, c));
    } else pxFail('fh-gap-rows', 2, 'coverage gaps', g.reason);
    if (st.status === 'fulfilled' && st.value) {
      const rows = [];
      (st.value.stale || []).forEach((x) => rows.push(['Stale', typeof x === 'string' ? x : (x.host || x.id || JSON.stringify(x))]));
      (st.value.never_seen || []).forEach((x) => rows.push(['Never seen', typeof x === 'string' ? x : (x.host || x.id || JSON.stringify(x))]));
      pxFill('fh-stale-rows', 2, rows, 'No stale agents', 'All agents checked in within ' + mins + ' minutes.', (tb, c) => tableRow(tb, c));
    } else pxFail('fh-stale-rows', 2, 'stale agents', st.reason);
  }
  $('fh-refresh').addEventListener('click', loadFleetHealth);
  $('fh-detail-btn').addEventListener('click', fhShowHost);

  /* xdr */
  async function loadXdr() {
    setMsg('xdr-msg', '', false);
    const q = new URLSearchParams();
    const host = $('xdr-host').value, kind = $('xdr-kind').value, pid = $('xdr-pid').value.trim();
    if (host) q.set('host', host);
    if (kind) q.set('kind', kind);
    if (pid) q.set('pid', pid);
    const [story, edges] = await Promise.allSettled([pgApi('/v1/xdr/storyline?' + q.toString()), pgApi('/v1/xdr/edges' + (host ? '?host=' + encodeURIComponent(host) : ''))]);
    if (story.status === 'fulfilled' && story.value) {
      const sel = $('xdr-host');
      sel.replaceChildren(new Option('All hosts', ''), ...(story.value.hosts || []).map((h) => new Option(h, h)));
      sel.value = host;
      const rows = (story.value.timeline || []).slice().reverse();
      pxFill('xdr-rows', 5, rows, 'No records', 'No host or network records match.', (tb, x) => tableRow(tb, [pxTime(x.time), x.host, x.source ? x.kind + ' (' + x.source + ')' : x.kind, x.pid || '-', x.detail]));
      if (story.value.truncated) setMsg('xdr-msg', 'Showing the newest ' + story.value.count + ' of ' + story.value.total + ' records.', false);
    } else pxFail('xdr-rows', 5, 'timeline', story.reason);
    if (edges.status === 'fulfilled' && edges.value) pxFill('xdr-edge-rows', 7, edges.value.edges, 'No connections', 'No Netra flow links two known assets yet.', (tb, x) => tableRow(tb, [x.from, x.to, x.proto + '/' + x.port, x.flows, x.blocked, x.matched_by, pxTime(x.last_seen)]));
    else pxFail('xdr-edge-rows', 7, 'connections', edges.reason);
  }
  $('xdr-go').addEventListener('click', loadXdr);
  $('xdr-host').addEventListener('change', loadXdr);
  $('xdr-kind').addEventListener('change', loadXdr);

  /* prevalence */
  async function pvFirstSeen() {
    const host = $('pv-host').value.trim(), hours = parseInt($('pv-hours').value, 10) || 24;
    if (!host) { listEmpty($('pv-first-rows'), 4, 'Enter a host', 'First-seen needs a hostname.', '', null); return; }
    try {
      const r = await pgApi('/v1/prevalence/first-seen?host=' + encodeURIComponent(host) + '&hours=' + hours);
      const rows = [];
      (r.new_executables || []).forEach((x) => rows.push(['Executable', x]));
      (r.new_destinations || []).forEach((x) => rows.push(['Destination', x]));
      pxFill('pv-first-rows', 4, rows, 'Nothing new', 'No new executables or destinations on ' + host + ' in ' + hours + 'h.', (tb, x) => tableRow(tb, [x[0], x[1].value, x[1].count, pxTime(x[1].first_seen)]));
    } catch (e) { pxFail('pv-first-rows', 4, 'first-seen', e); }
  }
  async function pvBlast() {
    const host = $('pv-host').value.trim(), hours = parseInt($('pv-hours').value, 10) || 24, depth = parseInt($('pv-depth').value, 10) || 2;
    if (!host) { listEmpty($('pv-blast-rows'), 2, 'Enter a host', 'Blast radius needs a hostname.', '', null); return; }
    try {
      const r = await pgApi('/v1/graph/blast-radius?host=' + encodeURIComponent(host) + '&hours=' + hours + '&depth=' + depth);
      $('pv-blast-note').textContent = (r.nodes || []).length + ' nodes, ' + (r.edges || []).length + ' edges' + (r.truncated ? ' (truncated)' : '') + '.';
      pxFill('pv-blast-rows', 2, r.likely_affected, 'No likely-affected hosts', 'No other hosts share observed paths with ' + host + '.', (tb, x) => {
        if (typeof x === 'string') tableRow(tb, [x, '']);
        else tableRow(tb, [x.host || x.id || x.name || '-', Object.keys(x).filter((k) => k !== 'host' && k !== 'id').map((k) => k + ': ' + (typeof x[k] === 'object' ? JSON.stringify(x[k]) : x[k])).join(', ')]);
      });
    } catch (e) { pxFail('pv-blast-rows', 2, 'blast radius', e); }
  }
  async function loadPrevalence() {
    setMsg('pv-msg', '', false);
    const hours = parseInt($('pv-hours').value, 10) || 24;
    const [rare, exe] = await Promise.allSettled([pgApi('/v1/prevalence/rare?hours=' + hours), pgApi('/v1/prevalence/executables?limit=50')]);
    if (rare.status === 'fulfilled' && rare.value) pxFill('pv-rare-rows', 6, rare.value.rare, 'No rare executables', 'Nothing unusual in the last ' + hours + 'h.', (tb, x) => tableRow(tb, [x.executable, x.host_count, (x.rarity || 0).toFixed(2), x.in_findings ? 'yes' : 'no', pxTime(x.first_seen), pxTime(x.last_seen)]));
    else pxFail('pv-rare-rows', 6, 'rare executables', rare.reason);
    if (exe.status === 'fulfilled' && exe.value) pxFill('pv-exe-rows', 5, exe.value.executables, 'No executables', 'No process events have been observed yet.', (tb, x) => tableRow(tb, [x.executable, x.command_shape, x.hosts, x.events, pxTime(x.last_seen)]));
    else pxFail('pv-exe-rows', 5, 'executables', exe.reason);
  }
  $('pv-refresh').addEventListener('click', loadPrevalence);
  $('pv-first-btn').addEventListener('click', pvFirstSeen);
  $('pv-blast-btn').addEventListener('click', pvBlast);

  /* canaries */
  async function cnDelete(id) {
    try { await pgApi('/v1/deception/canaries/' + encodeURIComponent(id), { method: 'DELETE' }); setMsg('cn-msg', 'Canary deleted.', false); loadCanaries(); }
    catch (e) { setMsg('cn-msg', 'Could not delete: ' + e.message, true); }
  }
  async function loadCanaries() {
    const [c, t] = await Promise.allSettled([pgApi('/v1/deception/canaries'), pgApi('/v1/deception/trips')]);
    const names = {};
    if (c.status === 'fulfilled' && c.value) {
      (c.value.canaries || []).forEach((x) => { names[x.id] = x.name; });
      pxFill('cn-rows', 6, c.value.canaries, 'No canaries', 'Create one above to start watching for tripwire hits.', (tb, x) => {
        const place = x.placement || x.path || (x.dns_label ? x.dns_label : '') || '-';
        tableRow(tb, [x.name, x.kind, place, el('span', x.trips || 0, 'tag ' + (x.trips ? 'high' : 'low')), pxTime(x.created), pxConfirm('Delete', 'Delete ' + x.name + '?', 'Delete', () => cnDelete(x.id))]);
      });
    } else pxFail('cn-rows', 6, 'canaries', c.reason);
    if (t.status === 'fulfilled' && t.value) pxFill('cn-trip-rows', 6, t.value.trips, 'No trips', 'No canary has been touched.', (tb, x) => tableRow(tb, [pxTime(x.time), names[x.canary_id] || x.canary_id || '-', x.via, x.source_ip || '-', x.host || '-', x.finding_created ? 'yes' : 'no']));
    else pxFail('cn-trip-rows', 6, 'trips', t.reason);
  }
  async function cnCreate() {
    const body = { kind: $('cn-kind').value, name: $('cn-name').value.trim(), placement: $('cn-placement').value.trim(), owner: $('cn-owner').value.trim() };
    if (!body.name) { setMsg('cn-msg', 'Name is required.', true); return; }
    try {
      const r = await pgApi('/v1/deception/canaries', pgJSON(body));
      setMsg('cn-msg', 'Canary created.', false);
      pxShow('cn-value', r.value || r.path || r.dns_label || '');
      $('cn-name').value = '';
      loadCanaries();
    } catch (e) { setMsg('cn-msg', 'Could not create canary: ' + e.message, true); }
  }
  $('cn-create').addEventListener('click', cnCreate);

  /* governance */
  let gvClasses = [];
  function gvPolicy() {
    const days = {};
    gvClasses.forEach((c) => { const v = parseInt($('gv-ret-' + c).value, 10); if (v > 0) days[c] = v; });
    return { days };
  }
  async function gvRetention(kind) {
    try {
      if (kind === 'save') { await pgApi('/v1/governance/retention', pgJSON(gvPolicy())); setMsg('gv-ret-msg', 'Policy saved.', false); loadGovernance(); return; }
      if (kind === 'preview') { const r = await pgApi('/v1/governance/retention/preview', pgJSON(gvPolicy())); pxShow('gv-ret-out', 'Would purge:\n' + JSON.stringify(r.would_purge, null, 2)); setMsg('gv-ret-msg', 'Preview only. Nothing was deleted.', false); return; }
      const r = await pgApi('/v1/governance/retention/apply', pgJSON({ confirm: 'purge' }));
      pxShow('gv-ret-out', 'Purged:\n' + JSON.stringify(r.purged, null, 2)); setMsg('gv-ret-msg', 'Purge applied.', false); loadGovernance();
    } catch (e) { setMsg('gv-ret-msg', 'Failed: ' + e.message, true); }
  }
  async function loadGovernance() {
    setMsg('gv-msg', '', false);
    const [inv, ret, red] = await Promise.allSettled([pgApi('/v1/governance/inventory'), pgApi('/v1/governance/retention'), pgApi('/v1/governance/redaction')]);
    const days = ret.status === 'fulfilled' && ret.value ? (ret.value.days || {}) : {};
    if (inv.status === 'fulfilled' && inv.value) {
      const rows = Array.isArray(inv.value.classes) ? inv.value.classes : Object.keys(inv.value.classes || {}).map((k) => ({ name: k, ...inv.value.classes[k] }));
      pxFill('gv-inv-rows', 4, rows, 'No data classes', 'The inventory is empty.', (tb, x) => {
        const n = x.name || x.class || x.id || '-';
        tableRow(tb, [n, x.records ?? x.count ?? '-', x.bytes ?? x.approx_bytes ?? '-', days[n] || 'unlimited']);
      });
    } else { pxFail('gv-inv-rows', 4, 'inventory', inv.reason); }
    if (ret.status === 'fulfilled' && ret.value) {
      gvClasses = ret.value.classes || [];
      const box = $('gv-ret-fields'); box.replaceChildren();
      gvClasses.forEach((c) => {
        const f = el('div', '', 'field'), l = el('label', c + ' (days)'), i = document.createElement('input');
        i.className = 'input-field'; i.type = 'number'; i.min = '0'; i.id = 'gv-ret-' + c; l.htmlFor = i.id; i.value = days[c] || '';
        f.appendChild(l); f.appendChild(i); box.appendChild(f);
      });
    } else setMsg('gv-ret-msg', 'Could not load retention: ' + ret.reason.message, true);
    if (red.status === 'fulfilled' && red.value) {
      const on = !!red.value.enabled;
      $('gv-red-toggle').dataset.enabled = on ? '1' : '0';
      $('gv-red-note').textContent = 'Redaction is ' + (on ? 'on' : 'off') + ' for ' + red.value.applies_to + '. Rules: ' + (red.value.rules || []).map((r) => r.id).join(', ') + '.';
    } else $('gv-red-note').textContent = 'Could not load redaction: ' + red.reason.message;
  }
  $('gv-ret-save').addEventListener('click', () => gvRetention('save'));
  $('gv-ret-preview').addEventListener('click', () => gvRetention('preview'));
  (function () {
    const slot = $('gv-apply-slot'); slot.replaceChildren();
    slot.appendChild(pxConfirm('Apply purge', 'Permanently delete data older than the saved policy?', 'Purge now', () => gvRetention('apply')));
  })();
  $('gv-red-toggle').addEventListener('click', async () => {
    try { const r = await pgApi('/v1/governance/redaction', pgJSON({ enabled: $('gv-red-toggle').dataset.enabled !== '1' })); setMsg('gv-red-msg', 'Redaction ' + (r.enabled ? 'enabled' : 'disabled') + '.', false); loadGovernance(); }
    catch (e) { setMsg('gv-red-msg', 'Failed: ' + e.message, true); }
  });
  $('gv-red-preview').addEventListener('click', async () => {
    try { const r = await pgApi('/v1/governance/redact/preview', pgJSON({ text: $('gv-red-text').value })); pxShow('gv-red-out', r.redacted + '\n\nRules hit: ' + ((r.rules_hit || []).join(', ') || 'none')); setMsg('gv-red-msg', '', false); }
    catch (e) { setMsg('gv-red-msg', 'Failed: ' + e.message, true); }
  });
  $('gv-sub-go').addEventListener('click', async () => {
    const q = $('gv-sub-q').value.trim();
    if (!q) { setMsg('gv-sub-msg', 'Enter an identifier.', true); return; }
    try { const r = await pgApi('/v1/governance/subject?q=' + encodeURIComponent(q)); pxShow('gv-sub-out', JSON.stringify(r, null, 2)); setMsg('gv-sub-msg', '', false); }
    catch (e) { pxShow('gv-sub-out', ''); setMsg('gv-sub-msg', 'Lookup failed: ' + e.message, true); }
  });

  /* tuning and digests */
  async function tnApply(sug) {
    try { await pgApi('/v1/tuning/apply', pgJSON(sug.proposed_exclusion)); setMsg('tn-msg', 'Exclusion applied for ' + sug.rule + '.', false); loadTuning(); }
    catch (e) { setMsg('tn-msg', 'Could not apply: ' + e.message, true); }
  }
  async function tnRevert(id) {
    try { await pgApi('/v1/tuning/revert?id=' + encodeURIComponent(id), { method: 'POST' }); setMsg('tn-msg', 'Tuning reverted.', false); loadTuning(); }
    catch (e) { setMsg('tn-msg', 'Could not revert: ' + e.message, true); }
  }
  async function dgAct(kind, id) {
    try {
      if (kind === 'delete') await pgApi('/v1/digests?id=' + encodeURIComponent(id), { method: 'DELETE' });
      else { const r = await pgApi('/v1/digests/send-now?id=' + encodeURIComponent(id), { method: 'POST' }); setMsg('dg-msg', 'Send result: ' + ((r && r.status) || 'sent'), !!(r && r.error)); }
      if (kind === 'delete') setMsg('dg-msg', 'Digest deleted.', false);
      loadTuning();
    } catch (e) { setMsg('dg-msg', 'Failed: ' + e.message, true); }
  }
  async function loadTuning() {
    setMsg('tn-msg', '', false);
    const [s, h, d, dl] = await Promise.allSettled([pgApi('/v1/tuning/suggestions'), pgApi('/v1/tuning/history'), pgApi('/v1/digests'), pgApi('/v1/digests/deliveries')]);
    if (s.status === 'fulfilled' && s.value) pxFill('tn-sug-rows', 6, s.value.suggestions, 'No suggestions', 'No noisy rules over the last ' + s.value.days + ' days.', (tb, x) => {
      const act = x.proposed_exclusion ? pxConfirm('Apply', 'Suppress ' + x.proposed_exclusion.pattern + '?', 'Apply exclusion', () => tnApply(x)) : el('span', 'Review rule', 'hint');
      tableRow(tb, [x.rule, el('span', x.severity, 'tag ' + x.severity), x.hits, Math.round((x.false_positive_rate || 0) * 100) + '%', el('span', x.risk, 'tag'), act]);
    });
    else pxFail('tn-sug-rows', 6, 'suggestions', s.reason);
    if (h.status === 'fulfilled' && h.value) pxFill('tn-hist-rows', 5, h.value.history, 'No tuning applied', 'Applied exclusions appear here and can be reverted.', (tb, x) =>
      tableRow(tb, [x.rule, x.pattern, el('span', x.status, 'tag ' + (x.status === 'active' ? 'open' : 'resolved')), pxTime(x.applied_at), x.status === 'active' ? pxConfirm('Revert', 'Revert this exclusion?', 'Revert', () => tnRevert(x.id)) : '-']));
    else pxFail('tn-hist-rows', 5, 'history', h.reason);
    if (d.status === 'fulfilled' && d.value) pxFill('dg-rows', 6, d.value.digests, 'No digests', 'Create a digest above to schedule a report.', (tb, x) => {
      const acts = el('span', '', 'px-actions');
      acts.appendChild(pgBtn('Send now', 'secondary', () => dgAct('send', x.id)));
      acts.appendChild(pxConfirm('Delete', 'Delete ' + x.name + '?', 'Delete', () => dgAct('delete', x.id)));
      tableRow(tb, [x.name, x.schedule + ' ' + String(x.hour_utc).padStart(2, '0') + ':00 UTC', x.content, x.type + (x.url ? ' ' + pgMask(x.url) : '') + (x.to && x.to.length ? ' ' + x.to.length + (x.to.length === 1 ? ' recipient' : ' recipients') : ''), pxTime(x.last_run), acts]);
    });
    else pxFail('dg-rows', 6, 'digests', d.reason);
    if (dl.status === 'fulfilled' && dl.value) pxFill('dg-del-rows', 7, dl.value.deliveries, 'No deliveries', 'No digest has been sent yet.', (tb, x) => tableRow(tb, [pxTime(x.time), x.digest_id, x.trigger, x.destination_host || x.type, el('span', x.status, 'tag ' + (x.status === 'delivered' ? 'delivered' : 'failed')), x.attempts, x.error || '-']));
    else pxFail('dg-del-rows', 7, 'deliveries', dl.reason);
  }
  function dgKindFields() {
    const email = $('dg-type').value === 'email';
    $('dg-url-field').hidden = email;
    $('dg-to-field').hidden = !email;
  }
  $('dg-type').addEventListener('change', dgKindFields);
  $('dg-create').addEventListener('click', async () => {
    const body = { name: $('dg-name').value.trim(), schedule: $('dg-schedule').value, hour_utc: parseInt($('dg-hour').value, 10) || 0, content: $('dg-content').value, type: $('dg-type').value };
    if (body.type === 'email') body.to = $('dg-to').value.split(',').map((x) => x.trim()).filter(Boolean);
    else body.url = $('dg-url').value.trim();
    if (!body.name || (body.type === 'email' ? !body.to.length : !body.url)) { setMsg('dg-msg', body.type === 'email' ? 'Name and at least one recipient are required.' : 'Name and URL are required.', true); return; }
    try { await pgApi('/v1/digests', pgJSON(body)); setMsg('dg-msg', 'Digest created.', false); $('dg-name').value = ''; $('dg-url').value = ''; $('dg-to').value = ''; loadTuning(); }
    catch (e) { setMsg('dg-msg', 'Could not create digest: ' + e.message, true); }
  });
  /* === end ops-intel pages === */

  /* === itdr / vulns / cases / huntpacks / ransomware pages === */
  function rxSev(s) { return el('span', s || '-', 'tag ' + String(s || '').toLowerCase()); }
  function rxJoin(a) { return Array.isArray(a) && a.length ? a.join(', ') : '-'; }
  function rxSave(name, text, type) {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([text], { type }));
    a.download = name;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }
  async function rxText(path) {
    const res = await fetch(path, { credentials: 'same-origin' });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    return res.text();
  }

  /* identity threat detection */
  let itdrRisk = [];
  function itdrRenderRisk() {
    const only = $('itdr-priv-only').checked;
    pxFill('itdr-risk-rows', 6, itdrRisk.filter((r) => !only || r.privileged), 'No users', 'No identity activity has been observed yet.', (tb, x) =>
      tableRow(tb, [x.user, x.score, rxSev(x.level), x.privileged ? 'Yes' : 'No', x.indicators, rxJoin(x.factors)], { onClick: () => itdrTimeline(x.user) }));
  }
  async function itdrTimeline(user) {
    $('itdr-tl-title').textContent = 'User timeline: ' + user;
    try {
      const r = await pgApi('/v1/identity/itdr/timeline?user=' + encodeURIComponent(user));
      pxFill('itdr-tl-rows', 5, r && r.events, 'No events', 'No timeline entries for this user.', (tb, x) => tableRow(tb, [pxTime(x.time), x.source, x.kind, x.host || '-', x.detail]));
    } catch (e) { pxFail('itdr-tl-rows', 5, 'timeline', e); }
  }
  async function itdrIndicators() {
    const k = $('itdr-kind').value;
    try {
      const r = await pgApi('/v1/identity/itdr/indicators' + (k ? '?kind=' + encodeURIComponent(k) : ''));
      pxFill('itdr-ind-rows', 6, r, 'No indicators', 'No identity threat indicators match.', (tb, x) => tableRow(tb, [pxTime(x.time), x.kind, x.user, x.host || '-', rxSev(x.severity), x.detail]));
    } catch (e) { pxFail('itdr-ind-rows', 6, 'indicators', e); }
  }
  async function loadItdr() {
    setMsg('itdr-msg', '', false);
    const [s, r] = await Promise.allSettled([pgApi('/v1/identity/itdr/summary'), pgApi('/v1/identity/itdr/risk')]);
    if (s.status === 'fulfilled' && s.value) {
      const v = s.value;
      const kinds = Object.keys(v.by_kind || {}).map((k) => k + ' ' + v.by_kind[k]).join(', ') || 'none';
      const lv = Object.keys(v.by_risk_level || {}).map((k) => k + ' ' + v.by_risk_level[k]).join(', ') || 'none';
      $('itdr-summary').textContent = v.users + ' users, ' + v.indicators + ' indicators, ' + v.privileged_users + ' privileged. Kinds: ' + kinds + '. Risk levels: ' + lv + '. Mode: ' + v.mode + '.';
    } else $('itdr-summary').textContent = 'Could not load summary: ' + (s.reason && s.reason.message);
    if (r.status === 'fulfilled') { itdrRisk = r.value || []; itdrRenderRisk(); } else pxFail('itdr-risk-rows', 6, 'user risk', r.reason);
    itdrIndicators();
  }
  $('itdr-kind').addEventListener('change', itdrIndicators);
  $('itdr-priv-only').addEventListener('change', itdrRenderRisk);

  /* vulnerabilities and sbom */
  function vmHost() { return $('vm-host').value.trim(); }
  async function loadVulns() {
    setMsg('vm-msg', '', false);
    loadVulnFeeds();
    const h = vmHost(), q = h ? '?host=' + encodeURIComponent(h) : '';
    const [ex, top, fi, ad, sw] = await Promise.allSettled([pgApi('/v1/vulns/exposure'), pgApi('/v1/vulns/top' + q), pgApi('/v1/vulns/findings' + q), pgApi('/v1/vulns/advisories'), pgApi('/v1/vulns/software' + q)]);
    if (ex.status === 'fulfilled' && ex.value) {
      $('vm-source').textContent = 'Advisory source: ' + ex.value.advisory_source + '. Remediation is advice only.';
      pxFill('vm-exp-rows', 3, (ex.value.hosts || []).filter((x) => !h || x.host === h), 'No hosts', 'No software inventory has been collected.', (tb, x) => tableRow(tb, [x.host, x.exposure_score, x.vulnerabilities]));
    } else pxFail('vm-exp-rows', 3, 'exposure', ex.reason);
    if (top.status === 'fulfilled' && top.value) pxFill('vm-top-rows', 5, top.value.top, 'Nothing vulnerable', 'No installed package matches an advisory.', (tb, x) => tableRow(tb, [x.package, x.affected_hosts, x.max_cvss, rxJoin(x.cves), x.remediation_guidance]));
    else pxFail('vm-top-rows', 5, 'top packages', top.reason);
    if (fi.status === 'fulfilled' && fi.value) pxFill('vm-find-rows', 7, fi.value.findings, 'No findings', 'No vulnerable packages detected.', (tb, x) => tableRow(tb, [x.host, x.package, x.version, x.cve, x.cvss, x.fixed_in, x.summary]));
    else pxFail('vm-find-rows', 7, 'findings', fi.reason);
    if (ad.status === 'fulfilled' && ad.value) pxFill('vm-adv-rows', 5, ad.value.advisories, 'No advisories', 'The advisory dataset is empty.', (tb, x) => tableRow(tb, [x.cve, x.package, x.fixed_in, x.cvss, x.summary]));
    else pxFail('vm-adv-rows', 5, 'advisories', ad.reason);
    if (sw.status === 'fulfilled' && sw.value) pxFill('vm-sw-rows', 3, sw.value.software, 'No software', 'No SBOM inventory rows have been reported.', (tb, x) => tableRow(tb, [x.host, x.component, x.version]));
    else pxFail('vm-sw-rows', 3, 'software', sw.reason);
  }
  async function loadVulnFeeds() {
    try {
      const f = await pgApi('/v1/vulns/feeds/status');
      const on = (f.enabled || []).length ? f.enabled.join(', ') : 'none (sample data)';
      const last = f.last_refresh && !String(f.last_refresh).startsWith('0001') ? fmtTime(f.last_refresh) : 'never';
      $('vm-feed-note').textContent = f.note || '';
      pxFill('vm-feed-rows', 6, [f], 'No status', 'Feed status is unavailable.', (tb, x) => tableRow(tb, [x.source || '—', on, last, x.kev_count, x.osv_cached_packages, x.osv_cached_vulns]));
      const box = $('vm-feed-errors'); box.replaceChildren();
      (f.feed_errors || []).forEach((e) => { box.appendChild(el('p', String(e), 'work-msg is-error')); });
    } catch (e) { pxFail('vm-feed-rows', 6, 'feed status', e); }
  }
  $('vm-feed-refresh').addEventListener('click', async () => {
    setMsg('vm-msg', 'Refreshing feeds…', false);
    try { await pgApi('/v1/vulns/feeds/refresh', { method: 'POST' }); setMsg('vm-msg', 'Feeds refreshed.', false); loadVulns(); }
    catch (e) { setMsg('vm-msg', 'Could not refresh feeds: ' + e.message, true); }
    loadVulnFeeds();
  });
  $('vm-apply').addEventListener('click', loadVulns);
  $('vm-sbom').addEventListener('click', async () => {
    const h = vmHost();
    if (!h) { setMsg('vm-msg', 'Enter a host to download its SBOM.', true); return; }
    try { const t = await rxText('/v1/sbom/' + encodeURIComponent(h)); rxSave('sbom-' + h + '.cdx.json', t, 'application/json'); setMsg('vm-msg', 'SBOM downloaded.', false); }
    catch (e) { setMsg('vm-msg', 'Could not download SBOM: ' + e.message, true); }
  });

  /* incidents and cases */
  let csOpen = '';
  function csSla(s) {
    if (!s) return '-';
    return s.resolve_breached ? 'Resolve breached' : (s.respond_breached ? 'Respond breached' : s.resolve_remaining_minutes + ' min left');
  }
  async function csShow(id) {
    csOpen = id;
    try {
      const c = await pgApi('/v1/cases/' + encodeURIComponent(id));
      $('cs-detail').hidden = false;
      $('cs-d-title').textContent = c.id + ': ' + c.title;
      $('cs-d-meta').textContent = 'Created ' + pxTime(c.created_at) + ', updated ' + pxTime(c.updated_at) + (c.incident_id ? ', incident ' + c.incident_id : '') + (c.tags && c.tags.length ? ', tags ' + c.tags.join(', ') : '') + (c.notes ? '. Notes: ' + c.notes : '');
      $('cs-d-sla').textContent = 'Status ' + c.status + '. SLA: ' + csSla(c.sla) + (c.sla ? ' (respond due ' + pxTime(c.sla.respond_due) + ', resolve due ' + pxTime(c.sla.resolve_due) + ')' : '') + (c.resolution ? '. Resolution: ' + c.resolution : '');
      const closed = c.status === 'closed';
      if (!closed) $('cs-d-status').value = c.status;
      $('cs-d-sevsel').value = c.severity;
      $('cs-d-assignee').value = c.assignee || '';
      $('cs-d-resolution').value = c.resolution || '';
      $('cs-d-md').hidden = true;
      const slot = $('cs-d-closeslot'); slot.replaceChildren();
      if (!closed) slot.appendChild(pxConfirm('Close case', 'Close with the resolution entered?', 'Close case', csCloseCase));
      pxFill('cs-d-tl', 4, c.timeline, 'No timeline', 'Nothing recorded yet.', (tb, x) => tableRow(tb, [pxTime(x.time), x.actor, x.kind, x.detail]));
      if (typeof cwLoad === 'function') cwLoad(id);
      pxFill('cs-d-cm', 3, c.comments, 'No comments', 'Add the first comment below.', (tb, x) => tableRow(tb, [pxTime(x.time), x.author, x.text]));
    } catch (e) { setMsg('cs-msg', 'Could not load case: ' + e.message, true); }
  }
  async function csPatch(body, okMsg) {
    try {
      await pgApi('/v1/cases/' + encodeURIComponent(csOpen), { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
      setMsg('cs-msg', okMsg, false); await csShow(csOpen); loadCases();
    } catch (e) { setMsg('cs-msg', 'Update failed: ' + e.message, true); }
  }
  async function csCloseCase() {
    const res = $('cs-d-resolution').value.trim();
    if (!res) { setMsg('cs-msg', 'A resolution is required to close a case.', true); return; }
    await csPatch({ status: 'closed', resolution: res }, 'Case closed.');
  }
  async function csOpenFromIncident(inc) {
    try {
      const c = await pgApi('/v1/cases', pgJSON({ incident_id: inc.id, severity: inc.severity, finding_ids: inc.finding_ids }));
      setMsg('cs-msg', 'Case ' + c.id + ' created.', false); loadCases(); csShow(c.id);
    } catch (e) { setMsg('cs-msg', 'Could not create case: ' + e.message, true); }
  }
  async function loadCases() {
    const f = $('cs-filter').value;
    const [inc, cs] = await Promise.allSettled([pgApi('/v1/incidents/correlated'), pgApi('/v1/cases' + (f ? '?status=' + encodeURIComponent(f) : ''))]);
    if (inc.status === 'fulfilled') pxFill('cs-inc-rows', 7, inc.value, 'No correlated incidents', 'Findings have not clustered into incidents.', (tb, x) =>
      tableRow(tb, [x.id, rxSev(x.severity), rxJoin(x.hosts), rxJoin(x.techniques), x.count, pxTime(x.start) + ' to ' + pxTime(x.end),
        x.case_id ? pgBtn(x.case_id, 'secondary', () => csShow(x.case_id)) : pgBtn('Open case', 'secondary', () => csOpenFromIncident(x))]));
    else pxFail('cs-inc-rows', 7, 'incidents', inc.reason);
    if (cs.status === 'fulfilled') pxFill('cs-rows', 7, cs.value, 'No cases', 'Create a case above or from an incident.', (tb, x) =>
      tableRow(tb, [x.id, x.title, rxSev(x.severity), statusTag(x.status), x.assignee || '-', csSla(x.sla), pxTime(x.updated_at)], { onClick: () => csShow(x.id) }));
    else pxFail('cs-rows', 7, 'cases', cs.reason);
  }
  $('cs-filter').addEventListener('change', loadCases);
  $('cs-create').addEventListener('click', async () => {
    const title = $('cs-title').value.trim();
    if (!title) { setMsg('cs-msg', 'Title is required.', true); return; }
    try {
      const c = await pgApi('/v1/cases', pgJSON({ title, severity: $('cs-sev').value, assignee: $('cs-assignee').value.trim(), notes: $('cs-notes').value.trim() }));
      $('cs-title').value = ''; $('cs-notes').value = '';
      setMsg('cs-msg', 'Case ' + c.id + ' created.', false); loadCases(); csShow(c.id);
    } catch (e) { setMsg('cs-msg', 'Could not create case: ' + e.message, true); }
  });
  $('cs-d-save').addEventListener('click', () => csPatch({ status: $('cs-d-status').value, severity: $('cs-d-sevsel').value, assignee: $('cs-d-assignee').value.trim() }, 'Case updated.'));
  $('cs-d-close').addEventListener('click', () => { $('cs-detail').hidden = true; csOpen = ''; });
  $('cs-d-addcm').addEventListener('click', async () => {
    const text = $('cs-d-comment').value.trim();
    if (!text || !csOpen) { setMsg('cs-msg', 'Enter a comment.', true); return; }
    try { await pgApi('/v1/cases/' + encodeURIComponent(csOpen) + '/comments', pgJSON({ text })); $('cs-d-comment').value = ''; setMsg('cs-msg', 'Comment added.', false); csShow(csOpen); }
    catch (e) { setMsg('cs-msg', 'Could not add comment: ' + e.message, true); }
  });
  $('cs-d-export').addEventListener('click', async () => {
    if (!csOpen) return;
    try { const t = await rxText('/v1/cases/' + encodeURIComponent(csOpen) + '/export'); pxShow('cs-d-md', t); rxSave(csOpen + '.md', t, 'text/markdown'); }
    catch (e) { setMsg('cs-msg', 'Export failed: ' + e.message, true); }
  });

  /* hunt packs */
  async function hpRun(id) {
    try { const r = await pgApi('/v1/hunts/packs/' + encodeURIComponent(id) + '/run', { method: 'POST' }); setMsg('hp-msg', r.name + ': ' + r.total + ' hits (' + r.finding_hits + ' findings, ' + r.event_hits + ' events).', false); loadHuntPacks(); }
    catch (e) { setMsg('hp-msg', 'Run failed: ' + e.message, true); }
  }
  async function hpSchedule(id, sec) {
    try { await pgApi('/v1/hunts/schedules', pgJSON({ pack_id: id, interval_sec: sec })); setMsg('hp-msg', 'Schedule created.', false); loadHuntPacks(); }
    catch (e) { setMsg('hp-msg', 'Could not schedule: ' + e.message, true); }
  }
  async function hpUnschedule(id) {
    try { await pgApi('/v1/hunts/schedules?id=' + encodeURIComponent(id), { method: 'DELETE' }); setMsg('hp-msg', 'Schedule deleted.', false); loadHuntPacks(); }
    catch (e) { setMsg('hp-msg', 'Could not delete: ' + e.message, true); }
  }
  async function loadHuntPacks() {
    const [p, s, h, r] = await Promise.allSettled([pgApi('/v1/hunts/packs'), pgApi('/v1/hunts/schedules'), pgApi('/v1/hunts/history'), pgApi('/v1/devices/removable')]);
    if (p.status === 'fulfilled' && p.value) pxFill('hp-pack-rows', 5, p.value.packs, 'No packs', 'No hunt packs are defined.', (tb, x) => {
      const acts = el('span', '', 'px-actions');
      acts.appendChild(pgBtn('Run', 'secondary', () => hpRun(x.id)));
      const sel = document.createElement('select'); sel.className = 'select-field'; sel.setAttribute('aria-label', 'Schedule interval for ' + x.name);
      [['300', 'Every 5 min'], ['3600', 'Hourly'], ['86400', 'Daily']].forEach((o) => { const op = el('option', o[1]); op.value = o[0]; sel.appendChild(op); });
      acts.appendChild(sel);
      acts.appendChild(pgBtn('Schedule', 'secondary', () => hpSchedule(x.id, parseInt(sel.value, 10))));
      tableRow(tb, [x.name, x.technique, x.tactic, rxJoin(x.terms), acts]);
    });
    else pxFail('hp-pack-rows', 5, 'packs', p.reason);
    if (s.status === 'fulfilled' && s.value) pxFill('hp-sch-rows', 5, s.value.schedules, 'No schedules', 'Schedule a pack from the table above.', (tb, x) =>
      tableRow(tb, [x.id, x.pack_id, x.interval_sec + 's', pxTime(x.last_run), pxConfirm('Delete', 'Delete ' + x.id + '?', 'Delete', () => hpUnschedule(x.id))]));
    else pxFail('hp-sch-rows', 5, 'schedules', s.reason);
    if (h.status === 'fulfilled' && h.value) pxFill('hp-hist-rows', 7, (h.value.history || []).slice().reverse(), 'No hunts run', 'Run a pack to see results here.', (tb, x) =>
      tableRow(tb, [pxTime(x.time), x.name, x.technique, x.finding_hits, x.event_hits, x.total, rxJoin(x.hosts)]));
    else pxFail('hp-hist-rows', 7, 'history', h.reason);
    if (r.status === 'fulfilled' && r.value) {
      const v = r.value;
      $('hp-rem-sum').textContent = (v.events || 0) + ' removable-media events across ' + (v.hosts || []).length + ' hosts. New devices: ' + rxJoin(v.new_devices) + '. ' + (v.note || '');
      pxFill('hp-rem-rows', 2, Object.keys(v.by_host || {}).map((k) => ({ host: k, n: v.by_host[k] })), 'No removable media', 'No removable-media activity observed.', (tb, x) => tableRow(tb, [x.host, x.n]));
    } else { $('hp-rem-sum').textContent = 'Could not load removable media: ' + (r.reason && r.reason.message); pxFail('hp-rem-rows', 2, 'removable media', r.reason); }
  }
  $('hp-runall').addEventListener('click', async () => {
    try { const r = await pgApi('/v1/hunts/run-all', { method: 'POST' }); setMsg('hp-msg', r.packs_run + ' packs run, ' + r.packs_with_hits + ' with hits.', false); loadHuntPacks(); }
    catch (e) { setMsg('hp-msg', 'Run failed: ' + e.message, true); }
  });

  /* ransomware and workload risk */
  function rwInds(list) { return (list || []).length ? list.map((i) => i.kind).join(', ') : '-'; }
  async function rwHost(host) {
    $('rw-host-title').textContent = 'Host timeline: ' + host;
    try {
      const r = await pgApi('/v1/ransomware/host/' + encodeURIComponent(host));
      pxFill('rw-host-rows', 4, r && r.timeline, 'No indicators', 'No ransomware indicators for this host.', (tb, x) => tableRow(tb, [pxTime(x.time), x.kind, x.weight, x.detail]));
    } catch (e) { pxFail('rw-host-rows', 4, 'host timeline', e); }
  }
  async function loadRansomware() {
    setMsg('rw-msg', '', false);
    const [r, c, l] = await Promise.allSettled([pgApi('/v1/ransomware/risk'), pgApi('/v1/containers/risk'), pgApi('/v1/lateral/edges')]);
    if (r.status === 'fulfilled' && r.value) pxFill('rw-risk-rows', 4, r.value.hosts, 'No ransomware risk', 'No host shows ransomware indicators.', (tb, x) =>
      tableRow(tb, [x.host, x.score, rxSev(x.level), (x.timeline || []).length], { onClick: () => rwHost(x.host) }));
    else pxFail('rw-risk-rows', 4, 'ransomware risk', r.reason);
    if (c.status === 'fulfilled' && c.value) pxFill('rw-ctr-rows', 4, c.value.hosts, 'No container risk', 'No container posture issues observed.', (tb, x) => tableRow(tb, [x.host, x.score, rxSev(x.level), rwInds(x.indicators)]));
    else pxFail('rw-ctr-rows', 4, 'container risk', c.reason);
    if (l.status === 'fulfilled' && l.value) pxFill('rw-lat-rows', 5, l.value.edges, 'No lateral edges', 'No remote logon edges between hosts.', (tb, x) => tableRow(tb, [x.source, x.target, x.protocol, x.count, pxTime(x.last)]));
    else pxFail('rw-lat-rows', 5, 'lateral edges', l.reason);
  }
  /* === end itdr / vulns / cases / huntpacks / ransomware pages === */

  /* === content library page === */
  let clTimer = 0;
  const clLoaded = {};
  function clList(a) { return Array.isArray(a) && a.length ? a.join(', ') : '-'; }
  function clOpts(sel, values) {
    const cur = sel.value;
    while (sel.options.length > 1) sel.remove(1);
    values.forEach((v) => { const o = document.createElement('option'); o.value = v; o.textContent = v; sel.appendChild(o); });
    sel.value = cur;
  }
  function clTab(name) {
    document.querySelectorAll('#cl-tabs [data-cl-tab]').forEach((b) => b.setAttribute('aria-selected', b.getAttribute('data-cl-tab') === name ? 'true' : 'false'));
    document.querySelectorAll('.cl-pane').forEach((p) => { p.hidden = p.id !== 'cl-pane-' + name; });
    if (clLoaded[name]) return;
    const fn = { coverage: clCoverage, packs: clPacks, queries: clQueries, guidance: clGuidance, reports: clReports }[name];
    if (fn) fn();
  }
  async function clRulesLoad() {
    const p = new URLSearchParams();
    [['q', 'cl-q'], ['tactic', 'cl-tactic'], ['os', 'cl-os'], ['event_type', 'cl-etype'], ['severity', 'cl-sev'], ['batch', 'cl-batch']].forEach(([k, id]) => { const v = $(id).value.trim(); if (v) p.set(k, v); });
    try {
      const r = await pgApi('/v1/content/rules' + (p.toString() ? '?' + p.toString() : ''));
      const rules = (r && r.rules) || [];
      $('cl-count').textContent = rules.length + ' rule' + (rules.length === 1 ? '' : 's') + ' match' + (rules.length > 500 ? ' (showing the first 500)' : '') + '.';
      pxFill('cl-rule-rows', 6, rules.slice(0, 500), 'No rules', 'No content rules match these filters.', (tb, x) =>
        tableRow(tb, [x.name || x.id, rxSev(x.severity), x.tactic, x.technique, x.os, x.event_type], { onClick: () => clDetail(x.id) }));
    } catch (e) { pxFail('cl-rule-rows', 6, 'content rules', e); }
  }
  function clEvent(ev) {
    const d = el('details', '', 'cl-sample');
    d.appendChild(el('summary', (ev && (ev.type || ev.event_type)) || 'sample'));
    d.appendChild(el('pre', JSON.stringify(ev, null, 2), 'px-pre'));
    return d;
  }
  async function clDetail(id) {
    try {
      const r = await pgApi('/v1/content/rules/' + encodeURIComponent(id));
      $('cl-detail').hidden = false;
      $('cl-d-title').textContent = (r.name || r.id) + ' (' + r.id + ')';
      $('cl-d-desc').textContent = r.description || '';
      $('cl-d-meta').textContent = [r.severity, r.tactic, r.technique + (r.technique_name ? ' ' + r.technique_name : ''), r.os, r.event_type, r.batch || '', clList(r.tags)].join(' · ');
      $('cl-d-match').textContent = JSON.stringify(r.match, null, 2);
      const box = $('cl-d-tests');
      box.replaceChildren();
      const t = r.tests || {};
      [['Positive (must match)', t.positive], ['Negative (must not match)', t.negative]].forEach(([label, arr]) => {
        box.appendChild(el('p', label + ': ' + (arr || []).length, 'hint'));
        (arr || []).forEach((ev) => box.appendChild(clEvent(ev)));
      });
      if (!t.positive && !t.negative) box.appendChild(el('p', 'This rule ships no test samples.', 'hint'));
      $('cl-detail').scrollIntoView({ block: 'nearest' });
    } catch (e) { setMsg('cl-msg', 'Could not load rule: ' + e.message, true); }
  }
  async function clCoverage() {
    try {
      const c = await pgApi('/v1/content/coverage');
      clLoaded.coverage = true;
      $('cl-cov-sum').textContent = c.total_rules + ' rules (' + c.active_rules + ' active) covering ' + c.techniques_covered_count + ' techniques. Mode: ' + c.mode + '.';
      const total = c.total_rules || 1;
      const sorted = (m) => Object.keys(m || {}).sort((a, b) => m[b] - m[a] || a.localeCompare(b));
      pxFill('cl-cov-tactic', 3, sorted(c.by_tactic), 'No coverage', 'No content loaded.', (tb, k) => tableRow(tb, [k, c.by_tactic[k], Math.round(100 * c.by_tactic[k] / total) + '%']));
      pxFill('cl-cov-tech', 2, sorted(c.by_technique), 'No coverage', 'No content loaded.', (tb, k) => tableRow(tb, [k, c.by_technique[k]]));
      const other = [];
      [['severity', c.by_severity], ['os', c.by_os], ['event type', c.by_event_type], ['batch', c.by_batch]].forEach(([d, m]) => sorted(m).forEach((k) => other.push([d, k, m[k]])));
      pxFill('cl-cov-other', 3, other, 'No coverage', 'No content loaded.', (tb, x) => tableRow(tb, x));
    } catch (e) { $('cl-cov-sum').textContent = 'Could not load coverage: ' + e.message; }
  }
  async function clPacks() {
    try {
      const r = await pgApi('/v1/hunts/packs');
      clLoaded.packs = true;
      pxFill('cl-pack-rows', 4, r && r.packs, 'No hunt packs', 'No hunt packs are available.', (tb, x) => tableRow(tb, [x.name, x.technique, x.tactic, clList(x.terms)]));
    } catch (e) { pxFail('cl-pack-rows', 4, 'hunt packs', e); }
  }
  async function clQueries() {
    const q = $('cl-qq').value.trim();
    try {
      const r = await pgApi('/v1/queries/library' + (q ? '?q=' + encodeURIComponent(q) : ''));
      clLoaded.queries = true;
      pxFill('cl-query-rows', 4, r && r.queries, 'No queries', 'No library queries match.', (tb, x) => tableRow(tb, [x.name, x.tactic, x.language, x.query]));
    } catch (e) { pxFail('cl-query-rows', 4, 'queries', e); }
  }
  async function clGuidance() {
    const q = $('cl-gq').value.trim();
    try {
      const r = await pgApi('/v1/guidance' + (q ? '?q=' + encodeURIComponent(q) : ''));
      clLoaded.guidance = true;
      pxFill('cl-guid-rows', 3, r && r.entries, 'No guidance', 'No guidance entries match.', (tb, x) => tableRow(tb, [x.title, x.kind, x.what_it_means], { onClick: () => clGuidDetail(x) }));
    } catch (e) { pxFail('cl-guid-rows', 3, 'guidance', e); }
  }
  function clGuidDetail(x) {
    $('cl-g-detail').hidden = false;
    $('cl-g-title').textContent = x.title;
    const b = $('cl-g-body');
    b.replaceChildren();
    [['Why it matters', x.why_it_matters], ['False positives', x.false_positive_notes]].forEach(([h, v]) => { if (v) { b.appendChild(el('h4', h)); b.appendChild(el('p', v, 'hint')); } });
    [['How to investigate', x.how_to_investigate], ['How to remediate', x.how_to_remediate]].forEach(([h, arr]) => {
      if (arr && arr.length) { b.appendChild(el('h4', h)); const ul = el('ul'); arr.forEach((i) => ul.appendChild(el('li', i))); b.appendChild(ul); }
    });
    b.appendChild(el('p', 'Advisory only. Kavach does not act on these steps.', 'hint'));
  }
  async function clReports() {
    try {
      const r = await pgApi('/v1/reports/templates');
      clLoaded.reports = true;
      pxFill('cl-rep-rows', 3, r, 'No templates', 'No report templates are available.', (tb, x) => tableRow(tb, [x.title, x.audience, x.summary]));
    } catch (e) { pxFail('cl-rep-rows', 3, 'report templates', e); }
  }
  async function loadContent() {
    setMsg('cl-msg', '', false);
    try {
      const c = await pgApi('/v1/content/coverage');
      clOpts($('cl-tactic'), Object.keys(c.by_tactic || {}).sort());
      clOpts($('cl-etype'), Object.keys(c.by_event_type || {}).sort());
      clOpts($('cl-batch'), Object.keys(c.by_batch || {}).sort());
    } catch (_) {}
    clRulesLoad();
  }
  ['cl-tactic', 'cl-os', 'cl-etype', 'cl-sev', 'cl-batch'].forEach((id) => $(id).addEventListener('change', clRulesLoad));
  $('cl-q').addEventListener('input', () => { clearTimeout(clTimer); clTimer = setTimeout(clRulesLoad, 250); });
  $('cl-qq').addEventListener('input', () => { clearTimeout(clTimer); clTimer = setTimeout(clQueries, 250); });
  $('cl-gq').addEventListener('input', () => { clearTimeout(clTimer); clTimer = setTimeout(clGuidance, 250); });
  document.querySelectorAll('#cl-tabs [data-cl-tab]').forEach((b) => b.addEventListener('click', () => clTab(b.getAttribute('data-cl-tab'))));
  /* === end content library page === */

  /* === adversaries / rule health / export pages === */
  /* adversaries */
  let advTimer = 0, advRank = null;
  function advCovTag(st) { return el('span', st, 'tag ' + (st === 'exact' ? 'online' : st === 'related' ? 'pending' : 'failed')); }
  async function loadAdversaries() {
    setMsg('adv-msg', '', false);
    listEmpty($('adv-rows'), 5, 'Loading', 'Fetching adversary profiles.', '', null);
    const qs = new URLSearchParams();
    const k = $('adv-kind').value, t = $('adv-tech').value.trim(), q = $('adv-q').value.trim();
    if (k) qs.set('kind', k);
    if (t) qs.set('technique', t);
    if (q) qs.set('q', q);
    try {
      const r = await pgApi('/v1/adversaries' + (qs.toString() ? '?' + qs : ''));
      if (r.note) $('adv-note').textContent = r.note;
      $('adv-count').textContent = (r.count || 0) + (r.count === 1 ? ' adversary' : ' adversaries');
      pxFill('adv-rows', 5, r.adversaries, 'No adversaries', 'No profile matches these filters.', (tb, x) =>
        tableRow(tb, [x.name, x.kind, x.attributed_origin || '-', x.confidence, (x.techniques || []).length], { onClick: () => advOpen(x.id) }));
    } catch (e) { $('adv-count').textContent = ''; pxFail('adv-rows', 5, 'adversaries', e); }
  }
  async function advOpen(id) {
    const box = $('adv-detail'); box.hidden = false;
    $('adv-d-title').textContent = 'Loading…';
    try {
      const r = await pgApi('/v1/adversaries/' + encodeURIComponent(id));
      const p = r.profile || {}, c = r.coverage || {};
      $('adv-d-title').textContent = p.name || id;
      const m = $('adv-d-meta'); m.replaceChildren();
      [['Kind', p.kind], ['Origin', p.attributed_origin || '-'], ['Motivation', p.motivation], ['Confidence', p.confidence]].forEach((kv) => m.appendChild(el('span', kv[0] + ': ' + kv[1])));
      $('adv-d-aliases').textContent = 'Aliases: ' + rxJoin(p.aliases);
      $('adv-d-targets').textContent = 'Targets: ' + (p.targets || '-');
      const src = $('adv-d-sources'); src.replaceChildren();
      (p.sources || []).forEach((s) => {
        const li = document.createElement('li');
        if (/^https:\/\//.test(s.url || '')) { const a = el('a', s.title, 'apple-text-link'); a.href = s.url; a.target = '_blank'; a.rel = 'noopener noreferrer'; li.appendChild(a); }
        else li.textContent = s.title;
        src.appendChild(li);
      });
      $('adv-d-sum').textContent = (c.coverage_pct || 0) + '% covered (' + (c.exact || 0) + ' exact, ' + (c.related || 0) + ' related, ' + (c.gaps || []).length + ' gaps) of ' + (c.total || 0) + ' techniques; ' + (c.observed_hits || 0) + ' observed hits. Coverage is the ability to observe, not detection of this actor.';
      pxFill('adv-d-tech', 4, c.techniques, 'No techniques', 'This profile lists no techniques.', (tb, x) => tableRow(tb, [x.technique, advCovTag(x.status), rxJoin(x.rules), x.hits]));
      box.focus();
    } catch (e) { $('adv-d-title').textContent = 'Could not load ' + id; setMsg('adv-msg', 'Could not load profile: ' + e.message, true); }
  }
  async function advLoadRank() {
    listEmpty($('adv-rank-rows'), 7, 'Loading', 'Fetching coverage ranking.', '', null);
    try {
      if (!advRank) advRank = await pgApi('/v1/adversaries/coverage');
      if (advRank.note) $('adv-note').textContent = advRank.note;
      pxFill('adv-rank-rows', 7, advRank[$('adv-rank-by').value], 'No adversaries', 'No profiles are loaded.', (tb, x) =>
        tableRow(tb, [x.name, x.kind, x.coverage_pct + '%', x.exact, x.related, (x.gaps || []).length, x.observed_hits], { onClick: () => { advTab('list'); advOpen(x.id); } }));
    } catch (e) { advRank = null; pxFail('adv-rank-rows', 7, 'ranking', e); }
  }
  function advTab(name) {
    document.querySelectorAll('#adv-tabs [data-adv-tab]').forEach((b) => b.setAttribute('aria-selected', b.getAttribute('data-adv-tab') === name ? 'true' : 'false'));
    $('adv-pane-list').hidden = name !== 'list';
    $('adv-pane-rank').hidden = name !== 'rank';
    if (name === 'rank') advLoadRank();
  }
  document.querySelectorAll('#adv-tabs [data-adv-tab]').forEach((b) => b.addEventListener('click', () => advTab(b.getAttribute('data-adv-tab'))));
  $('adv-kind').addEventListener('change', loadAdversaries);
  ['adv-q', 'adv-tech'].forEach((id) => $(id).addEventListener('input', () => { clearTimeout(advTimer); advTimer = setTimeout(loadAdversaries, 300); }));
  $('adv-rank-by').addEventListener('change', advLoadRank);

  /* rule health */
  let rhRows = [], rhOpen = '', rhPending = '', rhTotal = 0, rhThr = 0;
  async function loadRuleHealth() {
    setMsg('rh-msg', '', false);
    listEmpty($('rh-rows'), 10, 'Loading', 'Computing rule health.', '', null);
    const qs = new URLSearchParams({ limit: '200' });
    if ($('rh-state').value) qs.set('state', $('rh-state').value);
    if ($('rh-source').value) qs.set('source', $('rh-source').value);
    if ($('rh-flag').value === 'silent') qs.set('silent', '1');
    if ($('rh-flag').value === 'noisy') qs.set('noisy', '1');
    try {
      const r = await pgApi('/v1/rules/health?' + qs);
      rhRows = r.rules || [];
      rhTotal = r.count || 0; rhThr = r.noisy_threshold || 0;
      rhRender();
    } catch (e) { $('rh-count').textContent = ''; pxFail('rh-rows', 10, 'rule health', e); }
  }
  function rhRender() {
    const q = $('rh-q').value.trim().toLowerCase(), key = $('rh-sort').value;
    const list = rhRows.filter((x) => !q || (x.rule + ' ' + (x.name || '')).toLowerCase().includes(q));
    list.sort((a, b) => key === 'rule' ? a.rule.localeCompare(b.rule) : (b[key] || 0) - (a[key] || 0));
    $('rh-count').textContent = list.length + ' shown of ' + rhTotal + ' rules' + (rhThr ? '. Noisy at score ' + rhThr + ' or higher.' : '');
    pxFill('rh-rows', 10, list, 'No rules', 'No rule matches these filters.', (tb, x) =>
      tableRow(tb, [x.name ? x.rule + ' (' + x.name + ')' : x.rule, el('span', x.state, 'tag ' + (x.state === 'production' ? 'online' : x.state === 'retired' ? 'false_positive' : 'pending')), x.hits_24h, x.hits_7d, x.hits_30d, x.distinct_hosts_30d,
        x.trend, x.noisy_score + (x.noisy ? ' (noisy)' : ''), x.silent ? 'Silent' : '-', x.shadow_hits], { onClick: () => rhShow(x.rule) }));
  }
  async function rhShow(id) {
    rhOpen = id; $('rh-confirm').hidden = true;
    const box = $('rh-detail'); box.hidden = false;
    $('rh-d-title').textContent = id;
    $('rh-d-chain').textContent = 'Loading history…';
    listEmpty($('rh-d-hist'), 5, 'Loading', 'Fetching change history.', '', null);
    const row = rhRows.find((x) => x.rule === id);
    const m = $('rh-d-meta'); m.replaceChildren();
    if (row) {
      [['State', row.state], ['Source', row.source], ['Severity', row.severity || '-'], ['Last fired', pxTime(row.last_fired)], ['Shadow hits', row.shadow_hits]].forEach((kv) => m.appendChild(el('span', kv[0] + ': ' + kv[1])));
      $('rh-new-state').value = row.state;
    }
    box.focus();
    try {
      const h = await pgApi('/v1/rules/history/' + encodeURIComponent(id));
      $('rh-d-chain').textContent = h.chain_ok ? 'Hash chain verified (chain_ok: true).' : 'Hash chain broken at seq ' + h.broken_at_seq + ' (chain_ok: false). The history may have been altered.';
      $('rh-d-chain').classList.toggle('is-error', !h.chain_ok);
      pxFill('rh-d-hist', 5, (h.entries || []).slice().reverse(), 'No history', 'No changes are recorded for this rule.', (tb, x) => tableRow(tb, [x.seq, pxTime(x.time), x.actor, x.action, el('span', x.detail, 'nx-mono')]));
    } catch (e) { $('rh-d-chain').textContent = ''; pxFail('rh-d-hist', 5, 'history', e); }
  }
  $('rh-apply').addEventListener('click', () => {
    if (!rhOpen) return;
    rhPending = $('rh-new-state').value;
    const extra = rhPending === 'testing' ? ' Testing is shadow mode: hits are kept as shadow findings and hidden from the main list. Kavach remains observation-only.' : '';
    $('rh-confirm-text').textContent = 'Change ' + rhOpen + ' to ' + rhPending + '?' + extra;
    $('rh-confirm').hidden = false;
    $('rh-confirm-yes').focus();
  });
  $('rh-confirm-no').addEventListener('click', () => { $('rh-confirm').hidden = true; $('rh-apply').focus(); });
  $('rh-confirm-yes').addEventListener('click', async () => {
    const id = rhOpen, state = rhPending;
    $('rh-confirm').hidden = true;
    setMsg('rh-msg', 'Saving…', false);
    try {
      await pgApi('/v1/rules/lifecycle/' + encodeURIComponent(id), { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ state, note: $('rh-new-note').value.trim() }) });
      setMsg('rh-msg', id + ' is now ' + state + '.', false);
      await loadRuleHealth();
      rhShow(id);
    } catch (e) { setMsg('rh-msg', 'Could not change lifecycle (administrator required): ' + e.message, true); }
  });
  ['rh-state', 'rh-source', 'rh-flag'].forEach((id) => $(id).addEventListener('change', loadRuleHealth));
  $('rh-sort').addEventListener('change', rhRender);
  $('rh-q').addEventListener('input', rhRender);

  /* export */
  let exNext = '';
  function exSiem() { return !['stix', 'attack-layer'].includes($('ex-format').value); }
  function exUrl(limit) {
    const f = $('ex-format').value;
    if (f === 'stix') return '/v1/export/iocs?format=stix';
    if (f === 'attack-layer') return '/v1/export/attack-layer';
    const qs = new URLSearchParams({ format: f, kind: $('ex-kind').value, limit: String(limit) });
    [['severity', 'ex-sev'], ['host', 'ex-host'], ['rule', 'ex-rule'], ['since', 'ex-since'], ['cursor', 'ex-cursor']].forEach((p) => { const v = $(p[1]).value.trim(); if (v) qs.set(p[0], v); });
    return '/v1/export/findings?' + qs;
  }
  function exSync() {
    const siem = exSiem();
    ['ex-kind', 'ex-sev', 'ex-host', 'ex-rule', 'ex-since', 'ex-limit', 'ex-cursor'].forEach((id) => { $(id).disabled = !siem; });
    $('ex-warn').textContent = siem && $('ex-kind').value === 'events'
      ? 'You selected raw events. Event exports skip data-governance redaction and may contain sensitive telemetry.'
      : 'Event exports skip data-governance redaction. Finding exports follow the active governance policy. Handle event exports as raw telemetry.';
  }
  function loadExportPage() { exSync(); }
  async function exFetch(limit) {
    const res = await fetch(exUrl(limit), { credentials: 'same-origin' });
    if (!res.ok) { let t = ''; try { t = (await res.text()).trim(); } catch (_) {} throw new Error(t && t.length < 300 ? t : 'HTTP ' + res.status); }
    return { text: await res.text(), count: res.headers.get('X-Kavach-Count'), next: res.headers.get('X-Kavach-Next-Cursor'), ct: res.headers.get('content-type') || '' };
  }
  function exHeaders(r) {
    const m = $('ex-hdrs'); m.replaceChildren();
    if (!exSiem()) { m.appendChild(el('span', 'No cursor for this format.')); exNext = ''; $('ex-usecur').disabled = true; return; }
    m.appendChild(el('span', 'X-Kavach-Count: ' + (r.count === null ? '-' : r.count)));
    m.appendChild(el('span', 'X-Kavach-Next-Cursor: ' + (r.next || '(none)'), 'nx-mono'));
    exNext = r.next || '';
    $('ex-usecur').disabled = !exNext;
  }
  $('ex-preview').addEventListener('click', async () => {
    setMsg('ex-msg', 'Loading preview…', false);
    $('ex-out').textContent = '';
    try {
      const r = await exFetch(5);
      const f = $('ex-format').value;
      let out;
      if (f === 'stix') { const b = JSON.parse(r.text); out = JSON.stringify(Object.assign({}, b, { objects: (b.objects || []).slice(0, 5) }), null, 2); }
      else if (f === 'attack-layer') { const b = JSON.parse(r.text); out = JSON.stringify(Object.assign({}, b, { techniques: (b.techniques || []).slice(0, 5) }), null, 2); }
      else out = r.text.split('\n').filter(Boolean).slice(0, 5).join('\n');
      $('ex-out').textContent = out || 'No records match these filters.';
      exHeaders(r);
      setMsg('ex-msg', out ? 'Preview ready.' : 'No records.', false);
    } catch (e) { setMsg('ex-msg', 'Could not preview: ' + e.message, true); }
  });
  $('ex-download').addEventListener('click', async () => {
    const lim = parseInt($('ex-limit').value, 10);
    if (exSiem() && !(lim >= 1 && lim <= 10000)) { setMsg('ex-msg', 'Limit must be 1 to 10000.', true); return; }
    setMsg('ex-msg', 'Preparing download…', false);
    try {
      const r = await exFetch(lim || 1000);
      const f = $('ex-format').value;
      const ext = f === 'cef' || f === 'leef' ? 'log' : (exSiem() ? 'ndjson' : 'json');
      rxSave('kavach-' + f + (exSiem() ? '-' + $('ex-kind').value : '') + '.' + ext, r.text, r.ct || 'text/plain');
      exHeaders(r);
      setMsg('ex-msg', 'Downloaded' + (r.count ? ' ' + r.count + ' records' : '') + '.', false);
    } catch (e) { setMsg('ex-msg', 'Could not download: ' + e.message, true); }
  });
  $('ex-usecur').addEventListener('click', () => { if (exNext) { $('ex-cursor').value = exNext; setMsg('ex-msg', 'Cursor set. Preview or download to get newer records.', false); } });
  ['ex-format', 'ex-kind'].forEach((id) => $(id).addEventListener('change', exSync));
  /* === end adversaries / rule health / export pages === */


  /* === console usability: table sort / columns / export, saved views === */
  const tblState = new WeakMap();
  const SKIP_TBL = '.kbd-table, .pv-break, #palette-root table, #help-root table, #drawer-root table';
  function tblDataRows(table) {
    const tb = table.tBodies[0];
    const ths = table.tHead ? table.tHead.rows[table.tHead.rows.length - 1].cells.length : 0;
    const out = { rows: [], mixed: false, ths };
    if (!tb) return out;
    let placeholders = 0;
    Array.from(tb.rows).forEach((tr) => {
      if (tr.classList.contains('skeleton-rows')) { out.loading = true; placeholders++; return; }
      if (tr.cells.length === 1 && tr.cells[0].colSpan > 1) { placeholders++; return; }
      if (tr.cells.length !== ths) { out.mixed = true; return; }
      out.rows.push(tr);
    });
    if (placeholders && out.rows.length) out.mixed = true;
    return out;
  }
  function tblKey(table, idx) { return (table.tBodies[0] && table.tBodies[0].id) || ('t' + idx); }
  function tblCsvCell(v) {
    let t = String(v == null ? '' : v).replace(/\s+/g, ' ').trim();
    if (/^[=+@\t]/.test(t) || (/^-/.test(t) && !/^-?[\d.,]+%?$/.test(t))) t = "'" + t;
    return /[",\n]/.test(t) ? '"' + t.replace(/"/g, '""') + '"' : t;
  }
  // Stacked cells (score + level, rule + tag) hold separate values; keep them apart in exports.
  function tblCellText(cell) {
    const stack = cell.querySelector('.cell-stack');
    const parts = stack ? Array.from(stack.children) : [cell];
    return parts.map((p) => p.textContent).join(' ').replace(/\s+/g, ' ').trim();
  }
  function tblCollect(table) {
    const st = tblState.get(table);
    const heads = Array.from(table.tHead.rows[table.tHead.rows.length - 1].cells);
    const d = tblDataRows(table);
    // Hidden columns and button-only action columns are not data.
    const keep = heads.map((h, i) => !st.hide.has(i) && !(/^(actions?)?$/i.test(h.textContent.trim()) && d.rows.some((tr) => tr.cells[i].querySelector('button'))));
    return { cols: heads.map((h) => h.textContent.trim()).filter((x, i) => keep[i]), rows: d.rows.map((tr) => Array.from(tr.cells).map(tblCellText).filter((x, i) => keep[i])) };
  }
  function tblExport(table, fmt, label) {
    const c = tblCollect(table);
    if (!c.rows.length) return false;
    const base = 'kavach-' + (label || 'table').replace(/[^a-z0-9-]+/gi, '-').toLowerCase();
    if (fmt === 'csv') rxSave(base + '.csv', [c.cols].concat(c.rows).map((r) => r.map(tblCsvCell).join(',')).join('\r\n') + '\r\n', 'text/csv');
    else rxSave(base + '.json', JSON.stringify(c.rows.map((r) => { const o = {}; c.cols.forEach((k, i) => { o[k || ('col' + (i + 1))] = r[i]; }); return o; }), null, 2), 'application/json');
    return true;
  }
  function tblCmp(a, b) {
    // Severity sorts by rank, not by spelling (alphabetically "low" comes before "medium").
    const sev = (v) => ['critical', 'high', 'medium', 'low', 'info'].indexOf(v.toLowerCase());
    if (sev(a) >= 0 && sev(b) >= 0) return sev(a) - sev(b);
    const num = (v) => { const m = /^\s*(-?[\d,]*\.?\d+)\s*(%|ms|s|m|h|d|kb|mb|gb|b)?\s*$/i.exec(v); return m ? parseFloat(m[1].replace(/,/g, '')) : NaN; };
    const x = num(a), y = num(b);
    if (!isNaN(x) && !isNaN(y)) return x - y;
    const dx = /^\d{4}-\d\d-\d\d/.test(a) ? Date.parse(a) : NaN, dy = /^\d{4}-\d\d-\d\d/.test(b) ? Date.parse(b) : NaN;
    if (!isNaN(dx) && !isNaN(dy)) return dx - dy;
    return a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' });
  }
  function tblRefresh(table) {
    const st = tblState.get(table);
    if (!st) return;
    const d = tblDataRows(table);
    const heads = Array.from(table.tHead.rows[table.tHead.rows.length - 1].cells);
    if (st.sort && !d.mixed && d.rows.length > 1) {
      const i = st.sort.col, dir = st.sort.dir === 'desc' ? -1 : 1;
      const keyed = d.rows.map((tr, n) => ({ tr, n, v: tr.cells[i] ? tr.cells[i].textContent.trim() : '' }));
      keyed.sort((p, q) => dir * tblCmp(p.v, q.v) || p.n - q.n);
      if (keyed.some((k, n) => k.tr !== d.rows[n])) { const tb = table.tBodies[0]; keyed.forEach((k) => tb.appendChild(k.tr)); }
    }
    heads.forEach((h, i) => {
      if (h.classList.contains('is-sortable')) h.setAttribute('aria-sort', st.sort && st.sort.col === i ? (st.sort.dir === 'desc' ? 'descending' : 'ascending') : 'none');
    });
    Array.from(table.rows).forEach((tr) => {
      if (tr.cells.length === 1 && tr.cells[0].colSpan > 1) return;
      Array.from(tr.cells).forEach((c, i) => { const hide = st.hide.has(i); if (hide !== (c.style.display === 'none')) c.style.display = hide ? 'none' : ''; });
    });
    const msg = d.loading ? 'Loading…' : (d.rows.length ? d.rows.length + ' row' + (d.rows.length === 1 ? '' : 's') : (d.mixed ? 'Detail rows shown' : 'No rows to show'));
    if (st.status.textContent !== msg) st.status.textContent = msg;
    st.csv.disabled = st.json.disabled = !d.rows.length;
  }
  function tblEnhance(table, idx, label) {
    if (tblState.has(table) || !table.tHead || !table.tBodies.length || table.matches(SKIP_TBL) || table.parentElement.closest('table')) return;
    const hrow = table.tHead.rows[table.tHead.rows.length - 1];
    if (!hrow || hrow.cells.length < 2) return;
    const st = { hide: new Set(), sort: null, key: tblKey(table, idx) };
    const tools = document.createElement('div');
    tools.className = 'tbl-tools';
    st.status = el('span', '', 'tbl-status');
    st.status.setAttribute('role', 'status');
    const det = document.createElement('details');
    det.className = 'tbl-cols';
    det.appendChild(el('summary', 'Columns'));
    st.cbs = [];
    Array.from(hrow.cells).forEach((h, i) => {
      const name = h.textContent.trim();
      if (name && !/^actions?$/i.test(name)) {
        h.classList.add('is-sortable');
        h.tabIndex = 0;
        const go = () => { st.sort = st.sort && st.sort.col === i ? (st.sort.dir === 'asc' ? { col: i, dir: 'desc' } : null) : { col: i, dir: 'asc' }; tblRefresh(table); tblObs.takeRecords(); };
        h.addEventListener('click', go);
        h.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); } });
      }
      const lab = document.createElement('label');
      const cb = document.createElement('input');
      cb.type = 'checkbox'; cb.checked = true;
      cb.addEventListener('change', () => { if (cb.checked) st.hide.delete(i); else st.hide.add(i); tblRefresh(table); tblObs.takeRecords(); });
      lab.appendChild(cb); lab.append(' ' + (name || 'Column ' + (i + 1)));
      det.appendChild(lab);
      st.cbs.push(cb);
    });
    const mk = (t, f) => { const b = el('button', t, 'secondary ui-copy'); b.type = 'button'; b.setAttribute('aria-label', 'Export ' + label + ' as ' + t); b.addEventListener('click', () => { if (!tblExport(table, f, label)) st.status.textContent = 'Nothing to export'; }); return b; };
    st.csv = mk('CSV', 'csv'); st.json = mk('JSON', 'json');
    tools.append(st.status, det, st.csv, st.json);
    table.parentElement.insertBefore(tools, table);
    tblState.set(table, st);
    tblRefresh(table);
  }
  function tblScan() {
    const sec = $('page-' + current);
    if (!sec) return;
    Array.from(sec.querySelectorAll('table')).forEach((t, i) => {
      tblEnhance(t, i, (pageLabels[current] || current) + (i ? '-' + ((t.tBodies[0] && t.tBodies[0].id) || i) : ''));
      tblRefresh(t);
    });
  }
  let tblTimer = 0;
  const tblObs = new MutationObserver(() => { clearTimeout(tblTimer); tblTimer = setTimeout(() => { tblScan(); viewBar(); tblObs.takeRecords(); }, 120); });

  // Saved views: per page, kept in localStorage only (never sent anywhere).
  const VIEW_SKIP = /token|secret|pass|key|cursor/i;
  function viewsLoad(page) { try { const v = JSON.parse(localStorage.getItem('kavach-views-' + page) || '[]'); return Array.isArray(v) ? v.filter((x) => x && typeof x.name === 'string') : []; } catch (_) { return []; } }
  function viewsStore(page, list) { try { localStorage.setItem('kavach-views-' + page, JSON.stringify(list.slice(0, 20))); return true; } catch (_) { return false; } }
  function viewFields(sec) {
    return Array.from(sec.querySelectorAll('input[id], select[id]')).filter((f) => !f.closest('.view-bar') && !/^(password|file|hidden|button|submit)$/.test(f.type) && !VIEW_SKIP.test(f.id));
  }
  function viewCapture(sec) {
    const fields = {};
    viewFields(sec).forEach((f) => { fields[f.id] = f.type === 'checkbox' || f.type === 'radio' ? (f.checked ? '1' : '0') : f.value; });
    const tables = {};
    sec.querySelectorAll('table').forEach((t) => { const st = tblState.get(t); if (st && (st.sort || st.hide.size)) tables[st.key] = { sort: st.sort, hide: Array.from(st.hide) }; });
    return { fields, tables };
  }
  function viewApply(sec, v) {
    viewFields(sec).forEach((f) => {
      if (!v.fields || !(f.id in v.fields)) return;
      if (f.type === 'checkbox' || f.type === 'radio') f.checked = v.fields[f.id] === '1'; else f.value = v.fields[f.id];
      f.dispatchEvent(new Event('input', { bubbles: true }));
      f.dispatchEvent(new Event('change', { bubbles: true }));
    });
    sec.querySelectorAll('table').forEach((t) => {
      const st = tblState.get(t);
      if (!st) return;
      const o = (v.tables || {})[st.key] || {};
      st.sort = o.sort && Number.isInteger(o.sort.col) ? { col: o.sort.col, dir: o.sort.dir === 'desc' ? 'desc' : 'asc' } : null;
      st.hide = new Set((o.hide || []).filter(Number.isInteger));
      st.cbs.forEach((cb, i) => { cb.checked = !st.hide.has(i); });
      tblRefresh(t);
    });
  }
  function viewBar() {
    const sec = $('page-' + current);
    if (current === 'overview') return; // Story tier: the page is one composition, with no toolbar above it
    if (!sec || sec.querySelector(':scope > .view-bar')) return;
    const page = current;
    const bar = document.createElement('div');
    bar.className = 'view-bar';
    bar.setAttribute('role', 'group');
    bar.setAttribute('aria-label', 'Saved views');
    const sel = document.createElement('select');
    sel.className = 'select-field';
    sel.setAttribute('aria-label', 'Saved views');
    const name = document.createElement('input');
    name.className = 'input-field';
    name.placeholder = 'View name';
    name.maxLength = 40;
    name.setAttribute('aria-label', 'Name for the current view');
    const save = el('button', 'Save view', 'secondary'); save.type = 'button';
    const del = el('button', 'Delete view', 'secondary'); del.type = 'button';
    const msg = el('span', '', 'tbl-status'); msg.setAttribute('role', 'status');
    const fill = () => {
      sel.replaceChildren();
      const list = viewsLoad(page);
      const first = el('option', list.length ? 'Saved views (' + list.length + ')' : 'No saved views');
      first.value = '';
      sel.appendChild(first);
      list.forEach((v) => { const o = el('option', v.name); o.value = v.name; sel.appendChild(o); });
      del.disabled = true;
    };
    sel.addEventListener('change', () => {
      del.disabled = !sel.value;
      const v = viewsLoad(page).find((x) => x.name === sel.value);
      if (v) { viewApply(sec, v); msg.textContent = 'Applied "' + v.name + '". Use the page action to run it.'; }
    });
    save.addEventListener('click', () => {
      const n = name.value.trim();
      if (!n) { msg.textContent = 'Give the view a name first.'; name.focus(); return; }
      const list = viewsLoad(page).filter((x) => x.name !== n);
      list.push(Object.assign({ name: n }, viewCapture(sec)));
      if (!viewsStore(page, list)) { msg.textContent = 'Could not save: browser storage is unavailable.'; return; }
      fill(); sel.value = n; del.disabled = false; name.value = ''; msg.textContent = 'Saved "' + n + '".';
    });
    del.addEventListener('click', () => {
      const n = sel.value; if (!n) return;
      viewsStore(page, viewsLoad(page).filter((x) => x.name !== n));
      fill(); msg.textContent = 'Deleted "' + n + '".';
    });
    fill();
    bar.append(sel, name, save, del, msg);
    sec.insertBefore(bar, sec.firstChild);
  }
  function enhancePage() { tblScan(); viewBar(); tblObs.takeRecords(); }
  tblObs.observe($('app'), { childList: true, subtree: true });
  function exportFirstTable(fmt) {
    const sec = $('page-' + current);
    const t = sec && Array.from(sec.querySelectorAll('table')).find((x) => tblState.has(x) && tblDataRows(x).rows.length);
    if (!t) return false;
    return tblExport(t, fmt, pageLabels[current] || current);
  }
  /* === end console usability === */

  const appVisible = () => !$('app').hidden;
  let lastFocus = null;
  function overlayOpen(id) { lastFocus = document.activeElement; $(id).hidden = false; }
  function overlayClose(id) { $(id).hidden = true; if (lastFocus && lastFocus.focus) { try { lastFocus.focus(); } catch (_) {} } }

  let palSel = 0, palItems = [];
  const palKinds = { host: 'host', cve: 'cve', ioc: 'ioc', rule: 'rule', case: 'case', finding: 'finding', technique: 'technique', huntpack: 'huntpack' };
  function palLookups(raw) {
    const out = [];
    const m = /^(host|cve|ioc|rule|case|finding|technique|huntpack)\s+(.+)$/i.exec(raw);
    if (m) out.push({ label: 'Look up ' + m[1].toLowerCase() + ' "' + m[2].trim() + '"', hint: 'lookup', run: () => palGo(m[2].trim(), palKinds[m[1].toLowerCase()]) });
    else if (/^cve-\d{4}-\d{3,}$/i.test(raw)) out.push({ label: 'Look up CVE ' + raw.toUpperCase(), hint: 'lookup', run: () => palGo(raw, 'cve') });
    else if (/^(\d{1,3}\.){3}\d{1,3}$/.test(raw) || /^[a-f0-9]{32,64}$/i.test(raw) || /^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(raw)) out.push({ label: 'Look up indicator ' + raw, hint: 'lookup', run: () => palGo(raw, 'ioc') });
    if (raw.length >= 2) out.push({ label: 'Search everything for "' + raw + '"', hint: 'g /', run: () => palGo(raw, '') });
    return out;
  }
  function palGo(q, type) { gsPending = q; gsPendingType = type || ''; closePalette(); showPage('search'); }
  function palActions() {
    return [
      { label: 'Cycle theme (system, light, dark)', hint: 'action', run: () => { closePalette(); applyTheme(nextThemeChoice()); } },
      { label: 'Show keyboard shortcuts', hint: '?', run: () => { closePalette(); openHelp(); } },
      { label: 'Export first table on this page as CSV', hint: 'action', run: () => { closePalette(); exportFirstTable('csv'); } },
      { label: 'Export first table on this page as JSON', hint: 'action', run: () => { closePalette(); exportFirstTable('json'); } },
    ];
  }
  function renderPalette() {
    const raw = ($('palette-input').value || '').trim();
    const q = raw.toLowerCase();
    const gOf = (p) => { const k = Object.keys(gKeys).find((x) => gKeys[x] === p); return k ? 'g ' + k : ''; };
    palItems = palLookups(raw)
      .concat(pages.filter((p) => !q || p.includes(q) || pageLabels[p].toLowerCase().includes(q)).map((p) => ({ label: pageLabels[p], hint: gOf(p), run: () => { closePalette(); showPage(p); } })))
      .concat(palActions().filter((a) => !q || a.label.toLowerCase().includes(q)));
    palSel = Math.max(0, Math.min(palSel, palItems.length - 1));
    const ul = $('palette-list');
    ul.replaceChildren();
    if (!palItems.length) { ul.appendChild(el('li', 'Nothing matches. Try a page name, "host web01", "cve CVE-2024-1234" or an IP.', 'pal-empty')); return; }
    palItems.forEach((it, i) => {
      const li = document.createElement('li');
      li.setAttribute('role', 'option');
      li.setAttribute('aria-selected', i === palSel ? 'true' : 'false');
      li.id = 'pal-opt-' + i;
      li.className = 'pal-kind';
      li.appendChild(el('span', it.label));
      if (it.hint) li.appendChild(el('small', it.hint));
      li.addEventListener('click', () => it.run());
      ul.appendChild(li);
    });
    $('palette-input').setAttribute('aria-activedescendant', 'pal-opt-' + palSel);
    const cur = $('pal-opt-' + palSel);
    if (cur && cur.scrollIntoView) cur.scrollIntoView({ block: 'nearest' });
  }
  function openPalette() { if (!appVisible()) return; palSel = 0; $('palette-input').value = ''; overlayOpen('palette-root'); renderPalette(); $('palette-input').focus(); }
  function closePalette() { overlayClose('palette-root'); }
  function openHelp() {
    const rows = $('help-rows');
    rows.replaceChildren();
    const add = (keys, d) => {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      keys.forEach((k, i) => { if (i) td.append(' '); const kb = document.createElement('kbd'); kb.textContent = k; td.appendChild(kb); });
      tr.appendChild(td);
      tr.appendChild(el('td', d));
      rows.appendChild(tr);
    };
    add(['Ctrl/Cmd', 'K'], 'Open command palette');
    add(['/'], 'Open command palette');
    add(['?'], 'Show this help');
    add(['Esc'], 'Close overlay or drawer');
    add(['Enter', 'on a header'], 'Sort a table column (again to reverse, a third time to clear)');
    add(['host x'], 'In the palette: look up a host, also cve, ioc, rule, case, technique');
    Object.keys(gKeys).forEach((k) => add(['g', k], 'Go to ' + pageLabels[gKeys[k]]));
    overlayOpen('help-root');
    $('help-close').focus();
  }
  function closeHelp() { overlayClose('help-root'); }
  $('help-close').addEventListener('click', closeHelp);
  $('palette-root').addEventListener('mousedown', (e) => { if (e.target === $('palette-root')) closePalette(); });
  $('help-root').addEventListener('mousedown', (e) => { if (e.target === $('help-root')) closeHelp(); });
  $('palette-input').addEventListener('input', () => { palSel = 0; renderPalette(); });
  $('palette-input').addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown') { e.preventDefault(); palSel = Math.min(palItems.length - 1, palSel + 1); renderPalette(); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); palSel = Math.max(0, palSel - 1); renderPalette(); }
    else if (e.key === 'Enter' && palItems[palSel]) { e.preventDefault(); palItems[palSel].run(); }
  });
  let gPending = 0;
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      if (!$('palette-root').hidden) { closePalette(); return; }
      if (!$('help-root').hidden) { closeHelp(); return; }
    }
    if (!appVisible()) return;
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); if ($('palette-root').hidden) openPalette(); else closePalette(); return; }
    if (e.metaKey || e.ctrlKey || e.altKey) return;
    const t = e.target;
    const typing = t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.tagName === 'SELECT' || t.isContentEditable);
    if (typing || !$('palette-root').hidden || !$('help-root').hidden || !$('drawer-root').hidden) return;
    if (gPending && Date.now() - gPending < 1200 && gKeys[e.key]) { e.preventDefault(); gPending = 0; showPage(gKeys[e.key]); return; }
    if (e.key === '/') { e.preventDefault(); openPalette(); return; }
    if (e.key === '?') { e.preventDefault(); openHelp(); return; }
    gPending = e.key === 'g' ? Date.now() : 0;
  });
  window.addEventListener('hashchange', () => {
    const p = location.hash.replace(/^#\/?/, '');
    if (pages.includes(p) && p !== current) showPage(p);
  });
  function initialPage() {
    const h = location.hash.replace(/^#\/?/, '');
    if (pages.includes(h)) return h;
    try { const s = localStorage.getItem('kavach-page'); if (pages.includes(s)) return s; } catch (_) {}
    return 'overview';
  }

  showPage(initialPage());
  load();
})();
