const OWASP_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'"
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...OWASP_HEADERS
    }
  });
}

function isBlockedHost(hostname) {
  const h = hostname.toLowerCase();
  if (h === 'localhost' || h === '127.0.0.1' || h === '::1' || h === '0.0.0.0' || h.endsWith('.local') || h.endsWith('.internal')) {
    return true;
  }
  const ipv4 = h.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (ipv4) {
    const a = Number(ipv4[1]);
    const b = Number(ipv4[2]);
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
  }
  return false;
}

function parseRawHeaders(rawText) {
  const lines = String(rawText || '').replace(/\r\n/g, '\n').split('\n');
  let status = 200;
  let statusLine = 'HTTP/2 200 OK';
  const map = {};
  const cookies = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line) continue;
    if (i === 0 && /^HTTP\/\d(\.\d)?\s+(\d{3})/i.test(line)) {
      statusLine = line;
      const m = line.match(/^HTTP\/\d(\.\d)?\s+(\d{3})/i);
      if (m) status = Number(m[2]);
      continue;
    }
    const idx = line.indexOf(':');
    if (idx === -1) continue;
    const key = line.slice(0, idx).trim().toLowerCase();
    const val = line.slice(idx + 1).trim();
    if (!key) continue;
    if (key === 'set-cookie') {
      cookies.push(val);
    }
    if (map[key]) {
      map[key] = map[key] + ', ' + val;
    } else {
      map[key] = val;
    }
  }
  return { status, statusLine, headers: map, cookies };
}

function analyzeHeaders(headers, cookies) {
  const checks = [];
  let score = 0;
  const maxScore = 100;

  const hsts = headers['strict-transport-security'] || '';
  if (hsts) {
    const maxAgeMatch = hsts.match(/max-age=(\d+)/i);
    const maxAge = maxAgeMatch ? Number(maxAgeMatch[1]) : 0;
    const hasSub = /includesubdomains/i.test(hsts);
    if (maxAge >= 31536000 && hasSub) {
      score += 20;
      checks.push({ id: 'hsts', name: 'Strict-Transport-Security', status: 'pass', points: 20, max: 20, value: hsts, note: 'Strong HSTS (>= 1 year + includeSubDomains).' });
    } else if (maxAge >= 15552000) {
      score += 14;
      checks.push({ id: 'hsts', name: 'Strict-Transport-Security', status: 'warn', points: 14, max: 20, value: hsts, note: 'Present, but recommend max-age>=31536000 and includeSubDomains.' });
    } else {
      score += 8;
      checks.push({ id: 'hsts', name: 'Strict-Transport-Security', status: 'warn', points: 8, max: 20, value: hsts, note: 'HSTS max-age is short; increase to 31536000.' });
    }
  } else {
    checks.push({ id: 'hsts', name: 'Strict-Transport-Security', status: 'fail', points: 0, max: 20, value: '(missing)', note: 'Add HSTS to enforce HTTPS and prevent protocol downgrade.' });
  }

  const csp = headers['content-security-policy'] || '';
  if (csp) {
    const hasUnsafeEval = /'unsafe-eval'/i.test(csp);
    const hasUnsafeInline = /'unsafe-inline'/i.test(csp);
    const hasDefault = /default-src/i.test(csp);
    if (hasDefault && !hasUnsafeEval && !hasUnsafeInline) {
      score += 25;
      checks.push({ id: 'csp', name: 'Content-Security-Policy', status: 'pass', points: 25, max: 25, value: csp, note: 'Strict CSP with default-src and no unsafe-inline/unsafe-eval.' });
    } else if (hasDefault && !hasUnsafeEval) {
      score += 18;
      checks.push({ id: 'csp', name: 'Content-Security-Policy', status: 'warn', points: 18, max: 25, value: csp, note: 'CSP active, but uses unsafe-inline. Consider nonces/hashes.' });
    } else {
      score += 10;
      checks.push({ id: 'csp', name: 'Content-Security-Policy', status: 'warn', points: 10, max: 25, value: csp, note: 'Weak CSP (missing default-src or allows unsafe-eval).' });
    }
  } else {
    checks.push({ id: 'csp', name: 'Content-Security-Policy', status: 'fail', points: 0, max: 25, value: '(missing)', note: 'Add a Content-Security-Policy to mitigate XSS and injection.' });
  }

  const xcto = (headers['x-content-type-options'] || '').toLowerCase();
  if (xcto === 'nosniff') {
    score += 15;
    checks.push({ id: 'xcto', name: 'X-Content-Type-Options', status: 'pass', points: 15, max: 15, value: headers['x-content-type-options'], note: 'MIME sniffing disabled.' });
  } else {
    checks.push({ id: 'xcto', name: 'X-Content-Type-Options', status: 'fail', points: 0, max: 15, value: xcto || '(missing)', note: 'Set X-Content-Type-Options: nosniff.' });
  }

  const xfo = (headers['x-frame-options'] || '').toUpperCase();
  const hasFrameAncestors = /frame-ancestors/i.test(csp);
  if (xfo === 'DENY' || xfo === 'SAMEORIGIN' || hasFrameAncestors) {
    score += 10;
    checks.push({ id: 'xfo', name: 'Clickjacking Defense', status: 'pass', points: 10, max: 10, value: xfo || 'CSP frame-ancestors', note: 'Protected against clickjacking.' });
  } else {
    checks.push({ id: 'xfo', name: 'Clickjacking Defense', status: 'fail', points: 0, max: 10, value: '(missing)', note: 'Set X-Frame-Options: DENY or CSP frame-ancestors.' });
  }

  const rp = (headers['referrer-policy'] || '').toLowerCase();
  const goodRp = ['no-referrer', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin'];
  if (goodRp.includes(rp)) {
    score += 10;
    checks.push({ id: 'rp', name: 'Referrer-Policy', status: 'pass', points: 10, max: 10, value: headers['referrer-policy'], note: 'Privacy-preserving referrer policy configured.' });
  } else if (rp) {
    score += 5;
    checks.push({ id: 'rp', name: 'Referrer-Policy', status: 'warn', points: 5, max: 10, value: headers['referrer-policy'], note: 'Consider strict-origin-when-cross-origin or no-referrer.' });
  } else {
    checks.push({ id: 'rp', name: 'Referrer-Policy', status: 'fail', points: 0, max: 10, value: '(missing)', note: 'Add Referrer-Policy: strict-origin-when-cross-origin.' });
  }

  const pp = headers['permissions-policy'] || '';
  if (pp) {
    score += 10;
    checks.push({ id: 'pp', name: 'Permissions-Policy', status: 'pass', points: 10, max: 10, value: pp, note: 'Browser feature permissions restricted.' });
  } else {
    checks.push({ id: 'pp', name: 'Permissions-Policy', status: 'warn', points: 0, max: 10, value: '(missing)', note: 'Consider restricting camera, microphone, and geolocation.' });
  }

  const server = headers['server'] || '';
  const powered = headers['x-powered-by'] || '';
  const leaksVersion = /\d+\.\d+/.test(server) || Boolean(powered);
  if (!leaksVersion) {
    score += 10;
    checks.push({ id: 'leak', name: 'Server Fingerprinting', status: 'pass', points: 10, max: 10, value: server || '(hidden)', note: 'No detailed runtime or version leakage detected.' });
  } else {
    checks.push({ id: 'leak', name: 'Server Fingerprinting', status: 'warn', points: 0, max: 10, value: [server, powered].filter(Boolean).join(' | '), note: 'Remove X-Powered-By and version numbers from Server header.' });
  }

  let grade = 'F';
  if (score >= 95) grade = 'A+';
  else if (score >= 85) grade = 'A';
  else if (score >= 75) grade = 'B';
  else if (score >= 60) grade = 'C';
  else if (score >= 40) grade = 'D';

  const ccRaw = headers['cache-control'] || '';
  const ccDirectives = ccRaw ? ccRaw.split(',').map((s) => s.trim()).filter(Boolean) : [];

  const cookieAudit = cookies.map((c) => {
    const name = c.split('=')[0].trim();
    return {
      name,
      secure: /;\s*secure/i.test(c),
      httpOnly: /;\s*httponly/i.test(c),
      sameSite: (c.match(/;\s*samesite=([^;]+)/i) || [])[1] || 'none-set'
    };
  });

  return {
    score,
    maxScore,
    grade,
    checks,
    cache: {
      raw: ccRaw || '(none)',
      directives: ccDirectives,
      etag: headers['etag'] || null,
      age: headers['age'] || null
    },
    cookies: cookieAudit
  };
}

const HTML = `<!doctype html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>HeaderProbe — HTTP Security & Protocol Inspector</title>
  <style>
    :root {
      --bg: #0b0f17;
      --surface: #121826;
      --surface-2: #192235;
      --border: #26324a;
      --text: #e6edf7;
      --muted: #93a4bf;
      --accent: #38bdf8;
      --accent-2: #0284c7;
      --pass: #22c55e;
      --warn: #f59e0b;
      --fail: #ef4444;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    }
    [data-theme="light"] {
      --bg: #f4f7fb;
      --surface: #ffffff;
      --surface-2: #eef3f9;
      --border: #d5dfec;
      --text: #0f172a;
      --muted: #475569;
      --accent: #0284c7;
      --accent-2: #0369a1;
    }
    *, *::before, *::after { box-sizing: border-box; }
    html, body { margin: 0; padding: 0; max-width: 100%; overflow-x: hidden; background: var(--bg); color: var(--text); font-family: var(--sans); line-height: 1.5; }
    .wrap { width: 100%; max-width: 980px; margin: 0 auto; padding: 16px; }
    header { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; padding-bottom: 16px; border-bottom: 1px solid var(--border); margin-bottom: 20px; }
    .brand h1 { margin: 0; font-size: 1.35rem; letter-spacing: -0.02em; }
    .brand p { margin: 4px 0 0; font-size: 0.9rem; color: var(--muted); }
    .btn { background: var(--surface-2); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 8px 14px; font-size: 0.875rem; font-weight: 600; cursor: pointer; }
    .btn:hover { border-color: var(--accent); }
    .btn-primary { background: var(--accent); color: #04121f; border-color: var(--accent); }
    .btn-primary:hover { background: var(--accent-2); color: #ffffff; }
    .tabs { display: flex; gap: 8px; margin-bottom: 12px; flex-wrap: wrap; }
    .tab { padding: 7px 12px; border-radius: 8px; border: 1px solid var(--border); background: var(--surface); color: var(--muted); cursor: pointer; font-weight: 600; font-size: 0.85rem; }
    .tab.active { background: var(--accent); color: #04121f; border-color: var(--accent); }
    .card { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 16px; margin-bottom: 16px; }
    .input-row { display: flex; flex-wrap: wrap; gap: 8px; }
    input[type="url"], textarea { width: 100%; background: var(--surface-2); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; font-family: var(--mono); font-size: 0.875rem; }
    input[type="url"] { flex: 1 1 240px; min-width: 0; }
    textarea { min-height: 130px; resize: vertical; }
    .presets { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 10px; }
    .chip { background: var(--surface-2); border: 1px solid var(--border); color: var(--muted); border-radius: 999px; padding: 4px 10px; font-size: 0.78rem; cursor: pointer; }
    .chip:hover { color: var(--text); border-color: var(--accent); }
    .summary { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 12px; margin-bottom: 16px; }
    .stat { background: var(--surface-2); border: 1px solid var(--border); border-radius: 10px; padding: 12px; }
    .stat-label { font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }
    .stat-val { font-size: 1.4rem; font-weight: 700; margin-top: 4px; font-family: var(--mono); }
    .grade-A { color: var(--pass); } .grade-B { color: var(--accent); } .grade-C, .grade-D { color: var(--warn); } .grade-F { color: var(--fail); }
    .check-list { display: flex; flex-direction: column; gap: 10px; }
    .check-item { border: 1px solid var(--border); background: var(--surface-2); border-radius: 10px; padding: 12px; }
    .check-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 6px; }
    .badge { font-size: 0.72rem; font-weight: 700; text-transform: uppercase; padding: 2px 8px; border-radius: 999px; }
    .badge-pass { background: rgba(34,197,94,0.18); color: var(--pass); }
    .badge-warn { background: rgba(245,158,11,0.18); color: var(--warn); }
    .badge-fail { background: rgba(239,68,68,0.18); color: var(--fail); }
    .mono-val { font-family: var(--mono); font-size: 0.8rem; color: var(--muted); overflow-wrap: anywhere; word-break: break-word; background: var(--bg); padding: 6px 8px; border-radius: 6px; margin: 6px 0; }
    .note { font-size: 0.85rem; color: var(--text); margin: 0; }
    .kv-list { display: flex; flex-direction: column; gap: 6px; font-family: var(--mono); font-size: 0.8rem; }
    .kv { display: flex; flex-wrap: wrap; gap: 6px; border-bottom: 1px solid var(--border); padding-bottom: 6px; }
    .kv-k { color: var(--accent); font-weight: 600; }
    .kv-v { color: var(--text); overflow-wrap: anywhere; word-break: break-word; }
    .hidden { display: none; }
    .error { color: var(--fail); font-size: 0.9rem; margin-top: 8px; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div class="brand">
        <h1>HeaderProbe</h1>
        <p>Edge HTTP Security Header &amp; Protocol Inspector</p>
      </div>
      <button id="themeBtn" class="btn" type="button">Light Mode</button>
    </header>

    <div class="card">
      <div class="tabs">
        <button id="tabUrl" class="tab active" type="button">Live URL Probe</button>
        <button id="tabRaw" class="tab" type="button">Raw Headers Paste</button>
      </div>

      <div id="panelUrl">
        <div class="input-row">
          <input id="urlInput" type="url" placeholder="https://example.com" value="https://cloudflare.com" autocomplete="off">
          <button id="probeBtn" class="btn btn-primary" type="button">Inspect URL</button>
        </div>
      </div>

      <div id="panelRaw" class="hidden">
        <textarea id="rawInput" placeholder="Paste raw HTTP response headers here..."></textarea>
        <div style="margin-top:8px;">
          <button id="parseBtn" class="btn btn-primary" type="button">Analyze Raw Headers</button>
        </div>
      </div>

      <div class="presets">
        <button class="chip" type="button" data-preset="hardened">Sample: Hardened Edge</button>
        <button class="chip" type="button" data-preset="legacy">Sample: Leaky Legacy</button>
        <button class="chip" type="button" data-preset="live-cf">Live: cloudflare.com</button>
      </div>
      <div id="errBox" class="error hidden"></div>
    </div>

    <div id="results" class="hidden">
      <div class="summary">
        <div class="stat"><div class="stat-label">Security Grade</div><div id="resGrade" class="stat-val">-</div></div>
        <div class="stat"><div class="stat-label">Score</div><div id="resScore" class="stat-val">-</div></div>
        <div class="stat"><div class="stat-label">HTTP Status</div><div id="resStatus" class="stat-val">-</div></div>
        <div class="stat"><div class="stat-label">Edge Latency</div><div id="resLatency" class="stat-val">-</div></div>
      </div>

      <div class="card">
        <h2 style="margin:0 0 12px;font-size:1.05rem;">OWASP Security Checks</h2>
        <div id="checksList" class="check-list"></div>
      </div>

      <div class="card">
        <h2 style="margin:0 0 12px;font-size:1.05rem;">Cache-Control &amp; Transport</h2>
        <div id="cacheBox" class="mono-val"></div>
      </div>

      <div class="card">
        <h2 style="margin:0 0 12px;font-size:1.05rem;">Response Headers</h2>
        <div id="rawHeadersBox" class="kv-list"></div>
      </div>
    </div>
  </div>

  <script>
    const SAMPLES = {
      hardened: "HTTP/2 200 OK\nstrict-transport-security: max-age=63072000; includeSubDomains; preload\ncontent-security-policy: default-src 'self'; frame-ancestors 'none'; base-uri 'none'\nx-content-type-options: nosniff\nx-frame-options: DENY\nreferrer-policy: strict-origin-when-cross-origin\npermissions-policy: camera=(), microphone=(), geolocation=()\ncache-control: public, max-age=300, stale-while-revalidate=60\nserver: cloudflare",
      legacy: "HTTP/1.1 200 OK\nserver: Apache/2.4.52 (Ubuntu)\nx-powered-by: PHP/8.1.2\ncache-control: no-cache\nset-cookie: sid=abc123; Path=/"
    };

    const themeBtn = document.getElementById('themeBtn');
    themeBtn.addEventListener('click', () => {
      const cur = document.documentElement.getAttribute('data-theme');
      const next = cur === 'dark' ? 'light' : 'dark';
      document.documentElement.setAttribute('data-theme', next);
      themeBtn.textContent = next === 'dark' ? 'Light Mode' : 'Dark Mode';
    });

    const tabUrl = document.getElementById('tabUrl');
    const tabRaw = document.getElementById('tabRaw');
    const panelUrl = document.getElementById('panelUrl');
    const panelRaw = document.getElementById('panelRaw');

    function setMode(mode) {
      if (mode === 'url') {
        tabUrl.classList.add('active'); tabRaw.classList.remove('active');
        panelUrl.classList.remove('hidden'); panelRaw.classList.add('hidden');
      } else {
        tabRaw.classList.add('active'); tabUrl.classList.remove('active');
        panelRaw.classList.remove('hidden'); panelUrl.classList.add('hidden');
      }
    }
    tabUrl.addEventListener('click', () => setMode('url'));
    tabRaw.addEventListener('click', () => setMode('raw'));

    function esc(s) {
      return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
    }

    async function runInspect(payload) {
      const errBox = document.getElementById('errBox');
      errBox.classList.add('hidden');
      errBox.textContent = '';
      try {
        const res = await fetch('/api/inspect', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Inspection failed');
        renderResult(data);
      } catch (err) {
        errBox.textContent = err.message || String(err);
        errBox.classList.remove('hidden');
      }
    }

    function renderResult(data) {
      document.getElementById('results').classList.remove('hidden');
      const g = document.getElementById('resGrade');
      g.textContent = data.grade;
      g.className = 'stat-val grade-' + data.grade.charAt(0);
      document.getElementById('resScore').textContent = data.score + '/' + data.maxScore;
      document.getElementById('resStatus').textContent = String(data.status);
      document.getElementById('resLatency').textContent = data.latency_ms !== null ? data.latency_ms + ' ms' : 'local';

      const checksList = document.getElementById('checksList');
      checksList.innerHTML = data.checks.map((c) =>
        '<div class="check-item">' +
          '<div class="check-head">' +
            '<strong>' + esc(c.name) + '</strong>' +
            '<span class="badge badge-' + esc(c.status) + '">' + esc(c.status) + ' (' + c.points + '/' + c.max + ')</span>' +
          '</div>' +
          '<div class="mono-val">' + esc(c.value) + '</div>' +
          '<p class="note">' + esc(c.note) + '</p>' +
        '</div>'
      ).join('');

      document.getElementById('cacheBox').textContent =
        'Cache-Control: ' + data.cache.raw + (data.cache.etag ? ' | ETag: ' + data.cache.etag : '');

      const rawBox = document.getElementById('rawHeadersBox');
      const entries = Object.entries(data.headers || {});
      rawBox.innerHTML = entries.map(([k, v]) =>
        '<div class="kv"><span class="kv-k">' + esc(k) + ':</span><span class="kv-v">' + esc(v) + '</span></div>'
      ).join('');
    }

    document.getElementById('probeBtn').addEventListener('click', () => {
      const url = document.getElementById('urlInput').value.trim();
      if (url) runInspect({ url });
    });

    document.getElementById('parseBtn').addEventListener('click', () => {
      const raw = document.getElementById('rawInput').value.trim();
      if (raw) runInspect({ raw });
    });

    document.querySelectorAll('.chip').forEach((btn) => {
      btn.addEventListener('click', () => {
        const p = btn.getAttribute('data-preset');
        if (p === 'live-cf') {
          setMode('url');
          document.getElementById('urlInput').value = 'https://cloudflare.com';
          runInspect({ url: 'https://cloudflare.com' });
        } else if (SAMPLES[p]) {
          setMode('raw');
          document.getElementById('rawInput').value = SAMPLES[p];
          runInspect({ raw: SAMPLES[p] });
        }
      });
    });
  </script>
</body>
</html>`;

export default {
  async fetch(request) {
    const url = new URL(request.url);

    if (url.pathname === '/health' && request.method === 'GET') {
      return jsonResponse({ ok: true }, 200);
    }

    if (url.pathname === '/' && request.method === 'GET') {
      return new Response(HTML, {
        status: 200,
        headers: {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'public, max-age=60',
          ...OWASP_HEADERS
        }
      });
    }

    if (url.pathname === '/api/inspect' && request.method === 'POST') {
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ error: 'Invalid JSON body' }, 400);
      }

      if (body && typeof body.raw === 'string' && body.raw.trim()) {
        const parsed = parseRawHeaders(body.raw);
        const report = analyzeHeaders(parsed.headers, parsed.cookies);
        return jsonResponse({
          mode: 'raw',
          status: parsed.status,
          latency_ms: null,
          headers: parsed.headers,
          ...report
        });
      }

      if (body && typeof body.url === 'string' && body.url.trim()) {
        let target;
        try {
          target = new URL(body.url.trim());
        } catch {
          return jsonResponse({ error: 'Invalid URL format' }, 400);
        }
        if (target.protocol !== 'https:' && target.protocol !== 'http:') {
          return jsonResponse({ error: 'Only http:// and https:// URLs are supported' }, 400);
        }
        if (isBlockedHost(target.hostname)) {
          return jsonResponse({ error: 'Private or local network targets are blocked' }, 403);
        }

        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 5000);
        const t0 = Date.now();
        try {
          const upstream = await fetch(target.toString(), {
            method: 'GET',
            redirect: 'manual',
            signal: controller.signal,
            headers: { 'User-Agent': 'HeaderProbe/1.0 (Cloudflare-Worker)' }
          });
          const latency_ms = Date.now() - t0;
          const headers = {};
          const cookies = [];
          upstream.headers.forEach((v, k) => {
            const lk = k.toLowerCase();
            if (lk === 'set-cookie') cookies.push(v);
            headers[lk] = v;
          });
          const report = analyzeHeaders(headers, cookies);
          return jsonResponse({
            mode: 'live',
            target: target.toString(),
            status: upstream.status,
            latency_ms,
            headers,
            ...report
          });
        } catch (err) {
          return jsonResponse({ error: 'Upstream fetch failed: ' + (err && err.message ? err.message : 'timeout') }, 502);
        } finally {
          clearTimeout(timer);
        }
      }

      return jsonResponse({ error: 'Provide either "url" or "raw" in JSON body' }, 400);
    }

    return jsonResponse({ error: 'Not found' }, 404);
  }
};