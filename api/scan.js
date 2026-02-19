const https = require('https');
const http = require('http');
const { URL } = require('url');

// CORS headers
const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type',
  'Content-Type': 'application/json',
};

// Fetch URL with timeout
function fetchURL(targetUrl, options = {}) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(targetUrl);
    const lib = parsed.protocol === 'https:' ? https : http;
    const timeout = options.timeout || 8000;

    const reqOptions = {
      hostname: parsed.hostname,
      port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
      path: parsed.pathname + parsed.search,
      method: options.method || 'GET',
      headers: {
        'User-Agent': 'VulnScanner/1.0 (Security Audit Tool)',
        ...(options.headers || {}),
      },
      rejectUnauthorized: false,
    };

    const req = lib.request(reqOptions, (res) => {
      let data = '';
      res.on('data', (chunk) => { data += chunk; });
      res.on('end', () => {
        resolve({
          status: res.statusCode,
          headers: res.headers,
          body: data.substring(0, 50000), // limit body
          url: targetUrl,
        });
      });
    });

    req.setTimeout(timeout, () => {
      req.destroy();
      reject(new Error('Request timeout'));
    });

    req.on('error', reject);

    if (options.body) req.write(options.body);
    req.end();
  });
}

// ─── CHECK FUNCTIONS ──────────────────────────────────────────────────────────

async function checkSecurityHeaders(baseUrl) {
  const results = [];
  let response;

  try {
    response = await fetchURL(baseUrl);
  } catch (e) {
    return [{ id: 'HEADERS_FETCH', name: 'HTTP Fetch Failed', severity: 'error', status: 'error', detail: e.message }];
  }

  const h = response.headers;

  const checks = [
    {
      id: 'CSP',
      name: 'Content-Security-Policy',
      header: 'content-security-policy',
      severity: 'high',
      recommendation: 'Tambahkan header Content-Security-Policy untuk mencegah XSS.',
    },
    {
      id: 'HSTS',
      name: 'Strict-Transport-Security (HSTS)',
      header: 'strict-transport-security',
      severity: 'high',
      recommendation: 'Aktifkan HSTS untuk memaksa HTTPS: Strict-Transport-Security: max-age=31536000; includeSubDomains',
    },
    {
      id: 'X_FRAME',
      name: 'X-Frame-Options',
      header: 'x-frame-options',
      severity: 'medium',
      recommendation: 'Tambahkan X-Frame-Options: DENY atau SAMEORIGIN untuk mencegah Clickjacking.',
    },
    {
      id: 'X_CONTENT_TYPE',
      name: 'X-Content-Type-Options',
      header: 'x-content-type-options',
      severity: 'medium',
      recommendation: 'Tambahkan X-Content-Type-Options: nosniff.',
    },
    {
      id: 'REFERRER',
      name: 'Referrer-Policy',
      header: 'referrer-policy',
      severity: 'low',
      recommendation: 'Tambahkan Referrer-Policy untuk mengontrol info referrer.',
    },
    {
      id: 'PERMISSIONS',
      name: 'Permissions-Policy',
      header: 'permissions-policy',
      severity: 'low',
      recommendation: 'Tambahkan Permissions-Policy untuk membatasi fitur browser.',
    },
    {
      id: 'X_XSS',
      name: 'X-XSS-Protection',
      header: 'x-xss-protection',
      severity: 'low',
      recommendation: 'Tambahkan X-XSS-Protection: 1; mode=block (legacy browsers).',
    },
  ];

  for (const check of checks) {
    const value = h[check.header];
    results.push({
      id: check.id,
      name: check.name,
      severity: check.severity,
      status: value ? 'pass' : 'fail',
      detail: value ? `Header ditemukan: "${value}"` : `Header tidak ditemukan.`,
      recommendation: value ? null : check.recommendation,
    });
  }

  // Check server info leak
  const server = h['server'];
  if (server) {
    const versionLeak = /[\d\.]+/.test(server);
    results.push({
      id: 'SERVER_LEAK',
      name: 'Server Version Disclosure',
      severity: 'medium',
      status: versionLeak ? 'fail' : 'warn',
      detail: `Server header: "${server}"${versionLeak ? ' — versi terekspos!' : ''}`,
      recommendation: versionLeak ? 'Sembunyikan versi server di header Server.' : null,
    });
  }

  // X-Powered-By
  const powered = h['x-powered-by'];
  if (powered) {
    results.push({
      id: 'XPOWERED',
      name: 'X-Powered-By Disclosure',
      severity: 'low',
      status: 'fail',
      detail: `X-Powered-By: "${powered}" — mengekspos teknologi backend.`,
      recommendation: 'Hapus header X-Powered-By dari response.',
    });
  }

  return results;
}

async function checkOpenRedirect(baseUrl) {
  const results = [];
  const parsed = new URL(baseUrl);
  const origin = `${parsed.protocol}//${parsed.hostname}`;

  const payloads = [
    { param: 'redirect', value: 'https://evil.example.com' },
    { param: 'url', value: 'https://evil.example.com' },
    { param: 'next', value: 'https://evil.example.com' },
    { param: 'return', value: 'https://evil.example.com' },
    { param: 'goto', value: 'https://evil.example.com' },
    { param: 'to', value: '//evil.example.com' },
  ];

  let foundRedirect = false;

  for (const payload of payloads) {
    try {
      const testUrl = `${origin}/?${payload.param}=${encodeURIComponent(payload.value)}`;
      const resp = await fetchURL(testUrl, { timeout: 5000 });

      if ([301, 302, 303, 307, 308].includes(resp.status)) {
        const location = resp.headers['location'] || '';
        if (location.includes('evil.example.com')) {
          results.push({
            id: 'OPEN_REDIRECT',
            name: 'Open Redirect Terdeteksi',
            severity: 'high',
            status: 'fail',
            detail: `Parameter "?${payload.param}=" menyebabkan redirect ke: ${location}`,
            recommendation: 'Validasi dan whitelist semua URL redirect. Jangan langsung menggunakan input user sebagai redirect target.',
          });
          foundRedirect = true;
          break;
        }
      }
    } catch (_) {
      // ignore timeouts
    }
  }

  if (!foundRedirect) {
    results.push({
      id: 'OPEN_REDIRECT',
      name: 'Open Redirect',
      severity: 'high',
      status: 'pass',
      detail: 'Tidak ditemukan open redirect pada parameter umum (redirect, url, next, return, goto, to).',
    });
  }

  return results;
}

async function checkXSS(baseUrl) {
  const results = [];
  const parsed = new URL(baseUrl);
  const origin = `${parsed.protocol}//${parsed.hostname}`;

  // Test reflected XSS via common params
  const xssPayload = '<script>alert(1)</script>';
  const params = ['q', 's', 'search', 'query', 'keyword', 'name', 'input'];

  let foundXSS = false;

  for (const param of params) {
    try {
      const testUrl = `${origin}/?${param}=${encodeURIComponent(xssPayload)}`;
      const resp = await fetchURL(testUrl, { timeout: 5000 });

      if (resp.body.includes(xssPayload)) {
        results.push({
          id: 'REFLECTED_XSS',
          name: 'Potential Reflected XSS',
          severity: 'critical',
          status: 'fail',
          detail: `Parameter "?${param}=" merefleksikan payload XSS mentah tanpa encoding: ${xssPayload}`,
          recommendation: 'Encode semua output HTML. Gunakan library seperti DOMPurify di frontend, atau htmlspecialchars() di PHP.',
        });
        foundXSS = true;
        break;
      }
    } catch (_) {
      // ignore
    }
  }

  if (!foundXSS) {
    results.push({
      id: 'REFLECTED_XSS',
      name: 'Reflected XSS (Parameter Umum)',
      severity: 'critical',
      status: 'pass',
      detail: 'Payload XSS tidak ditemukan direfleksikan pada parameter umum (q, s, search, query, dll).',
    });
  }

  return results;
}

async function checkSSL(baseUrl) {
  const results = [];
  const parsed = new URL(baseUrl);

  if (parsed.protocol !== 'https:') {
    results.push({
      id: 'SSL_MISSING',
      name: 'HTTPS Tidak Digunakan',
      severity: 'critical',
      status: 'fail',
      detail: 'Website menggunakan HTTP, bukan HTTPS. Semua data dikirim tanpa enkripsi.',
      recommendation: 'Pasang SSL/TLS certificate dan redirect semua HTTP ke HTTPS.',
    });
    return results;
  }

  // Check if HTTP redirects to HTTPS
  try {
    const httpUrl = `http://${parsed.hostname}${parsed.pathname}`;
    const resp = await fetchURL(httpUrl, { timeout: 5000 });

    if ([301, 302].includes(resp.status)) {
      const loc = resp.headers['location'] || '';
      results.push({
        id: 'HTTP_REDIRECT',
        name: 'HTTP → HTTPS Redirect',
        severity: 'medium',
        status: loc.startsWith('https') ? 'pass' : 'warn',
        detail: loc.startsWith('https')
          ? `HTTP berhasil redirect ke HTTPS: ${loc}`
          : `HTTP redirect tapi tidak ke HTTPS: ${loc}`,
      });
    }
  } catch (_) {}

  results.push({
    id: 'SSL_PRESENT',
    name: 'HTTPS/SSL',
    severity: 'critical',
    status: 'pass',
    detail: 'Website menggunakan HTTPS.',
  });

  return results;
}

async function checkSensitiveFiles(baseUrl) {
  const results = [];
  const parsed = new URL(baseUrl);
  const origin = `${parsed.protocol}//${parsed.hostname}`;

  const files = [
    { path: '/.env', name: '.env File' },
    { path: '/.git/config', name: '.git/config Exposed' },
    { path: '/wp-config.php', name: 'wp-config.php' },
    { path: '/config.php', name: 'config.php' },
    { path: '/phpinfo.php', name: 'phpinfo.php' },
    { path: '/robots.txt', name: 'robots.txt (informasi)' },
    { path: '/sitemap.xml', name: 'sitemap.xml (informasi)' },
    { path: '/admin', name: 'Admin Panel (/admin)' },
    { path: '/administrator', name: 'Admin Panel (/administrator)' },
    { path: '/backup.zip', name: 'Backup File (.zip)' },
    { path: '/.htaccess', name: '.htaccess Exposed' },
  ];

  const sensitiveFound = [];
  const infoFound = [];

  for (const file of files) {
    try {
      const testUrl = `${origin}${file.path}`;
      const resp = await fetchURL(testUrl, { timeout: 4000 });

      const isInfo = ['/robots.txt', '/sitemap.xml'].includes(file.path);

      if (resp.status === 200) {
        if (isInfo) {
          infoFound.push({ path: file.path, name: file.name });
        } else {
          sensitiveFound.push({ path: file.path, name: file.name, status: resp.status });
        }
      }
    } catch (_) {}
  }

  if (sensitiveFound.length > 0) {
    results.push({
      id: 'SENSITIVE_FILES',
      name: 'File Sensitif Terekspos',
      severity: 'critical',
      status: 'fail',
      detail: `File berikut dapat diakses publik: ${sensitiveFound.map(f => f.path).join(', ')}`,
      recommendation: 'Hapus atau blokir akses ke file-file sensitif melalui web server configuration.',
    });
  } else {
    results.push({
      id: 'SENSITIVE_FILES',
      name: 'File Sensitif',
      severity: 'critical',
      status: 'pass',
      detail: 'Tidak ada file sensitif (.env, .git, wp-config, dll) yang terekspos.',
    });
  }

  if (infoFound.length > 0) {
    results.push({
      id: 'INFO_FILES',
      name: 'File Informatif (robots.txt / sitemap.xml)',
      severity: 'info',
      status: 'info',
      detail: `File ditemukan: ${infoFound.map(f => f.path).join(', ')} — periksa apakah ada path sensitif yang terdaftar.`,
    });
  }

  return results;
}

async function checkCookies(baseUrl) {
  const results = [];
  let response;

  try {
    response = await fetchURL(baseUrl);
  } catch (e) {
    return [];
  }

  const setCookie = response.headers['set-cookie'];
  if (!setCookie) {
    results.push({
      id: 'COOKIES',
      name: 'Cookie Security',
      severity: 'medium',
      status: 'info',
      detail: 'Tidak ada Set-Cookie header pada response halaman utama.',
    });
    return results;
  }

  const cookies = Array.isArray(setCookie) ? setCookie : [setCookie];

  for (const cookie of cookies) {
    const name = cookie.split('=')[0].trim();
    const lower = cookie.toLowerCase();

    const issues = [];
    if (!lower.includes('httponly')) issues.push('HttpOnly missing');
    if (!lower.includes('secure')) issues.push('Secure flag missing');
    if (!lower.includes('samesite')) issues.push('SameSite missing');

    if (issues.length > 0) {
      results.push({
        id: `COOKIE_${name}`,
        name: `Cookie "${name}" Insecure Flags`,
        severity: 'medium',
        status: 'fail',
        detail: `Cookie "${name}" kekurangan: ${issues.join(', ')}.`,
        recommendation: `Set cookie dengan: ${name}=...; HttpOnly; Secure; SameSite=Strict`,
      });
    } else {
      results.push({
        id: `COOKIE_${name}`,
        name: `Cookie "${name}"`,
        severity: 'medium',
        status: 'pass',
        detail: `Cookie "${name}" memiliki flag keamanan yang memadai.`,
      });
    }
  }

  return results;
}

// ─── MAIN HANDLER ─────────────────────────────────────────────────────────────

module.exports = async (req, res) => {
  // Handle CORS preflight
  if (req.method === 'OPTIONS') {
    res.writeHead(200, corsHeaders);
    res.end();
    return;
  }

  if (req.method !== 'POST') {
    res.writeHead(405, corsHeaders);
    res.end(JSON.stringify({ error: 'Method not allowed' }));
    return;
  }

  // Parse body
  let body = '';
  await new Promise((resolve) => {
    req.on('data', (chunk) => { body += chunk; });
    req.on('end', resolve);
  });

  let target;
  try {
    const parsed = JSON.parse(body);
    target = parsed.target;
  } catch {
    res.writeHead(400, corsHeaders);
    res.end(JSON.stringify({ error: 'Invalid JSON' }));
    return;
  }

  if (!target) {
    res.writeHead(400, corsHeaders);
    res.end(JSON.stringify({ error: 'Target URL required' }));
    return;
  }

  // Normalize URL
  let targetUrl = target.trim();
  if (!targetUrl.startsWith('http://') && !targetUrl.startsWith('https://')) {
    targetUrl = 'https://' + targetUrl;
  }

  // Validate URL
  let parsedTarget;
  try {
    parsedTarget = new URL(targetUrl);
  } catch {
    res.writeHead(400, corsHeaders);
    res.end(JSON.stringify({ error: 'URL tidak valid' }));
    return;
  }

  // Block private IPs / localhost
  const hostname = parsedTarget.hostname;
  const blocked = ['localhost', '127.0.0.1', '0.0.0.0', '::1'];
  const privateRanges = /^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|169\.254\.)/;
  if (blocked.includes(hostname) || privateRanges.test(hostname)) {
    res.writeHead(403, corsHeaders);
    res.end(JSON.stringify({ error: 'Scanning local/private IP tidak diizinkan.' }));
    return;
  }

  try {
    // Run all checks in parallel
    const [headers, redirect, xss, ssl, files, cookies] = await Promise.all([
      checkSecurityHeaders(targetUrl),
      checkOpenRedirect(targetUrl),
      checkXSS(targetUrl),
      checkSSL(targetUrl),
      checkSensitiveFiles(targetUrl),
      checkCookies(targetUrl),
    ]);

    const allResults = [
      { category: 'SSL / HTTPS', checks: ssl },
      { category: 'Security Headers', checks: headers },
      { category: 'XSS Detection', checks: xss },
      { category: 'Open Redirect', checks: redirect },
      { category: 'Sensitive Files', checks: files },
      { category: 'Cookie Security', checks: cookies },
    ];

    // Summary stats
    const flat = allResults.flatMap(c => c.checks);
    const summary = {
      critical: flat.filter(r => r.severity === 'critical' && r.status === 'fail').length,
      high: flat.filter(r => r.severity === 'high' && r.status === 'fail').length,
      medium: flat.filter(r => r.severity === 'medium' && r.status === 'fail').length,
      low: flat.filter(r => r.severity === 'low' && r.status === 'fail').length,
      pass: flat.filter(r => r.status === 'pass').length,
      total: flat.length,
    };

    res.writeHead(200, corsHeaders);
    res.end(JSON.stringify({
      target: targetUrl,
      scannedAt: new Date().toISOString(),
      summary,
      results: allResults,
    }));
  } catch (err) {
    res.writeHead(500, corsHeaders);
    res.end(JSON.stringify({ error: `Scan gagal: ${err.message}` }));
  }
};
