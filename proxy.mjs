// Serves a built web/dist as andaru-web does (assets, index with a nonce, its CSP) and hands /api/ to a real engine.
import { randomBytes } from 'node:crypto';
import { existsSync, readFileSync, statSync } from 'node:fs';
import https from 'node:https';
import { extname, join, normalize } from 'node:path';
const [dist, upstreamPort, listenPort] = process.argv.slice(2);
const csp = "default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'";
const types = { '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.html': 'text/html', '.json': 'application/json' };
https.createServer({ key: readFileSync('key.pem'), cert: readFileSync('cert.pem') }, (req, res) => {
  const path = new URL(req.url, 'https://x').pathname;
  if (path.startsWith('/api/')) {
    const up = https.request({ host: '127.0.0.1', port: upstreamPort, path: req.url, method: req.method, headers: req.headers, rejectUnauthorized: false }, (r) => {
      res.writeHead(r.statusCode, r.headers);
      r.pipe(res);
    });
    up.on('error', (e) => { res.writeHead(502); res.end(String(e)); });
    req.pipe(up);
    return;
  }
  const file = join(dist, normalize(path));
  if (path !== '/' && file.startsWith(dist) && existsSync(file) && statSync(file).isFile()) {
    res.writeHead(200, { 'Content-Type': types[extname(file)] ?? 'application/octet-stream', 'Content-Security-Policy': csp, 'X-Content-Type-Options': 'nosniff' });
    res.end(readFileSync(file));
    return;
  }
  const nonce = randomBytes(16).toString('base64');
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'Content-Security-Policy': csp.replace("style-src 'self'", `style-src 'self' 'nonce-${nonce}'`) });
  res.end(readFileSync(join(dist, 'index.html'), 'utf8').replaceAll('ANDARU_CSP_NONCE', nonce));
}).listen(listenPort, '127.0.0.1');
