// Local preview of the website: node test/serve-web.js  (ALLOW_LOCAL=1 lets it scan localhost)
import http from 'node:http';
import { readFileSync } from 'node:fs';
import handler from '../api/scan.js';
const page = new URL('../public/index.html', import.meta.url);
http.createServer((req, res) => {
  if (req.url.startsWith('/api/scan')) return handler(req, res);
  res.setHeader('content-type', 'text/html'); res.end(readFileSync(page));
}).listen(process.env.PORT || 8080, () => console.log('http://localhost:' + (process.env.PORT || 8080)));
