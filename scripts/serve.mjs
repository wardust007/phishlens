// Local dev server for the built Worker, no Wrangler needed:
//   node scripts/build.mjs && node scripts/serve.mjs
// Reads VIRUSTOTAL_API_KEY (and the optional VIRUSTOTAL_PER_MINUTE / _PER_DAY)
// from the environment or from an ignored .dev.vars file. Never commit a key.
import fs from 'node:fs';
import http from 'node:http';
import { Readable } from 'node:stream';

const PORT = Number(process.env.PORT) || 8787;

function devVars() {
  if (!fs.existsSync('.dev.vars')) return {};
  const vars = {};
  for (const line of fs.readFileSync('.dev.vars', 'utf8').split(/\r?\n/)) {
    const match = line.match(/^\s*([A-Z0-9_]+)\s*=\s*"?([^"]*)"?\s*$/);
    if (match) vars[match[1]] = match[2];
  }
  return vars;
}

const env = { ...devVars(), ...process.env };
const { default: worker } = await import(new URL('../dist/server/index.js', import.meta.url));

http
  .createServer(async (req, res) => {
    try {
      const host = req.headers.host ?? `localhost:${PORT}`;
      const hasBody = req.method !== 'GET' && req.method !== 'HEAD';
      const request = new Request(`http://${host}${req.url}`, {
        method: req.method,
        headers: req.headers,
        body: hasBody ? Readable.toWeb(req) : undefined,
        duplex: hasBody ? 'half' : undefined,
      });
      const response = await worker.fetch(request, env);
      res.writeHead(response.status, Object.fromEntries(response.headers));
      res.end(Buffer.from(await response.arrayBuffer()));
    } catch (error) {
      console.error(error);
      res.writeHead(500).end('Dev server error');
    }
  })
  .listen(PORT, '127.0.0.1', () => {
    console.log(`PhishLens on http://localhost:${PORT} (VirusTotal ${env.VIRUSTOTAL_API_KEY ? 'configured' : 'not configured'})`);
  });
