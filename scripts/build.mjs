// Dependency-free build:
//   1. copy the shared front-end files from web/ into extension/
//   2. package extension/ as web/phishlens-extension.zip (deterministic)
//   3. bundle the Worker with every web asset embedded -> dist/server/index.js
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { pathToFileURL } from 'node:url';

export const SHARED_FILES = ['engine.js', 'ui.js', 'style.css'];
export const EXTENSION_FILES = [
  'manifest.json',
  'popup.html',
  'popup.js',
  ...SHARED_FILES,
  'INSTALL.txt',
  'icons/icon-16.png',
  'icons/icon-32.png',
  'icons/icon-48.png',
  'icons/icon-128.png',
];
const ZIP_FOLDER = 'phishlens-extension/';
const WORKER_MODULES = ['worker/virustotal.mjs', 'worker/checks.mjs', 'worker/index.mjs'];
const CONTENT_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.zip': 'application/zip',
  '.txt': 'text/plain; charset=utf-8',
  '.png': 'image/png',
};

function syncShared() {
  for (const name of SHARED_FILES) fs.copyFileSync(path.join('web', name), path.join('extension', name));
}

/** Minimal ZIP writer (deflate, fixed timestamps so identical input gives identical bytes). */
export function zip(entries) {
  const DOS_TIME = 0; // 00:00:00
  const DOS_DATE = ((2026 - 1980) << 9) | (1 << 5) | 1; // 2026-01-01
  const locals = [];
  const centrals = [];
  let offset = 0;

  for (const { name, data } of entries) {
    const nameBytes = Buffer.from(name, 'utf8');
    const compressed = zlib.deflateRawSync(data, { level: 9 });
    const crc = zlib.crc32(data);

    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4); // version needed
    local.writeUInt16LE(0x0800, 6); // UTF-8 names
    local.writeUInt16LE(8, 8); // deflate
    local.writeUInt16LE(DOS_TIME, 10);
    local.writeUInt16LE(DOS_DATE, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(compressed.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(nameBytes.length, 26);
    locals.push(local, nameBytes, compressed);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4); // made by
    central.writeUInt16LE(20, 6); // version needed
    central.writeUInt16LE(0x0800, 8);
    central.writeUInt16LE(8, 10);
    central.writeUInt16LE(DOS_TIME, 12);
    central.writeUInt16LE(DOS_DATE, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(compressed.length, 20);
    central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(nameBytes.length, 28);
    central.writeUInt32LE(offset, 42);
    centrals.push(central, nameBytes);

    offset += local.length + nameBytes.length + compressed.length;
  }

  const centralSize = centrals.reduce((n, b) => n + b.length, 0);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(centralSize, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, ...centrals, end]);
}

function packageExtension() {
  const entries = EXTENSION_FILES.map((name) => ({
    name: ZIP_FOLDER + name,
    data: fs.readFileSync(path.join('extension', name)),
  }));
  fs.writeFileSync('web/phishlens-extension.zip', zip(entries));
}

function embeddedAssets() {
  const assets = {};
  for (const name of fs.readdirSync('web').sort()) {
    const file = path.join('web', name);
    if (!fs.statSync(file).isFile()) continue;
    assets['/' + name] = {
      type: CONTENT_TYPES[path.extname(name)] ?? 'application/octet-stream',
      data: fs.readFileSync(file).toString('base64'),
    };
  }
  return assets;
}

/** Concatenates the Worker modules in dependency order into one ES module. */
function bundleWorker(assets) {
  const entry = WORKER_MODULES.at(-1);
  const parts = WORKER_MODULES.map((file) => {
    let source = fs.readFileSync(file, 'utf8').replace(/\r\n/g, '\n');
    source = source.replace(/^import\s[^;]*?from\s+'\.\/[^']+';\n/gm, '');
    if (file !== entry) source = source.replace(/^export (?=(?:async\s+)?function|class|const|let)/gm, '');
    if (/^\s*import\s/m.test(source)) throw new Error(`${file}: only relative imports can be bundled`);
    return `// ---- ${file}\n${source}`;
  });
  return `const assets = ${JSON.stringify(assets)};\n\n${parts.join('\n')}`;
}

function build() {
  syncShared();
  packageExtension();
  const assets = embeddedAssets();

  fs.rmSync('dist', { recursive: true, force: true });
  fs.mkdirSync('dist/server', { recursive: true });
  fs.mkdirSync('dist/.openai', { recursive: true });
  const hosting = '.openai/hosting.json';
  if (fs.existsSync(hosting)) fs.copyFileSync(hosting, 'dist/.openai/hosting.json');
  else fs.writeFileSync('dist/.openai/hosting.json', '{}');
  fs.writeFileSync('dist/server/index.js', bundleWorker(assets));

  console.log(`Built Worker with ${Object.keys(assets).length} embedded assets; packaged ${EXTENSION_FILES.length} extension files.`);
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) build();
