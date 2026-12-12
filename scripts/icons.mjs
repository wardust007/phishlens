// Draws the PhishLens toolbar icons (◈ in phosphor green on black) as PNGs.
// Dependency-free: run `node scripts/icons.mjs` after changing the design.
import fs from 'node:fs';
import zlib from 'node:zlib';

const SIZES = [16, 32, 48, 128];
const BG = [2, 6, 4];
const FG = [77, 255, 136];
const SUPERSAMPLE = 4;

/** Coverage (0..1) of the ◈ glyph at a point in unit space (-1..1). */
function glyph(x, y) {
  const d = Math.abs(x) + Math.abs(y);
  const outer = d <= 0.86 && d >= 0.62;
  const inner = d <= 0.36;
  return outer || inner ? 1 : 0;
}

function chunk(type, data) {
  const length = Buffer.alloc(4);
  length.writeUInt32BE(data.length);
  const body = Buffer.concat([Buffer.from(type, 'ascii'), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(zlib.crc32(body));
  return Buffer.concat([length, body, crc]);
}

function png(size) {
  const rows = [];
  for (let py = 0; py < size; py++) {
    const row = Buffer.alloc(1 + size * 4); // filter byte 0 (none)
    for (let px = 0; px < size; px++) {
      let cover = 0;
      for (let sy = 0; sy < SUPERSAMPLE; sy++) {
        for (let sx = 0; sx < SUPERSAMPLE; sx++) {
          const x = ((px + (sx + 0.5) / SUPERSAMPLE) / size) * 2 - 1;
          const y = ((py + (sy + 0.5) / SUPERSAMPLE) / size) * 2 - 1;
          cover += glyph(x, y);
        }
      }
      const a = cover / SUPERSAMPLE ** 2;
      const o = 1 + px * 4;
      for (let c = 0; c < 3; c++) row[o + c] = Math.round(BG[c] + (FG[c] - BG[c]) * a);
      row[o + 3] = 255;
    }
    rows.push(row);
  }
  const header = Buffer.alloc(13);
  header.writeUInt32BE(size, 0);
  header.writeUInt32BE(size, 4);
  header.set([8, 6, 0, 0, 0], 8); // 8-bit RGBA, no interlace
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk('IHDR', header),
    chunk('IDAT', zlib.deflateSync(Buffer.concat(rows), { level: 9 })),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}

fs.mkdirSync('extension/icons', { recursive: true });
for (const size of SIZES) fs.writeFileSync(`extension/icons/icon-${size}.png`, png(size));
console.log('Wrote icons:', SIZES.join(', '));
