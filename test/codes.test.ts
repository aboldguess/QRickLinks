// Draws every style and format, then reads each one back with a real barcode reader.
import assert from 'node:assert/strict'
import fs from 'node:fs'
import { before, test } from 'node:test'
import { createRequire } from 'node:module'
import { prepareZXingModule, readBarcodes } from 'zxing-wasm/reader'
import { DEFAULT_DESIGN, EYES, PATTERNS, scanWarning } from '../public/qr-render.js'
import { run } from '../src/db.ts'
import { codeSvg, payload, toPng } from '../src/lib/codes.ts'
import type { Design } from '../src/lib/links.ts'
import { fresh, member } from './helpers.ts'

const LINK = { code: 'x7Kp2q', gtin: '09506000134352' }, BASE = 'https://qr.example.com'
before(async () => {
  const file = createRequire(import.meta.url).resolve('zxing-wasm/reader/zxing_reader.wasm')
  await prepareZXingModule({ overrides: { wasmBinary: fs.readFileSync(file).buffer as ArrayBuffer }, fireImmediately: true })
  fresh(); await member()
})
async function read(d: Partial<Design>, size = 500, text?: string) {
  const design = { ...DEFAULT_DESIGN, ...d } as Design, want = text ?? payload(LINK, BASE, design.format)
  const found = await readBarcodes(new Uint8Array(toPng(codeSvg(want, design), size)), { tryHarder: true })
  return { want, got: found[0]?.text, format: found[0]?.format }
}
for (const pattern of PATTERNS) for (const eyes of EYES) test(`${pattern} squares with ${eyes} corners scan`, async () => {
  const r = await read({ pattern, eyes, fg: '#1e1a4d', bg: '#fff3c4', caption: 'See the menu' }); assert.equal(r.got, r.want)
})
for (const ecc of ['L', 'M', 'Q', 'H']) test(`repair level ${ecc} scans`, async () => { const r = await read({ ecc }); assert.equal(r.got, r.want) })
test('text in any language survives', async () => { const r = await read({}, 600, 'Café £5 – 東京 🍕'); assert.equal(r.got, r.want) })
test('a code with a logo scans in every pattern', async () => {
  const logo = toPng('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><rect width="10" height="10" fill="#c00"/></svg>', 200)
  const id = Number(run("INSERT INTO logos (user_id, mime, data, created_at) VALUES (1,'image/png',?,'x')", logo).lastInsertRowid)
  for (const pattern of PATTERNS) { const r = await read({ pattern, logoId: id }); assert.equal(r.got, r.want, pattern) }
})
for (const [format, kind] of [['gs1-digital-link', /QR/], ['datamatrix', /DataMatrix/i], ['aztec', /Aztec/i], ['pdf417', /PDF417/i], ['maxicode', /MaxiCode/i], ['gs1-datamatrix', /DataMatrix/i], ['gs1-databar', /DataBar/i]] as const) test(`${format} scans`, async () => {
  const r = await read({ format }, 900)
  assert.match(String(r.format), kind); assert.equal(r.got?.replace(/[()\x1d]/g, ''), r.want.replace(/[()]/g, ''))
})
test('warns about colours that will not scan', () => {
  assert.equal(scanWarning(DEFAULT_DESIGN), '')
  assert.match(scanWarning({ ...DEFAULT_DESIGN, fg: '#888888', bg: '#999999' }), /too close/)
  assert.match(scanWarning({ ...DEFAULT_DESIGN, fg: '#ffffff', bg: '#000000' }), /lighter/)
})
