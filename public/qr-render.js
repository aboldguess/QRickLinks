// Draws a code as SVG. Shared by the browser (live preview) and the server (downloads),
// so what people see on screen is exactly what they print.
import { GLYPHS } from './glyphs.js'

export const PATTERNS = ['square', 'rounded', 'circle', 'gapped', 'bars-horizontal', 'bars-vertical']
export const EYES = ['square', 'rounded', 'circle']
export const DEFAULT_DESIGN = {
  format: 'qr', fg: '#000000', bg: '#ffffff', pattern: 'square', eyes: 'square', margin: 4, ecc: 'M', caption: '', logoId: null,
}
const U = 10 // drawing units per module

/** Turns text into a QR matrix using the qrcode-generator library passed in. */
export function makeMatrix(qrcode, text, ecc = 'M') {
  const bytes = Array.from(new TextEncoder().encode(text), (b) => String.fromCharCode(b)).join('')
  const previous = qrcode.stringToBytes
  qrcode.stringToBytes = (s) => Array.from(s, (ch) => ch.charCodeAt(0))
  try {
    const qr = qrcode(0, ecc)
    qr.addData(bytes, 'Byte')
    qr.make()
    const size = qr.getModuleCount()
    return { size, dark: (r, c) => r >= 0 && c >= 0 && r < size && c < size && qr.isDark(r, c) }
  } finally {
    qrcode.stringToBytes = previous
  }
}

const n = (v) => +v.toFixed(2)
const rect = (x, y, w, h) => `M${n(x)} ${n(y)}h${n(w)}v${n(h)}h${n(-w)}z`
function roundRect(x, y, w, h, tl, tr = tl, br = tl, bl = tl) {
  const a = (r, dx, dy) => (r ? `a${n(r)} ${n(r)} 0 0 1 ${n(dx)} ${n(dy)}` : '')
  return `M${n(x + tl)} ${n(y)}H${n(x + w - tr)}${a(tr, tr, tr)}V${n(y + h - br)}${a(br, -br, br)}H${n(x + bl)}${a(bl, -bl, -bl)}V${n(y + tl)}${a(tl, tl, -tl)}z`
}

function eye(x, y, style) {
  // Outer ring, hole (drawn as a second subpath, even-odd filled) and the centre.
  const r = style === 'circle' ? [35, 25, 15] : style === 'rounded' ? [20, 11, 8] : [0, 0, 0]
  return roundRect(x, y, 70, 70, r[0]) + roundRect(x + 10, y + 10, 50, 50, r[1]) + roundRect(x + 20, y + 20, 30, 30, r[2])
}

export function qrArt(matrix, design, logo) {
  const { size } = matrix
  const inEye = (r, c) => (r < 7 && c < 7) || (r < 7 && c >= size - 7) || (r >= size - 7 && c < 7)
  // A logo clears an odd-sized square in the middle, about a quarter of the width.
  let hole = 0
  if (logo) { hole = Math.max(5, Math.round(size * 0.24)); if ((size - hole) % 2) hole-- }
  const h0 = (size - hole) / 2, h1 = h0 + hole
  const on = (r, c) => matrix.dark(r, c) && !inEye(r, c) && !(hole && r >= h0 && r < h1 && c >= h0 && c < h1)

  let d = ''
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      const horizontal = design.pattern !== 'bars-vertical'
      if (design.pattern === 'square' || design.pattern.startsWith('bars')) {
        const [a, b] = horizontal ? [r, c] : [c, r]
        if (!on(a, b)) continue
        let run = 1
        while (horizontal ? on(r, c + run) : on(c + run, r)) run++
        if (design.pattern === 'square') d += rect(c * U, r * U, run * U, U)
        else if (horizontal) d += roundRect(c * U + 0.5, r * U + 1, run * U - 1, 8, 4)
        else d += roundRect(r * U + 1, c * U + 0.5, 8, run * U - 1, 4)
        c += run - 1
      } else if (on(r, c)) {
        const x = c * U, y = r * U
        if (design.pattern === 'circle') d += roundRect(x + 0.3, y + 0.3, 9.4, 9.4, 4.7)
        else if (design.pattern === 'gapped') d += rect(x + 0.9, y + 0.9, 8.2, 8.2)
        else {
          const t = on(r - 1, c), b = on(r + 1, c), l = on(r, c - 1), k = on(r, c + 1)
          d += roundRect(x, y, U, U, t || l ? 0 : 5, t || k ? 0 : 5, b || k ? 0 : 5, b || l ? 0 : 5)
        }
      }
    }
  }
  const far = (size - 7) * U
  const crisp = design.pattern === 'square' ? ' shape-rendering="crispEdges"' : ''
  let svg = `<path fill="${design.fg}"${crisp} d="${d}"/><path fill="${design.fg}" fill-rule="evenodd" d="${eye(0, 0, design.eyes)}${eye(far, 0, design.eyes)}${eye(0, far, design.eyes)}"/>`
  if (logo) {
    const p = 4
    svg += `<image x="${h0 * U + p}" y="${h0 * U + p}" width="${hole * U - 2 * p}" height="${hole * U - 2 * p}" preserveAspectRatio="xMidYMid meet" href="${logo}"/>`
  }
  return { svg, w: size * U, h: size * U, unit: U }
}

function captionArt(text, x, y, w, h, fill) {
  const chars = Array.from(text).map((ch) => GLYPHS[ch] || GLYPHS['?'])
  const units = chars.reduce((sum, g) => sum + g[0], 0) || 1
  const scale = Math.min((h * 0.56) / 1000, (w * 0.88) / units)
  let pen = x + (w - units * scale) / 2
  const base = y + h / 2 + 340 * scale // cap height is about 680 units
  let out = ''
  for (const [advance, path] of chars) {
    if (path) out += `<path transform="translate(${n(pen)} ${n(base)}) scale(${scale.toFixed(5)})" d="${path}"/>`
    pen += advance * scale
  }
  return `<g fill="${fill}">${out}</g>`
}

/** Adds the background, clear margin and optional caption around any artwork. */
export function frame(art, design) {
  const m = design.margin * art.unit
  const W = art.w + 2 * m
  let H = art.h + 2 * m
  let extra = ''
  if (design.caption) {
    const inset = Math.max(m / 2, W * 0.03), bar = Math.max(W * 0.15, 24), top = H - m + Math.max(m * 0.75, art.unit * 2)
    H = top + bar + inset
    extra = `<path fill="${design.fg}" d="${roundRect(inset, top, W - 2 * inset, bar, bar * 0.22)}"/>` + captionArt(design.caption, inset, top, W - 2 * inset, bar, design.bg)
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${n(W)} ${n(H)}" width="${n(W)}" height="${n(H)}"><rect width="100%" height="100%" fill="${design.bg}"/><g transform="translate(${n(m)} ${n(m)})">${art.svg}</g>${extra}</svg>`
}

export function renderQr(qrcode, text, design, logo) {
  const d = { ...DEFAULT_DESIGN, ...design }
  return frame(qrArt(makeMatrix(qrcode, text, logo ? 'H' : d.ecc), d, logo), d)
}

function luminance(hex) {
  const v = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((x) => (x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4))
  return 0.2126 * v[0] + 0.7152 * v[1] + 0.0722 * v[2]
}

/** Returns a plain-English problem with the design, or '' when it should scan well. */
export function scanWarning(design) {
  const f = luminance(design.fg), b = luminance(design.bg)
  const ratio = (Math.max(f, b) + 0.05) / (Math.min(f, b) + 0.05)
  if (ratio < 3) return 'These colours are too close together. Many phones will not read this code. Make one much darker.'
  if (f > b) return 'The code is lighter than its background. Some scanner apps cannot read that. Swap the two colours to be safe.'
  if (design.margin < 2) return 'The clear edge is very thin. Leave plain space around the code when you print it.'
  return ''
}
