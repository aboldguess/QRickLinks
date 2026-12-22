// Live preview for the style editor.
import qrcode from '/assets/vendor/qrcode.js'
import { renderQr, scanWarning } from './qr-render.js'

const form = document.querySelector('[data-studio]')
const box = document.getElementById('preview'), warn = document.getElementById('scan-warning')
const downloads = document.getElementById('downloads'), unsaved = document.getElementById('unsaved')
let logo = '', timer, turn = 0

function read() {
  const f = new FormData(form)
  const hex = (v, old) => { v = String(v || old).trim(); if (!v.startsWith('#')) v = '#' + v; if (/^#[0-9a-f]{3}$/i.test(v)) v = '#' + [...v.slice(1)].map((x) => x + x).join(''); return /^#[0-9a-f]{6}$/i.test(v) ? v : old }
  return { format: f.get('format') || 'qr', fg: hex(f.get('fg'), '#000000'), bg: hex(f.get('bg'), '#ffffff'), pattern: f.get('pattern') || 'square', eyes: f.get('eyes') || 'square', margin: Number(f.get('margin') ?? 4), ecc: f.get('ecc') || 'M', caption: String(f.get('caption') || '').trim(), logoId: Number(f.get('logoId')) || null }
}
const asData = (blob) => new Promise((ok) => { const r = new FileReader(); r.onload = () => ok(r.result); r.readAsDataURL(blob) })

async function draw() {
  const mine = ++turn, d = read(), isQr = d.format === 'qr' || d.format === 'gs1-digital-link'
  for (const el of form.querySelectorAll('.qr-only')) el.hidden = !isQr
  const file = form.elements.logo?.files?.[0], chosen = form.querySelector('[name=logoId]:checked')?.dataset.src
  logo = file ? await asData(file) : chosen ? await asData(await (await fetch(chosen)).blob()) : ''
  let svg = ''
  if (d.format === 'qr') svg = renderQr(qrcode, form.dataset.text, d, logo)
  else {
    const r = await fetch(form.dataset.preview + '?design=' + encodeURIComponent(JSON.stringify(d)))
    svg = r.ok ? await r.text() : ''
  }
  if (mine !== turn) return
  if (svg) box.innerHTML = svg
  const problem = scanWarning(d)
  warn.hidden = !problem; warn.textContent = problem
}
const changed = () => { if (downloads) { downloads.hidden = true; unsaved.hidden = false } clearTimeout(timer); timer = setTimeout(draw, 60) }
form.addEventListener('input', (e) => {
  const t = e.target
  if (t.dataset.colour) form.elements[t.dataset.colour].value = t.value
  if ((t.name === 'fg' || t.name === 'bg') && t.type === 'text' && /^#[0-9a-f]{6}$/i.test(t.value)) form.querySelector(`[data-colour=${t.name}]`).value = t.value
  changed()
})
for (const b of form.querySelectorAll('[data-theme]')) b.addEventListener('click', () => {
  const d = JSON.parse(b.dataset.theme)
  for (const k of ['fg', 'bg', 'pattern', 'eyes', 'margin', 'ecc', 'caption']) {
    const el = form.elements[k]; if (!el || d[k] === undefined) continue
    el.value = String(d[k])
    const pick = form.querySelector(`[data-colour=${k}]`); if (pick) pick.value = d[k]
  }
  changed()
})
draw()
