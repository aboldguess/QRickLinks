// The free code maker on the home page. Runs entirely in the browser: nothing typed here is sent anywhere.
import qrcode from '/assets/vendor/qrcode.js'
import { renderQr } from './qr-render.js'

const form = document.getElementById('maker'), sticker = document.getElementById('sticker'), note = document.getElementById('sticker-note'), go = document.getElementById('editable')
const start = sticker.innerHTML, ink = getComputedStyle(document.documentElement).getPropertyValue('--ink').trim()
let svg = start
const val = (n) => form.elements[n].value.trim()
const wifi = (s) => s.replace(/([\\;,":])/g, '\\$1')
const card = (s) => s.replace(/([\\;,])/g, '\\$1')

function text() {
  switch (form.elements.kind.value) {
    case 'link': { const u = val('url'); return u && (/^[a-z][a-z0-9+.-]*:/i.test(u) ? u : 'https://' + u) }
    case 'wifi': return val('ssid') && `WIFI:T:${val('wifipass') ? 'WPA' : 'nopass'};S:${wifi(val('ssid'))};${val('wifipass') ? `P:${wifi(val('wifipass'))};` : ''};`
    case 'contact': return val('cname') && ['BEGIN:VCARD', 'VERSION:3.0', `N:;${card(val('cname'))};;;`, `FN:${card(val('cname'))}`, val('corg') && `ORG:${card(val('corg'))}`, val('cphone') && `TEL:${val('cphone')}`, val('cemail') && `EMAIL:${val('cemail')}`, 'END:VCARD'].filter(Boolean).join('\r\n')
    case 'email': return val('mailto') && `mailto:${val('mailto')}${val('subject') ? `?subject=${encodeURIComponent(val('subject'))}` : ''}`
    default: return val('text')
  }
}
function draw() {
  const kind = form.elements.kind.value, t = text()
  for (const el of form.querySelectorAll('[data-kind]')) el.hidden = el.dataset.kind !== kind
  go.hidden = kind !== 'link'
  try {
    svg = t ? renderQr(qrcode, t, { pattern: 'rounded', eyes: 'rounded', margin: 1, fg: ink }) : start
    note.textContent = !t ? 'Fill in the box and this becomes your code.' : kind === 'link' ? 'This download always goes to the same address. Make it editable to change it later.' : 'This code works on its own and never expires.'
  } catch { note.textContent = 'That is too much text for one code. Try something shorter.' }
  sticker.innerHTML = svg
}
form.addEventListener('input', draw)
form.addEventListener('submit', (e) => { e.preventDefault(); go.hidden || go.click() })
go.addEventListener('click', () => { location.href = '/links' + (val('url') ? '?url=' + encodeURIComponent(val('url')) : '') })

function save(href, name) { const a = Object.assign(document.createElement('a'), { href, download: name }); a.click() }
for (const b of document.querySelectorAll('[data-save]')) b.addEventListener('click', async () => {
  // Downloads get the full clear edge that printing needs.
  const t = text() || location.origin
  const out = renderQr(qrcode, t, { pattern: 'rounded', eyes: 'rounded', margin: 4, fg: ink })
  const url = URL.createObjectURL(new Blob([out], { type: 'image/svg+xml' }))
  if (b.dataset.save === 'svg') return save(url, 'qr-code.svg')
  const img = new Image(); img.src = url; await img.decode()
  const c = Object.assign(document.createElement('canvas'), { width: 1200, height: 1200 }), g = c.getContext('2d')
  g.imageSmoothingEnabled = false; g.drawImage(img, 0, 0, 1200, 1200)
  save(c.toDataURL('image/png'), 'qr-code.png')
})
draw()
