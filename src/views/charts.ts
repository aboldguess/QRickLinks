import { html, raw } from 'hono/html'
import fs from 'node:fs'
import type { CityRow, Stats } from '../lib/visits.ts'
import { countryName } from '../lib/countries.ts'
import { ATTRIBUTION } from '../lib/geo.ts'
import { num, plural } from './layout.ts'

const MAP: Record<string, string> = JSON.parse(fs.readFileSync(new URL('../lib/world-map.json', import.meta.url), 'utf8'))
const fmt = (day: string, o: Intl.DateTimeFormatOptions = { day: 'numeric', month: 'short' }) => new Intl.DateTimeFormat('en-GB', { ...o, timeZone: 'UTC' }).format(new Date(day + 'T00:00:00Z'))

function niceMax(n: number) {
  if (n <= 4) return 4
  const p = 10 ** Math.floor(Math.log10(n))
  return [1, 2, 4, 5, 8, 10].map((x) => x * p).find((x) => x >= n && x % 4 === 0) ?? Math.ceil(n / p / 4) * p * 4
}

export function barChart(series: Stats['series'], title: string) {
  // Long ranges are grouped so the bars stay wide enough to read.
  const unit = series.length <= 31 ? 'day' : series.length <= 190 ? 'week' : 'month'
  const groups = new Map<string, { label: string; scans: number; clicks: number }>()
  series.forEach((s, i) => {
    const key = unit === 'day' ? s.day : unit === 'week' ? String(Math.floor(i / 7)) : s.day.slice(0, 7)
    const g = groups.get(key) ?? { label: unit === 'day' ? fmt(s.day, { weekday: 'short', day: 'numeric', month: 'short' }) : unit === 'week' ? `Week from ${fmt(s.day)}` : fmt(s.day, { month: 'long', year: 'numeric' }), scans: 0, clicks: 0 }
    g.scans += s.scans; g.clicks += s.clicks; groups.set(key, g)
  })
  const bars = [...groups.values()]
  const max = niceMax(Math.max(...bars.map((b) => b.scans + b.clicks)))
  const pct = (n: number) => `${(n / max) * 100}%`
  return html`<figure class="chart"><figcaption><strong>${title}</strong><p class="hint"><span class="key">Scans of the code</span> &nbsp; <span class="key clicks">Clicks on the link</span></p></figcaption>
    <div class="bars"><div class="grid" aria-hidden="true">${[1, 0.75, 0.5, 0.25].map((f) => html`<i style="bottom:${f * 100}%"></i><span style="top:${(1 - f) * 100}%">${num(max * f)}</span>`)}</div>
    ${bars.map((b) => html`<div class="bar" tabindex="0" role="img" aria-label="${b.label}: ${plural(b.scans, 'scan')}, ${plural(b.clicks, 'click')}" data-tip="${b.label}\n${plural(b.scans, 'scan')}, ${plural(b.clicks, 'click')}">${b.clicks ? html`<i class="clicks" style="height:${pct(b.clicks)}"></i>` : ''}${b.scans ? html`<i style="height:${pct(b.scans)}"></i>` : ''}</div>`)}</div>
    <div class="ends"><span>${fmt(series[0].day)}</span><span>${fmt(series.at(-1)!.day)}</span></div>
    <details><summary>Show as a table</summary><div class="scroll"><table><tr><th>When</th><th class="r">Scans</th><th class="r">Clicks</th></tr>${bars.map((b) => html`<tr><td>${b.label}</td><td class="r">${num(b.scans)}</td><td class="r">${num(b.clicks)}</td></tr>`)}</table></div></details></figure>`
}

export function ranking(title: string, rows: { name: string; n: number }[], total: number, most = 7, extra: unknown = '') {
  const shown = rows.slice(0, most), rest = rows.slice(most).reduce((s, r) => s + r.n, 0)
  if (rest) shown.push({ name: 'Everything else', n: rest })
  return html`<section><h3>${title}</h3><ul class="rank">${shown.map((r) => html`<li><span>${r.name}</span><span>${num(r.n)} <span class="quiet">(${Math.round((r.n / total) * 100)}%)</span></span><b style="width:${(r.n / Math.max(...shown.map((x) => x.n))) * 100}%"></b></li>`)}</ul>${extra}</section>`
}

export function hourChart(hours: number[]) {
  const peak = Math.max(...hours), at = hours.indexOf(peak), h = (n: number) => `${String(n % 24).padStart(2, '0')}:00`
  return html`<section><h3>Time of day</h3><p class="hint">Busiest from ${h(at)} to ${h(at + 1)}</p><div class="bars" style="height:7rem;margin-left:0">${hours.map((n, i) => html`<div class="bar" tabindex="0" role="img" aria-label="${h(i)}: ${plural(n, 'visit')}" data-tip="${h(i)} to ${h(i + 1)}\n${plural(n, 'visit')}">${n ? html`<i style="height:${(n / peak) * 100}%"></i>` : ''}</div>`)}</div><div class="ends" style="margin-left:0"><span>Midnight</span><span>Midday</span><span>Midnight</span></div></section>`
}

const WIDTH = 960, HEIGHT = 440
/** Where a place sits on both maps, which are drawn in the Natural Earth projection. */
export function project(lat: number, lon: number): [number, number] {
  const f = (lat * Math.PI) / 180, l = (lon * Math.PI) / 180, a = f * f, b = a * a
  return [480 + 177.625 * l * (0.8707 - 0.131979 * a + b * (-0.013791 + b * (0.003971 * a - 0.001529 * b))), 256 - 177.625 * f * (1.007226 + a * (0.015085 + b * (-0.044475 + 0.028874 * a - 0.005916 * b)))]
}
interface Box { x: number; y: number; w: number; h: number }
interface Dot { left: number; top: number; r: number; name: string; n: number; label: '' | 'big' | 'always'; flip: boolean }
type Area = [number, number, number, number]
const overlap = (a: Area, b: Area) => a[0] < b[2] && a[2] > b[0] && a[1] < b[3] && a[3] > b[1]

/** Dots are placed over the map as a layer of their own, so they stay easy to see on a phone. Bigger means more visits. */
function dots(rows: CityRow[], box: Box, names: number) {
  const max = Math.max(...rows.map((r) => r.n), 1)
  const out: Dot[] = rows.map((r) => { const [x, y] = project(r.lat, r.lon), left = ((x - box.x) / box.w) * 100; return { left, top: ((y - box.y) / box.h) * 100, r: 0.4 + 0.75 * Math.sqrt(r.n / max), name: r.name, n: r.n, label: '' as Dot['label'], flip: left > 65 } })
    .filter((d) => d.left >= 0 && d.left <= 100 && d.top >= 0 && d.top <= 100)
  // Name the busiest places, to the right or left of the dot, wherever nothing is in the way. Phones get smaller dots (see style.css) and fewer names.
  for (const [label, wide, shrink] of [['always', 330, 0.6], ['big', 760, 1]] as const) {
    const tall = (wide * box.h) / box.w
    const spot = (d: Dot): Area => { const x = (d.left / 100) * wide, y = (d.top / 100) * tall, r = d.r * 16 * shrink; return [x - r, y - r, x + r, y + r] }
    const words = (d: Dot, flip: boolean): Area => { const [x1, y1, x2, y2] = spot(d), y = (y1 + y2) / 2, w = d.name.length * 7.6 + 6; return flip ? [x1 - w, y - 7, x1 - 1, y + 7] : [x2 + 1, y - 7, x2 + w, y + 7] }
    const taken = [...out.map((d) => { const [x1, y1, x2, y2] = spot(d), k = (x2 - x1) / 5; return [x1 + k, y1 + k, x2 - k, y2 - k] as Area }), ...out.filter((d) => d.label).map((d) => words(d, d.flip))]
    for (const d of names ? out.slice(0, names) : []) {
      if (d.label) continue
      const side = [d.flip, !d.flip].find((f) => { const a = words(d, f); return a[0] >= 0 && a[2] <= wide && !taken.some((t) => overlap(a, t)) })
      if (side !== undefined) { d.flip = side; d.label = label; taken.push(words(d, side)) }
    }
  }
  return html`<div class="dots" aria-hidden="true">${out.map((d) => html`<i class="${d.flip ? 'flip' : ''}" style="left:${d.left.toFixed(2)}%;top:${d.top.toFixed(2)}%;--r:${d.r.toFixed(2)}rem" data-tip="${d.name}: ${plural(d.n, 'visit')}">${d.label ? html`<span class="${d.label}">${d.name}</span>` : ''}</i>`)}</div>`
}

export function worldMap(countries: { code?: string; n: number }[], cities: CityRow[] = []) {
  const max = Math.max(...countries.map((c) => c.n), 1), by = new Map(countries.map((c) => [c.code, c.n]))
  return html`<div class="mapbox"><svg class="map" viewBox="0 0 ${WIDTH} ${HEIGHT}" role="img" aria-label="World map shaded by number of visits. The same figures are in the list of countries.">${Object.entries(MAP).map(([code, d]) => { const n = by.get(code); return n ? html`<path class="s${Math.ceil((n / max) * 4)}" d="${d}"><title>${countryName(code)}: ${num(n)}</title></path>` : html`<path d="${d}"/>` })}</svg>${cities.length ? dots(cities.slice(0, 200), { x: 0, y: 0, w: WIDTH, h: HEIGHT }, 0) : ''}</div>`
}

// A finer map, cut into pieces so that a close-up only has to send the coastline it shows. Read the first time it is needed.
let pieces: { code: string; d: string; box: [number, number, number, number] }[] | undefined
function detail() {
  if (pieces) return pieces
  pieces = []
  const map: Record<string, string> = JSON.parse(fs.readFileSync(new URL('../lib/world-detail.json', import.meta.url), 'utf8'))
  for (const [code, all] of Object.entries(map)) {
    for (const d of all.match(/M[^M]+/g) ?? []) {
      let [a, b, c, e] = [Infinity, Infinity, -Infinity, -Infinity]
      for (const p of d.matchAll(/(-?[\d.]+),(-?[\d.]+)/g)) { a = Math.min(a, +p[1]); c = Math.max(c, +p[1]); b = Math.min(b, +p[2]); e = Math.max(e, +p[2]) }
      pieces.push({ code, d, box: [a, b, c, e] })
    }
  }
  return pieces
}

/** The country with the most visits that could be placed, close enough to tell its towns apart. */
export function closeUp(cities: CityRow[]) {
  const totals = new Map<string, number>()
  for (const c of cities) totals.set(c.country, (totals.get(c.country) ?? 0) + c.n)
  const [country] = [...totals].sort((a, b) => b[1] - a[1])[0], here = cities.filter((c) => c.country === country).slice(0, 200)
  const at = here.map((c) => project(c.lat, c.lon)), xs = at.map((p) => p[0]), ys = at.map((p) => p[1])
  const [x1, x2, y1, y2] = [Math.min(...xs), Math.max(...xs), Math.min(...ys), Math.max(...ys)]
  const w = Math.min(WIDTH, Math.max(46, (x2 - x1) * 1.35, (y2 - y1) * 1.35 * 2)), h = w / 2
  const box = { x: (x1 + x2) / 2 - w / 2, y: (y1 + y2) / 2 - h / 2, w, h }
  const land = new Map<string, string>()
  for (const p of detail()) if (p.box[0] < box.x + w && p.box[2] > box.x && p.box[1] < box.y + h && p.box[3] > box.y) land.set(p.code, (land.get(p.code) ?? '') + p.d)
  const name = countryName(country)
  return html`<figure class="closeup"><figcaption><strong>Towns and cities: ${name}</strong><p class="hint">A bigger dot means more visits.</p></figcaption>
    <div class="mapbox"><svg class="map" viewBox="${[box.x, box.y, w, h].map((v) => v.toFixed(2)).join(' ')}" role="img" aria-label="Close-up map of ${name} with a dot for each town or city. The same figures are in the list of towns and cities.">${[...land].map(([code, d]) => html`<path ${code === country ? raw('class="s1"') : ''} d="${d}"/>`)}</svg>${dots(here, box, 14)}</div></figure>`
}

export const credit = html`<p class="hint">${ATTRIBUTION} <a href="https://www.maxmind.com">https://www.maxmind.com</a>.</p>`

export function cityRanking(cities: CityRow[], total: number) {
  const same = (c: CityRow) => cities.some((o) => o !== c && o.name === c.name && o.country === c.country)
  const placed = cities.reduce((s, c) => s + c.n, 0), missing = total - placed
  return ranking('Towns and cities', cities.map((c) => ({ name: `${c.name}, ${same(c) && c.region ? `${c.region}, ` : ''}${countryName(c.country)}`, n: c.n })), total, 12,
    html`<p class="hint" style="margin-top:.6rem">${missing ? `${plural(missing, 'visit')} could not be placed in a town. ` : ''}Places are approximate. Phones using mobile data often show up in a big city some way off.</p>`)
}
