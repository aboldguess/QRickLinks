import { html } from 'hono/html'
import fs from 'node:fs'
import type { Stats } from '../lib/visits.ts'
import { countryName } from '../lib/visits.ts'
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

export function ranking(title: string, rows: { name: string; n: number }[], total: number) {
  const shown = rows.slice(0, 7), rest = rows.slice(7).reduce((s, r) => s + r.n, 0)
  if (rest) shown.push({ name: 'Everything else', n: rest })
  return html`<section><h3>${title}</h3><ul class="rank">${shown.map((r) => html`<li><span>${r.name}</span><span>${num(r.n)} <span class="quiet">(${Math.round((r.n / total) * 100)}%)</span></span><b style="width:${(r.n / Math.max(...shown.map((x) => x.n))) * 100}%"></b></li>`)}</ul></section>`
}

export function hourChart(hours: number[]) {
  const peak = Math.max(...hours), at = hours.indexOf(peak), h = (n: number) => `${String(n % 24).padStart(2, '0')}:00`
  return html`<section><h3>Time of day</h3><p class="hint">Busiest from ${h(at)} to ${h(at + 1)}</p><div class="bars" style="height:7rem;margin-left:0">${hours.map((n, i) => html`<div class="bar" tabindex="0" role="img" aria-label="${h(i)}: ${plural(n, 'visit')}" data-tip="${h(i)} to ${h(i + 1)}\n${plural(n, 'visit')}">${n ? html`<i style="height:${(n / peak) * 100}%"></i>` : ''}</div>`)}</div><div class="ends" style="margin-left:0"><span>Midnight</span><span>Midday</span><span>Midnight</span></div></section>`
}

export function worldMap(countries: { code?: string; n: number }[]) {
  const max = Math.max(...countries.map((c) => c.n), 1), by = new Map(countries.map((c) => [c.code, c.n]))
  return html`<svg class="map" viewBox="0 0 960 440" role="img" aria-label="World map shaded by number of visits. The same figures are in the list of countries.">${Object.entries(MAP).map(([code, d]) => { const n = by.get(code); return n ? html`<path class="s${Math.ceil((n / max) * 4)}" d="${d}"><title>${countryName(code)}: ${num(n)}</title></path>` : html`<path d="${d}"/>` })}</svg>`
}
