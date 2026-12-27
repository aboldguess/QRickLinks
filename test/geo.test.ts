import assert from 'node:assert/strict'
import fs from 'node:fs'
import http from 'node:http'
import type { AddressInfo } from 'node:net'
import os from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, beforeEach, test } from 'node:test'
import { gzipSync } from 'node:zlib'
import { all, get, openDb, run } from '../src/db.ts'
import { citiesReady, fromTar, geoStatus, locate, source, startGeo, stopGeo, updateCities, updateCitiesIfDue } from '../src/lib/geo.ts'
import { saveInternal, saveSetting, setting } from '../src/lib/settings.ts'
import { closeUp, project } from '../src/views/charts.ts'
import { Browser, fresh, member, newest, owner, undoNewer } from './helpers.ts'

const FIXTURE = fs.readFileSync(new URL('./fixtures/GeoLite2-City-Test.mmdb', import.meta.url))
function tar(files: [string, Buffer][]) {
  return Buffer.concat([...files.flatMap(([name, data]) => {
    const h = Buffer.alloc(512); h.write(name, 0, 'latin1'); h.write(data.length.toString(8).padStart(11, '0') + '\0', 124); h.write('0', 156)
    return [h, data, Buffer.alloc((512 - (data.length % 512)) % 512)]
  }), Buffer.alloc(1024)])
}
const ARCHIVE = gzipSync(tar([['GeoLite2-City_20261222/LICENSE.txt', Buffer.from('words')], ['GeoLite2-City_20261222/GeoLite2-City.mmdb', FIXTURE]]))

// A stand-in for MaxMind: it checks the key, then redirects to a file store on another host, as the real one does.
const seen = { downloads: 0, leaked: false }, will = { modified: 'Tue, 22 Dec 2026 10:00:00 GMT', body: ARCHIVE, status: 0 }
const store = http.createServer((q, r) => { if (q.headers.authorization) seen.leaked = true; if (q.method === 'GET') seen.downloads++; r.setHeader('last-modified', will.modified); r.end(q.method === 'GET' ? will.body : undefined) })
const front = http.createServer((q, r) => {
  const ok = q.headers.authorization === 'Basic ' + Buffer.from('123456:good_key_0123456789').toString('base64')
  if (!ok || will.status) { r.statusCode = will.status || 401; return r.end('no') }
  r.statusCode = 302; r.setHeader('location', `http://localhost:${(store.address() as AddressInfo).port}/file`); r.end()
})
await Promise.all([store, front].map((s) => new Promise<void>((ok) => s.listen(0, () => ok()))))
source.url = `http://127.0.0.1:${(front.address() as AddressInfo).port}/download`; source.maxAgeDays = 1e5
after(() => { store.close(); front.close() })

let dir = ''
beforeEach(() => { fresh(); dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qrl-geo-')); startGeo(dir); Object.assign(seen, { downloads: 0, leaked: false }); Object.assign(will, { modified: 'Tue, 22 Dec 2026 10:00:00 GMT', body: ARCHIVE, status: 0 }) })
const file = () => path.join(dir, 'maxmind', 'GeoLite2-City.mmdb')
const keys = () => { saveSetting('maxmind_account_id', '123456'); saveSetting('maxmind_license_key', 'good_key_0123456789') }
const quiet = async <T>(fn: () => Promise<T>) => { const was = console.error; console.error = () => {}; try { return await fn() } finally { console.error = was } }
const scan = (code: string, ip: string) => new Browser().go('/' + code, { headers: { 'x-forwarded-for': ip } })

test('without a city database there is still a country', () => {
  assert.equal(citiesReady(), false); assert.deepEqual(locate('81.2.69.142'), { country: 'GB', region: '', city: '', lat: null, lon: null })
})
test('the database is fetched, used, kept and only fetched again when it changes', async () => {
  await updateCitiesIfDue(); assert.equal(seen.downloads, 0, 'nothing happens without a key')
  keys(); assert.equal(await updateCities(), ''); assert.ok(fs.existsSync(file())); assert.equal(seen.leaked, false, 'the key never goes to the file store')
  assert.deepEqual(locate('::ffff:81.2.69.142'), { country: 'GB', region: 'England', city: 'London', lat: 51.5, lon: -0.1 })
  assert.equal(locate('2001:218::1').city, ''); assert.equal(locate('junk').country, ''); assert.equal(locate('127.0.0.1').city, '')
  await updateCitiesIfDue(); await updateCities(); assert.equal(seen.downloads, 1)
  will.modified = 'Fri, 25 Dec 2026 10:00:00 GMT'; await Promise.all([updateCities(), updateCities()]); assert.equal(seen.downloads, 2)
  startGeo(dir); assert.ok(citiesReady(), 'loaded again after a restart')
  await stopGeo(); assert.ok(!citiesReady() && !fs.existsSync(file()))
})
test('problems keep the old copy, until the licence says it must go', async () => {
  keys(); await updateCities()
  will.modified = 'new'; will.body = ARCHIVE.subarray(0, 900)
  assert.match(await quiet(updateCities), /did not finish/); assert.ok(citiesReady())
  will.body = gzipSync(tar([['a/x.mmdb', Buffer.from('rubbish')]])); assert.match(await quiet(updateCities), /did not finish/); assert.ok(citiesReady())
  will.status = 429; assert.match(await updateCities(), /too many downloads/); will.status = 500; assert.match(await updateCities(), /error 500/)
  source.maxAgeDays = 0
  try { await updateCities(); assert.ok(!citiesReady() && !fs.existsSync(file())) } finally { source.maxAgeDays = 1e5 }
  assert.throws(() => fromTar(tar([['readme', Buffer.from('x')]])))
  fs.mkdirSync(path.dirname(file()), { recursive: true }); fs.writeFileSync(file(), 'broken'); startGeo(dir); assert.equal(citiesReady(), false)
})
test('towns show on paid plans, with MaxMind credited, and the address is not kept', async () => {
  keys(); await updateCities(); await owner()
  const b = await member('pro@shop.test', 'Pro'); await b.post('/links', { url: 'https://192.0.2.1/' }); const l = newest()
  for (const ip of ['81.2.69.142', '81.2.69.142', '2.125.160.216', '216.160.83.56', '8.8.8.8']) await scan(l.code, ip)
  assert.doesNotMatch(JSON.stringify(all('SELECT * FROM visits')), /81\.2\.69|2\.125\.160|216\.160/)
  const page = await b.text(`/links/${l.id}`)
  assert.match(page, /London, United Kingdom/); assert.match(page, /Milton, United States/); assert.match(page, /class="closeup"/); assert.match(page, /Towns and cities: United Kingdom/)
  assert.match(page, /1 visit could not be placed/); assert.match(page, /GeoLite Data created by MaxMind/)
  assert.match(await b.text(`/links/${l.id}/visits.csv`), /region,"city \(This product includes GeoLite Data.*England,London/s)
  run("UPDATE users SET plan_id = (SELECT id FROM plans WHERE name = 'Free') WHERE email = 'pro@shop.test'")
  const free = await b.text(`/links/${l.id}`); assert.doesNotMatch(free, /London|Milton/); assert.match(free, /which towns and cities.*Upgrade/s)
  assert.doesNotMatch(await b.text('/account/export.json'), /London/)
  run("UPDATE plans SET limits = json_set(limits, '$.api', json('true')) WHERE name = 'Free'")
  const key = (await (await b.post('/account/keys', { name: 'x' })).text()).match(/qrl_[\w-]+/)![0], api = () => new Browser().go(`/api/v1/links/${l.id}/stats`, { headers: { authorization: `Bearer ${key}` } }).then((r) => r.json()) as Promise<any>
  assert.deepEqual((await api()).cities, [])
  run("UPDATE plans SET limits = json_set(limits, '$.cities', json('true')) WHERE name = 'Free'"); { const s = await api(); assert.equal(s.cities[0].name, 'London'); assert.match(s.cities_credit, /MaxMind/) }
  const v = new Browser(); assert.match(await v.text('/privacy'), /approximate town or city/); assert.match(await v.text('/pricing'), /Towns and cities on the map/)
  await stopGeo(); assert.match(await v.text('/privacy'), /town or city.*MaxMind/s, 'towns already saved are still declared'); assert.doesNotMatch(await v.text('/pricing'), /Towns and cities on the map/)
  saveInternal('geo_used', '2020-01-01'); assert.doesNotMatch(await v.text('/privacy'), /town or city/)
})
test('the admin page explains mistakes and never shows the key', async () => {
  const boss = await owner(), send = async (id: string, key: string) => { const r = await boss.post('/admin/map', { maxmind_account_id: id, maxmind_license_key: key }); return r.status === 422 ? r.text() : '' }
  assert.match(await boss.text('/admin/map'), /Make a free MaxMind account/); assert.match(await boss.text('/admin'), /Turn on towns and cities/)
  assert.match(await send('phil@site.test', 'good_key_0123456789'), /That is your email address/); assert.match(await send('good_key_0123456789', '123456'), /wrong box/)
  assert.match(await send('123456', ''), /license key as well/); assert.match(await send('123456', 'short'), /whole license key/)
  assert.match(await send('123456', 'wrong_key_0123456789'), /did not accept/); assert.equal(setting('maxmind_license_key'), '', 'wrong details are not saved')
  assert.equal(await send(' 123 456 ', ' good_key_0123456789\n'), ''); assert.match(boss.flash, /accepted/); await updateCities()
  const page = await boss.text('/admin/map'); assert.match(page, /It is working/); assert.doesNotMatch(page, /good_key/)
  await boss.post('/admin/map/update'); assert.match(boss.flash, /newest version/)
  await boss.post('/admin/map/off'); assert.equal(setting('maxmind_license_key'), ''); assert.equal(geoStatus().ready, false); assert.ok(!fs.existsSync(file()))
  const b = await member(); assert.equal((await b.go('/admin/map')).status, 404); assert.equal((await b.post('/admin/map', {})).status, 404)
  const good = source.url; source.url = 'http://127.0.0.1:1/'
  try { assert.equal(await send('123456', 'good_key_0123456789'), ''); assert.match(boss.flash, /not tested yet.*could not reach/); await updateCities(); assert.match(await boss.text('/admin/map'), /could not reach MaxMind/) } finally { source.url = good }
})
test('a database from before this feature is upgraded', () => {
  openDb(dir); run("UPDATE plans SET limits = json_remove(limits, '$.cities')"); saveInternal('x', 'y'); openDb(':memory:')
  const old = new DatabaseSync(path.join(dir, 'qricklinks.db'))
  for (const c of ['region', 'city', 'lat', 'lon']) old.exec(`ALTER TABLE visits DROP COLUMN ${c}`)
  undoNewer(old); old.exec('PRAGMA user_version = 1'); old.close(); openDb(dir)
  assert.deepEqual(all('SELECT name, limits FROM plans ORDER BY position').map((p) => [p.name, JSON.parse(p.limits).cities]), [['Free', false], ['Pro', true], ['Business', true]])
  assert.equal(get("SELECT count(*) AS n FROM pragma_table_info('visits') WHERE name IN ('region', 'city', 'lat', 'lon')")!.n, 4); openDb(':memory:')
})
test('dots land in the right place', () => {
  const near = (a: [number, number], b: [number, number]) => assert.ok(Math.hypot(a[0] - b[0], a[1] - b[1]) < 0.5, `${a} is not ${b}`)
  near(project(0, 0), [480, 256]); near(project(49.8, 6.1), [494.2, 100.6]) // Luxembourg on the map file
  const one = String(closeUp([{ name: 'Leeds', region: 'England', country: 'GB', lat: 53.8, lon: -1.5, n: 1 }])); assert.match(one, /left:50\.00%;top:50\.00%/); assert.match(one, /class="s1"/)
  assert.doesNotMatch(String(closeUp([{ name: '<b>', region: '', country: 'GB', lat: 53, lon: -1, n: 1 }])), /<b>/)
})
test('behind Cloudflare and another proxy, the visitor is found and not Cloudflare', async () => {
  keys(); await updateCities(); const boss = await owner(), b = await member('pro@shop.test', 'Pro'); await b.post('/links', { url: 'https://192.0.2.1/' }); const l = newest()
  const from = (fwd: string, cf: string) => ({ headers: { 'x-forwarded-for': fwd, 'cf-connecting-ip': cf } }), last = () => get('SELECT country, city FROM visits ORDER BY id DESC')!
  await new Browser().go('/' + l.code, from('81.2.69.142, 172.68.1.1', '81.2.69.142')); assert.equal(last().city, 'London')
  await new Browser().go('/' + l.code, from('2a06:98c0::1', '81.2.69.142')); assert.equal(last().city, 'London')
  await new Browser().go('/' + l.code, from('8.8.8.8', '81.2.69.142')); assert.notEqual(last().city, 'London', 'anyone can send the header, so it needs Cloudflare in front')
  const page = async (fwd: string, cf: string) => (await boss.go('/admin/map', from(fwd, cf))).text()
  assert.match(await page('172.68.1.1', '81.2.69.142'), /in or near London.*81\.2\.69\.142/s); assert.match(await page('172.68.1.1', ''), /belongs to Cloudflare/); assert.match(await page('8.8.8.8', ''), /not its town/)
})
