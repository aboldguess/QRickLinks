// Works out the town or city of a visitor from MaxMind's GeoLite database, which this server downloads and keeps up to date.
// Every lookup happens here, on this machine. No visitor's address is ever sent to MaxMind or anyone else.
import fs from 'node:fs'
import { createRequire } from 'node:module'
import path from 'node:path'
import { promisify } from 'node:util'
import { gunzip } from 'node:zlib'
import { Reader } from 'mmdb-lib'
import { now } from '../db.ts'
import { internal, saveInternal, setting } from './settings.ts'

export interface Place { country: string; region: string; city: string; lat: number | null; lon: number | null }
/** Tests point these somewhere else. */
export const source = { url: 'https://download.maxmind.com/geoip/databases/GeoLite2-City/download?suffix=tar.gz', maxAgeDays: 30 }
export const ATTRIBUTION = 'This product includes GeoLite Data created by MaxMind, available from'
export const CREDIT_TEXT = `${ATTRIBUTION} https://www.maxmind.com.`

/** How long visits are kept. */
export const KEEP_DAYS = 760
const HOUR = 36e5
let countries: Reader<any> | undefined, cities: Reader<any> | undefined, folder = '', job: Promise<string> | undefined
const file = () => path.join(folder, 'GeoLite2-City.mmdb')
const plain = (ip: string) => ip.replace(/^::ffff:/i, '')

export function countryOf(ip: string): string {
  countries ??= new Reader(fs.readFileSync(createRequire(import.meta.url).resolve('@ip-location-db/geo-whois-asn-country-mmdb/geo-whois-asn-country.mmdb')))
  try { return countries.get(plain(ip))?.country_code ?? '' } catch { return '' }
}

export function locate(ip: string): Place {
  let r: any
  try { r = cities?.get(plain(ip)) } catch { /* not an address */ }
  const country = r?.country?.iso_code || countryOf(ip), nowhere = { country, region: '', city: '', lat: null, lon: null }
  const city = r?.city?.names?.en, at = r?.location
  // Without a town, the point is only the middle of the country, so a dot there would mislead.
  if (!city || at?.latitude == null || at.longitude == null) return nowhere
  // One decimal place is about 10 km: enough for a dot on a map, and never a street.
  const round = (n: number) => Math.round(n * 10) / 10
  return { country, region: r.subdivisions?.at(-1)?.names?.en ?? '', city, lat: round(at.latitude), lon: round(at.longitude) }
}

/** How far out MaxMind says it may be, in km. */
export const radiusOf = (ip: string): number | undefined => { try { return cities?.get(plain(ip))?.location?.accuracy_radius } catch { return } }

export const hasKeys = () => Boolean(setting('maxmind_account_id') && setting('maxmind_license_key'))
export const citiesReady = () => Boolean(cities)
/** Notes the day a town was last saved with a visit. */
export const noteCitySaved = () => { const day = now().slice(0, 10); if (internal('geo_used') !== day) saveInternal('geo_used', day) }
/** True while towns are being saved or still held, which can be up to two years after lookups are turned off. */
export const citiesHeld = () => citiesReady() || (internal('geo_used') ?? '') >= new Date(Date.now() - KEEP_DAYS * 864e5).toISOString().slice(0, 10)
export const geoStatus = () => ({ ready: citiesReady(), working: Boolean(job), problem: internal('geo_problem') ?? '', checked: internal('geo_checked') ?? '', built: cities ? (cities.metadata.buildEpoch as Date).toISOString() : '' })

const age = (r: Reader<any>) => (Date.now() - (r.metadata.buildEpoch as Date).getTime()) / 864e5
function open(data: Buffer) {
  const r = new Reader<any>(data)
  if (!/City/.test(r.metadata.databaseType)) throw new Error('not a city database')
  return r
}
function drop() { cities = undefined; if (folder) fs.rmSync(file(), { force: true }) }

/** Loads the copy downloaded earlier, if there is one. */
export function startGeo(dataDir: string) {
  folder = path.join(dataDir, 'maxmind'); cities = undefined
  if (!fs.existsSync(file())) return
  try { cities = open(fs.readFileSync(file())) } catch { drop() }
  dropIfOld()
}
/** MaxMind's licence says an old copy must be deleted within 30 days of a newer one, and there is a newer one every week. */
function dropIfOld() { if (cities && age(cities) > source.maxAgeDays) drop() }

/** Turns lookups off and forgets everything that came from MaxMind, apart from places already saved with visits. */
export async function stopGeo() {
  await job
  drop()
  for (const k of ['geo_problem', 'geo_checked', 'geo_modified', 'geo_next']) saveInternal(k, '')
}

export class MaxMindError extends Error { refused: boolean; constructor(message: string, refused = false) { super(message); this.refused = refused } }
async function ask(method: 'HEAD' | 'GET', id: string, key: string) {
  let r: Response
  try {
    // The answer is a redirect to a file store. fetch leaves the key behind when it moves to another host.
    r = await fetch(source.url, { method, headers: { authorization: `Basic ${Buffer.from(`${id}:${key}`).toString('base64')}` }, signal: AbortSignal.timeout(method === 'HEAD' ? 20_000 : 15 * 60_000) })
  } catch { throw new MaxMindError('This server could not reach MaxMind. Check its internet connection, and that no firewall blocks download.maxmind.com or r2.cloudflarestorage.com.') }
  if (r.ok) return r
  await r.body?.cancel()
  if (r.status === 401 || r.status === 403) throw new MaxMindError('MaxMind did not accept that account ID and license key. Copy both again, with no spaces. If you made the key in the last few minutes, wait five minutes and try again.', true)
  if (r.status === 429) throw new MaxMindError('MaxMind says there have been too many downloads today. It will work again tomorrow.')
  throw new MaxMindError(`MaxMind answered with error ${r.status}. We will try again later.`)
}
/** Asks MaxMind if these details work. It does not count towards the daily download limit. */
export const checkKeys = async (id: string, key: string) => { await ask('HEAD', id, key) }

/** The first .mmdb file in a tar archive. */
export function fromTar(tar: Buffer): Buffer {
  for (let at = 0; at + 512 <= tar.length && tar[at];) {
    const name = tar.toString('latin1', at, at + 100).replace(/\0.*$/s, ''), size = parseInt(tar.toString('latin1', at + 124, at + 136).replace(/[^0-7]/g, ''), 8) || 0
    if (name.endsWith('.mmdb')) { if (at + 512 + size > tar.length) break; return tar.subarray(at + 512, at + 512 + size) }
    at += 512 + Math.ceil(size / 512) * 512
  }
  throw new Error('no database in the archive')
}

async function update(): Promise<string> {
  const id = setting('maxmind_account_id'), key = setting('maxmind_license_key')
  let problem = '', wait = 12
  try {
    const modified = (await ask('HEAD', id, key)).headers.get('last-modified') ?? ''
    if (!cities || !modified || modified !== internal('geo_modified')) {
      const body = await ask('GET', id, key)
      try {
        const data = fromTar(await promisify(gunzip)(Buffer.from(await body.arrayBuffer()), { maxOutputLength: 1024 ** 3 })), fresh = open(data)
        fs.mkdirSync(folder, { recursive: true })
        await fs.promises.writeFile(file() + '.new', data); await fs.promises.rename(file() + '.new', file())
        cities = fresh; saveInternal('geo_modified', modified)
      } catch (e) {
        console.error('City database:', e)
        const code = (e as NodeJS.ErrnoException).code ?? ''
        throw new MaxMindError(['ENOSPC', 'EACCES', 'EPERM', 'EROFS'].includes(code) ? `The city database could not be saved in ${folder}. Check there is 100 MB of free space and that this app may write there.` : 'The download from MaxMind did not finish properly. We will try again in an hour.')
      }
    }
  } catch (e) {
    problem = e instanceof MaxMindError ? e.message : 'Something went wrong while updating the city database.'
    if (!(e instanceof MaxMindError)) console.error('City database:', e)
    if (!(e instanceof MaxMindError && e.refused)) wait = 1
    dropIfOld()
  }
  saveInternal('geo_problem', problem); if (!problem) saveInternal('geo_checked', now())
  saveInternal('geo_next', new Date(Date.now() + wait * HOUR).toISOString())
  return problem
}
/** Fetches the database if there is a newer one. Only one runs at a time. Returns what went wrong, or nothing. */
export const updateCities = () => (job ??= update().finally(() => { job = undefined }))
/** Called every few minutes. MaxMind publishes twice a week, so asking twice a day is plenty. */
export const updateCitiesIfDue = async () => { if (hasKeys() && (internal('geo_next') ?? '') < now()) await updateCities() }
