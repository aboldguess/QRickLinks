import { all, run } from '../db.ts'

export const DEFAULTS = {
  site_name: 'QRickLinks', public_url: '', old_addresses: '', business_name: '', support_email: '', currency: 'gbp',
  brand_color: '#ffd02e', ink_color: '#1e1a4d', radius: '10',
  hero_title: 'Print it once. Change it whenever.',
  hero_text: 'Make a QR code that you can point somewhere new after it is on the menu, the van or the box. See how many people scan it.',
  hero_cta: 'Create a free account',
  blocked_domains: '', signups: 'on',
  smtp_host: '', smtp_port: '587', smtp_user: '', smtp_pass: '', smtp_from: '', reset_hours: '1',
  stripe_secret: '', stripe_webhook_secret: '', stripe_tax: 'off',
  google_client_id: '', google_client_secret: '',
  maxmind_account_id: '', maxmind_license_key: '',
}
export type SettingKey = keyof typeof DEFAULTS
export const SECRET_KEYS = new Set<SettingKey>(['smtp_pass', 'stripe_secret', 'stripe_webhook_secret', 'google_client_secret', 'maxmind_license_key'])

// An environment variable of the same name in capitals wins over the admin screen.
export const envValue = (key: SettingKey) => process.env[key.toUpperCase()] || undefined

let cached: Record<string, string> | undefined
const stored = () => (cached ??= Object.fromEntries(all('SELECT key, value FROM settings').map((r) => [r.key, r.value])))
export const setting = (key: SettingKey): string => envValue(key) ?? stored()[key] ?? DEFAULTS[key]
export const internal = (key: string): string | undefined => stored()['_' + key]
function put(key: string, value: string) {
  run('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value', key, value)
  cached = undefined
}
export const saveSetting = (key: SettingKey, value: string) => put(key, value)
export const saveInternal = (key: string, value: string) => put('_' + key, value)
export const forgetSettings = () => { cached = undefined }

/** Addresses this site used before. Codes printed with them have to keep working, certificates included. */
export const oldHosts = () => setting('old_addresses').toLowerCase().split(/[\s,]+/).filter(Boolean)
const onlyLocal = (host: string) => !host.includes('.') || host.startsWith('[') || /^[\d.]+$/.test(host) || host.endsWith('.local')
/** Call after the public address may have changed: remembers the one before, so nobody has to think of it. */
export function noteAddress() {
  let host = ''
  try { host = new URL(setting('public_url')).hostname } catch { return /* not set yet */ }
  const before = internal('address')
  if (before === host) return
  const old = oldHosts(), next = new Set(old)
  if (before && !onlyLocal(before)) next.add(before)
  next.delete(host)
  if ([...next].join() !== old.join()) saveSetting('old_addresses', [...next].join(', '))
  saveInternal('address', host)
}

export function money(minor: number, currency = setting('currency')) {
  const f = new Intl.NumberFormat('en-GB', { style: 'currency', currency: currency.toUpperCase(), minimumFractionDigits: minor % 100 ? 2 : 0 })
  return f.format(minor / 100)
}
