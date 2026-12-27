import crypto from 'node:crypto'
import { promisify } from 'node:util'
import { get, inFuture, now, run, tx } from '../db.ts'

export interface User {
  id: number; email: string; name: string; password_hash: string | null; google_id: string | null; is_admin: number; verified_at: string | null
  must_change_password: number; suspended_at: string | null; plan_id: number; plan_source: string; bonus_links: number; kept_terms: string | null
  stripe_customer: string | null; stripe_subscription: string | null; sub_status: string | null; sub_interval: string | null; sub_amount: number | null
  sub_ends: string | null; sub_cancelling: number; alerts: number; created_at: string
}

const scrypt = promisify(crypto.scrypt) as (pw: string, salt: crypto.BinaryLike, len: number, o: crypto.ScryptOptions) => Promise<Buffer>
const pbkdf2 = promisify(crypto.pbkdf2)
const SCRYPT = { N: 32768, r: 8, p: 1, maxmem: 128 * 1024 * 1024 }

export const randomToken = (bytes = 32) => crypto.randomBytes(bytes).toString('base64url')
export const sha256 = (s: string) => crypto.createHash('sha256').update(s).digest('hex')
export const sameText = (a: string, b: string) => { const x = Buffer.from(sha256(a)), y = Buffer.from(sha256(b)); return crypto.timingSafeEqual(x, y) }

export async function hashPassword(password: string) {
  const salt = crypto.randomBytes(16).toString('hex')
  return `s1$${salt}$${(await scrypt(password, salt, 64, SCRYPT)).toString('hex')}`
}

const DUMMY = 's1$00$' + '0'.repeat(128)
/** Also understands the hashes the original Flask app stored, so imported accounts keep their passwords. */
export async function checkPassword(password: string, stored: string | null) {
  const [method, salt, hex] = (stored || DUMMY).split('$')
  if (!salt || !hex) return false
  const want = Buffer.from(hex, 'hex')
  let have: Buffer | undefined
  if (method === 's1') have = await scrypt(password, salt, 64, SCRYPT)
  else if (method.startsWith('scrypt:')) {
    const [, N, r, p] = method.split(':').map(Number)
    have = await scrypt(password, salt, 64, { N, r, p, maxmem: 256 * N * r })
  } else if (method.startsWith('pbkdf2:')) {
    const [, digest, rounds] = method.split(':')
    have = await pbkdf2(password, salt, Number(rounds || 260000), want.length, digest)
  }
  return Boolean(have && have.length === want.length && crypto.timingSafeEqual(have, want)) && Boolean(stored)
}

export const passwordProblem = (pw: string) => pw.length < 10 ? 'Use at least 10 characters for your password.' : pw.length > 200 ? 'That password is too long.' : ''
export const cleanEmail = (raw: string) => { const e = raw.trim().toLowerCase(); return /^[^\s@<>"]+@[^\s@<>"]+\.[^\s@<>"]+$/.test(e) && e.length <= 200 ? e : '' }

export const userById = (id: number) => get<User>('SELECT * FROM users WHERE id = ?', id)
export const userByEmail = (email: string) => get<User>('SELECT * FROM users WHERE email = ?', email)

const SESSION_MS = 30 * 864e5
export function startSession(userId: number) {
  const token = randomToken()
  run('INSERT INTO sessions (id, user_id, expires_at) VALUES (?, ?, ?)', sha256(token), userId, inFuture(SESSION_MS))
  return { token, maxAge: SESSION_MS / 1000 }
}
export const sessionUser = (token: string) =>
  get<User>('SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = ? AND s.expires_at > ? AND u.suspended_at IS NULL', sha256(token), now())
export const endSession = (token: string) => run('DELETE FROM sessions WHERE id = ?', sha256(token))
export const endAllSessions = (userId: number) => run('DELETE FROM sessions WHERE user_id = ?', userId)

export function issueToken(userId: number, purpose: 'reset' | 'verify', hours: number) {
  const token = randomToken()
  run('DELETE FROM tokens WHERE user_id = ? AND purpose = ?', userId, purpose)
  run('INSERT INTO tokens (id, user_id, purpose, expires_at) VALUES (?, ?, ?, ?)', sha256(token), userId, purpose, inFuture(hours * 36e5))
  return token
}
export const peekToken = (token: string, purpose: string) => get<{ user_id: number }>('SELECT user_id FROM tokens WHERE id = ? AND purpose = ? AND expires_at > ?', sha256(token), purpose, now())?.user_id
export const useToken = (token: string, purpose: string) => tx(() => { const id = peekToken(token, purpose); if (id) run('DELETE FROM tokens WHERE id = ?', sha256(token)); return id })

// Simple in-memory limiter: enough for one server, and forgets everything on restart.
const hits = new Map<string, { n: number; until: number }>()
export function tooMany(key: string, max: number, minutes: number) {
  const t = Date.now()
  if (hits.size > 20000) for (const [k, v] of hits) if (v.until < t) hits.delete(k)
  const h = hits.get(key)
  if (!h || h.until < t) { hits.set(key, { n: 1, until: t + minutes * 6e4 }); return false }
  return ++h.n > max
}
export const resetLimits = () => hits.clear()
