import fs from 'node:fs'
import path from 'node:path'
import { DatabaseSync, type SQLInputValue, type StatementSync } from 'node:sqlite'

let handle: DatabaseSync | undefined
const cache = new Map<string, StatementSync>()

// Each entry runs once, in order. Never edit an entry that has shipped: add a new one.
const MIGRATIONS = [`
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
CREATE TABLE plans (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, tagline TEXT NOT NULL DEFAULT '', badge TEXT NOT NULL DEFAULT '',
  price_month INTEGER NOT NULL DEFAULT 0, price_year INTEGER NOT NULL DEFAULT 0,
  offer_name TEXT NOT NULL DEFAULT '', offer_month INTEGER, offer_year INTEGER, offer_on INTEGER NOT NULL DEFAULT 0, offer_ends TEXT,
  limits TEXT NOT NULL, position INTEGER NOT NULL DEFAULT 0, archived INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE TABLE users (
  id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE COLLATE NOCASE, name TEXT NOT NULL DEFAULT '', password_hash TEXT, google_id TEXT UNIQUE,
  is_admin INTEGER NOT NULL DEFAULT 0, verified_at TEXT, must_change_password INTEGER NOT NULL DEFAULT 0, suspended_at TEXT,
  plan_id INTEGER NOT NULL REFERENCES plans(id), plan_source TEXT NOT NULL DEFAULT 'free', bonus_links INTEGER NOT NULL DEFAULT 0,
  stripe_customer TEXT UNIQUE, stripe_subscription TEXT, sub_status TEXT, sub_interval TEXT, sub_amount INTEGER, sub_ends TEXT, sub_cancelling INTEGER NOT NULL DEFAULT 0,
  alerts INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL
) STRICT;
CREATE TABLE sessions (id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires_at TEXT NOT NULL) STRICT;
CREATE TABLE tokens (id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, purpose TEXT NOT NULL, expires_at TEXT NOT NULL) STRICT;
CREATE TABLE api_keys (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, name TEXT NOT NULL, hash TEXT NOT NULL UNIQUE, hint TEXT NOT NULL, created_at TEXT NOT NULL, used_at TEXT) STRICT;
CREATE TABLE logos (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, mime TEXT NOT NULL, data BLOB NOT NULL, created_at TEXT NOT NULL) STRICT;
CREATE TABLE themes (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, name TEXT NOT NULL, design TEXT NOT NULL, is_default INTEGER NOT NULL DEFAULT 0) STRICT;
CREATE TABLE domains (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, host TEXT NOT NULL, token TEXT NOT NULL, verified_at TEXT, created_at TEXT NOT NULL, UNIQUE (user_id, host)) STRICT;
CREATE UNIQUE INDEX domains_verified ON domains(host) WHERE verified_at IS NOT NULL;
CREATE TABLE links (
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  slug TEXT NOT NULL UNIQUE COLLATE NOCASE, code TEXT NOT NULL UNIQUE, url TEXT NOT NULL, title TEXT NOT NULL DEFAULT '', tags TEXT NOT NULL DEFAULT '',
  domain_id INTEGER REFERENCES domains(id) ON DELETE SET NULL, paused INTEGER NOT NULL DEFAULT 0, blocked_reason TEXT,
  expires_at TEXT, expired_url TEXT NOT NULL DEFAULT '', password_hash TEXT, utm TEXT NOT NULL DEFAULT '{}', gtin TEXT NOT NULL DEFAULT '',
  design TEXT NOT NULL, scans INTEGER NOT NULL DEFAULT 0, clicks INTEGER NOT NULL DEFAULT 0,
  health TEXT NOT NULL DEFAULT 'unknown', health_note TEXT NOT NULL DEFAULT '', checked_at TEXT, page_title TEXT NOT NULL DEFAULT '', preview BLOB, preview_mime TEXT,
  created_at TEXT NOT NULL
) STRICT;
CREATE INDEX links_user ON links(user_id, id DESC);
CREATE TABLE visits (
  id INTEGER PRIMARY KEY, link_id INTEGER NOT NULL REFERENCES links(id) ON DELETE CASCADE, at TEXT NOT NULL, kind TEXT NOT NULL,
  visitor TEXT NOT NULL, country TEXT NOT NULL DEFAULT '', device TEXT NOT NULL DEFAULT '', os TEXT NOT NULL DEFAULT '', browser TEXT NOT NULL DEFAULT '', referrer TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE INDEX visits_link ON visits(link_id, at);
CREATE TABLE usage (user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, month TEXT NOT NULL, metric TEXT NOT NULL, count INTEGER NOT NULL, PRIMARY KEY (user_id, month, metric)) STRICT;
CREATE TABLE payments (id TEXT PRIMARY KEY, user_id INTEGER REFERENCES users(id) ON DELETE SET NULL, amount INTEGER NOT NULL, currency TEXT NOT NULL, at TEXT NOT NULL) STRICT;
CREATE TABLE reports (id INTEGER PRIMARY KEY, link_id INTEGER REFERENCES links(id) ON DELETE CASCADE, reason TEXT NOT NULL, email TEXT NOT NULL DEFAULT '', at TEXT NOT NULL, resolved_at TEXT) STRICT;
CREATE TABLE plan_interest (user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, plan_id INTEGER NOT NULL REFERENCES plans(id) ON DELETE CASCADE, at TEXT NOT NULL, PRIMARY KEY (user_id, plan_id)) STRICT;
`, `
ALTER TABLE visits ADD COLUMN region TEXT NOT NULL DEFAULT '';
ALTER TABLE visits ADD COLUMN city TEXT NOT NULL DEFAULT '';
ALTER TABLE visits ADD COLUMN lat REAL;
ALTER TABLE visits ADD COLUMN lon REAL;
UPDATE plans SET limits = json_set(limits, '$.cities', json(CASE WHEN price_month > 0 OR price_year > 0 THEN 'true' ELSE 'false' END));
`, `
ALTER TABLE users ADD COLUMN kept_terms TEXT;
UPDATE users SET kept_terms = (SELECT json_object('plan', p.id, 'total_links', NULL, 'links', json_extract(p.limits, '$.links'), 'stats_days', json_extract(p.limits, '$.stats_days')) FROM plans p WHERE p.id = users.plan_id);
UPDATE plans SET limits = json_set(limits, '$.total_links', 5) WHERE id = (SELECT id FROM plans WHERE price_month = 0 AND price_year = 0 ORDER BY archived, position, id LIMIT 1);
UPDATE plans SET limits = json_set(limits, '$.total_links', 100, '$.stats_days', 365) WHERE name = 'Pro' AND json_extract(limits, '$.links') = 200 AND json_extract(limits, '$.stats_days') = 730;
UPDATE plans SET limits = json_set(limits, '$.links', 1000) WHERE name = 'Business' AND json_extract(limits, '$.links') IS NULL;
`, `
ALTER TABLE links ADD COLUMN page TEXT;
ALTER TABLE links ADD COLUMN rules TEXT NOT NULL DEFAULT '[]';
CREATE TABLE taps (link_id INTEGER NOT NULL REFERENCES links(id) ON DELETE CASCADE, item TEXT NOT NULL, day TEXT NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (link_id, item, day)) STRICT;
CREATE TABLE members (id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, role TEXT NOT NULL, created_at TEXT NOT NULL, UNIQUE (account_id, user_id)) STRICT;
CREATE INDEX members_user ON members(user_id);
CREATE TABLE invites (id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, email TEXT NOT NULL, role TEXT NOT NULL, hash TEXT NOT NULL UNIQUE, expires_at TEXT NOT NULL) STRICT;
ALTER TABLE sessions ADD COLUMN account_id INTEGER;
UPDATE plans SET limits = json_set(limits, '$.pages', CASE WHEN price_month = 0 AND price_year = 0 THEN 1 WHEN name = 'Business' THEN 50 ELSE 10 END, '$.seats', CASE WHEN name = 'Business' THEN 10 ELSE 1 END,
  '$.routing', json(CASE WHEN price_month > 0 OR price_year > 0 THEN 'true' ELSE 'false' END), '$.unbranded', json(CASE WHEN price_month > 0 OR price_year > 0 THEN 'true' ELSE 'false' END));
`, `
ALTER TABLE links ADD COLUMN preview_icon INTEGER NOT NULL DEFAULT 0;
ALTER TABLE links ADD COLUMN preview_tried INTEGER NOT NULL DEFAULT 0;
`]

export function openDb(dataDir: string) {
  if (dataDir !== ':memory:') fs.mkdirSync(dataDir, { recursive: true })
  closeDb()
  handle = new DatabaseSync(dataDir === ':memory:' ? dataDir : path.join(dataDir, 'qricklinks.db'))
  handle.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;')
  const { user_version } = handle.prepare('PRAGMA user_version').get() as { user_version: number }
  for (let i = user_version; i < MIGRATIONS.length; i++) {
    tx(() => { handle!.exec(MIGRATIONS[i]); handle!.exec(`PRAGMA user_version = ${i + 1}`) })
  }
  seedPlans()
}

export function closeDb() { cache.clear(); if (handle?.isOpen) handle.close(); handle = undefined }

function stmt(sql: string) {
  if (!handle) throw new Error('Database is not open')
  let s = cache.get(sql)
  if (!s) { s = handle.prepare(sql); cache.set(sql, s) }
  return s
}
export const all = <T = any>(sql: string, ...args: SQLInputValue[]) => stmt(sql).all(...args) as T[]
export const get = <T = any>(sql: string, ...args: SQLInputValue[]) => stmt(sql).get(...args) as T | undefined
export const run = (sql: string, ...args: SQLInputValue[]) => stmt(sql).run(...args)

let depth = 0
/** Runs fn in a transaction; nested calls join the outer one. */
export function tx<T>(fn: () => T): T {
  if (depth > 0) return fn()
  handle!.exec('BEGIN IMMEDIATE'); depth++
  try { const out = fn(); handle!.exec('COMMIT'); return out } catch (e) { handle!.exec('ROLLBACK'); throw e } finally { depth-- }
}

export function backupTo(file: string) { fs.rmSync(file, { force: true }); run('VACUUM INTO ?', file) }

export const now = () => new Date().toISOString()
export const inFuture = (ms: number) => new Date(Date.now() + ms).toISOString()
export const isUniqueError = (e: unknown) => e instanceof Error && /UNIQUE constraint/.test(e.message)

function seedPlans() {
  if (get('SELECT 1 FROM plans')) return
  const add = (name: string, tagline: string, badge: string, m: number, y: number, limits: object, pos: number) =>
    run('INSERT INTO plans (name, tagline, badge, price_month, price_year, limits, position) VALUES (?,?,?,?,?,?,?)', name, tagline, badge, m, y, JSON.stringify(limits), pos)
  add('Free', 'For trying it out and small jobs', '', 0, 0,
    { total_links: 5, links: 10, custom_names: 3, pages: 1, seats: 1, routing: false, unbranded: false, stats_days: 30, themes: 1, domains: 0, full_colour: false, logos: false, formats: false, controls: false, monitoring: false, cities: false, export: false, bulk: false, api: false }, 0)
  add('Pro', 'For a business with things to print', 'Most popular', 900, 9000,
    { total_links: 100, links: 200, custom_names: null, pages: 10, seats: 1, routing: true, unbranded: true, stats_days: 365, themes: 10, domains: 1, full_colour: true, logos: true, formats: true, controls: true, monitoring: true, cities: true, export: true, bulk: false, api: false }, 1)
  add('Business', 'For packaging, products and agencies', '', 2900, 29000,
    { total_links: null, links: 1000, custom_names: null, pages: 50, seats: 10, routing: true, unbranded: true, stats_days: 730, themes: null, domains: 10, full_colour: true, logos: true, formats: true, controls: true, monitoring: true, cities: true, export: true, bulk: true, api: true }, 2)
}
