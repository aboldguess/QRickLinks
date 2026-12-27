// npm run import-legacy -- path/to/old/qricklinks.db [--static path/to/old/static] [--data folder]
// Copies accounts, links and visits from the original Flask app, so codes that are already printed keep working.
// Safe to run more than once: links that are already here are left alone.
import fs from 'node:fs'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { parseArgs } from 'node:util'
import { DEFAULT_DESIGN, PATTERNS } from '../public/qr-render.js'
import { loadEnvFile } from '../src/config.ts'
import { get, now, openDb, run, tx } from '../src/db.ts'
import { checkPassword, cleanEmail, userByEmail, type User } from '../src/lib/auth.ts'
import { freePlan } from '../src/lib/plans.ts'
import { countryOf } from '../src/lib/geo.ts'

export async function importLegacy(file: string, staticDir?: string) {
  if (!fs.existsSync(file)) throw new Error(`There is no file at ${file}.`)
  const old = new DatabaseSync(file, { readOnly: true })
  const rows = (table: string) => { try { return old.prepare(`SELECT * FROM "${table}"`).all() as any[] } catch { return [] } }
  const users = rows('user'), links = rows('link')
  if (!links.length && !users.length) throw new Error('That file does not look like an old QRickLinks database.')
  const notes: string[] = [], count = { users: 0, links: 0, visits: 0, styles: 0 }
  const iso = (t: string | null) => { const d = new Date((t ?? '').replace(' ', 'T').replace(/(\.\d{3})\d*$/, '$1') + 'Z'); return isNaN(+d) ? now() : d.toISOString() }
  const hex = (v: string, other: string) => (/^#[0-9a-f]{6}$/i.test(v ?? '') ? v.toLowerCase() : other)
  const design = (r: any) => ({ ...DEFAULT_DESIGN, fg: hex(r.fill_color, '#000000'), bg: hex(r.back_color, '#ffffff'), margin: Math.min(10, Math.max(0, r.border ?? 4)), pattern: PATTERNS.includes(r.pattern) ? r.pattern : 'square', ecc: ['L', 'M', 'Q', 'H'].includes(r.error_correction) ? r.error_correction : 'M' })
  const owner = get<User>('SELECT * FROM users WHERE is_admin = 1 ORDER BY id LIMIT 1')
  if (!owner) throw new Error('Set up the new site first: start it and open the link it shows. Then run this again.')

  // The old app shipped with a public admin password, so any account still using it must not carry it over.
  const usersToAdd = await Promise.all(users.map(async (u) => ({ ...u, unsafe: await checkPassword('Admin12345', u.password_hash ?? null).catch(() => false) })))
  const ids = new Map<number, number>()
  const free = freePlan()
  tx(() => {
    for (const u of usersToAdd) {
      if (u.is_admin) { ids.set(u.id, owner.id); continue }
      const email = cleanEmail(u.email ?? u.username ?? '')
      if (!email) { ids.set(u.id, owner.id); notes.push(`"${u.email ?? u.username}" is not an email address, so that account's links now belong to ${owner.email}.`); continue }
      const existing = userByEmail(email)
      if (existing) { ids.set(u.id, existing.id); continue }
      const id = Number(run('INSERT INTO users (email, password_hash, google_id, bonus_links, kept_terms, plan_id, created_at) VALUES (?,?,?,?,?,?,?)', email, u.unsafe ? null : u.password_hash, u.google_id || null, Math.max(0, u.bonus_credits ?? 0), JSON.stringify({ plan: free.id, total_links: null, links: free.limits.links, stats_days: free.limits.stats_days }), free.id, now()).lastInsertRowid)
      ids.set(u.id, id); count.users++
      if (u.unsafe) notes.push(`${email} used the old default password, so they must reset it.`)
    }
    if (usersToAdd.some((u) => u.is_admin)) notes.push(`Links from the old admin accounts now belong to ${owner.email}.`)

    for (const t of rows('colour_theme')) {
      const uid = ids.get(t.user_id); if (!uid || get('SELECT 1 FROM themes WHERE user_id = ? AND name = ?', uid, t.name)) continue
      const { logoId: _l, format: _f, ...d } = design(t)
      run('INSERT INTO themes (user_id, name, design, is_default) VALUES (?,?,?,?)', uid, t.name, JSON.stringify(d), t.is_default ? 1 : 0); count.styles++
    }

    const linkIds = new Map<number, number>()
    for (const l of links) {
      if (get('SELECT 1 FROM links WHERE code = ?', l.short_code)) continue
      const uid = ids.get(l.user_id) ?? owner.id
      let slug = l.slug
      if (get('SELECT 1 FROM links WHERE slug = ?', slug)) { let i = 2; while (get('SELECT 1 FROM links WHERE slug = ?', `${l.slug}-${i}`)) i++; slug = `${l.slug}-${i}`; notes.push(`The name "${l.slug}" was already taken, so that link is now "${slug}". Its printed code still works.`) }
      if (!/^https?:\/\//i.test(l.original_url)) notes.push(`"${slug}" goes to "${l.original_url}", which is not a normal web address. Check it.`)
      const d = design(l), logo = l.logo_filename && staticDir && path.join(staticDir, 'logos', path.basename(l.logo_filename))
      if (logo && fs.existsSync(logo)) {
        const data = fs.readFileSync(logo), mime = data[0] === 0x89 ? 'image/png' : data[0] === 0xff ? 'image/jpeg' : ''
        if (mime) d.logoId = Number(run('INSERT INTO logos (user_id, mime, data, created_at) VALUES (?,?,?,?)', uid, mime, data, now()).lastInsertRowid) as any
      } else if (l.logo_filename) notes.push(`The logo for "${slug}" was not copied. Add it again, or run this with --static pointing at the old static folder.`)
      linkIds.set(l.id, Number(run('INSERT INTO links (user_id, slug, code, url, design, scans, created_at) VALUES (?,?,?,?,?,?,?)', uid, slug, l.short_code, l.original_url, JSON.stringify(d), l.visit_count ?? 0, iso(l.created_at)).lastInsertRowid)); count.links++
    }
    // The old app kept IP and MAC addresses. Only the country is carried over.
    const people = new Map<string, string>()
    for (const v of rows('visit')) {
      const id = linkIds.get(v.link_id); if (!id) continue
      const who = v.ip ?? '?'; if (!people.has(who)) people.set(who, `old-${people.size}`)
      let ref = ''; try { ref = new URL(v.referrer).hostname.replace(/^www\./, '') } catch { /* none */ }
      run('INSERT INTO visits (link_id, at, kind, visitor, country, referrer, device, os, browser) VALUES (?,?,?,?,?,?,?,?,?)', id, iso(v.timestamp), 'scan', people.get(who)!, v.ip ? countryOf(v.ip) : '', ref, 'Unknown', 'Unknown', 'Unknown'); count.visits++
    }
  })
  old.close()
  return { count, notes }
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(import.meta.filename)) {
  const { positionals, values } = parseArgs({ allowPositionals: true, options: { static: { type: 'string' }, data: { type: 'string' } } })
  if (!positionals[0]) { console.error('Usage: npm run import-legacy -- path/to/old/qricklinks.db [--static path/to/old/static] [--data folder]'); process.exit(2) }
  loadEnvFile(); openDb(path.resolve(values.data ?? process.env.DATA_DIR ?? 'data'))
  try {
    const { count, notes } = await importLegacy(positionals[0], values.static)
    console.log(`\nCopied ${count.links} links, ${count.visits} visits, ${count.users} accounts and ${count.styles} styles.`)
    for (const n of notes) console.log(`- ${n}`)
    const { setting } = await import('../src/lib/settings.ts')
    console.log(`\nPrinted codes only keep working if the address on them reaches this server. This site's address is ${setting('public_url') || 'not set yet'}. It should be the same as the old one.\n`)
  } catch (e) { console.error((e as Error).message); process.exit(1) }
}
