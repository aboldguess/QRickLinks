import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { Hono } from 'hono'
import { backupTo, get, isUniqueError, now, run } from '../db.ts'
import { endAllSessions, hashPassword, randomToken, userById } from '../lib/auth.ts'
import { InputError } from '../lib/links.ts'
import { checkKeys, geoStatus, hasKeys, locate, radiusOf, MaxMindError, stopGeo, updateCities } from '../lib/geo.ts'
import { sendMail } from '../lib/mail.ts'
import { COUNT_LABELS, FLAG_LABELS, freePlan, planById, plans } from '../lib/plans.ts'
import { DEFAULTS, envValue, noteAddress, SECRET_KEYS, saveSetting, setting, type SettingKey } from '../lib/settings.ts'
import { linksAdmin, mapAdmin, overview, plansPage, settingsAdmin, userPage, usersPage } from '../views/admin.ts'
import { isCloudflare, isPrivate } from '../lib/web.ts'
import type { Ctx, Env } from '../views/layout.ts'
import { publicAddress } from './account.ts'
import { back, flash, form, needAdmin } from './helpers.ts'

export const adminRoutes = new Hono<Env>()
const r = adminRoutes
r.use('/admin', needAdmin); r.use('/admin/*', needAdmin)

r.get('/admin', (c) => overview(c))
r.get('/admin/users', (c) => usersPage(c, (c.req.query('q') ?? '').trim()))
r.get('/admin/users/:id', (c) => { const u = userById(Number(c.req.param('id'))); return u ? userPage(c, u, plans(true)) : c.notFound() })
r.post('/admin/users/:id', async (c) => {
  const u = userById(Number(c.req.param('id'))); if (!u) return c.notFound()
  const f = await form(c), me = u.id === c.get('user')!.id, action = f.text('action')
  if (action === 'plan') {
    const p = planById(Number(f.text('plan_id'))); if (!p || u.plan_source === 'stripe') throw new InputError('That plan cannot be set here.')
    run('UPDATE users SET plan_id = ?, plan_source = ? WHERE id = ?', p.id, p.id === freePlan().id ? 'free' : 'manual', u.id); flash(c, `${u.email} is now on ${p.name}.`)
  } else if (action === 'bonus') {
    run('UPDATE users SET bonus_links = ? WHERE id = ?', Math.min(100000, Math.max(0, Math.trunc(Number(f.text('bonus'))) || 0)), u.id); flash(c, 'Bonus links saved.')
  } else if (action === 'terms') {
    run('UPDATE users SET kept_terms = NULL WHERE id = ?', u.id); flash(c, `${u.email} now has the current limits of their plan.`)
  } else if (action === 'password') {
    const temp = randomToken(9); run('UPDATE users SET password_hash = ?, must_change_password = 1 WHERE id = ?', await hashPassword(temp), u.id); if (!me) endAllSessions(u.id)
    flash(c, `Temporary password for ${u.email}: ${temp}  Send it to them safely. It is only shown once.`, 'warn')
  } else if (me) throw new InputError('You cannot change your own access.')
  else if (action === 'suspend') { run('UPDATE users SET suspended_at = ? WHERE id = ?', now(), u.id); endAllSessions(u.id); flash(c, `${u.email} is suspended.${u.stripe_subscription ? ' They still have a Stripe subscription. Cancel it in Stripe if you do not want to charge them.' : ''}`, u.stripe_subscription ? 'warn' : 'good') }
  else if (action === 'restore') { run('UPDATE users SET suspended_at = NULL WHERE id = ?', u.id); flash(c, `${u.email} can log in again.`) }
  else if (action === 'admin') { run('UPDATE users SET is_admin = 1 - is_admin WHERE id = ?', u.id); flash(c, 'Access changed.') }
  return c.redirect(`/admin/users/${u.id}`)
})

r.get('/admin/links', (c) => linksAdmin(c, (c.req.query('q') ?? '').trim()))
r.post('/admin/links/:id', async (c) => {
  const f = await form(c), id = Number(c.req.param('id')), action = f.text('action')
  if (action === 'block') run('UPDATE links SET blocked_reason = ? WHERE id = ?', f.text('reason').trim().slice(0, 200) || 'Against the rules', id)
  if (action === 'unblock') run('UPDATE links SET blocked_reason = NULL WHERE id = ?', id)
  run('UPDATE reports SET resolved_at = ? WHERE link_id = ? AND resolved_at IS NULL', now(), id)
  flash(c, action === 'block' ? 'Link blocked.' : action === 'unblock' ? 'Link unblocked.' : 'Report dismissed.'); return c.redirect(back(c, '/admin/links'))
})

const minor = (s: string, blank: number | null) => { const t = s.trim().replace(/[£$€,\s]/g, ''); if (!t) return blank; const n = Number(t); if (!Number.isFinite(n) || n < 0 || n > 100000) throw new InputError('Prices should be numbers, such as 9 or 9.50.'); return Math.round(n * 100) }
r.get('/admin/plans', (c) => plansPage(c, plans(true)))
r.post('/admin/plans', async (c) => {
  const name = (await form(c)).text('name').trim().slice(0, 40), like = plans(true).filter((p) => p.price_month > 0).sort((a, b) => a.price_month - b.price_month)[0] ?? freePlan()
  if (!name) throw new InputError('Give the plan a name.')
  try { run('INSERT INTO plans (name, price_month, price_year, limits, position, archived) VALUES (?,?,?,?,?,1)', name, like.price_month || 500, like.price_year || 5000, JSON.stringify(like.limits), 50) } catch (e) { if (isUniqueError(e)) throw new InputError('There is already a plan with that name.'); throw e }
  flash(c, `${name} added. It stays hidden until you untick "Hide from the pricing page".`); return c.redirect('/admin/plans')
})
r.post('/admin/plans/:id', async (c) => {
  const p = planById(Number(c.req.param('id'))); if (!p) return c.notFound()
  const f = await form(c), month = minor(f.text('price_month'), 0)!, year = minor(f.text('price_year'), 0)!, isBase = p.id === freePlan().id
  if (isBase && (month || year)) throw new InputError('Keep this plan free. New accounts, and anyone who stops paying, are moved to it.')
  if (isBase && f.on('archived')) throw new InputError('The free plan has to stay visible, because everyone starts on it.')
  if (!isBase && (!month || !year)) throw new InputError('Enter both a monthly and a yearly price.')
  const limits: Record<string, unknown> = {}
  for (const k of Object.keys(COUNT_LABELS)) { const t = f.text(k).trim(), n = Math.trunc(Number(t)); if (t && (!Number.isFinite(n) || n < 0)) throw new InputError('Limits should be whole numbers.'); limits[k] = t ? n : null }
  limits.stats_days = Math.min(730, Math.max(1, Number(limits.stats_days) || 30))
  if (limits.seats === 0) limits.seats = 1
  for (const k of Object.keys(FLAG_LABELS)) limits[k] = f.on(k)
  const om = minor(f.text('offer_month'), null), oy = minor(f.text('offer_year'), null)
  if (f.on('offer_on') && ((!om && !oy) || om === 0 || oy === 0)) throw new InputError('Give the offer a price above zero, or turn it off.')
  try {
    run('UPDATE plans SET name=?, tagline=?, badge=?, position=?, price_month=?, price_year=?, offer_name=?, offer_month=?, offer_year=?, offer_on=?, offer_ends=?, limits=?, archived=? WHERE id=?',
      f.text('name').trim().slice(0, 40) || p.name, f.text('tagline').trim().slice(0, 100), f.text('badge').trim().slice(0, 30), Math.trunc(Number(f.text('position'))) || 0, month, year, f.text('offer_name').trim().slice(0, 60), om, oy, f.on('offer_on') ? 1 : 0, /^\d{4}-\d\d-\d\d$/.test(f.text('offer_ends')) ? f.text('offer_ends') : null, JSON.stringify(limits), f.on('archived') ? 1 : 0, p.id)
  } catch (e) { if (isUniqueError(e)) throw new InputError('There is already a plan with that name.'); throw e }
  flash(c, 'Plan saved.'); return c.redirect('/admin/plans')
})
r.post('/admin/plans/:id/delete', (c) => {
  const p = planById(Number(c.req.param('id'))); if (!p) return c.notFound()
  if (p.id === freePlan().id || get('SELECT 1 FROM users WHERE plan_id = ?', p.id)) throw new InputError('People are on this plan. Hide it instead.')
  run('DELETE FROM plans WHERE id = ?', p.id); flash(c, `${p.name} deleted.`); return c.redirect('/admin/plans')
})

const mapPage = (c: Ctx, typed = '', error = '') => mapAdmin(c, isPrivate(c.get('ip')) ? null : { ...locate(c.get('ip')), ip: c.get('ip'), radius: radiusOf(c.get('ip')), proxy: isCloudflare(c.get('ip')) }, typed, error)
r.get('/admin/map', (c) => mapPage(c))
r.post('/admin/map', async (c) => {
  const f = await form(c), tidy = (k: string) => f.text(k).replace(/\s/g, '')
  const id = envValue('maxmind_account_id') ?? tidy('maxmind_account_id'), key = envValue('maxmind_license_key') ?? (tidy('maxmind_license_key') || setting('maxmind_license_key'))
  const no = (why: string) => mapPage(c, id.slice(0, 100), why)
  if (!/^\d{1,12}$/.test(id)) return no(id.includes('@') ? 'That is your email address. The account ID is a number, shown near the top of Account Information (step 2).' : 'The account ID is only numbers. You may have put the license key in the wrong box.')
  if (!key) return no('Paste your license key as well (step 3).')
  if (!/^\w{10,100}$/.test(key)) return no('That does not look like a whole license key. It is a long mix of letters and numbers. Copy all of it (step 3).')
  let later = ''
  try { await checkKeys(id, key) } catch (e) {
    // Wrong details are not saved. If MaxMind just cannot be reached, keep them and try again later.
    if (!(e instanceof MaxMindError) || e.refused) return no((e as Error).message)
    later = e.message
  }
  if (!envValue('maxmind_account_id')) saveSetting('maxmind_account_id', id)
  if (!envValue('maxmind_license_key')) saveSetting('maxmind_license_key', key)
  void updateCities().catch((e) => console.error('City database:', e))
  flash(c, later ? `Saved, but not tested yet. ${later}` : 'MaxMind accepted your details.', later ? 'warn' : 'good'); return c.redirect('/admin/map')
})
r.post('/admin/map/update', async (c) => {
  if (!hasKeys()) throw new InputError('Add your MaxMind details first.')
  // Quick when there is nothing new. Otherwise the page shows the download.
  await Promise.race([updateCities(), new Promise((r) => setTimeout(r, 3000))])
  const g = geoStatus(); if (!g.working && !g.problem) flash(c, 'You have the newest version.')
  return c.redirect('/admin/map')
})
r.post('/admin/map/off', async (c) => { saveSetting('maxmind_account_id', ''); saveSetting('maxmind_license_key', ''); await stopGeo(); flash(c, 'Towns and cities are off, and your MaxMind details are deleted.'); return c.redirect('/admin/map') })

const hostList = (v: string) => [...new Set(v.split(/[\s,]+/).filter(Boolean).map((x) => {
  const host = x.toLowerCase().replace(/^https?:\/\//, '').replace(/[/:].*$/, '').replace(/\.$/, '')
  if (!/^([a-z0-9-]+\.)+[a-z][a-z0-9-]*[a-z0-9]$/.test(host)) throw new InputError(`"${x.slice(0, 80)}" is not an address. Earlier addresses should look like links.example.com.`)
  return host
}))].join(', ')
r.get('/admin/settings', (c) => settingsAdmin(c))
r.post('/admin/settings', async (c) => {
  const f = await form(c), changes: [SettingKey, string][] = []
  for (const key of Object.keys(DEFAULTS) as SettingKey[]) {
    if (!f.has(key) || envValue(key)) continue
    let v = f.text(key).trim().slice(0, 2000)
    if (SECRET_KEYS.has(key) && !v) continue
    if (key === 'public_url') v = publicAddress(v)
    if (key === 'old_addresses') v = hostList(v)
    if ((key === 'brand_color' || key === 'ink_color') && !/^#[0-9a-f]{6}$/i.test(v)) throw new InputError('Colours should look like #1e1a4d.')
    if (key === 'radius') v = String(Math.min(28, Math.max(0, Math.trunc(Number(v)) || 0)))
    if (key === 'currency' && !/^[a-z]{3}$/.test(v)) throw new InputError('Choose a currency.')
    if (key === 'stripe_secret' && !/^(sk|rk)_(test|live)_\w+$/.test(v)) throw new InputError('That is not a Stripe secret key. It starts with sk_live_ or sk_test_.')
    if (key === 'stripe_webhook_secret' && !v.startsWith('whsec_')) throw new InputError('The webhook signing secret starts with whsec_.')
    if (['site_name', 'hero_title', 'hero_text', 'hero_cta'].includes(key) && !v) v = DEFAULTS[key]
    if (v !== setting(key)) changes.push([key, v])
  }
  for (const [k, v] of changes) saveSetting(k, v)
  noteAddress()
  flash(c, 'Settings saved.'); return c.redirect('/admin/settings')
})
r.post('/admin/test-email', async (c) => {
  const problem = await sendMail((await form(c)).text('to'), `Test from ${setting('site_name')}`, 'If you can read this, email is working.')
  flash(c, problem || 'Sent. Check the inbox.', problem ? 'bad' : 'good'); return c.redirect('/admin/settings')
})
r.get('/admin/backup', (c) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qrl-')), file = path.join(dir, 'backup.db')
  try { backupTo(file); return c.body(fs.readFileSync(file), 200, { 'Content-Type': 'application/octet-stream', 'Cache-Control': 'no-store', 'Content-Disposition': `attachment; filename="qricklinks-${now().slice(0, 10)}.db"` }) } finally { fs.rmSync(dir, { recursive: true, force: true }) }
})
