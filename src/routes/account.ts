import crypto from 'node:crypto'
import { Hono } from 'hono'
import { deleteCookie, getCookie, setCookie } from 'hono/cookie'
import { html } from 'hono/html'
import { all, get, isUniqueError, now, run, tx } from '../db.ts'
import { checkPassword, cleanEmail, endAllSessions, endSession, hashPassword, issueToken, passwordProblem, peekToken, randomToken, sameText, sha256, tooMany, userByEmail, userById, useToken, type User } from '../lib/auth.ts'
import { cancelNow } from '../lib/billing.ts'
import { InputError } from '../lib/links.ts'
import { mailReady, sendMail } from '../lib/mail.ts'
import { CREDIT_TEXT } from '../lib/geo.ts'
import { freePlan, limitsFor, requireFlag } from '../lib/plans.ts'
import { internal, noteAddress, saveInternal, saveSetting, setting } from '../lib/settings.ts'
import { accountPage } from '../views/app.ts'
import { field, page, type Ctx, type Env } from '../views/layout.ts'
import { message } from '../views/public.ts'
import { accept, invite, peekInvite, ROLES, teamFor, workIn } from '../lib/team.ts'
import { flash, form, localPath, login, needUser } from './helpers.ts'

export const accountRoutes = new Hono<Env>()
const r = accountRoutes
const googleReady = () => Boolean(setting('google_client_id') && setting('google_client_secret'))
const googleButton = (next: string) => (googleReady() ? html`<p class="or">or</p><a class="button line" href="/google?next=${encodeURIComponent(next)}">Continue with Google</a>` : '')
const pw = (label: string, name = 'password', auto = 'new-password', hint = 'At least 10 characters') => field(label, name, '', { type: 'password', required: true, hint, attrs: `autocomplete="${auto}"` })

export const needsSetup = () => !get('SELECT 1 FROM users WHERE is_admin = 1')
/** A one-time key, shown on the server console, that lets the owner create the first admin account. */
export function setupKey() { let k = internal('setup_key'); if (!k) { k = randomToken(18); saveInternal('setup_key', k) } return k }

const setupPage = (c: Ctx, key: string, error = '', v: { email?: string; url?: string } = {}) => page(c, {
  title: 'Set up', status: error ? 422 : 200, body: html`<div class="narrow"><h1>Set up your site</h1><p>This makes the owner's account. You can change everything else later.</p>${error ? html`<div class="note bad" role="alert"><p>${error}</p></div>` : ''}
  <form method="post"><input type="hidden" name="key" value="${key}">${field('Your email', 'email', v.email, { type: 'email', required: true })}${pw('Password')}
  ${field('Public address', 'url', v.url ?? c.get('base'), { required: true, hint: 'What people type to reach this site. It goes inside every code, so use your real domain if you have one.' })}<button class="button">Create owner account</button></form></div>`,
})
r.get('/setup', (c) => (needsSetup() && sameText(c.req.query('key') ?? '', setupKey()) ? setupPage(c, c.req.query('key')!) : c.notFound()))
r.post('/setup', async (c) => {
  const f = await form(c), key = f.text('key')
  if (!needsSetup() || !sameText(key, setupKey())) return c.notFound()
  const email = cleanEmail(f.text('email')), bad = (m: string) => setupPage(c, key, m, { email: f.text('email'), url: f.text('url') })
  if (!email) return bad('Enter a full email address.')
  const problem = passwordProblem(f.text('password')); if (problem) return bad(problem)
  let url: string
  try { url = publicAddress(f.text('url')) } catch (e) { return bad((e as Error).message) }
  const hash = await hashPassword(f.text('password'))
  const id = tx(() => {
    const old = userByEmail(email)
    if (old) { run('UPDATE users SET password_hash = ?, is_admin = 1, verified_at = coalesce(verified_at, ?), suspended_at = NULL, must_change_password = 0 WHERE id = ?', hash, now(), old.id); return old.id }
    const best = get('SELECT id FROM plans WHERE archived = 0 ORDER BY price_month DESC LIMIT 1')!.id
    return Number(run('INSERT INTO users (email, password_hash, is_admin, verified_at, plan_id, plan_source, created_at) VALUES (?,?,1,?,?,?,?)', email, hash, now(), best, 'manual', now()).lastInsertRowid)
  })
  saveSetting('public_url', url); noteAddress(); login(c, { id })
  return c.redirect('/admin')
})
export function publicAddress(raw: string) {
  const text = raw.trim()
  try { const u = new URL(/^https?:\/\//i.test(text) ? text : 'https://' + text); if (u.pathname === '/' && !u.search && !u.username) return u.origin } catch { /* reported below */ }
  throw new InputError('The public address should look like https://links.example.com, with nothing after it.')
}

const signupPage = (c: Ctx, next: string, error = '', email = '') => page(c, {
  title: 'Create an account', nav: 'signup', status: error ? 422 : 200, body: html`<div class="narrow"><h1>Create your account</h1><p>Free to start. No card needed.</p>${error ? html`<div class="note bad" role="alert"><p>${error}</p></div>` : ''}
  <form method="post"><input type="hidden" name="next" value="${next}">${field('Email', 'email', email, { type: 'email', required: true, attrs: 'autocomplete="email"' })}${pw('Password')}<button class="button">Create account</button></form>${googleButton(next)}
  <p style="margin-top:1.4rem" class="quiet">By creating an account you agree to the <a href="/terms">terms</a>. Already have one? <a href="/login?next=${encodeURIComponent(next)}">Log in</a></p></div>`,
})
/** Signing up stays open to someone who follows an invitation, even when new accounts are closed. */
const shut = (next: string) => setting('signups') === 'off' && !peekInvite(next.match(/^\/account\/join\/([\w-]+)$/)?.[1] ?? '')
const closed = (c: Ctx) => message(c, 'New accounts are closed', 'The owner is not accepting new accounts at the moment.', 403)
r.get('/signup', (c) => (c.get('user') ? c.redirect(localPath(c.req.query('next'))) : shut(localPath(c.req.query('next'))) ? closed(c) : signupPage(c, localPath(c.req.query('next')))))
r.post('/signup', async (c) => {
  const f = await form(c), next = localPath(f.text('next'))
  if (shut(next)) return closed(c)
  const email = cleanEmail(f.text('email')), bad = (m: string) => signupPage(c, next, m, f.text('email'))
  if (!email) return bad('Enter a full email address, such as you@example.com.')
  const problem = passwordProblem(f.text('password')); if (problem) return bad(problem)
  if (tooMany(`signup:${c.get('ip')}`, 10, 60)) return bad('Too many new accounts from your connection. Try again in an hour.')
  const hash = await hashPassword(f.text('password'))
  let id: number
  try { id = createUser(email, hash) } catch (e) { if (isUniqueError(e)) return bad('That email already has an account. Log in, or reset your password.'); throw e }
  login(c, { id })
  if (mailReady()) await sendVerify(c, id, email)
  return c.redirect(next)
})
const createUser = (email: string, hash: string | null, googleId: string | null = null) =>
  Number(run('INSERT INTO users (email, password_hash, google_id, verified_at, plan_id, created_at) VALUES (?,?,?,?,?,?)', email, hash, googleId, googleId ? now() : null, freePlan().id, now()).lastInsertRowid)
const sendVerify = (c: Ctx, id: number, email: string) => sendMail(email, `Confirm your email for ${setting('site_name')}`, `Open this link to confirm your email address:\n${c.get('base')}/verify/${issueToken(id, 'verify', 72)}\n\nIf you did not create an account, ignore this message.`)

r.get('/verify/:token', (c) => {
  const id = useToken(c.req.param('token'), 'verify')
  if (!id) return message(c, 'That link has expired', 'Log in and ask for a new one from your account page.', 410)
  run('UPDATE users SET verified_at = ? WHERE id = ?', now(), id); flash(c, 'Your email address is confirmed.')
  return c.redirect(c.get('user') ? '/links' : '/login')
})

const loginPage = (c: Ctx, next: string, error = '', email = '') => page(c, {
  title: 'Log in', nav: 'login', status: error ? 422 : 200, body: html`<div class="narrow"><h1>Log in</h1>${error ? html`<div class="note bad" role="alert"><p>${error}</p></div>` : ''}
  <form method="post"><input type="hidden" name="next" value="${next}">${field('Email', 'email', email, { type: 'email', required: true, attrs: 'autocomplete="username"' })}${pw('Password', 'password', 'current-password', '')}<button class="button">Log in</button></form>${googleButton(next)}
  <p style="margin-top:1.4rem"><a href="/forgot">Forgotten your password?</a></p><p>New here? <a href="/signup?next=${encodeURIComponent(next)}">Create an account</a></p></div>`,
})
r.get('/login', (c) => (c.get('user') ? c.redirect(localPath(c.req.query('next'))) : loginPage(c, localPath(c.req.query('next')))))
r.post('/login', async (c) => {
  const f = await form(c), next = localPath(f.text('next')), email = f.text('email').trim().toLowerCase()
  if (tooMany(`login:${c.get('ip')}`, 30, 15) || tooMany(`login:${email}`, 10, 15)) return loginPage(c, next, 'Too many attempts. Wait 15 minutes, or reset your password.', email)
  const user = userByEmail(email)
  if (!(await checkPassword(f.text('password'), user?.password_hash ?? null)) || !user) return loginPage(c, next, 'That email and password do not match. Check both and try again.', email)
  if (user.suspended_at) return loginPage(c, next, 'This account has been suspended. Contact us if you think that is a mistake.', email)
  if (!user.password_hash!.startsWith('s1$')) run('UPDATE users SET password_hash = ? WHERE id = ?', await hashPassword(f.text('password')), user.id)
  login(c, user)
  return c.redirect(user.must_change_password ? '/account' : next)
})
r.post('/logout', (c) => { const t = getCookie(c, 'session'); if (t) endSession(t); deleteCookie(c, 'session', { path: '/' }); return c.redirect('/') })

r.get('/forgot', (c) => page(c, { title: 'Reset your password', body: html`<div class="narrow"><h1>Reset your password</h1><p>We will email you a link to choose a new one.</p><form method="post">${field('Email', 'email', '', { type: 'email', required: true })}<button class="button">Send the link</button></form></div>` }))
r.post('/forgot', async (c) => {
  const f = await form(c), user = userByEmail(f.text('email').trim())
  // Sent without waiting, so the response time does not reveal who has an account.
  if (user && !tooMany(`forgot:${user.id}`, 4, 60) && !tooMany(`forgot:${c.get('ip')}`, 20, 60)) {
    const hours = Math.max(1, Number(setting('reset_hours')) || 1)
    void sendMail(user.email, `Choose a new password for ${setting('site_name')}`, `Open this link to choose a new password. It works for ${hours} hour${hours === 1 ? '' : 's'}:\n${c.get('base')}/reset/${issueToken(user.id, 'reset', hours)}\n\nIf you did not ask for this, ignore this message.`)
  }
  return message(c, 'Check your email', mailReady() ? 'If that address has an account, a link is on its way. Look in your junk folder too.' : 'This site cannot send email yet. If that address has an account, the owner can find the link on the server console.')
})
const resetPage = (c: Ctx, error = '') => page(c, { title: 'Choose a new password', status: error ? 422 : 200, body: html`<div class="narrow"><h1>Choose a new password</h1>${error ? html`<div class="note bad" role="alert"><p>${error}</p></div>` : ''}<form method="post">${pw('New password')}<button class="button">Save password</button></form></div>` })
const expired = (c: Ctx) => message(c, 'That link has expired', 'Ask for a new one.', 410, html`<a class="button" href="/forgot">Reset your password</a>`)
r.get('/reset/:token', (c) => (peekToken(c.req.param('token'), 'reset') ? resetPage(c) : expired(c)))
r.post('/reset/:token', async (c) => {
  const f = await form(c), problem = passwordProblem(f.text('password'))
  if (!peekToken(c.req.param('token'), 'reset')) return expired(c)
  if (problem) return resetPage(c, problem)
  const hash = await hashPassword(f.text('password')), id = useToken(c.req.param('token'), 'reset')
  if (!id) return expired(c)
  run('UPDATE users SET password_hash = ?, must_change_password = 0, verified_at = coalesce(verified_at, ?) WHERE id = ?', hash, now(), id)
  endAllSessions(id); flash(c, 'Password saved. Log in with it now.')
  return c.redirect('/login')
})

r.get('/google', (c) => {
  if (!googleReady()) return c.notFound()
  // Google sends people back to the public address, so the cookie has to be made there too.
  if (c.req.header('host') !== new URL(c.get('base')).host) return c.redirect(`${c.get('base')}/google?next=${encodeURIComponent(localPath(c.req.query('next')))}`)
  const state = randomToken(), verifier = randomToken()
  setCookie(c, 'google', JSON.stringify({ state, verifier, next: localPath(c.req.query('next')) }), { path: '/google', httpOnly: true, sameSite: 'Lax', secure: c.get('secure'), maxAge: 600 })
  return c.redirect('https://accounts.google.com/o/oauth2/v2/auth?' + new URLSearchParams({
    client_id: setting('google_client_id'), redirect_uri: `${c.get('base')}/google/callback`, response_type: 'code', scope: 'openid email profile', state,
    code_challenge: crypto.createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256', prompt: 'select_account',
  }))
})
r.get('/google/callback', async (c) => {
  const fail = (m: string) => { flash(c, m, 'bad'); return c.redirect('/login') }
  let saved: { state: string; verifier: string; next: string }
  try { saved = JSON.parse(getCookie(c, 'google') ?? '') } catch { return fail('Google login timed out. Try again.') }
  deleteCookie(c, 'google', { path: '/google' })
  const code = c.req.query('code')
  if (!code || !sameText(c.req.query('state') ?? '', saved.state)) return fail('Google login was cancelled.')
  let who: { sub?: string; email?: string; email_verified?: boolean; name?: string }
  try {
    const t = await fetch('https://oauth2.googleapis.com/token', { method: 'POST', signal: AbortSignal.timeout(10000), body: new URLSearchParams({ client_id: setting('google_client_id'), client_secret: setting('google_client_secret'), code, code_verifier: saved.verifier, grant_type: 'authorization_code', redirect_uri: `${c.get('base')}/google/callback` }) })
    const { access_token } = await t.json() as { access_token?: string }
    if (!access_token) throw new Error('no access token')
    who = await (await fetch('https://openidconnect.googleapis.com/v1/userinfo', { signal: AbortSignal.timeout(10000), headers: { authorization: `Bearer ${access_token}` } })).json() as typeof who
  } catch (e) { console.error('Google login failed:', (e as Error).message); return fail('Google did not answer properly. Try again.') }
  const email = cleanEmail(who.email ?? '')
  if (!who.sub || !email || who.email_verified !== true) return fail('Google has not confirmed that email address, so it cannot be used here.')
  let user = get<User>('SELECT * FROM users WHERE google_id = ?', who.sub)
  if (!user) {
    const existing = userByEmail(email)
    if (existing) {
      // Google proves who owns the address. If nobody had confirmed it here, whoever set the old password may not be them.
      if (!existing.verified_at) { run('UPDATE users SET password_hash = NULL WHERE id = ?', existing.id); endAllSessions(existing.id) }
      run('UPDATE users SET google_id = ?, verified_at = coalesce(verified_at, ?) WHERE id = ?', who.sub, now(), existing.id); user = userById(existing.id)!
    } else {
      if (shut(saved.next)) return closed(c)
      user = userById(createUser(email, null, who.sub))!
      run('UPDATE users SET name = ? WHERE id = ?', (who.name ?? '').slice(0, 100), user.id)
    }
  }
  if (user.suspended_at) return fail('This account has been suspended.')
  login(c, user)
  return c.redirect(saved.next)
})

r.use('/account', needUser); r.use('/account/*', needUser)
r.get('/account', (c) => accountPage(c))
r.post('/account', async (c) => {
  const f = await form(c), user = c.get('user')!, email = cleanEmail(f.text('email'))
  if (!email) throw new InputError('Enter a full email address.')
  const moved = email !== user.email.toLowerCase()
  try { run('UPDATE users SET name = ?, email = ?, alerts = ?, verified_at = CASE WHEN ? THEN NULL ELSE verified_at END WHERE id = ?', f.text('name').trim().slice(0, 100), email, f.on('alerts') ? 1 : 0, moved && !user.is_admin ? 1 : 0, user.id) } catch (e) { if (isUniqueError(e)) throw new InputError('Another account already uses that email.'); throw e }
  if (moved && mailReady()) { await sendVerify(c, user.id, email); flash(c, `Saved. We sent a message to ${email} to confirm it.`) } else flash(c, 'Your details are saved.')
  return c.redirect('/account')
})
r.post('/account/verify', async (c) => {
  const u = c.get('user')!
  if (tooMany(`verify:${u.id}`, 4, 60)) throw new InputError('We have sent several messages already. Check your junk folder, or try again in an hour.')
  const problem = await sendVerify(c, u.id, u.email)
  flash(c, problem || `Sent to ${u.email}.`, problem ? 'bad' : 'good'); return c.redirect('/links')
})
r.post('/account/password', async (c) => {
  const f = await form(c), user = c.get('user')!
  if (tooMany(`password:${user.id}`, 10, 15)) throw new InputError('Too many attempts. Wait 15 minutes.')
  if (user.password_hash && !(await checkPassword(f.text('current'), user.password_hash))) throw new InputError('Your current password is not right.')
  const problem = passwordProblem(f.text('password')); if (problem) throw new InputError(problem)
  run('UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ?', await hashPassword(f.text('password')), user.id)
  endAllSessions(user.id); login(c, user); flash(c, 'Password changed.')
  return c.redirect('/account')
})
r.post('/account/keys', async (c) => {
  const f = await form(c), user = c.get('user')!
  requireFlag(user, 'api')
  if (get('SELECT count(*) AS n FROM api_keys WHERE user_id = ?', user.id)!.n >= 20) throw new InputError('You have 20 keys already. Delete one first.')
  const key = 'qrl_' + randomToken(24)
  run('INSERT INTO api_keys (user_id, name, hash, hint, created_at) VALUES (?,?,?,?,?)', user.id, f.text('name').trim().slice(0, 50) || 'Key', sha256(key), key.slice(0, 9), now())
  return accountPage(c, key)
})
r.post('/account/keys/:id/delete', (c) => { run('DELETE FROM api_keys WHERE id = ? AND user_id = ?', Number(c.req.param('id')), c.get('user')!.id); flash(c, 'Key deleted.'); return c.redirect('/account') })
r.post('/account/team', async (c) => {
  const f = await form(c), user = c.get('user')!, email = cleanEmail(f.text('email')), role = Object.hasOwn(ROLES, f.text('role')) ? f.text('role') : 'viewer'
  if (!email) throw new InputError('Enter a full email address.')
  if (email === user.email.toLowerCase()) throw new InputError('That is your own address.')
  if (get('SELECT 1 FROM members m JOIN users u ON u.id = m.user_id WHERE m.account_id = ? AND u.email = ?', user.id, email)) throw new InputError('That person is already in your team.')
  if (tooMany(`invite:${user.id}`, 20, 60)) throw new InputError('You have sent a lot of invitations. Try again in an hour.')
  const link = `${c.get('base')}/account/join/${invite(user, email, role)}`
  const problem = await sendMail(email, `Join ${user.email} on ${setting('site_name')}`, `${user.email} has invited you to work on their links and QR codes.\n\nOpen this link within 7 days to join:\n${link}\n\nIf you did not expect this, ignore this message.`)
  return accountPage(c, '', { link, email, sent: !problem })
})
r.post('/account/team/invites/:id/delete', (c) => { run('DELETE FROM invites WHERE id = ? AND account_id = ?', Number(c.req.param('id')), c.get('user')!.id); flash(c, 'Invitation cancelled.'); return c.redirect('/account#team') })
r.post('/account/team/members/:id', async (c) => {
  const f = await form(c), id = Number(c.req.param('id')), owner = c.get('user')!.id
  if (f.text('action') === 'remove') { run('DELETE FROM members WHERE id = ? AND account_id = ?', id, owner); flash(c, 'Removed. They can no longer see your account.') }
  else if (Object.hasOwn(ROLES, f.text('role'))) { run('UPDATE members SET role = ? WHERE id = ? AND account_id = ?', f.text('role'), id, owner); flash(c, 'Saved.') }
  return c.redirect('/account#team')
})
r.post('/account/team/switch', async (c) => {
  const id = Number((await form(c)).text('account')) || null, token = getCookie(c, 'session')!
  if (id && !teamFor(c.get('user')!.id, id)) throw new InputError('You no longer have access to that account.')
  workIn(token, id); return c.redirect('/links')
})
r.post('/account/team/leave', async (c) => { run('DELETE FROM members WHERE account_id = ? AND user_id = ?', Number((await form(c)).text('account')), c.get('user')!.id); flash(c, 'You have left that account.'); return c.redirect('/account') })
const badInvite = (c: Ctx) => message(c, 'That invitation has ended', 'It has been used, cancelled or is over 7 days old. Ask for a new one.', 410)
r.get('/account/join/:token', (c) => {
  const i = peekInvite(c.req.param('token')); if (!i) return badInvite(c)
  if (i.account_id === c.get('user')!.id) return message(c, 'This is your own invitation', 'Send the link to the person you want to invite. They open it and log in as themselves.')
  return message(c, `Join ${i.owner.name || i.owner.email}?`, `You are logged in as ${c.get('user')!.email}. You ${i.role === 'editor' ? 'will be able to make, change and delete links' : 'will be able to look at links and results'} in the account of ${i.owner.email}. Your own account stays separate.`, 200, html`<form method="post"><button class="button">Join</button></form>`)
})
r.post('/account/join/:token', (c) => {
  const i = accept(c.req.param('token'), c.get('user')!.id); if (!i) return badInvite(c)
  workIn(getCookie(c, 'session')!, i.account_id); flash(c, `You have joined ${i.owner.name || i.owner.email}.`); return c.redirect('/links', 303)
})
r.get('/account/export.json', (c) => {
  const u = c.get('user')!
  c.header('Content-Disposition', 'attachment; filename="my-qricklinks-data.json"')
  return c.json({
    ...(limitsFor(u).cities ? { cities_credit: CREDIT_TEXT } : {}),
    account: { email: u.email, name: u.name, created_at: u.created_at },
    links: all('SELECT id, slug, code, url, title, tags, expires_at, utm, gtin, design, page, rules, scans, clicks, created_at FROM links WHERE user_id = ?', u.id).map((l) => ({ ...l, page: l.page && JSON.parse(l.page), rules: JSON.parse(l.rules), utm: JSON.parse(l.utm), design: JSON.parse(l.design), visits: all(`SELECT at, kind, country, ${limitsFor(u).cities ? 'region, city, ' : ''}device, os, browser, referrer FROM visits WHERE link_id = ?`, l.id) })),
    payments: all('SELECT at, amount, currency FROM payments WHERE user_id = ?', u.id),
  })
})
r.post('/account/delete', async (c) => {
  const f = await form(c), user = c.get('user')!
  if (f.text('confirm').trim().toLowerCase() !== user.email.toLowerCase()) throw new InputError('Type your email address exactly to delete the account.')
  if (user.is_admin && get('SELECT count(*) AS n FROM users WHERE is_admin = 1')!.n < 2) throw new InputError('You are the only admin. Make someone else an admin first.')
  // Stop the payments first. If that fails, nothing is deleted.
  try { await cancelNow(user) } catch (e) { console.error('Could not cancel subscription:', (e as Error).message); throw new InputError('We could not cancel your payments, so nothing was deleted. Try again, or contact us.') }
  run('DELETE FROM users WHERE id = ?', user.id); deleteCookie(c, 'session', { path: '/' })
  c.set('user', undefined)
  return message(c, 'Your account is deleted', 'Your links and results have been erased.')
})
