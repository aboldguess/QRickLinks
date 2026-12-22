// Runs the whole paying journey against a stand-in for Stripe's API.
import assert from 'node:assert/strict'
import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, beforeEach, test } from 'node:test'
import Stripe from 'stripe'
import { get, run } from '../src/db.ts'
import { syncOverdue } from '../src/lib/billing.ts'
import { saveSetting } from '../src/lib/settings.ts'
import { Browser, fresh, member, owner } from './helpers.ts'

const calls: { method: string; path: string; body: URLSearchParams }[] = []
let sub: any, invoices: any[], decline = false, n = 0
const server = http.createServer((q, s) => {
  let raw = ''; q.on('data', (d) => { raw += d }); q.on('end', () => {
    const path = q.url!.split('?')[0], body = new URLSearchParams(raw), send = (o: unknown, code = 200) => { s.writeHead(code, { 'content-type': 'application/json' }); s.end(JSON.stringify(o)) }
    calls.push({ method: q.method!, path, body })
    if (path === '/v1/customers') return send({ id: 'cus_1', object: 'customer' })
    if (path.startsWith('/v1/customers/')) return send({ id: 'cus_1', object: 'customer' })
    if (path === '/v1/products') return send({ id: 'prod_' + ++n, object: 'product' })
    if (path === '/v1/checkout/sessions') return send({ id: 'cs_1', object: 'checkout.session', url: 'https://checkout.stripe.com/pay/cs_1' })
    if (path === '/v1/checkout/sessions/cs_1') return send({ id: 'cs_1', object: 'checkout.session', client_reference_id: String(get("SELECT id FROM users WHERE email = 'cafe@shop.test'")!.id), customer: 'cus_1' })
    if (path === '/v1/subscriptions') return send({ object: 'list', data: sub ? [sub] : [], has_more: false })
    if (path === '/v1/invoices') return send({ object: 'list', data: invoices, has_more: false })
    if (path === '/v1/subscriptions/sub_1') {
      if (q.method === 'DELETE') { sub.status = 'canceled'; return send(sub) }
      if (q.method === 'POST') {
        if (decline) return send({ error: { type: 'card_error', code: 'card_declined', message: 'Declined' } }, 402)
        sub.metadata.plan_id = body.get('metadata[plan_id]'); sub.items.data[0].price = { unit_amount: Number(body.get('items[0][price_data][unit_amount]')), recurring: { interval: body.get('items[0][price_data][recurring][interval]') } }
      }
      return send(sub)
    }
    if (path === '/v1/billing_portal/configurations') return send({ id: 'bpc_1' })
    if (path === '/v1/billing_portal/sessions') return send({ url: 'https://billing.stripe.com/p/1' })
    send({ error: { message: 'unexpected ' + path } }, 404)
  })
})
before(async () => { await new Promise<void>((r) => server.listen(0, '127.0.0.1', r)); process.env.STRIPE_API_URL = `http://127.0.0.1:${(server.address() as AddressInfo).port}` })
after(() => { server.closeAllConnections(); server.close() })
beforeEach(() => { fresh(); calls.length = 0; sub = undefined; invoices = []; decline = false; saveSetting('stripe_secret', 'sk_test_' + 'a'.repeat(12) + n); saveSetting('stripe_webhook_secret', 'whsec_test') })

const plan = (name: string) => get('SELECT * FROM plans WHERE name = ?', name)!
const user = () => get("SELECT * FROM users WHERE email = 'cafe@shop.test'")!
const pay = (name = 'Pro', interval = 'month', amount = 900) => {
  sub = { id: 'sub_1', object: 'subscription', status: 'active', metadata: { user_id: String(user().id), plan_id: String(plan(name).id) }, cancel_at_period_end: false, cancel_at: null, items: { data: [{ id: 'si_1', current_period_end: Math.floor(Date.now() / 1000) + 2.6e6, price: { unit_amount: amount, recurring: { interval } } }] } }
  invoices = [{ id: 'in_1', amount_paid: amount, currency: 'gbp', created: 1, status_transitions: { paid_at: Math.floor(Date.now() / 1000) } }]
}
const webhook = (secret = 'whsec_test') => {
  const payload = JSON.stringify({ id: 'evt_1', object: 'event', type: 'customer.subscription.updated', data: { object: { id: 'sub_1', object: 'subscription', customer: 'cus_1' } } })
  return new Browser().go('/stripe/webhook', { method: 'POST', body: payload, headers: { 'stripe-signature': Stripe.webhooks.generateTestHeaderString({ payload, secret }) } })
}
async function subscribed() { const b = await member(); await b.go(`/billing/start?plan=${plan('Pro').id}&interval=month`); pay(); await b.go('/billing/done?session_id=cs_1'); return b }

test('choosing a plan opens Stripe with the right price, and paying switches the plan on', async () => {
  const boss = await owner(), b = await member(), r = await b.go(`/billing/start?plan=${plan('Pro').id}&interval=year`)
  assert.equal(r.headers.get('location'), 'https://checkout.stripe.com/pay/cs_1')
  const s = calls.find((c) => c.path === '/v1/checkout/sessions')!.body
  assert.equal(s.get('line_items[0][price_data][unit_amount]'), '9000'); assert.equal(s.get('line_items[0][price_data][currency]'), 'gbp'); assert.equal(s.get('line_items[0][price_data][recurring][interval]'), 'year')
  assert.equal(user().plan_id, plan('Free').id, 'nothing changes before payment')
  pay('Pro', 'year', 9000); await b.go('/billing/done?session_id=cs_1')
  assert.equal(user().plan_id, plan('Pro').id); assert.match(await b.text('/account'), /£90 a year/); assert.match(await boss.text('/admin'), /£7\.50/)
})
test('coming back without paying changes nothing', async () => { const b = await member(); await b.go(`/billing/start?plan=${plan('Pro').id}&interval=month`); await b.go('/billing/done?session_id=cs_1'); assert.equal(user().plan_id, plan('Free').id) })
test('someone else\'s checkout is no use', async () => { await subscribed(); const x = await member('x@shop.test'); await x.go('/billing/done?session_id=cs_1'); assert.equal(get("SELECT plan_id FROM users WHERE email = 'x@shop.test'")!.plan_id, plan('Free').id) })
test('offer prices reach Stripe', async () => { const b = await member(); run("UPDATE plans SET offer_on = 1, offer_month = 450 WHERE name = 'Pro'"); await b.go(`/billing/start?plan=${plan('Pro').id}&interval=month`); assert.equal(calls.find((c) => c.path === '/v1/checkout/sessions')!.body.get('line_items[0][price_data][unit_amount]'), '450') })
test('webhooks: forged ones are refused, real ones end the plan but not the links', async () => {
  const b = await subscribed(); await b.post('/links', { url: 'https://192.0.2.1' }); const l = get('SELECT code FROM links')!
  sub.status = 'canceled'; assert.equal((await webhook('whsec_wrong')).status, 400); assert.equal(user().plan_id, plan('Pro').id)
  assert.equal((await webhook()).status, 200); assert.equal(user().plan_id, plan('Free').id); assert.equal((await new Browser().go('/' + l.code)).status, 302)
  assert.equal(get('SELECT count(*) AS n FROM payments')!.n, 1)
})
test('changing plan updates the same subscription and never starts a second', async () => {
  const b = await subscribed(), biz = String(plan('Business').id)
  assert.match(await (await b.go(`/billing/start?plan=${biz}&interval=month`)).text(), /Change to Business\?/); assert.equal(calls.filter((c) => c.path === '/v1/checkout/sessions').length, 1)
  decline = true; const was = console.error; console.error = () => {}; await b.post('/billing/switch', { plan: biz, interval: 'month' }); console.error = was
  assert.match(b.flash, /declined/); assert.equal(user().plan_id, plan('Pro').id)
  decline = false; await b.post('/billing/switch', { plan: biz, interval: 'month' }); assert.equal(user().plan_id, plan('Business').id); assert.equal(user().sub_amount, 2900)
})
test('portal, missed webhooks and deleting an account', async () => {
  const b = await subscribed(); assert.equal((await b.post('/billing/portal')).headers.get('location'), 'https://billing.stripe.com/p/1')
  sub.cancel_at_period_end = true; await webhook(); assert.match(await b.text('/account'), /Ends on/)
  sub.status = 'canceled'; run("UPDATE users SET sub_ends = '2020-01-01' WHERE stripe_customer = 'cus_1'"); await syncOverdue(); assert.equal(user().plan_id, plan('Free').id)
  pay(); await webhook(); await b.post('/account/delete', { confirm: 'cafe@shop.test' }); assert.equal(sub.status, 'canceled'); assert.equal(user() as unknown, undefined)
})
test('a plan given by the owner is not taken away by Stripe', async () => { const b = await subscribed(); void b; run("UPDATE users SET plan_source = 'manual'"); sub.status = 'canceled'; await webhook(); assert.equal(user().plan_id, plan('Pro').id) })
