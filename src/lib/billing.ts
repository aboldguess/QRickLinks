import Stripe from 'stripe'
import { get, all, run, now } from '../db.ts'
import type { User } from './auth.ts'
import { userById } from './auth.ts'
import { freePlan, planById, price, type Plan } from './plans.ts'
import { internal, saveInternal, setting } from './settings.ts'

export type Interval = 'month' | 'year'
export const billingReady = () => Boolean(setting('stripe_secret'))
export const isTestMode = () => /^(sk|rk)_test_/.test(setting('stripe_secret'))
export const hasLivePlan = (u: User) => Boolean(u.stripe_subscription && ACTIVE.includes(u.sub_status ?? ''))
const ACTIVE = ['active', 'trialing', 'past_due']

let client: { key: string; api: Stripe } | undefined
function stripe() {
  const key = setting('stripe_secret')
  if (client?.key !== key) {
    const test = process.env.STRIPE_API_URL ? new URL(process.env.STRIPE_API_URL) : undefined // used by the test suite
    client = { key, api: new Stripe(key, { maxNetworkRetries: 2, timeout: 20000, ...(test ? { host: test.hostname, port: test.port, protocol: 'http' as const } : {}) }) }
  }
  return client.api
}
// Things we create in Stripe are remembered per key, so moving from test to live keys starts clean.
const memo = (name: string) => `${name}:${setting('stripe_secret').slice(-8)}`

async function productFor(plan: Plan) {
  const key = memo(`stripe_product_${plan.id}`), saved = internal(key)
  if (saved) return saved
  const p = await stripe().products.create({ name: `${setting('site_name')} ${plan.name}`, metadata: { plan_id: String(plan.id) } })
  saveInternal(key, p.id)
  return p.id
}
const priceData = async (plan: Plan, interval: Interval) => ({
  currency: setting('currency'), product: await productFor(plan), unit_amount: price(plan, interval).amount, recurring: { interval },
  ...(setting('stripe_tax') === 'on' ? { tax_behavior: 'inclusive' as const } : {}),
})

async function customerFor(user: User) {
  if (user.stripe_customer) {
    const c = await stripe().customers.retrieve(user.stripe_customer).catch((e) => { if (e?.code === 'resource_missing') return { deleted: true }; throw e })
    if (!('deleted' in c && c.deleted)) return user.stripe_customer
  }
  const c = await stripe().customers.create({ email: user.email, name: user.name || undefined, metadata: { user_id: String(user.id) } })
  run('UPDATE users SET stripe_customer = ? WHERE id = ?', c.id, user.id)
  return c.id
}

export async function checkoutUrl(user: User, plan: Plan, interval: Interval, base: string) {
  const customer = await customerFor(user)
  const meta = { user_id: String(user.id), plan_id: String(plan.id) }
  const tax = setting('stripe_tax') === 'on'
  const s = await stripe().checkout.sessions.create({
    mode: 'subscription', customer, client_reference_id: String(user.id), metadata: meta, subscription_data: { metadata: meta },
    line_items: [{ quantity: 1, price_data: await priceData(plan, interval) }], allow_promotion_codes: true,
    ...(tax ? { automatic_tax: { enabled: true }, customer_update: { address: 'auto' as const, name: 'auto' as const }, tax_id_collection: { enabled: true } } : {}),
    success_url: `${base}/billing/done?session_id={CHECKOUT_SESSION_ID}`, cancel_url: `${base}/pricing`,
  })
  return s.url!
}

/** Moves an existing subscriber to another plan. Stripe charges or credits the difference straight away. */
export async function switchPlan(user: User, plan: Plan, interval: Interval) {
  const sub = await stripe().subscriptions.retrieve(user.stripe_subscription!)
  await stripe().subscriptions.update(sub.id, {
    items: [{ id: sub.items.data[0].id, price_data: await priceData(plan, interval) }], metadata: { user_id: String(user.id), plan_id: String(plan.id) },
    proration_behavior: 'always_invoice', payment_behavior: 'error_if_incomplete', cancel_at_period_end: false,
  })
  await syncCustomer(user.stripe_customer!)
}

export async function portalUrl(user: User, base: string) {
  const key = memo('stripe_portal')
  let configuration = internal(key)
  if (!configuration) {
    const c = await stripe().billingPortal.configurations.create({
      business_profile: { privacy_policy_url: `${base}/privacy`, terms_of_service_url: `${base}/terms` },
      features: { payment_method_update: { enabled: true }, invoice_history: { enabled: true }, customer_update: { enabled: true, allowed_updates: ['email', 'address', 'tax_id'] }, subscription_cancel: { enabled: true, mode: 'at_period_end' } },
    })
    configuration = c.id; saveInternal(key, c.id)
  }
  return (await stripe().billingPortal.sessions.create({ customer: user.stripe_customer!, return_url: `${base}/billing/done`, configuration })).url
}

/** Makes our records match Stripe for one customer. Everything that hears about a change ends up here. */
export async function syncCustomer(customer: string) {
  const user = get<User>('SELECT * FROM users WHERE stripe_customer = ?', customer)
  if (!user) return
  const [subs, invoices] = await Promise.all([
    stripe().subscriptions.list({ customer, status: 'all', limit: 20 }), stripe().invoices.list({ customer, status: 'paid', limit: 24 }),
  ])
  for (const i of invoices.data) {
    if (i.amount_paid > 0) run('INSERT INTO payments (id, user_id, amount, currency, at) VALUES (?,?,?,?,?) ON CONFLICT DO NOTHING', i.id!, user.id, i.amount_paid, i.currency, new Date((i.status_transitions?.paid_at ?? i.created) * 1000).toISOString())
  }
  const live = subs.data.find((s) => ACTIVE.includes(s.status) && planById(Number(s.metadata.plan_id)))
  if (live) {
    const item = live.items.data[0]
    run('UPDATE users SET plan_id = ?, plan_source = ?, stripe_subscription = ?, sub_status = ?, sub_interval = ?, sub_amount = ?, sub_ends = ?, sub_cancelling = ? WHERE id = ?',
      Number(live.metadata.plan_id), 'stripe', live.id, live.status, item.price.recurring?.interval ?? 'month', item.price.unit_amount ?? 0,
      new Date(item.current_period_end * 1000).toISOString(), live.cancel_at_period_end || live.cancel_at ? 1 : 0, user.id)
  } else {
    // A plan given by hand in the admin area is not Stripe's to take away.
    run(`UPDATE users SET plan_id = CASE WHEN plan_source = 'stripe' THEN ? ELSE plan_id END, plan_source = CASE WHEN plan_source = 'stripe' THEN 'free' ELSE plan_source END,
      stripe_subscription = NULL, sub_status = ?, sub_interval = NULL, sub_amount = NULL, sub_ends = NULL, sub_cancelling = 0 WHERE id = ?`, freePlan().id, subs.data[0]?.status ?? null, user.id)
  }
}

export async function finishCheckout(user: User, sessionId: string) {
  const s = await stripe().checkout.sessions.retrieve(sessionId)
  if (s.client_reference_id !== String(user.id) || typeof s.customer !== 'string') return userById(user.id)!
  await syncCustomer(s.customer)
  return userById(user.id)!
}

export async function handleWebhook(body: string, signature: string) {
  const event = await stripe().webhooks.constructEventAsync(body, signature, setting('stripe_webhook_secret'))
  const o = event.data.object as { customer?: string | { id: string } | null }
  const customer = typeof o.customer === 'string' ? o.customer : o.customer?.id
  if (customer) await syncCustomer(customer)
}

export async function cancelNow(user: User) {
  if (hasLivePlan(user) && billingReady()) await stripe().subscriptions.cancel(user.stripe_subscription!)
}

/** A safety net for missed webhooks: re-checks anyone whose paid period has run out. */
export async function syncOverdue() {
  if (!billingReady()) return
  for (const u of all<User>('SELECT * FROM users WHERE stripe_subscription IS NOT NULL AND sub_ends < ? LIMIT 50', now())) {
    await syncCustomer(u.stripe_customer!).catch((e) => console.error(`Billing check for user ${u.id} failed: ${e.message}`))
  }
}
