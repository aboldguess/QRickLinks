import { Hono } from 'hono'
import { html } from 'hono/html'
import { now, run } from '../db.ts'
import { billingReady, checkoutUrl, finishCheckout, handleWebhook, hasLivePlan, portalUrl, switchPlan, syncCustomer, type Interval } from '../lib/billing.ts'
import { InputError } from '../lib/links.ts'
import { planById, price } from '../lib/plans.ts'
import { money, setting } from '../lib/settings.ts'
import { page, type Env } from '../views/layout.ts'
import { flash, form, needUser } from './helpers.ts'

export const billingRoutes = new Hono<Env>()
const r = billingRoutes

r.post('/stripe/webhook', async (c) => {
  if (!billingReady() || !setting('stripe_webhook_secret')) return c.text('Not set up', 404)
  try { await handleWebhook(await c.req.text(), c.req.header('stripe-signature') ?? '') } catch (e: any) {
    const forged = e?.type === 'StripeSignatureVerificationError'
    console.error('Stripe webhook:', e.message)
    return c.text(forged ? 'Bad signature' : 'Try again', forged ? 400 : 500)
  }
  return c.text('ok')
})

const choice = (id: string | undefined, interval: string | undefined) => {
  const plan = planById(Number(id)), every: Interval = interval === 'year' ? 'year' : 'month'
  if (!plan || plan.archived || price(plan, every).amount <= 0) throw new InputError('That plan is not on sale.')
  return { plan, every }
}

r.get('/billing/start', async (c) => {
  const user = c.get('user')
  if (!user) return c.redirect('/signup?next=' + encodeURIComponent(c.req.path + '?' + new URLSearchParams({ plan: c.req.query('plan') ?? '', interval: c.req.query('interval') ?? '' })))
  const { plan, every } = choice(c.req.query('plan'), c.req.query('interval'))
  if (!billingReady()) {
    run('INSERT INTO plan_interest (user_id, plan_id, at) VALUES (?,?,?) ON CONFLICT DO NOTHING', user.id, plan.id, now())
    flash(c, `You are on the list. We will email ${user.email} when ${plan.name} goes on sale.`); return c.redirect('/links')
  }
  if (hasLivePlan(user)) {
    if (user.plan_id === plan.id && user.sub_interval === every) { flash(c, `You are already on ${plan.name}.`); return c.redirect('/account') }
    return page(c, {
      title: `Change to ${plan.name}`, body: html`<div class="narrow"><h1>Change to ${plan.name}?</h1><p>The new price is <strong>${money(price(plan, every).amount)} a ${every}</strong>. We will charge your saved card today for the difference, less what is left of your current plan. If you are moving to a cheaper plan, the difference comes off your next payments.</p>
      <form method="post" action="/billing/switch"><input type="hidden" name="plan" value="${plan.id}"><input type="hidden" name="interval" value="${every}"><button class="button">Change to ${plan.name}</button></form><p style="margin-top:1rem"><a href="/account">Keep my current plan</a></p></div>`,
    })
  }
  return c.redirect(await checkoutUrl(user, plan, every, c.get('base')))
})
r.use('/billing/*', needUser)
r.post('/billing/switch', async (c) => {
  const f = await form(c), user = c.get('user')!, { plan, every } = choice(f.text('plan'), f.text('interval'))
  if (!billingReady() || !hasLivePlan(user)) return c.redirect('/pricing')
  try { await switchPlan(user, plan, every) } catch (e: any) {
    console.error('Plan change failed:', e.message)
    throw new InputError(e?.type === 'StripeCardError' ? 'Your card was declined, so your plan has not changed. Update your card and try again.' : 'We could not change your plan. Nothing has been charged. Try again in a minute.')
  }
  flash(c, `You are now on ${plan.name}.`); return c.redirect('/account')
})
r.post('/billing/portal', async (c) => {
  const user = c.get('user')!
  if (!billingReady() || !user.stripe_customer) return c.redirect('/account')
  return c.redirect(await portalUrl(user, c.get('base')), 303)
})
r.get('/billing/done', async (c) => {
  const id = c.req.query('session_id'), before = c.get('user')!
  if (id) {
    const user = await finishCheckout(before, id)
    if (hasLivePlan(user)) flash(c, `Welcome to ${planById(user.plan_id)!.name}. Everything in your plan is ready to use.`); else flash(c, 'Your payment is still going through. Your plan will change as soon as it does.', 'warn')
  } else if (before.stripe_customer && billingReady()) await syncCustomer(before.stripe_customer)
  return c.redirect('/account')
})
