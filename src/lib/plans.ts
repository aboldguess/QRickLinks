import { all, get, run, now, tx } from '../db.ts'
import type { User } from './auth.ts'

export interface Limits {
  total_links?: number | null; links: number | null; custom_names: number | null; stats_days: number; themes: number | null; domains: number | null; pages: number | null; seats: number | null
  routing: boolean; unbranded: boolean; full_colour: boolean; logos: boolean; formats: boolean; controls: boolean; monitoring: boolean; cities: boolean; export: boolean; bulk: boolean; api: boolean
}
export interface Plan {
  id: number; name: string; tagline: string; badge: string; price_month: number; price_year: number
  offer_name: string; offer_month: number | null; offer_year: number | null; offer_on: number; offer_ends: string | null
  limits: Limits; position: number; archived: number
}
type Flag = { [K in keyof Limits]-?: Limits[K] extends boolean ? K : never }[keyof Limits]
export type Metric = 'links' | 'custom_names'

export const COUNT_LABELS: Record<'total_links' | 'links' | 'custom_names' | 'stats_days' | 'pages' | 'themes' | 'domains' | 'seats', string> = {
  total_links: 'Links in total', links: 'New links each month', custom_names: 'Names you choose yourself, each month', stats_days: 'Days of scan history you can see', pages: 'Pages that hold several links', themes: 'Saved styles', domains: 'Your own web addresses', seats: 'People who can log in',
}
export const FLAG_LABELS: Record<Flag, string> = {
  routing: 'Different places by phone, country or date', unbranded: 'Link pages without our name', full_colour: 'Any colour', logos: 'Your logo in the code', formats: 'Product and industrial barcodes', controls: 'Expiry dates and passwords', monitoring: 'Email when a destination breaks',
  cities: 'Towns and cities on the map', export: 'Download results as a spreadsheet', bulk: 'Create links from a spreadsheet', api: 'API access',
}

const hydrate = (p: any): Plan => ({ ...p, limits: JSON.parse(p.limits) })
export const plans = (includeArchived = false) => all(`SELECT * FROM plans ${includeArchived ? '' : 'WHERE archived = 0'} ORDER BY position, id`).map(hydrate)
export const planById = (id: number) => { const p = get('SELECT * FROM plans WHERE id = ?', id); return p && hydrate(p) }
/** The plan everyone starts on: the first one that costs nothing. */
export const freePlan = () => hydrate(get('SELECT * FROM plans WHERE price_month = 0 AND price_year = 0 ORDER BY archived, position, id LIMIT 1'))

export function price(p: Plan, interval: 'month' | 'year') {
  const base = interval === 'year' ? p.price_year : p.price_month
  const offer = interval === 'year' ? p.offer_year : p.offer_month
  const live = Boolean(p.offer_on) && offer != null && (!p.offer_ends || p.offer_ends >= now().slice(0, 10))
  return { base, amount: live ? offer! : base, offer: live ? p.offer_name || 'Special offer' : '', ends: live ? p.offer_ends : null }
}

export class LimitError extends Error {}
const better = (a: number | null, b: number | null) => (a == null || b == null ? null : Math.max(a, b))
/** What a user may do. Accounts from before the limits were lowered keep the better terms for as long as they stay on that plan. */
export function limitsFor(user: User): Limits {
  const now = planById(user.plan_id)!.limits, kept = keptTerms(user)
  return kept ? { ...now, total_links: kept.total_links, links: better(kept.links, now.links), stats_days: Math.max(kept.stats_days, now.stats_days) } : now
}
export function keptTerms(user: User): { plan: number; total_links: null; links: number | null; stats_days: number } | undefined {
  const kept = user.kept_terms ? JSON.parse(user.kept_terms) : undefined
  return kept?.plan === user.plan_id ? kept : undefined
}
const month = () => now().slice(0, 7)
export const used = (userId: number, metric: Metric) => get<{ count: number }>('SELECT count FROM usage WHERE user_id = ? AND month = ? AND metric = ?', userId, month(), metric)?.count ?? 0

export function allowance(user: User, metric: Metric) {
  const cap = limitsFor(user)[metric]
  const limit = cap == null ? null : cap + (metric === 'links' ? user.bonus_links : 0)
  const count = used(user.id, metric)
  return { limit, used: count, left: limit == null ? Infinity : Math.max(0, limit - count) }
}

/** How many links a user may have at once. */
export function totalAllowance(user: User) {
  const cap = limitsFor(user).total_links
  const limit = cap == null ? null : cap + user.bonus_links
  const count = get<{ n: number }>('SELECT count(*) AS n FROM links WHERE user_id = ?', user.id)!.n
  return { limit, used: count, left: limit == null ? Infinity : Math.max(0, limit - count) }
}
/** True for links past the plan's total, newest first. They keep working, but where they go cannot be changed. */
export function isExtra(user: User, linkId: number) {
  const { limit } = totalAllowance(user)
  return limit != null && get<{ n: number }>('SELECT count(*) AS n FROM links WHERE user_id = ? AND id < ?', user.id, linkId)!.n >= limit
}

export function spend(user: User, metric: Metric) {
  tx(() => {
    const total = metric === 'links' ? totalAllowance(user) : undefined
    if (total && total.left < 1) throw new LimitError(`Your plan includes ${total.limit} links in total and you have ${total.used}. They all keep working. Upgrade to add more, or delete one you do not need.`)
    const a = allowance(user, metric)
    if (a.left < 1) {
      throw new LimitError(metric === 'links'
        ? `You have made all ${a.limit} of this month's new links. Your existing links keep working. Upgrade to make more now, or wait until the 1st.`
        : `You have chosen your own name ${a.limit} times this month. Leave the name blank and we will pick one, or upgrade for more.`)
    }
    run('INSERT INTO usage (user_id, month, metric, count) VALUES (?, ?, ?, 1) ON CONFLICT DO UPDATE SET count = count + 1', user.id, month(), metric)
  })
}

export function spendPage(user: User) {
  const cap = limitsFor(user).pages
  if (cap != null && get<{ n: number }>('SELECT count(*) AS n FROM links WHERE user_id = ? AND page IS NOT NULL', user.id)!.n >= cap) {
    throw new LimitError(cap ? `Your plan includes ${cap} page${cap === 1 ? '' : 's'} of links, and you have used ${cap === 1 ? 'it' : 'them'}. Upgrade for more.` : 'Your plan does not include pages of links.')
  }
}

export function requireFlag(user: User, flag: Flag) {
  if (limitsFor(user)[flag]) return
  const first = plans().find((p) => p.limits[flag])
  throw new LimitError(`${FLAG_LABELS[flag]}: this comes with ${first ? `the ${first.name} plan` : 'a paid plan'}.`)
}
