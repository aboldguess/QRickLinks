import { all, get, inFuture, now, run, tx } from '../db.ts'
import { randomToken, sha256, userById, type User } from './auth.ts'
import { LimitError, limitsFor } from './plans.ts'

export const ROLES: Record<string, string> = { editor: 'Can change links', viewer: 'Can only look at results' }
export interface Member { id: number; user_id: number; email: string; name: string; role: string; created_at: string; active: boolean }
export interface Team { account: User; role: string }

/** Everyone invited in, oldest first. If the plan has fewer places than people, the newest are locked out until there is room. */
export function membersOf(owner: User): Member[] {
  const seats = limitsFor(owner).seats
  return all('SELECT m.*, u.email, u.name FROM members m JOIN users u ON u.id = m.user_id WHERE m.account_id = ? ORDER BY m.id', owner.id).map((m, i) => ({ ...m, active: seats == null || i < seats - 1 }))
}
export const invitesOf = (owner: User) => all<{ id: number; email: string; role: string; expires_at: string }>('SELECT id, email, role, expires_at FROM invites WHERE account_id = ? AND expires_at > ? ORDER BY id', owner.id, now())

/** The account someone may work in, if they are still allowed to. It never carries the owner's admin rights. */
export function teamFor(userId: number, accountId: number | null | undefined): Team | undefined {
  const owner = accountId ? userById(accountId) : undefined
  if (!owner || owner.suspended_at) return
  const m = membersOf(owner).find((x) => x.user_id === userId && x.active)
  return m && { account: { ...owner, is_admin: 0 }, role: m.role }
}
export const teamsOf = (userId: number) => all<{ account_id: number }>('SELECT account_id FROM members WHERE user_id = ? ORDER BY id', userId).map((m) => teamFor(userId, m.account_id)).filter((t) => t !== undefined)

export const sessionTeam = (token: string, userId: number) => teamFor(userId, get<{ account_id: number | null }>('SELECT account_id FROM sessions WHERE id = ?', sha256(token))?.account_id)
export const workIn = (token: string, accountId: number | null) => run('UPDATE sessions SET account_id = ? WHERE id = ?', accountId, sha256(token))

export function invite(owner: User, email: string, role: string) {
  const token = randomToken()
  tx(() => {
    run('DELETE FROM invites WHERE account_id = ? AND (email = ? OR expires_at <= ?)', owner.id, email, now())
    const seats = limitsFor(owner).seats, taken = 1 + membersOf(owner).length + invitesOf(owner).length
    if (seats != null && taken >= seats) throw new LimitError(seats > 1 ? `Your plan lets ${seats} people log in, counting you and anyone you have invited. Remove someone, or upgrade for more.` : 'Inviting other people comes with a bigger plan.')
    run('INSERT INTO invites (account_id, email, role, hash, expires_at) VALUES (?,?,?,?,?)', owner.id, email, role, sha256(token), inFuture(7 * 864e5))
  })
  return token
}
export function peekInvite(token: string) {
  const i = get<{ id: number; account_id: number; role: string }>('SELECT id, account_id, role FROM invites WHERE hash = ? AND expires_at > ?', sha256(token), now()), owner = i && userById(i.account_id)
  return i && owner && !owner.suspended_at ? { ...i, owner } : undefined
}
export const accept = (token: string, userId: number) => tx(() => {
  const i = peekInvite(token); if (!i || i.account_id === userId) return
  run('DELETE FROM invites WHERE id = ?', i.id)
  run('INSERT INTO members (account_id, user_id, role, created_at) VALUES (?,?,?,?) ON CONFLICT DO UPDATE SET role = excluded.role', i.account_id, userId, i.role, now())
  return i
})
