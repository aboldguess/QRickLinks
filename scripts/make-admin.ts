// npm run admin -- you@example.com       Makes an admin, or resets an admin's password. For when you are locked out.
import { get, now, openDb, run } from '../src/db.ts'
import { cleanEmail, endAllSessions, hashPassword, randomToken, userByEmail } from '../src/lib/auth.ts'
import { loadEnvFile, readConfig } from '../src/config.ts'

const [raw, ...rest] = process.argv.slice(2)
const email = cleanEmail(raw ?? '')
if (!email) { console.error('Usage: npm run admin -- you@example.com [--data folder]'); process.exit(2) }
loadEnvFile()
const config = readConfig(rest)
if (config === 'help') process.exit(0)
openDb(config.dataDir)
const password = randomToken(12), hash = await hashPassword(password), user = userByEmail(email)
if (user) { run('UPDATE users SET password_hash = ?, is_admin = 1, must_change_password = 1, suspended_at = NULL WHERE id = ?', hash, user.id); endAllSessions(user.id) }
else run('INSERT INTO users (email, password_hash, is_admin, verified_at, must_change_password, plan_id, plan_source, created_at) VALUES (?,?,1,?,1,?,?,?)', email, hash, now(), get('SELECT id FROM plans ORDER BY price_month DESC LIMIT 1')!.id, 'manual', now())
console.log(`\n${email} is an admin.\nTemporary password: ${password}\nYou will be asked to change it when you log in.\n`)
