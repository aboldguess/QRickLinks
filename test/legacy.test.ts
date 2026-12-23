// The fixture was written by the original Flask app itself.
import assert from 'node:assert/strict'
import { fileURLToPath } from 'node:url'
import { beforeEach, test } from 'node:test'
import { get } from '../src/db.ts'
import { importLegacy } from '../scripts/import-legacy.ts'
import { Browser, fresh, owner } from './helpers.ts'

const FILE = fileURLToPath(new URL('./fixtures/legacy.sqlite', import.meta.url))
beforeEach(fresh)
test('old codes, names, passwords and figures all carry over', async () => {
  await owner(); const { count } = await importLegacy(FILE)
  assert.deepEqual(count, { users: 2, links: 3, visits: 3, styles: 1 })
  const v = new Browser()
  for (const [path, to] of [['Ab12Cd', '0'], ['silent.quick.tiger', '0'], ['aB12cD', '1'], ['My-Menu', '1'], ['PhilA1', '2']]) assert.equal((await v.go('/' + path)).headers.get('location'), 'https://example.com/' + to, path)
  for (const [email, password] of [['cafe@example.com', 'oldpassword1'], ['pb@example.com', 'pbpassword1']]) assert.equal((await new Browser().post('/login', { email, password })).headers.get('location'), '/links', email)
  assert.match(get("SELECT password_hash AS h FROM users WHERE email = 'cafe@example.com'")!.h, /^s1\$/)
  assert.equal(get("SELECT u.email FROM links l JOIN users u ON u.id = l.user_id WHERE l.code = 'PhilA1'")!.email, 'phil@site.test')
  assert.equal(get("SELECT 1 FROM users WHERE email LIKE '%philadmin%'"), undefined)
  assert.equal(get('SELECT country FROM visits LIMIT 1')!.country, 'GB')
  assert.deepEqual((await importLegacy(FILE)).count, { users: 0, links: 0, visits: 0, styles: 0 })
})
test('needs the new site to be set up first', async () => { await assert.rejects(importLegacy(FILE), /Set up the new site/) })
