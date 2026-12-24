import assert from 'node:assert/strict'
import { before, test } from 'node:test'
import { readConfig } from '../src/config.ts'
import { cleanGtin, cleanUrl, InputError } from '../src/lib/links.ts'
import { fetchPage, isLan, isPrivate } from '../src/lib/web.ts'
import { countryOf } from '../src/lib/geo.ts'
import { isBot, readAgent } from '../src/lib/visits.ts'
import { csv, localPath, parseCsv } from '../src/routes/helpers.ts'
import { fresh, PHONE } from './helpers.ts'
before(fresh)

test('command line options', () => {
  assert.deepEqual(readConfig([], {}), { ...(readConfig([], {}) as object), port: 8080, access: 'public' })
  assert.equal((readConfig(['--lan', '-p', '9000'], {}) as any).access, 'lan'); assert.equal((readConfig(['-p', '9000'], { PORT: '1' }) as any).port, 9000)
  assert.equal((readConfig(['--local'], {}) as any).access, 'local'); assert.throws(() => readConfig(['--port', '99999'], {}), /valid port/); assert.throws(() => readConfig(['--lan', '--local'], {}), /only one/)
})
test('addresses are tidied or refused with a reason', () => {
  assert.equal(cleanUrl('shop.co.uk/menu'), 'https://shop.co.uk/menu'); assert.equal(cleanUrl(' HTTP://a.com '), 'http://a.com/'); assert.equal(cleanUrl('shop.com:8443/x'), 'https://shop.com:8443/x')
  for (const bad of ['', 'javascript:alert(1)', 'data:text/html,x', 'ftp://a.com', 'nonsense', 'https://bank.com@evil.com', 'https://a.com/' + 'x'.repeat(2100)]) assert.throws(() => cleanUrl(bad), InputError, bad)
  assert.throws(() => cleanUrl('https://links.test/abc', ['links.test']), /already one of our/)
})
test('product numbers are checked', () => { assert.equal(cleanGtin('9506000134352'), '09506000134352'); assert.equal(cleanGtin('5 012345 678900'), '05012345678900'); assert.equal(cleanGtin(''), ''); assert.throws(() => cleanGtin('9506000134353'), /typo/); assert.throws(() => cleanGtin('123'), /digits/) })
test('private networks are recognised', () => {
  for (const ip of ['127.0.0.1', '10.1.1.1', '192.168.1.1', '169.254.169.254', '::1', 'fd00::1', '::ffff:10.0.0.1', '::ffff:7f00:1', '0.0.0.0', '100.64.0.1']) assert.ok(isPrivate(ip), ip)
  for (const ip of ['8.8.8.8', '2a00:1450::1', '::ffff:8.8.8.8']) assert.ok(!isPrivate(ip), ip)
  assert.ok(isLan('::ffff:192.168.0.9') && isLan('127.0.0.1') && !isLan('81.2.69.142'))
})
test('the link checker will not look inside the network', async () => {
  for (const u of ['http://127.0.0.1:1/', 'http://localhost:1/', 'http://[::1]:1/', 'http://169.254.169.254/', 'http://2130706433/', 'http://[::ffff:127.0.0.1]/']) await assert.rejects(fetchPage(u), { code: 'EPRIVATE' }, u)
})
test('visitors are described, robots are not counted', () => {
  assert.deepEqual(readAgent(PHONE), { device: 'Phone', os: 'iOS', browser: 'Safari' }); assert.ok(isBot('WhatsApp/2.0') && isBot('') && !isBot(PHONE)); assert.equal(countryOf('81.2.69.142'), 'GB'); assert.equal(countryOf('::ffff:81.2.69.142'), 'GB'); assert.equal(countryOf('junk'), '')
})
test('spreadsheets', () => {
  assert.deepEqual(parseCsv('\ufeffurl,title\r\n"https://a.com","Say ""hi"", you"\r\n\r\n'), [['url', 'title'], ['https://a.com', 'Say "hi", you']]); assert.deepEqual(parseCsv('url;title\na;b'), [['url', 'title'], ['a', 'b']])
  assert.match(csv([['=1+1', 'a,b', 5]]), /'=1\+1,"a,b",5/)
})
test('only local redirects after login', () => { for (const p of ['//evil.com', 'https://evil.com', '/\\evil.com', '', undefined]) assert.equal(localPath(p), '/links'); assert.equal(localPath('/links?x=1'), '/links?x=1') })
