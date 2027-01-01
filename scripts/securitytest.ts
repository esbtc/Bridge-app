// Offline test of the phase-2 security work: state.json encryption and its safe migration,
// the local proxy password, and the download redirect policy. No Electron, no sing-box, no
// network: the SecretBox is a fake, so this runs anywhere (tsx scripts/securitytest.ts).
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { downloadTo } from '../src/main/download'
import { generateLocalProxyPassword, localProxyUsers } from '../src/main/localproxy'
import { readTextCapped, safeFetch, type SafeFetcher } from '../src/main/safefetch'
import { decodeField, encodeField, unavailableBox, type SecretBox } from '../src/main/secrets'
import { DEFAULT_SETTINGS, Store } from '../src/main/store'
import { buildConfig } from '../src/main/config'

let failed = 0
const check = (cond: boolean, msg: string) => {
  console.log(`  ${cond ? 'ok  ' : 'FAIL'} ${msg}`)
  if (!cond) failed++
}

/** A reversible stand-in for DPAPI: values it made carry its mark, anything else won't open. */
function fakeBox(mark: string): SecretBox {
  return {
    available: true,
    encrypt: (plain) => Buffer.from(mark + plain, 'utf8').toString('base64'),
    decrypt: (cipher) => {
      const text = Buffer.from(cipher, 'base64').toString('utf8')
      if (!text.startsWith(mark)) throw new Error('not mine')
      return text.slice(mark.length)
    }
  }
}

console.log('Field codec')
{
  const box = fakeBox('A:')
  const servers = [{ id: 's1', link: 'vless://secret-uuid@example.com:443' }]
  const encoded = encodeField(servers, box)
  check(typeof encoded === 'string' && encoded.startsWith('enc:v1:') && !encoded.includes('secret-uuid'), 'a sensitive field becomes an opaque string')
  const decoded = decodeField(encoded, box)
  check(decoded.ok && JSON.stringify(decoded.value) === JSON.stringify(servers), 'and comes back exactly')
  check(encodeField(servers, unavailableBox) === servers, 'no box: the value itself, untouched')
  check(encodeField('', box) === '', 'an empty password holds no secret and stays empty')
  check(decodeField(servers, box).ok, 'plaintext from before encryption still reads')
  check(!decodeField(encoded, fakeBox('B:')).ok, "another account's encrypted value does not open")
  check(!decodeField(encoded, unavailableBox).ok, 'and is not dropped when encryption is unavailable')
  const lying: SecretBox = { available: true, encrypt: () => 'x', decrypt: () => 'something else' }
  check(encodeField(servers, lying) === servers, 'a box whose round-trip is not exact leaves plaintext')
  const throwing: SecretBox = {
    available: true,
    encrypt: () => {
      throw new Error('DPAPI said no')
    },
    decrypt: () => ''
  }
  check(encodeField(servers, throwing) === servers, 'a box that throws leaves plaintext')
}

console.log('Store migration')
{
  const dir = mkdtempSync(join(tmpdir(), 'bulldozer-security-'))
  const file = join(dir, 'state.json')
  const plain = {
    servers: [{ id: 's1', name: 'Mine', protocol: 'vless', server: 'example.com', port: 443, link: 'vless://secret-uuid@example.com:443', outbound: { type: 'vless', uuid: 'secret-uuid' } }],
    subscriptions: [{ id: 'sub1', name: 'Panel', url: 'https://panel.example.com/sub/secret-token' }],
    selectedServerId: 's1',
    appRules: [],
    settings: { mixedPort: 2080, lanPassword: 'lan-secret-pw', settingsVersion: 4 }
  }
  writeFileSync(file, JSON.stringify(plain, null, 2))

  // Encryption unavailable: the file is left exactly as it was, to be retried next run.
  const before = readFileSync(file, 'utf8')
  const noBox = new Store(file)
  check(noBox.state.servers[0]?.id === 's1' && noBox.state.settings.lanPassword === 'lan-secret-pw', 'without a box everything still loads')
  check(readFileSync(file, 'utf8') === before, 'and the plaintext file is untouched')

  // First run with a box: plaintext is replaced, non-sensitive parts stay readable.
  const box = fakeBox('A:')
  const migrated = new Store(file, box)
  const onDisk = readFileSync(file, 'utf8')
  check(!onDisk.includes('secret-uuid') && !onDisk.includes('secret-token') && !onDisk.includes('lan-secret-pw'), 'servers, subscription URL and LAN password are encrypted on first run')
  check(onDisk.includes('"mixedPort": 2080'), 'ordinary settings stay readable')
  check(migrated.state.servers[0]?.id === 's1' && migrated.state.settings.lanPassword === 'lan-secret-pw', 'in memory everything is as it was')

  // Next run reads the encrypted file back, exactly.
  const reopened = new Store(file, box)
  check(reopened.state.servers[0]?.link === 'vless://secret-uuid@example.com:443', 'servers survive the round-trip')
  check(reopened.state.subscriptions[0]?.url === 'https://panel.example.com/sub/secret-token', 'subscriptions survive the round-trip')
  check(reopened.state.selectedServerId === 's1', 'the selection survives')

  // The same file under another account (or copied to another PC): nothing opens, nothing is lost.
  const foreign = new Store(file, fakeBox('B:'))
  check(foreign.state.servers.length === 0 && foreign.state.settings.lanPassword === '', 'unreadable values load as empty, not as a crash')
  foreign.update((s) => (s.settings.mixedPort = 3000))
  const kept = readFileSync(file, 'utf8')
  check(kept.includes('enc:v1:') && kept.includes('"mixedPort": 3000'), 'saving something else keeps the unreadable values verbatim')
  const backHome = new Store(file, box)
  check(backHome.state.servers[0]?.id === 's1' && backHome.state.settings.lanPassword === 'lan-secret-pw', 'back under the right account, everything is still there')

  // The user replaces an unreadable part themselves: theirs wins from then on.
  const foreignAgain = new Store(file, fakeBox('B:'))
  foreignAgain.update((s) => s.servers.push({ id: 'new', name: 'New', protocol: 'vless', server: 'x.example.com', port: 443, outbound: {} } as never))
  const replaced = new Store(file, fakeBox('B:'))
  check(replaced.state.servers[0]?.id === 'new', 'a server the user adds replaces the unreadable list')

  rmSync(dir, { recursive: true, force: true })
}

console.log('Encryption that only arrives after start (DPAPI before Electron ready)')
{
  const dir = mkdtempSync(join(tmpdir(), 'bulldozer-security-'))
  const file = join(dir, 'state.json')
  writeFileSync(
    file,
    JSON.stringify({
      servers: [{ id: 's1', name: 'Mine', protocol: 'vless', server: 'example.com', port: 443, link: 'vless://secret-uuid@example.com:443', outbound: {} }],
      subscriptions: [],
      appRules: [],
      settings: { lanPassword: 'lan-secret-pw', settingsVersion: 6 }
    })
  )
  // safeStorage says no until Electron is ready, then yes: the box must be asked again.
  let ready = false
  const lateBox: SecretBox = {
    get available() {
      return ready
    },
    encrypt: fakeBox('A:').encrypt,
    decrypt: fakeBox('A:').decrypt
  }
  const store = new Store(file, lateBox)
  check(!store.encryptionAvailable && store.state.servers[0]?.id === 's1', 'before ready: plaintext loads, encryption reported unavailable')
  check(readFileSync(file, 'utf8').includes('secret-uuid'), 'and the file is still plaintext')
  ready = true
  store.refreshEncryption()
  check(store.encryptionAvailable, 'after ready: encryption reported available')
  check(!readFileSync(file, 'utf8').includes('secret-uuid'), 'refreshEncryption rewrites the secrets encrypted')
  check(store.state.servers[0]?.link === 'vless://secret-uuid@example.com:443', 'and the state survives')
  // A store made before ready over an already-encrypted file reads it back on refresh.
  ready = false
  const early = new Store(file, lateBox)
  check(early.state.servers.length === 0, 'encrypted file before ready loads empty, not lost')
  ready = true
  early.refreshEncryption()
  check(early.state.servers[0]?.id === 's1' && early.state.settings.lanPassword === 'lan-secret-pw', 'refreshEncryption brings the encrypted state back')
  // Pinned behaviour (see the comment on refreshEncryption): still unavailable is a
  // no-op, a second call changes nothing, and another account's values survive a refresh.
  ready = false
  const untouched = readFileSync(file, 'utf8')
  const stillEarly = new Store(file, lateBox)
  stillEarly.refreshEncryption()
  check(readFileSync(file, 'utf8') === untouched && stillEarly.state.servers.length === 0, 'refreshEncryption while unavailable touches neither state nor file')
  ready = true
  early.refreshEncryption()
  check(early.state.servers[0]?.id === 's1' && !readFileSync(file, 'utf8').includes('secret-uuid'), 'refreshEncryption a second time is harmless')
  const foreign = new Store(file, fakeBox('B:'))
  foreign.refreshEncryption()
  const backHome = new Store(file, fakeBox('A:'))
  check(backHome.state.servers[0]?.id === 's1' && backHome.state.settings.lanPassword === 'lan-secret-pw', 'refreshEncryption under another account keeps the unreadable values verbatim')
  rmSync(dir, { recursive: true, force: true })
}

console.log('Local proxy password')
{
  const generated = new Set(Array.from({ length: 200 }, () => generateLocalProxyPassword()))
  check([...generated].every((p) => /^[abcdefghjkmnpqrstuvwxyz23456789]{16}$/.test(p)), 'generated passwords are 16 unambiguous characters')
  check(generated.size > 190, 'and they do not repeat')

  const on = { ...DEFAULT_SETTINGS, localProxyPassword: 'pw1234567890abcd' }
  check(DEFAULT_SETTINGS.localProxyAuth === true, 'the password is on by default')
  for (const mode of ['per-app', 'tun', 'proxy-only'] as const) {
    const users = localProxyUsers({ ...on, mode })
    check(users?.length === 1 && users[0].username === 'bulldozer' && users[0].password === on.localProxyPassword, `asked for in ${mode} mode`)
  }
  check(localProxyUsers({ ...on, mode: 'system-proxy' }) === undefined, 'not asked in System Proxy mode, where Windows cannot send one')
  check(localProxyUsers({ ...on, localProxyAuth: false }) === undefined, 'not asked when the user turned it off')
  check(localProxyUsers({ ...on, localProxyPassword: '' }) === undefined, 'not asked before one is generated')

  // The kept password is one of the encrypted fields.
  const dir = mkdtempSync(join(tmpdir(), 'bulldozer-security-'))
  const file = join(dir, 'state.json')
  const box = fakeBox('A:')
  const store = new Store(file, box)
  store.update((s) => (s.settings.localProxyPassword = 'local-secret-pw'))
  check(!readFileSync(file, 'utf8').includes('local-secret-pw'), 'the kept password is encrypted in state.json')
  check(new Store(file, box).state.settings.localProxyPassword === 'local-secret-pw', 'and reads back exactly')
  rmSync(dir, { recursive: true, force: true })
}

async function redirectPolicy() {
  console.log('Download redirect policy')
  const redirect = (to: string, status = 302) => new Response(null, { status, headers: { location: to } })
  const ok = (body = 'done') => new Response(body, { status: 200 })
  /** A fetcher that answers from a script and remembers what it was asked. */
  const scripted = (answers: ((url: string, init?: RequestInit) => Response)[]) => {
    const seen: { url: string; init?: RequestInit }[] = []
    const get: SafeFetcher = async (url, init) => {
      seen.push({ url, init })
      return answers[Math.min(seen.length - 1, answers.length - 1)](url, init)
    }
    return { get, seen }
  }
  const refused = async (p: Promise<unknown>) => p.then(() => false, () => true)

  const downgrade = scripted([() => redirect('http://panel.example.com/sub')])
  check(await refused(safeFetch(downgrade.get, 'https://panel.example.com/sub')), 'https down to http is refused')
  const upgrade = scripted([() => redirect('https://panel.example.com/sub'), () => ok()])
  check((await safeFetch(upgrade.get, 'http://panel.example.com/sub')).status === 200, 'http up to https is followed')
  const plainHttp = scripted([() => redirect('http://panel.example.com/real'), () => ok()])
  check((await safeFetch(plainHttp.get, 'http://panel.example.com/sub')).status === 200, 'an http panel may still redirect within http')
  check(await refused(safeFetch(scripted([() => ok()]).get, 'file:///etc/passwd')), 'a non-http(s) address is refused')
  const toFile = scripted([() => redirect('file:///etc/passwd')])
  check(await refused(safeFetch(toFile.get, 'https://panel.example.com/sub')), 'a redirect to a non-http(s) address is refused')

  const crossHost = scripted([() => redirect('https://cdn.example.net/file'), () => ok()])
  await safeFetch(crossHost.get, 'https://panel.example.com/sub', {
    headers: { Authorization: 'Bearer secret', Cookie: 'session=secret', Range: 'bytes=10-', 'User-Agent': 'Bulldozer' }
  })
  const second = new Headers(crossHost.seen[1].init?.headers)
  check(!second.has('authorization') && !second.has('cookie') && !second.has('range'), 'credentials and Range stay behind on a cross-host redirect')
  check(second.get('user-agent') === 'Bulldozer', 'ordinary headers travel')
  const sameHost = scripted([() => redirect('/real'), () => ok()])
  await safeFetch(sameHost.get, 'https://panel.example.com/sub', { headers: { Authorization: 'Bearer secret' } })
  check(sameHost.seen[1].url === 'https://panel.example.com/real', 'a relative redirect resolves against the current address')
  check(new Headers(sameHost.seen[1].init?.headers).get('authorization') === 'Bearer secret', 'and keeps its headers on the same host')

  const loop = scripted([() => redirect('https://panel.example.com/again')])
  check(await refused(safeFetch(loop.get, 'https://panel.example.com/sub')), 'an endless redirect chain is refused')
  check(loop.seen.length === 6, 'after five hops, not forever')
  const five = scripted([...Array.from({ length: 5 }, (_, i) => () => redirect(`https://panel.example.com/${i}`)), () => ok()])
  check((await safeFetch(five.get, 'https://panel.example.com/sub')).status === 200, 'five hops still get through')

  const seeOther = scripted([() => redirect('https://panel.example.com/done', 303), () => ok()])
  await safeFetch(seeOther.get, 'https://panel.example.com/ask', { method: 'POST', body: 'x=1', headers: { 'Content-Type': 'application/x-www-form-urlencoded' } })
  check(seeOther.seen[1].init?.method === 'GET' && !seeOther.seen[1].init?.body, '303 continues as a plain GET')
  const keepPost = scripted([() => redirect('https://panel.example.com/ask2', 307), () => ok()])
  await safeFetch(keepPost.get, 'https://panel.example.com/ask', { method: 'POST', body: 'x=1' })
  check(keepPost.seen[1].init?.method === 'POST' && keepPost.seen[1].init?.body === 'x=1', '307 keeps the method and body')

  check((await readTextCapped(ok('hello'), 1024)) === 'hello', 'a body under the cap reads whole')
  check(await refused(readTextCapped(ok('x'.repeat(2048)), 1024)), 'a body over the cap is refused')
  const declared = new Response('small', { status: 200, headers: { 'content-length': '999999999' } })
  check(await refused(readTextCapped(declared, 1024)), 'a declared size over the cap is refused up front')

  const dir = mkdtempSync(join(tmpdir(), 'bulldozer-security-'))
  const file = join(dir, 'installer.exe')
  const endless: SafeFetcher = async () => ok('x'.repeat(4096))
  check(await refused(downloadTo('https://example.com/setup.exe', file, endless, { size: 1024 })), 'an installer bigger than its published size is refused mid-download')
  rmSync(dir, { recursive: true, force: true })
}


console.log('Favorites and IP keys at rest')
{
  const dir = mkdtempSync(join(tmpdir(), 'bulldozer-security-'))
  const file = join(dir, 'state.json')
  const box = fakeBox('A:')
  const store = new Store(file, box)
  store.update((s) => {
    s.favorites = [{ id: 'f1', name: 'Public 1', kind: 'pool', link: 'vless://secret-uuid@example.com:443', savedAt: 1 }]
    s.settings.ipKeys = { ipapiIs: 'ipapi-secret', ipqs: 'ipqs-secret', scamalytics: 'user:scam-secret', ip2location: 'ip2-secret' }
  })
  const onDisk = readFileSync(file, 'utf8')
  check(!onDisk.includes('secret-uuid') && !onDisk.includes('ipapi-secret') && !onDisk.includes('ipqs-secret') && !onDisk.includes('scam-secret') && !onDisk.includes('ip2-secret'), 'a favorite config and the IP keys are encrypted in state.json')
  const reopened = new Store(file, box)
  check(reopened.state.favorites?.[0]?.link === 'vless://secret-uuid@example.com:443' && reopened.state.settings.ipKeys.ipqs === 'ipqs-secret', 'and read back exactly')
  // Another account: unreadable, kept verbatim, and an empty save does not replace them.
  const foreign = new Store(file, fakeBox('B:'))
  check((foreign.state.favorites ?? []).length === 0 && foreign.state.settings.ipKeys.ipqs === '', 'unreadable favorites and keys load as empty')
  foreign.update((s) => (s.settings.mixedPort = 3001))
  const backHome = new Store(file, box)
  check(backHome.state.favorites?.[0]?.id === 'f1' && backHome.state.settings.ipKeys.ipapiIs === 'ipapi-secret', 'saving something else keeps them verbatim')
  rmSync(dir, { recursive: true, force: true })
}

console.log('The ipcheck.ing window port')
{
  const dir = mkdtempSync(join(tmpdir(), 'bulldozer-security-'))
  const server = { id: 's1', name: 'Mine', protocol: 'vless', server: 'example.com', port: 443, link: 'vless://x@example.com:443', outbound: { type: 'vless', server: 'example.com', server_port: 443, uuid: 'x' } } as never
  const config = buildConfig({
    server,
    settings: { ...DEFAULT_SETTINGS, mode: 'per-app' },
    appRules: [],
    clashApi: { port: 19090, secret: 'x' },
    appRulesDir: join(dir, 'app-rules'),
    ipcheck: { port: 19096, user: 'bulldozer-ipcheck', password: 'window-password' }
  }) as { inbounds: Record<string, unknown>[]; route: { rules: Record<string, unknown>[] } }
  const inbound = config.inbounds.find((i) => i.tag === 'ipcheck-in')
  check(inbound?.listen === '127.0.0.1' && inbound?.listen_port === 19096 && JSON.stringify(inbound?.users).includes('window-password'), 'loopback only, with its own password')
  const ruleAt = config.route.rules.findIndex((r) => JSON.stringify(r.inbound) === '["ipcheck-in"]')
  const privateAt = config.route.rules.findIndex((r) => r.ip_is_private === true)
  check(ruleAt >= 0 && config.route.rules[ruleAt].outbound === 'proxy' && ruleAt < privateAt, 'always routed to the VPN, before the private-address rule')
  rmSync(dir, { recursive: true, force: true })
}

void redirectPolicy().then(() => {
  console.log(failed ? `\n${failed} failed` : '\nAll passed')
  process.exit(failed ? 1 : 0)
})
