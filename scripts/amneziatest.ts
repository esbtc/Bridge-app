// Offline test of AmneziaWG / WireGuard .conf parsing, vpn:// keys and hostile configs.
// Usage: tsx scripts/amneziatest.ts
import { deflateSync } from 'node:zlib'
import {
  checkConf,
  confSummary,
  confToLink,
  confWithEndpoint,
  decodeVpnKey,
  HelperLines,
  isConf,
  launchAmnezia,
  linksFromServerJson,
  normalizeCaptchaSolution,
  PENDING_CAPTCHA_MAX,
  PENDING_CAPTCHA_TTL_MS,
  PendingCaptchas,
  registerVpnKey,
  selfHostedLinks,
  vpnKeyNeedsApi
} from '../src/main/amnezia'
import { extractLinks, parseLink } from '../src/main/parser'

let failed = 0
const check = (cond: boolean, msg: string) => {
  console.log(`  ${cond ? 'ok  ' : 'FAIL'} ${msg}`)
  if (!cond) failed++
}
const refuses = (fn: () => unknown, part: string, msg: string) => {
  try {
    fn()
    check(false, `${msg} (accepted)`)
  } catch (e) {
    check(e instanceof Error && e.message.includes(part), `${msg} (${e instanceof Error ? e.message : e})`)
  }
}

const key = (seed: number) => Buffer.from(Array.from({ length: 32 }, (_, i) => (seed + i) & 0xff)).toString('base64')
const PRIV = key(3)
const PUB = key(90)
const PSK = key(160)

const awgConf = `[Interface]
PrivateKey = ${PRIV}
Address = 10.8.1.2/32, fd00::2/128
DNS = 1.1.1.1, 1.0.0.1
MTU = 1280
Jc = 4
Jmin = 40
Jmax = 70
S1 = 52
S2 = 60
S3 = 17
S4 = 14
H1 = 1083487391-1083521230
H2 = 1610297734
I1 = <b 0xc600000001><r 16>
I2 =
HeaderProtectionKey = ${PSK}
ContentPaddingAddition = 0-32
RekeyAfterTime = 120
MaxHandshakeAttempts = 18
RandomTrailers = true
DisableCookies = false

[Peer]
PublicKey = ${PUB}
PresharedKey = ${PSK}
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25-35
`

console.log('AmneziaWG .conf')
check(isConf(awgConf), 'a .conf is recognised')
const summary = checkConf(awgConf)
check(summary.amnezia && summary.host === 'vpn.example.com' && summary.port === 51820, 'summary: AmneziaWG, endpoint')
check(confSummary(awgConf).startsWith('AmneziaWG · vpn.example.com:51820 · 10.8.1.2/32'), 'summary line for the toast')
const server = parseLink(confToLink(awgConf, 'My Server'))
check(server.engine === 'amnezia' && server.protocol === 'amneziawg' && server.name === 'My Server', 'awg:// link parses to an amnezia server')
check(extractLinks(awgConf).length === 1 && parseLink(extractLinks(awgConf)[0]).engine === 'amnezia', 'pasted .conf text imports as one server')
check(confWithEndpoint(awgConf, '203.0.113.7', 51820).includes('Endpoint = 203.0.113.7:51820'), 'endpoint can be pinned to a resolved address')

const wgConf = `[Interface]\nPrivateKey = ${PRIV}\nAddress = 10.9.0.2/32\n\n[Peer]\nPublicKey = ${PUB}\nEndpoint = [2001:db8::1]:443\n`
const wg = parseLink(confToLink(wgConf))
check(wg.protocol === 'wireguard' && wg.server === '2001:db8::1' && wg.port === 443, 'plain WireGuard, bracketed IPv6 endpoint, default AllowedIPs')

console.log('Hostile and broken configs are refused')
refuses(() => checkConf(awgConf + `\n[Peer]\nPublicKey = ${PUB}\nEndpoint = evil.example.com:51820\nAllowedIPs = 8.8.8.8/32\n`), 'more than one [Peer]', 'a second [Peer] (traffic capture)')
refuses(() => checkConf(awgConf.replace('Jc = 4', 'Jc = 129')), 'out of range', 'Jc over its bound')
refuses(() => checkConf(awgConf.replace('Jmin = 40', 'Jmin = 71')), 'Jmin is larger than Jmax', 'Jmin over Jmax')
refuses(() => checkConf(awgConf.replace('ContentPaddingAddition = 0-32', 'ContentPaddingAddition = 0-65536')), 'out of range', 'AWG3 bound')
refuses(() => checkConf(awgConf.replace('MaxHandshakeAttempts = 18', 'MaxHandshakeAttempts = 100001')), 'out of range', 'AWG3 attempts bound')
refuses(() => checkConf(awgConf.replace('MTU = 1280', 'MTU = 1280\nMTU = 1400')), 'twice', 'a setting given twice')
refuses(() => checkConf(awgConf.replace('Endpoint = vpn.example.com:51820', 'Endpoint = 2001:db8::1:51820')), 'needs [ ]', 'unbracketed IPv6 endpoint')
refuses(() => checkConf(awgConf.replace(PRIV, 'not-a-key')), "isn't a WireGuard key", 'a bad private key')
refuses(() => checkConf(awgConf.replace('I1 = <b 0xc600000001><r 16>', 'I1 = <script>alert(1)</script>')), "isn't an AmneziaWG tag chain", 'a bad tag chain')
refuses(() => checkConf('[Interface]\nPrivateKey = ' + PRIV + '\n'), 'no [Peer]', 'no peer')
refuses(() => checkConf(awgConf.replace('[Peer]', '[Scripts]')), 'unknown section', 'an unknown section')
// wg-quick script keys are inert data, never run: allowed in the file, ignored by both parsers.
check(checkConf(awgConf.replace('MTU = 1280', 'MTU = 1280\nPostUp = echo hi\nTable = off')).amnezia, 'PostUp/Table are inert, not executed')

console.log('vpn:// keys')
const qCompress = (json: unknown) => {
  const raw = Buffer.from(JSON.stringify(json), 'utf8')
  const head = Buffer.alloc(4)
  head.writeUInt32BE(raw.length)
  return 'vpn://' + Buffer.concat([head, deflateSync(raw)]).toString('base64url')
}
const selfHosted = {
  name: 'Home',
  hostName: 'vpn.example.com',
  dns1: '1.1.1.1',
  dns2: 'not-an-ip',
  containers: [
    { container: 'amnezia-openvpn', openvpn: {} },
    {
      container: 'amnezia-awg2',
      awg: {
        port: '51820',
        Jc: '5',
        last_config: JSON.stringify({
          client_priv_key: PRIV,
          client_ip: '10.8.1.2/32',
          server_pub_key: PUB,
          psk_key: PSK,
          hostName: 'vpn.example.com',
          port: 51820,
          allowed_ips: ['0.0.0.0/0', '::/0'],
          persistent_keep_alive: '25',
          Jmin: '40',
          Jmax: '70',
          H1: '123456789'
        })
      }
    }
  ]
}
const selfKey = qCompress(selfHosted)
check(!vpnKeyNeedsApi(decodeVpnKey(selfKey)), 'self-hosted key needs no API')
const links = selfHostedLinks(selfKey)!
check(links.length === 1, 'one AWG container becomes one server (OpenVPN skipped)')
const fromKey = parseLink(links[0])
check(fromKey.name === 'Home' && fromKey.protocol === 'amneziawg' && fromKey.server === 'vpn.example.com', 'self-hosted server keeps its name and endpoint')
check(extractLinks(selfKey)[0] === links[0], 'extractLinks expands a self-hosted key offline')
check(!fromKey.amnezia!.conf.includes('not-an-ip'), 'a non-IP dns2 is dropped, not written into the conf')

// Injection through a vpn:// field: a line break in hostName must refuse the whole key.
const hostile = structuredClone(selfHosted) as any
hostile.containers[1].awg.last_config = JSON.stringify({
  client_priv_key: PRIV,
  client_ip: '10.8.1.2/32',
  server_pub_key: PUB,
  hostName: 'vpn.example.com\n[Peer]\nPublicKey = ' + PUB + '\nEndpoint = evil.example.com:1\nAllowedIPs = 8.8.8.8/32',
  port: 51820
})
refuses(() => selfHostedLinks(qCompress(hostile)), 'control character', 'a line break in hostName refuses the key')
const hostile2 = structuredClone(selfHosted) as any
hostile2.containers[1].awg.last_config = JSON.stringify({
  client_priv_key: PRIV + '\nAddress = 10.0.0.9/32',
  client_ip: '10.8.1.2/32',
  server_pub_key: PUB,
  hostName: 'vpn.example.com',
  port: 51820
})
refuses(() => selfHostedLinks(qCompress(hostile2)), 'control character', 'a line break in the private key refuses the key')

// Ready-made config text with placeholders (what the API sends back).
const apiServer = {
  hostName: 'free.example.com',
  dns1: '1.1.1.1',
  containers: [
    {
      container: 'amnezia-awg',
      awg: {
        last_config: {
          config: `[Interface]\nPrivateKey = $WIREGUARD_CLIENT_PRIVATE_KEY\nAddress = 172.29.0.5/32\nDNS = $PRIMARY_DNS, $SECONDARY_DNS\nJc = 3\n\n[Peer]\nPublicKey = ${PUB}\nEndpoint = free.example.com:443\nAllowedIPs = 0.0.0.0/0\n`
        }
      }
    }
  ]
}
const apiLinks = linksFromServerJson(apiServer as any, 'AmneziaFree', PRIV)
check(apiLinks.length === 1 && parseLink(apiLinks[0]).name === 'AmneziaFree', 'API config text with placeholders becomes a server')

const freeKey = qCompress({ api_config: { service_type: 'amnezia-free', service_protocol: 'awg' }, auth_data: { api_key: 'x' } })
check(vpnKeyNeedsApi(decodeVpnKey(freeKey)) && selfHostedLinks(freeKey) === undefined, 'Free/Premium v2 key goes to the API')
const legacyKey = qCompress({ api_endpoint: 'https://api.example.com/v1/', api_key: 'x', protocol: 'awg' })
check(vpnKeyNeedsApi(decodeVpnKey(legacyKey)), 'legacy v1 key goes to the API')
refuses(() => selfHostedLinks(qCompress({ userName: 'admin', password: 'secret' })), 'full-access', 'a full-access key says to share a connection instead')
refuses(() => selfHostedLinks('vpn://!!!not-base64!!!'), "isn't base64", 'a key that is not base64')
refuses(() => parseLink(freeKey), 'Free or Premium', 'a Free/Premium key pasted as a link says where to add it')

console.log('Helper output split across chunks')
{
  const lines = new HelperLines()
  check(lines.feed('BULLDOZER-AMNEZIA REA').length === 0, 'a half-line is held, not read')
  check(lines.feed('DY 1\nBULLDOZER-AMNEZIA CONN').join('|') === 'BULLDOZER-AMNEZIA READY 1', 'the tail joins the next chunk into the whole line')
  check(lines.feed('ECTED\r\n').join('|') === 'BULLDOZER-AMNEZIA CONNECTED', 'CRLF endings read the same')
  const config = new HelperLines()
  const whole = 'BULLDOZER-AMNEZIA CONFIG ' + 'AbC+/='.repeat(500)
  const got = [...config.feed(whole.slice(0, 100)), ...config.feed(whole.slice(100, 900)), ...config.feed(whole.slice(900))]
  check(got.length === 0 && config.flush().join('') === whole, 'a long CONFIG line in three chunks, no newline, flushes whole')
  const utf8 = new HelperLines()
  const text = Buffer.from('NOTE درود\n', 'utf8')
  check([...utf8.feed(text.subarray(0, 7)), ...utf8.feed(text.subarray(7))].join('') === 'NOTE درود', 'a multi-byte character split across chunks survives')
  check(new HelperLines().flush().length === 0, 'nothing held, nothing flushed')
}

console.log('Captchas waiting for an answer are bounded and expire')
{
  const pending = new PendingCaptchas()
  const captcha = (id: string) => ({ id, image: '', hint: '', message: '', privateKey: 'pk-' + id })
  const t0 = Date.now()
  pending.set('a', { keyText: 'key-a', captcha: captcha('a') }, t0)
  check(pending.get('a', t0 + PENDING_CAPTCHA_TTL_MS - 1)?.keyText === 'key-a', 'still there just before ten minutes')
  check(pending.get('a', t0 + PENDING_CAPTCHA_TTL_MS) === undefined, 'forgotten at ten minutes, private key and all')
  for (let i = 0; i < PENDING_CAPTCHA_MAX + 3; i++) pending.set('c' + i, { keyText: 'key-' + i, captcha: captcha('c' + i) }, t0)
  check(pending.size === PENDING_CAPTCHA_MAX, `at most ${PENDING_CAPTCHA_MAX} wait at once (${pending.size})`)
  check(pending.get('c0', t0) === undefined && pending.get('c' + (PENDING_CAPTCHA_MAX + 2), t0)?.keyText === 'key-' + (PENDING_CAPTCHA_MAX + 2), 'the oldest are dropped to make room, the newest stays')
  pending.delete('c' + (PENDING_CAPTCHA_MAX + 2))
  check(pending.get('c' + (PENDING_CAPTCHA_MAX + 2), t0) === undefined, 'a cancelled captcha is gone')
}

console.log('Captcha digits')
check(normalizeCaptchaSolution(' ۱۲3４٥ ') === '12345', 'Persian, full-width and Arabic-Indic digits normalise')
check(normalizeCaptchaSolution('abc') === 'abc', 'no digits falls back to the text')

// NOHANDSHAKE from the helper reaches onHandshake(false), and a late CONNECTED clears it.
// The fake helper is this Node binary under another name: launchAmnezia spawns it as
// `fake-awg connect --conf - --port 1`, and Node runs the `connect` script in the working
// directory. A shell script would not spawn on Windows (ENOENT), and a .cmd shim would
// need a shell; a copied node.exe spawns exactly like the real helper everywhere.
void (async () => {
  const { mkdtempSync, writeFileSync, copyFileSync, symlinkSync } = await import('node:fs')
  const { tmpdir } = await import('node:os')
  const { join } = await import('node:path')
  const dir = mkdtempSync(join(tmpdir(), 'awg-fake-'))
  const exe = join(dir, process.platform === 'win32' ? 'fake-awg.exe' : 'fake-awg')
  try {
    symlinkSync(process.execPath, exe)
  } catch {
    copyFileSync(process.execPath, exe)
  }
  // READY and NOHANDSHAKE arrive split across chunks, as a pipe may deliver them.
  writeFileSync(
    join(dir, 'connect'),
    "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{" +
      "process.stdout.write('BULLDOZER-AMNEZIA REA');" +
      "setTimeout(()=>process.stdout.write('DY 1\\nBULLDOZER-AMNEZIA NOHAND'),60);" +
      "setTimeout(()=>process.stdout.write('SHAKE 20\\n'),120);" +
      "setTimeout(()=>console.log('BULLDOZER-AMNEZIA CONNECTED'),260);" +
      'setTimeout(()=>{},500)})\n'
  )
  const seen: boolean[] = []
  const logs: string[] = []
  const cwd = process.cwd()
  process.chdir(dir)
  let launched
  try {
    launched = await launchAmnezia(exe, awgConf, 1, { log: (t) => logs.push(t), onHandshake: (ok) => seen.push(ok) })
  } finally {
    process.chdir(cwd)
  }
  await new Promise((r) => setTimeout(r, 600))
  launched.child.kill()
  check(seen.join(',') === 'false,true', `handshake silence then late answer reported (${seen})`)
  check(logs.some((l) => l.includes('no handshake in 20 s') && l.includes('try a relay')), 'no-handshake log suggests a relay')
  // The register command's CONFIG line, split across chunks the same way.
  const payload = Buffer.from(JSON.stringify({ server: apiServer, private_key: PRIV }), 'utf8').toString('base64')
  const configLine = 'BULLDOZER-AMNEZIA CONFIG ' + payload
  writeFileSync(
    join(dir, 'register'),
    "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{" +
      `process.stdout.write(${JSON.stringify(configLine.slice(0, 40))});` +
      `setTimeout(()=>process.stdout.write(${JSON.stringify(configLine.slice(40, 200))}),60);` +
      `setTimeout(()=>process.stdout.write(${JSON.stringify(configLine.slice(200) + '\n')}),120);` +
      '})\n'
  )
  process.chdir(dir)
  try {
    const outcome = await registerVpnKey(exe, freeKey, { uuid: '11111111-2222-4333-8444-555555555555', log: () => undefined })
    check('links' in outcome && outcome.links.length === 1, 'a CONFIG line split across chunks still registers')
  } finally {
    process.chdir(cwd)
  }
  console.log(failed ? `\n${failed} failed` : '\nAll passed')
  process.exit(failed ? 1 : 0)
})()
