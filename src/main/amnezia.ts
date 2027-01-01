// AmneziaWG and plain WireGuard configs of the user's own, and AmneziaVPN's vpn:// keys.
// The tunnel itself is bulldozer-awg.exe's (native/amnezia, amneziawg-go + gVisor netstack):
// it offers a password SOCKS5 port on 127.0.0.1 and sing-box dials that, like Xray's hop.
// A .conf is kept among the servers as one line, `awg://<the .conf in base64url>#<name>`
// (the Android app's form), so it is stored (DPAPI-encrypted with the other servers),
// listed, copied and kitted like any share link. That link carries the private key:
// copying or exporting it shares the key, as on Android.
import { spawn, type ChildProcess } from 'node:child_process'
import { randomBytes, randomUUID } from 'node:crypto'
import { existsSync } from 'node:fs'
import { StringDecoder } from 'node:string_decoder'
import { inflateSync } from 'node:zlib'
import type { AmneziaOptions, ServerProfile } from '../shared/types'

export class AmneziaError extends Error {}
/** Nothing of Amnezia's answered: another way to reach its API may help. */
export class AmneziaUnreachable extends AmneziaError {}

// ---------- strict .conf checking (the Android app's ConfCheck, rule for rule) ----------
//
// A .conf is line-based, so one field with a line break in it could add lines of its own
// (another [Peer] with its own AllowedIPs, say): every field is checked against what it
// may be, and a whole .conf is checked line by line, with exactly one [Peer]. Settings
// only wg-quick uses (PostUp, Table, SaveConfig...) are allowed and never run: nothing
// here or in the helper executes them, the config is re-derived into amneziawg-go's UAPI.

const NUMBERS: Record<string, [number, number]> = {
  jc: [0, 128],
  jmin: [0, 1280],
  jmax: [0, 1280],
  s1: [0, 1500],
  s2: [0, 1500],
  s3: [0, 1500],
  s4: [0, 1500],
  contentpaddingaddition: [0, 65535],
  rekeyaftertime: [0, 1_000_000],
  rekeytimeout: [0, 1_000_000],
  rejectaftertime: [0, 1_000_000],
  keepalivetimeout: [0, 1_000_000],
  maxhandshakeattempts: [0, 100_000]
}
const HEADERS = new Set(['h1', 'h2', 'h3', 'h4'])
const CHAINS = new Set(['i1', 'i2', 'i3', 'i4', 'i5'])
const SWITCHES = new Set(['randomtrailers', 'disablecookies'])
const U32 = 4_294_967_295
const CHAIN = /^(?:\s*<[a-z]{1,3}(?:\s+[0-9A-Za-z]+)?>)+\s*$/
const CHAIN_MAX = 16_384
const KEY = /^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=?$/
const LABEL = /^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$/
const NAME = /^[A-Za-z0-9._-]{1,253}$/

function hasControl(s: string): boolean {
  for (const ch of s) if (ch < ' ' || ch === '\x7f') return true
  return false
}

function field(what: string, v: string): string {
  if (hasControl(v)) throw new AmneziaError(`${what} has a line break or another control character in it`)
  return v.trim()
}

export function checkKey(what: string, v: string): string {
  const t = field(what, v)
  if (!KEY.test(t)) throw new AmneziaError(`${what} isn't a WireGuard key`)
  return t
}

export function isIpv4(s: string): boolean {
  const parts = s.split('.')
  return parts.length === 4 && parts.every((p) => p.length >= 1 && p.length <= 3 && /^\d+$/.test(p) && Number(p) <= 255 && (p.length === 1 || p[0] !== '0'))
}

export function isIpv6(s: string): boolean {
  if (!s || s.length > 45 || !s.includes(':')) return false
  let t = s
  const lastColon = t.lastIndexOf(':')
  if (t.slice(lastColon + 1).includes('.')) {
    if (!isIpv4(t.slice(lastColon + 1))) return false
    t = t.slice(0, lastColon + 1) + '0:0'
  }
  const double = t.indexOf('::')
  if (double >= 0 && t.indexOf('::', double + 1) >= 0) return false
  if (t.startsWith(':') && !t.startsWith('::')) return false
  if (t.endsWith(':') && !t.endsWith('::')) return false
  const groups = t.split(':')
  const filled = groups.filter((g) => g !== '')
  if (filled.some((g) => g.length > 4 || !/^[0-9a-fA-F]+$/.test(g))) return false
  return double >= 0 ? filled.length <= 7 : groups.length === 8 && filled.length === 8
}

export const isIp = (s: string): boolean => isIpv4(s) || isIpv6(s)

/** A host name (letters, digits, hyphens; dots between labels) or an IP address. */
export function isHost(s: string): boolean {
  if (isIp(s)) return true
  const t = s.endsWith('.') ? s.slice(0, -1) : s
  if (!t || !NAME.test(t)) return false
  const labels = t.split('.')
  // All digits and dots, but no IPv4 address: a mistake, not a name.
  if (labels.every((l) => /^\d+$/.test(l))) return false
  return labels.every((l) => LABEL.test(l))
}

function isCidr(s: string): boolean {
  const slash = s.indexOf('/')
  const ip = slash >= 0 ? s.slice(0, slash) : s
  let bits: number | undefined
  if (slash >= 0) {
    const b = s.slice(slash + 1)
    if (!b || b.length > 3 || !/^\d+$/.test(b)) return false
    bits = Number(b)
  }
  if (isIpv4(ip)) return bits === undefined || (bits >= 0 && bits <= 32)
  if (isIpv6(ip)) return bits === undefined || (bits >= 0 && bits <= 128)
  return false
}

export function checkCidrList(what: string, v: string): string[] {
  const items = field(what, v)
    .split(',')
    .map((x) => x.trim())
    .filter(Boolean)
  if (!items.length) throw new AmneziaError(`${what} is empty`)
  for (const i of items) if (!isCidr(i)) throw new AmneziaError(`${what} has "${i.slice(0, 60)}", which isn't an address or range`)
  return items
}

export function checkHost(what: string, v: string): string {
  const t = field(what, v).replace(/^\[/, '').replace(/\]$/, '')
  if (!isHost(t)) throw new AmneziaError(`${what} "${t.slice(0, 60)}" isn't a host name or IP address`)
  return t
}

export function checkPort(what: string, v: string): number {
  const t = field(what, v)
  const n = /^\d+$/.test(t) ? Number(t) : NaN
  if (!(n >= 1 && n <= 65535)) throw new AmneziaError(`${what} isn't a port (1-65535)`)
  return n
}

function number(what: string, v: string, range: [number, number]): number {
  const t = v.trim()
  if (!t || t.length > 10 || !/^\d+$/.test(t)) throw new AmneziaError(`${what} "${v.slice(0, 30)}" isn't a number`)
  const n = Number(t)
  if (n < range[0] || n > range[1]) throw new AmneziaError(`${what} ${n} is out of range (${range[0]}-${range[1]})`)
  return n
}

function numberOrRange(what: string, v: string, range: [number, number]): void {
  const t = v.replace(/ /g, '')
  const dash = t.indexOf('-')
  if (dash >= 0) {
    const a = number(what, t.slice(0, dash), range)
    const b = number(what, t.slice(dash + 1), range)
    if (b < a) throw new AmneziaError(`${what} "${t}" is a range that ends before it starts`)
  } else {
    number(what, t, range)
  }
}

/** One of AmneziaWG's own settings, by its name in lower case. Unknown names are refused. */
export function checkAwgSetting(name: string, v: string): string {
  const k = name.toLowerCase()
  const t = field(name, v)
  if (k in NUMBERS) {
    // Jc, Jmin, Jmax and S1-S4 are single numbers; AWG 3's own settings may be ranges ("0-32").
    if (k.length <= 4) number(name, t, NUMBERS[k])
    else numberOrRange(name, t, NUMBERS[k])
  } else if (HEADERS.has(k)) numberOrRange(name, t, [0, U32])
  else if (CHAINS.has(k)) {
    if (t.length > CHAIN_MAX || !CHAIN.test(t)) throw new AmneziaError(`${name} isn't an AmneziaWG tag chain`)
  } else if (SWITCHES.has(k)) {
    if (!['true', 'false', '1', '0', 't', 'f'].includes(t.toLowerCase())) throw new AmneziaError(`${name} isn't true or false`)
  } else if (k === 'headerprotectionkey') checkKey(name, t)
  else throw new AmneziaError(`${name} isn't an AmneziaWG setting`)
  return t
}

export function isAwgSetting(name: string): boolean {
  const k = name.toLowerCase()
  return k in NUMBERS || HEADERS.has(k) || CHAINS.has(k) || SWITCHES.has(k) || k === 'headerprotectionkey'
}

export function checkKeepalive(v: string): string {
  const t = field('PersistentKeepalive', v)
  if (t.toLowerCase() === 'off') return t
  numberOrRange('PersistentKeepalive', t, [0, 65535])
  return t
}

export const checkMtu = (v: string): number => number('MTU', field('MTU', v), [576, 9000])

function checkDns(v: string): string[] {
  const items = field('DNS', v)
    .split(',')
    .map((x) => x.trim())
    .filter(Boolean)
  for (const i of items) if (!isIp(i) && !isHost(i)) throw new AmneziaError(`DNS has "${i.slice(0, 60)}", which isn't an address or a domain`)
  return items
}

export interface ConfSummary {
  amnezia: boolean
  host: string
  port: number
  addresses: string[]
  allowedIps: string[]
}

/** Checks a whole .conf; returns what it says, for the user to see before it is used. */
export function checkConf(text: string): ConfSummary {
  for (const ch of text) {
    if ((ch < ' ' && ch !== '\n' && ch !== '\r' && ch !== '\t') || ch === '\x7f') throw new AmneziaError('This config has control characters in it')
  }
  if (text.length > 256 * 1024) throw new AmneziaError('This config is too large')
  let section = ''
  let interfaces = 0
  let peers = 0
  const iface = new Map<string, string>()
  const peer = new Map<string, string>()
  for (const raw of text.split(/\r\n|\r|\n/)) {
    const line = raw.split('#')[0].trim()
    if (!line || line.startsWith(';')) continue
    if (line.startsWith('[') && line.endsWith(']')) {
      section = line.slice(1, -1).trim().toLowerCase()
      if (section === 'interface') {
        if (++interfaces > 1) throw new AmneziaError('This config has more than one [Interface]')
      } else if (section === 'peer') {
        if (++peers > 1) throw new AmneziaError('This config has more than one [Peer]; only one server per config is supported')
      } else throw new AmneziaError(`This config has an unknown section [${section.slice(0, 30)}]`)
      continue
    }
    const eq = line.indexOf('=')
    if (eq < 0) throw new AmneziaError(`This config has a line that isn't a setting: "${line.slice(0, 60)}"`)
    const key = line.slice(0, eq).trim().toLowerCase()
    const value = line.slice(eq + 1).trim()
    if (!key) throw new AmneziaError('This config has a setting without a name')
    const into = section === 'interface' ? iface : section === 'peer' ? peer : undefined
    if (!into) throw new AmneziaError('This config has settings before [Interface]')
    // wg-quick takes several Address, DNS and AllowedIPs lines; any other setting is given once.
    if (into.has(key)) {
      if (!['address', 'dns', 'allowedips'].includes(key)) throw new AmneziaError(`This config sets ${key} twice`)
      into.set(key, into.get(key) + ', ' + value)
    } else into.set(key, value)
  }
  if (interfaces !== 1) throw new AmneziaError('This config has no [Interface]')
  if (peers !== 1) throw new AmneziaError('This config has no [Peer]')
  const priv = iface.get('privatekey')
  const addr = iface.get('address')
  if (!priv || !addr) throw new AmneziaError('This WireGuard config has no PrivateKey or Address')
  checkKey('PrivateKey', priv)
  const addresses = checkCidrList('Address', addr)
  if (iface.has('dns')) checkDns(iface.get('dns')!)
  if (iface.has('mtu')) checkMtu(iface.get('mtu')!)
  let amnezia = false
  for (const [k, v] of iface) {
    if (isAwgSetting(k)) {
      if (v) checkAwgSetting(k, v)
      if (v && v !== '0' && v.toLowerCase() !== 'false') amnezia = true
    }
  }
  const jmin = iface.get('jmin')
  const jmax = iface.get('jmax')
  if (jmin !== undefined && jmax !== undefined && /^\d+$/.test(jmin) && /^\d+$/.test(jmax) && Number(jmax) !== 0 && Number(jmin) > Number(jmax)) {
    throw new AmneziaError('Jmin is larger than Jmax')
  }
  const pub = peer.get('publickey')
  if (!pub) throw new AmneziaError('This WireGuard config has no [Peer] PublicKey')
  checkKey('PublicKey', pub)
  if (peer.has('presharedkey')) checkKey('PresharedKey', peer.get('presharedkey')!)
  const endpoint = peer.get('endpoint')
  if (!endpoint) throw new AmneziaError('This WireGuard config has no Endpoint')
  const colon = endpoint.lastIndexOf(':')
  const hostText = colon >= 0 ? endpoint.slice(0, colon) : ''
  if (!hostText) throw new AmneziaError("This WireGuard config's Endpoint has no port")
  const portText = endpoint.slice(colon + 1)
  const port = /^\d+$/.test(portText) ? Number(portText) : NaN
  if (!(port >= 1 && port <= 65535)) throw new AmneziaError("This WireGuard config's Endpoint has no port")
  // An IPv6 address needs its brackets, else its own colons would be read as the port.
  if (hostText.includes(':') && !(hostText.startsWith('[') && hostText.endsWith(']'))) {
    throw new AmneziaError("This WireGuard config's Endpoint needs [ ] around an IPv6 address")
  }
  const host = checkHost('Endpoint', hostText)
  const allowedIps = peer.has('allowedips') ? checkCidrList('AllowedIPs', peer.get('allowedips')!) : ['0.0.0.0/0', '::/0']
  if (peer.has('persistentkeepalive')) checkKeepalive(peer.get('persistentkeepalive')!)
  return { amnezia, host, port, addresses, allowedIps }
}

// ---------- the awg:// link form ----------

export const AMNEZIA_SCHEME = 'awg://'
export const VPN_KEY_PREFIX = 'vpn://'

const INTERFACE_RE = /^\s*\[Interface\]\s*$/im
const PEER_RE = /^\s*\[Peer\]\s*$/im

/** Whether the text is a WireGuard or AmneziaWG .conf rather than share links. */
export const isConf = (text: string): boolean => INTERFACE_RE.test(text) && PEER_RE.test(text)

/** The .conf as a link; `name` is the server's name, else its address is. */
export function confToLink(conf: string, name?: string): string {
  const body = Buffer.from(conf.trim().replace(/\r\n/g, '\n'), 'utf8').toString('base64url')
  const named = name?.trim()
  return AMNEZIA_SCHEME + body + (named ? '#' + encodeURIComponent(named) : '')
}

/** The .conf a link holds. */
export function confOfLink(link: string): string {
  const body = link.trim().slice(link.indexOf('://') + 3).split('#')[0]
  try {
    const conf = Buffer.from(body.replace(/\s+/g, ''), 'base64url').toString('utf8')
    if (!conf) throw new Error('empty')
    return conf
  } catch {
    throw new AmneziaError("This AmneziaWG config can't be read")
  }
}

export const isAmnezia = (s: ServerProfile): boolean => s.engine === 'amnezia'

/** The link as a server for the list; sing-box reaches it on the helper's port, made at connect time. */
export function amneziaServerFromLink(link: string): ServerProfile {
  const conf = confOfLink(link)
  // Every line and value is checked, with exactly one [Peer]: the .conf goes to the helper as it is.
  const checked = checkConf(conf)
  const hash = link.indexOf('#')
  let name = ''
  if (hash >= 0) {
    try {
      name = decodeURIComponent(link.slice(hash + 1).replace(/\+/g, '%20')).trim()
    } catch {
      name = link.slice(hash + 1).trim()
    }
  }
  const amnezia: AmneziaOptions = { conf, amnezia: checked.amnezia }
  return {
    id: randomUUID(),
    name: name || `${checked.host}:${checked.port}`,
    protocol: checked.amnezia ? 'amneziawg' : 'wireguard',
    server: checked.host,
    port: checked.port,
    link,
    // Only says where the server is; the real hop is made at connect time.
    outbound: { type: checked.amnezia ? 'amneziawg' : 'wireguard', server: checked.host, server_port: checked.port },
    engine: 'amnezia',
    amnezia
  }
}

/** What a .conf will use, in one line, for the user to see when it is added. */
export function confSummary(conf: string): string {
  const c = checkConf(conf.trim().replace(/\r\n/g, '\n'))
  const server = c.host.includes(':') ? `[${c.host}]:${c.port}` : `${c.host}:${c.port}`
  return `${c.amnezia ? 'AmneziaWG' : 'WireGuard'} · ${server} · ${c.addresses.join(', ')} · AllowedIPs ${c.allowedIps.join(', ')}`
}

/** The server's .conf, checked again at every use (the stored link is the source of truth). */
export function confOfServer(s: ServerProfile): string {
  const conf = s.amnezia?.conf ?? confOfLink(s.link)
  checkConf(conf)
  return conf
}

/** The same .conf with its endpoint pinned to an already-resolved address (see Core.pinServer). */
export function confWithEndpoint(conf: string, ip: string, port: number): string {
  const endpoint = ip.includes(':') ? `[${ip}]:${port}` : `${ip}:${port}`
  let inPeer = false
  const out = conf.split('\n').map((line) => {
    const bare = line.split('#')[0].trim()
    if (/^\[.*\]$/.test(bare)) inPeer = bare.toLowerCase() === '[peer]'
    if (inPeer && /^endpoint\s*=/i.test(bare)) return `Endpoint = ${endpoint}`
    return line
  })
  const text = out.join('\n')
  checkConf(text)
  return text
}

// ---------- vpn:// keys: decoding and self-hosted containers ----------

type Json = Record<string, unknown>

const AWG_KEYS = [
  'Jc', 'Jmin', 'Jmax', 'S1', 'S2', 'S3', 'S4', 'H1', 'H2', 'H3', 'H4', 'I1', 'I2', 'I3', 'I4', 'I5',
  'HeaderProtectionKey', 'ContentPaddingAddition', 'RekeyAfterTime', 'RekeyTimeout', 'RejectAfterTime',
  'KeepaliveTimeout', 'MaxHandshakeAttempts', 'RandomTrailers', 'DisableCookies'
]
const CONTAINERS: Record<string, string> = { 'amnezia-awg': 'awg', 'amnezia-awg2': 'awg', 'amnezia-wireguard': 'wireguard' }
const PRIVATE_KEY_PLACEHOLDER = '$WIREGUARD_CLIENT_PRIVATE_KEY'

export const isVpnKey = (text: string): boolean => text.trim().toLowerCase().startsWith(VPN_KEY_PREFIX)

/** Undoes Qt's qCompress (four bytes of length, then zlib), or plain zlib; anything else as it is. */
function unpack(bytes: Buffer): Buffer {
  for (const from of [4, 0]) {
    if (bytes.length <= from) continue
    try {
      const out = inflateSync(bytes.subarray(from), { maxOutputLength: 4 << 20 })
      return out
    } catch {
      // not zlib from there
    }
  }
  return bytes
}

/** The JSON a vpn:// key holds. */
export function decodeVpnKey(text: string): Json {
  let body = text.trim()
  if (body.toLowerCase().startsWith(VPN_KEY_PREFIX)) body = body.slice(VPN_KEY_PREFIX.length).trim()
  let raw: Buffer
  if (body.startsWith('{')) raw = Buffer.from(body, 'utf8')
  else {
    const b64 = body.split('#')[0].replace(/\s+/g, '')
    if (!/^[A-Za-z0-9+/=_-]+$/.test(b64)) throw new AmneziaError("This vpn:// key isn't base64")
    raw = unpack(Buffer.from(b64, 'base64url'))
  }
  try {
    const parsed = JSON.parse(raw.toString('utf8')) as unknown
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('not an object')
    return parsed as Json
  } catch {
    throw new AmneziaError('This vpn:// key holds no AmneziaVPN config')
  }
}

const asObject = (v: unknown): Json | undefined => (v && typeof v === 'object' && !Array.isArray(v) ? (v as Json) : undefined)
const text = (o: Json, k: string): string => {
  const v = o[k]
  if (v === undefined || v === null) return ''
  return typeof v === 'string' ? v.trim() : String(v)
}

/** Whether the key has to ask Amnezia's API (Free/Premium) rather than carry its servers. */
export function vpnKeyNeedsApi(key: Json): boolean {
  return (!!asObject(key.api_config) && !!asObject(key.auth_data)) || (!!text(key, 'api_endpoint') && !!text(key, 'api_key'))
}

export function vpnKeyName(key: Json, server?: Json): string | undefined {
  const names = [text(key, 'name'), server ? text(server, 'name') : '', text(key, 'description'), server ? text(server, 'description') : '', server ? text(server, 'hostName') : '']
  return names.map((n) => n.trim()).find((n) => n && n !== 'null')
}

/** One .conf for each AmneziaWG or WireGuard container that has a client config. */
export function confsFromServerJson(server: Json, privateKey?: string): string[] {
  const containers = Array.isArray(server.containers) ? server.containers : []
  const out: string[] = []
  for (const item of containers) {
    const container = asObject(item)
    if (!container) continue
    const protoName = CONTAINERS[text(container, 'container')]
    if (!protoName) continue
    const proto = asObject(container[protoName])
    if (!proto) continue
    let last = asObject(proto.last_config)
    if (!last && typeof proto.last_config === 'string') {
      try {
        last = asObject(JSON.parse(proto.last_config))
      } catch {
        last = undefined
      }
    }
    if (!last) continue
    const conf = confFromContainer(server, proto, last, privateKey)
    if (conf) out.push(conf)
  }
  return out
}

/** The servers of a self-hosted key, or of the config Amnezia's API sent, as awg:// links. */
export function linksFromServerJson(server: Json, name?: string, privateKey?: string): string[] {
  const confs = confsFromServerJson(server, privateKey)
  return confs.map((conf, i) => {
    const link = confToLink(conf, name ? (confs.length > 1 ? `${name} ${i + 1}` : name) : undefined)
    amneziaServerFromLink(link) // checked once more, whole
    return link
  })
}

function confFromContainer(server: Json, proto: Json, last: Json, privateKey?: string): string | undefined {
  const own = text(last, 'client_priv_key')
  const key = (own && own !== PRIVATE_KEY_PLACEHOLDER ? own : undefined) ?? privateKey
  const dns = [...new Set([text(server, 'dns1'), text(server, 'dns2')].filter((d) => isIp(d)))]
  const host = text(last, 'hostName') || text(server, 'hostName')
  const port = text(last, 'port') || text(proto, 'port')
  const address = text(last, 'client_ip')
  const serverKey = text(last, 'server_pub_key')
  if (!key || !address || !serverKey || !host || !/^\d+$/.test(port)) {
    // A ready .conf, its placeholders filled in as the AmneziaVPN app fills them.
    let native = text(last, 'config')
    if (!isConf(native)) return undefined
    if (native.includes(PRIVATE_KEY_PLACEHOLDER)) {
      if (!key) return undefined
      native = native.split(PRIVATE_KEY_PLACEHOLDER).join(checkKey("the client's private key", key))
    }
    native = native.split('$PRIMARY_DNS').join(dns[0] ?? '1.1.1.1').split('$SECONDARY_DNS').join(dns[1] ?? '1.0.0.1')
    checkConf(native)
    return native
  }
  const allowedRaw = Array.isArray(last.allowed_ips)
    ? last.allowed_ips.map((x) => String(x).trim()).filter(Boolean)
    : text(last, 'allowed_ips').split(',').map((x) => x.trim()).filter(Boolean)
  // Each field is checked before it goes in: a line break in one would add lines of its own
  // to the .conf (another [Peer] with narrower AllowedIPs, say). One bad field refuses the key.
  const lines: string[] = ['[Interface]']
  lines.push(`PrivateKey = ${checkKey("the client's private key", key)}`)
  lines.push(`Address = ${checkCidrList('client_ip', address).join(', ')}`)
  if (dns.length) lines.push(`DNS = ${dns.join(', ')}`)
  if (text(last, 'mtu')) lines.push(`MTU = ${checkMtu(text(last, 'mtu'))}`)
  for (const k of AWG_KEYS) {
    const v = text(last, k) || text(proto, k)
    if (v) lines.push(`${k} = ${checkAwgSetting(k, v)}`)
  }
  lines.push('', '[Peer]')
  lines.push(`PublicKey = ${checkKey('server_pub_key', serverKey)}`)
  if (text(last, 'psk_key')) lines.push(`PresharedKey = ${checkKey('psk_key', text(last, 'psk_key'))}`)
  const checkedHost = checkHost('hostName', host)
  lines.push(`Endpoint = ${checkedHost.includes(':') ? `[${checkedHost}]` : checkedHost}:${checkPort('port', port)}`)
  lines.push(`AllowedIPs = ${checkCidrList('allowed_ips', (allowedRaw.length ? allowedRaw : ['0.0.0.0/0', '::/0']).join(', ')).join(', ')}`)
  const keepalive = text(last, 'persistent_keep_alive')
  if (keepalive && keepalive !== '0') lines.push(`PersistentKeepalive = ${checkKeepalive(keepalive)}`)
  const conf = lines.join('\n') + '\n'
  checkConf(conf)
  return conf
}

/**
 * A self-hosted vpn:// key's servers as awg:// links, offline. Returns undefined when the
 * key is a Free/Premium one that must ask Amnezia's API (see registerVpnKey).
 */
export function selfHostedLinks(keyText: string): string[] | undefined {
  const key = decodeVpnKey(keyText)
  if (vpnKeyNeedsApi(key)) return undefined
  const links = linksFromServerJson(key, vpnKeyName(key))
  if (!links.length) {
    throw new AmneziaError(
      'userName' in key || 'password' in key
        ? "This is a full-access AmneziaVPN key with the server's password; share a connection from AmneziaVPN instead"
        : 'This vpn:// key has no AmneziaWG or WireGuard server'
    )
  }
  return links
}

/** Captcha digits as typed, Persian and Arabic-Indic included, to ASCII. */
export function normalizeCaptchaSolution(s: string): string {
  let out = ''
  for (const ch of s) {
    const code = ch.codePointAt(0)!
    if (code >= 0x30 && code <= 0x39) out += ch
    else if (code >= 0xff10 && code <= 0xff19) out += String(code - 0xff10)
    else if (code >= 0x06f0 && code <= 0x06f9) out += String(code - 0x06f0)
    else if (code >= 0x0660 && code <= 0x0669) out += String(code - 0x0660)
  }
  return out || s.trim()
}

// ---------- the helper process ----------

export interface AmneziaLaunch {
  child: ChildProcess
  user: string
  password: string
}

const PREFIX = 'BULLDOZER-AMNEZIA '

/**
 * The helper's output, line by line. A chunk from a pipe ends wherever it ends, so a line
 * (READY, CONFIG, CAPTCHA — the ones that matter most) can arrive split across two chunks:
 * the tail without its newline is kept and joined to the next chunk instead of being read
 * as a line of its own and lost. One instance per stream, so stdout and stderr never join
 * each other's half-lines. A tail that grows past any real helper line is handed over as
 * it is (and refused by the reader) rather than held in memory without bound.
 */
export class HelperLines {
  private decoder = new StringDecoder('utf8')
  private tail = ''

  feed(chunk: Buffer | string): string[] {
    const text = this.tail + (typeof chunk === 'string' ? chunk : this.decoder.write(chunk))
    const parts = text.split(/\r?\n/)
    this.tail = parts.pop() ?? ''
    if (this.tail.length > 4 * 1024 * 1024) {
      parts.push(this.tail)
      this.tail = ''
    }
    return parts
  }

  /** Whatever is left without a newline when the helper stops: its last line, if any. */
  flush(): string[] {
    const rest = this.tail + this.decoder.end()
    this.tail = ''
    return rest ? [rest] : []
  }
}

/**
 * Starts bulldozer-awg.exe for one server on `port` and resolves once its SOCKS port is
 * offered (READY); the handshake itself may complete later, as on Android, and is reported
 * through onHandshake (false = NOHANDSHAKE: no answer in time, e.g. direct UDP filtered). The .conf goes
 * over stdin, the SOCKS user/password (fresh for this launch) in the environment, never
 * argv. `relayPort` is a local SOCKS port that carries UDP, for the tunnel to run inside.
 */
export function launchAmnezia(
  exe: string | undefined,
  conf: string,
  port: number,
  opts: {
    relayPort?: number
    relayUser?: string
    relayPassword?: string
    log: (text: string, level?: 'info' | 'warn' | 'error') => void
    /** The WireGuard handshake completed (CONNECTED), or none arrived in time (NOHANDSHAKE). */
    onHandshake?: (ok: boolean) => void
  }
): Promise<AmneziaLaunch> {
  if (!exe || !existsSync(exe)) return Promise.reject(new Error('AmneziaWG core (bulldozer-awg.exe) not found; reinstall Bulldozer'))
  checkConf(conf)
  const user = 'bz' + randomBytes(6).toString('hex')
  const password = randomBytes(16).toString('hex')
  const args = ['connect', '--conf', '-', '--port', String(port)]
  if (opts.relayPort) args.push('--relay', `127.0.0.1:${opts.relayPort}`)
  const child = spawn(exe, args, {
    windowsHide: true,
    env: {
      ...process.env,
      BULLDOZER_SOCKS_USER: user,
      BULLDOZER_SOCKS_PASS: password,
      ...(opts.relayUser && opts.relayPassword ? { BULLDOZER_RELAY_USER: opts.relayUser, BULLDOZER_RELAY_PASS: opts.relayPassword } : {})
    }
  })
  child.stdin?.on('error', () => undefined)
  child.stdin?.end(conf)
  return new Promise((resolve, reject) => {
    let settled = false
    let problem = ''
    const feed = (raw: string) => {
      const line = raw.startsWith(PREFIX) ? raw.slice(PREFIX.length) : raw
      if (!line.trim()) return
      if (line.startsWith('READY')) {
        if (!settled) {
          settled = true
          clearTimeout(timer)
          resolve({ child, user, password })
        }
      } else if (line.startsWith('ERROR ')) {
        problem = line.slice(6)
        opts.log(`[amnezia] ${line.slice(0, 300)}`, 'error')
      } else if (line.startsWith('CONNECTED')) {
        opts.log('AmneziaWG: the server answered (handshake done)')
        opts.onHandshake?.(true)
      } else if (line.startsWith('NOHANDSHAKE')) {
        const secs = line.split(' ')[1] || '20'
        opts.log(
          `AmneziaWG: no handshake in ${secs} s — the server isn't answering on this path (direct UDP may be filtered); try a relay (Connection path) or another server`,
          'warn'
        )
        opts.onHandshake?.(false)
      }
      else if (line.startsWith('NOTE ')) opts.log(`AmneziaWG: ${line.slice(5, 300)}`, 'warn')
      else if (line.startsWith('SERVER ')) opts.log(`[amnezia] ${line.slice(0, 300)}`)
      else opts.log(`[amnezia] ${line.slice(0, 300)}`)
    }
    const outLines = new HelperLines()
    const errLines = new HelperLines()
    child.stdout?.on('data', (chunk: Buffer) => outLines.feed(chunk).forEach(feed))
    child.stderr?.on('data', (chunk: Buffer) => errLines.feed(chunk).forEach(feed))
    const timer = setTimeout(() => {
      if (settled) return
      settled = true
      child.kill()
      reject(new Error(`AmneziaWG: ${problem || "it didn't start within 8 seconds"}`.slice(0, 220)))
    }, 8000)
    child.once('error', (e) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      reject(new Error(`AmneziaWG core could not start: ${e.message}`))
    })
    child.once('exit', (code) => {
      clearTimeout(timer)
      // Give the ERROR line a moment to arrive before giving up on it, then read whatever
      // last line arrived without its newline.
      setTimeout(() => {
        outLines.flush().forEach(feed)
        errLines.flush().forEach(feed)
        if (settled) return
        settled = true
        reject(new Error(`AmneziaWG: ${(problem || `the core stopped (exit code ${code})`).slice(0, 200)}`))
      }, 300)
    })
  })
}

export interface AmneziaCaptcha {
  id: string
  /** The picture, as a data: URL for the dialog. */
  image: string
  hint: string
  message: string
  /** Kept in memory only: the retry must reuse the same keypair. */
  privateKey: string
}

export type RegisterOutcome = { links: string[] } | { captcha: AmneziaCaptcha }

/** At most this many captchas wait for an answer at once; the oldest goes first. */
export const PENDING_CAPTCHA_MAX = 8
/** How long a captcha may wait: after this its key and private key are forgotten. */
export const PENDING_CAPTCHA_TTL_MS = 10 * 60_000

/**
 * Captchas waiting for the user, with the key text and generated private key each retry
 * needs — in memory only, never stored or logged. Bounded both ways so they can't pile up
 * (or keep private keys alive) without limit: at most PENDING_CAPTCHA_MAX wait at once,
 * the oldest dropped to make room, and each is forgotten after PENDING_CAPTCHA_TTL_MS
 * whether it was answered or not. Expiry is checked when the store is touched; there is
 * no timer holding the app open for a dialog nobody answered.
 */
export class PendingCaptchas {
  private waiting = new Map<string, { keyText: string; captcha: AmneziaCaptcha; at: number }>()

  constructor(
    private max = PENDING_CAPTCHA_MAX,
    private ttlMs = PENDING_CAPTCHA_TTL_MS
  ) {}

  private prune(now: number): void {
    for (const [id, entry] of this.waiting) if (now - entry.at >= this.ttlMs) this.waiting.delete(id)
  }

  set(id: string, value: { keyText: string; captcha: AmneziaCaptcha }, now = Date.now()): void {
    this.prune(now)
    this.waiting.delete(id)
    while (this.waiting.size >= this.max) {
      const oldest = this.waiting.keys().next().value
      if (oldest === undefined) break
      this.waiting.delete(oldest)
    }
    this.waiting.set(id, { ...value, at: now })
  }

  get(id: string, now = Date.now()): { keyText: string; captcha: AmneziaCaptcha } | undefined {
    this.prune(now)
    const entry = this.waiting.get(id)
    return entry ? { keyText: entry.keyText, captcha: entry.captcha } : undefined
  }

  delete(id: string): void {
    this.waiting.delete(id)
  }

  get size(): number {
    this.prune(Date.now())
    return this.waiting.size
  }
}

/**
 * Asks Amnezia's API for a config for a Free/Premium vpn:// key, through the helper's
 * register command (gateway v2 with its proxy fallback, or legacy v1 with its SSRF
 * guard). The key, and on a captcha retry the generated private key, go over stdin.
 * `viaPort` reaches the API through a local SOCKS port of another way.
 */
export function registerVpnKey(
  exe: string | undefined,
  keyText: string,
  opts: {
    uuid: string
    viaPort?: number
    captcha?: { id: string; privateKey: string; solution: string }
    log: (text: string, level?: 'info' | 'warn' | 'error') => void
  }
): Promise<RegisterOutcome> {
  if (!exe || !existsSync(exe)) return Promise.reject(new AmneziaError('AmneziaWG core (bulldozer-awg.exe) not found; reinstall Bulldozer'))
  const key = decodeVpnKey(keyText)
  const args = ['register', '--key', '-', '--uuid', opts.uuid]
  if (opts.viaPort) args.push('--via', `127.0.0.1:${opts.viaPort}`)
  const input = opts.captcha
    ? JSON.stringify({ vpn_key: keyText.trim(), private_key: opts.captcha.privateKey, captcha_id: opts.captcha.id, captcha_solution: normalizeCaptchaSolution(opts.captcha.solution) })
    : keyText.trim()
  const child = spawn(exe, args, { windowsHide: true })
  child.stdin?.on('error', () => undefined)
  child.stdin?.end(input)
  return new Promise((resolve, reject) => {
    let settled = false
    const done = (fn: () => void) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      fn()
    }
    const timer = setTimeout(() => {
      child.kill()
      done(() => reject(new AmneziaUnreachable("Amnezia's API didn't answer in time")))
    }, 150_000)
    const feed = (raw: string) => {
      if (!raw.startsWith(PREFIX)) return
      const line = raw.slice(PREFIX.length)
      // CONFIG and CAPTCHA carry the generated private key: never into the log.
      if (line.startsWith('CONFIG ')) {
        done(() => {
          try {
            const got = JSON.parse(Buffer.from(line.slice(7), 'base64').toString('utf8')) as { server: Json; private_key: string }
            const links = linksFromServerJson(got.server, vpnKeyName(key, got.server), got.private_key || undefined)
            if (!links.length) reject(new AmneziaError("Amnezia's API sent no AmneziaWG server for this key"))
            else resolve({ links })
          } catch (e) {
            reject(e instanceof Error ? e : new AmneziaError(String(e)))
          }
        })
      } else if (line.startsWith('CAPTCHA ')) {
        done(() => {
          try {
            const c = JSON.parse(Buffer.from(line.slice(8), 'base64').toString('utf8')) as { captcha_id: string; captcha_image: string; hint?: string; message?: string; private_key: string }
            const image = /^[A-Za-z0-9+/=]+$/.test(c.captcha_image ?? '') ? `data:image/png;base64,${c.captcha_image}` : ''
            resolve({ captcha: { id: c.captcha_id, image, hint: c.hint ?? '', message: c.message ?? '', privateKey: c.private_key } })
          } catch (e) {
            reject(e instanceof Error ? e : new AmneziaError(String(e)))
          }
        })
      } else if (line.startsWith('UNREACHABLE ')) done(() => reject(new AmneziaUnreachable(line.slice(12).slice(0, 300))))
      else if (line.startsWith('ERROR ')) done(() => reject(new AmneziaError(line.slice(6).slice(0, 300))))
      else if (line.startsWith('NOTE ')) opts.log(`AmneziaVPN key: ${line.slice(5, 200)}`)
    }
    const outLines = new HelperLines()
    const errLines = new HelperLines()
    child.stdout?.on('data', (chunk: Buffer) => outLines.feed(chunk).forEach(feed))
    child.stderr?.on('data', (chunk: Buffer) => errLines.feed(chunk).forEach(feed))
    child.once('error', (e) => done(() => reject(new AmneziaError(`AmneziaWG core could not start: ${e.message}`))))
    child.once('exit', () => {
      // A result line may still be in flight; give it a moment, read whatever last line
      // arrived without its newline, then say so plainly.
      setTimeout(() => {
        outLines.flush().forEach(feed)
        errLines.flush().forEach(feed)
        done(() => reject(new AmneziaError('The AmneziaWG core stopped without an answer')))
      }, 500)
    })
  })
}
