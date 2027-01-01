// Free configs from public lists on GitHub. Nobody vouches for these servers, so everything in a
// list is treated as hostile input: only ordinary proxy links are read, nothing that would leave
// the traffic readable on the way is kept, and the names in the lists are never shown.
import { isIP } from 'node:net'
import { extractLinks, parseLink } from './parser'
import { needsRelay, type XrayOutbound } from './xray'
import { publicScore, rankedPublicExits, type PublicMeasured } from '../shared/publicscore'
import type { ServerProfile } from '../shared/types'

/** How many configs are tested on the user's network each time. */
export const PUBLIC_TEST_MAX = 400
/** How many of those that answer get a quick try of real traffic, a few at a time. */
export const PUBLIC_SAMPLE_MAX = 36
export const PUBLIC_SAMPLE_WORKERS = 5
export const PUBLIC_SAMPLE_BYTES = 1_000_000
export const PUBLIC_SAMPLE_MS = 2500
/** How many of those are watched for a while, several at once, and then get a proper reading with the line to themselves. */
export const PUBLIC_MEASURE_MAX = 16
export const PUBLIC_MEASURE_BYTES = 4_000_000
export const PUBLIC_MEASURE_MS = 4000
/** The upload each of those makes; one that can't send it in this time counts as held back. */
export const PUBLIC_UP_BYTES = 1_500_000
export const PUBLIC_UP_MS = 6000
export const PUBLIC_WATCH_WORKERS = 8
export const PUBLIC_WATCH_MS = 10_000
/** One that loses more of its requests than this isn't handed to anyone. */
export const PUBLIC_LOST_MAX = 0.3
/** How many are kept: public configs die by the day, so most of these are spares. */
export const PUBLIC_KEEP = 12
/**
 * The Public exits pool keeps a few more than the Free configs: room for country diversity
 * (see keepDiverse) and for a targeted country search's exits, without the best exit for
 * "any country" getting any worse — ranking still puts it first.
 */
export const PUBLIC_POOL_KEEP = 16
/** A targeted search for one country tests at most this many of its configs. */
export const PUBLIC_COUNTRY_TEST_MAX = 100
/** …and keeps at most this many exits of that country in the pool. */
export const PUBLIC_COUNTRY_KEEP = 12
/** Fewer kept exits than this for the chosen country, and a targeted search runs. */
export const PUBLIC_COUNTRY_MIN = 3
/** A ping worse than this makes pages crawl whatever the speed, so it isn't worth a try. */
const SLOW_PING_MS = 1500
/** Share of the tests that goes to TLS and Reality, which get through filtering most often. */
const STRONG_SHARE = 0.8
/** More than this from one list is ignored. */
const MAX_LINKS_PER_LIST = 5000
/**
 * Anti-flood caps, as on Android: at most this many configs from one host, and from one subnet
 * (/24, or IPv6 /64), are ever taken from the lists. One operator flooding a list buys no more
 * of the pool than that, however many configs they publish.
 */
export const PUBLIC_MAX_PER_HOST = 4
export const PUBLIC_MAX_PER_SUBNET = 8
/** At most this many kept (ready) exits leave from one /24 (or /64): spares from one range are one operator's. */
export const PUBLIC_MAX_READY_PER_SUBNET = 2
/**
 * A downloaded set of lists is trusted only when it still holds a real list: at least this many
 * usable configs, and at least a quarter of what the last accepted download held. A truncated
 * or replaced answer must not wipe out the configs already kept (Android's list guard).
 */
export const PUBLIC_MIN_LIST = 50

const SOURCES = [
  { repo: 'barry-far/V2ray-Config', path: 'Splitted-By-Protocol/vless.txt' },
  { repo: 'barry-far/V2ray-Config', path: 'Splitted-By-Protocol/trojan.txt' },
  { repo: 'Danialsamadi/v2go', path: 'Sub1.txt' },
  { repo: 'Rayan-Config/C-Sub', path: 'configs/proxy.txt' },
  // Gathered from Telegram channels.
  { repo: 'Surfboardv2ray/TGParse', path: 'splitted/mixed' },
  { repo: 'hamedcode/port-based-v2ray-configs', path: 'sub/vless.txt' },
  { repo: 'nyeinkokoaung404/V2ray-Configs', path: 'All_Configs_Sub.txt' },
  { repo: 'mahdibland/V2RayAggregator', branch: 'master', path: 'Eternity.txt' },
  // Rebuilt daily from measurement; sampled 2026-12-31 as the least datacentre-heavy candidate.
  // An ordinary source, no guaranteed share: the gain is diversity, not proven cleanliness.
  { repo: 'morpheusadam/v2ray-config', path: 'subs/bundles/iran.txt' },
  { repo: 'morpheusadam/v2ray-config', path: 'subs/bundles/best.txt' },
  // Iran-specific, rebuilt daily, whole file base64 (extractLinks already unwraps that).
  // Sampled 2026-12-31: ~5,100 links, ~1,240 usable servers no other list here holds.
  { repo: '10ium/base64-encoder', path: 'encoded/10ium_mixed_iran.txt' },
]

const where = ({ repo, branch = 'main', path }: { repo: string; branch?: string; path: string }) => [`https://raw.githubusercontent.com/${repo}/${branch}/${path}`, `https://cdn.jsdelivr.net/gh/${repo}@${branch}/${path}`]

/** Where each list can be downloaded: GitHub, then a CDN for networks where GitHub's file host is filtered. */
export const PUBLIC_SOURCE_LISTS = SOURCES.map(where)
/** The list Bulldozer for Android uses for its public exits (republished every 12 hours). */
export const PUBLIC_ANDROID_LIST = where({ repo: 'justVisiting992/xray-Config-Collector', path: 'mixed_iran.txt' })
/** Share of the whole test budget the Public exits pool gets; Free configs get the rest. */
export const PUBLIC_ANDROID_SHARE = 0.5
/** Bulldozer's own daily lists, already tested by the Bridge-configs repo. They still get tested on the user's network. */
export const PUBLIC_CLEAN_LIST = where({ repo: 'm4hdisa/Bridge-configs', path: 'clean.txt' })
/** Its configs behind Cloudflare's CDN, moved onto a Cloudflare address that answers from Iran (see cloudflarecdn.ts). */
export const PUBLIC_CLOUDFLARE_LIST = where({ repo: 'm4hdisa/Bridge-configs', path: 'cloudflare.txt' })
/**
 * The "Anonymous" list, which Hiddify offers too. It is tested several times over every few hours, but never for
 * speed, and it holds configs Bulldozer refuses, so it goes through the same filters and tests as the rest.
 */
export const PUBLIC_ANONYMOUS_LIST = where({ repo: '4n0nymou3/multi-proxy-config-fetcher', path: 'configs/proxy_configs_tested.txt' })

/**
 * More lists, only for the daily run in Bridge-configs: they are big, and Bulldozer itself shouldn't
 * download them all on a user's line. Most come from patterniha/Free-Configs' sources.
 */
export const COLLECTOR_EXTRA_LISTS = [
  'https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs.txt',
  'https://raw.githubusercontent.com/itsyebekhe/PSG/main/subscriptions/xray/mix',
  // MahsaNG's free lists, one set per operator (MCI, MTN).
  'https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/refs/heads/main/mtn/sub_1.txt',
  'https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/refs/heads/main/mtn/sub_2.txt',
  'https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/refs/heads/main/mtn/sub_3.txt',
  'https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/refs/heads/main/mtn/sub_4.txt',
  'https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/refs/heads/main/mci/sub_1.txt',
  'https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/refs/heads/main/mci/sub_2.txt',
  'https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/refs/heads/main/mci/sub_3.txt',
  'https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/refs/heads/main/mci/sub_4.txt',
  // Lists Derafsh (MIT, Mehinator/Derafsh) found to work best from Iran, and its own tested list.
  'https://raw.githubusercontent.com/Mehinator/Derafsh/main/derafsh_servers.txt',
  'https://raw.githubusercontent.com/mhcfpTopic/config/main/xray_final.txt',
  'https://raw.githubusercontent.com/MohammadBahemmat/V2ray-Collector/main/Tested.txt',
  'https://raw.githubusercontent.com/MohammadBahemmat/V2ray-Collector/main/servers/vless_servers.txt',
  'https://raw.githubusercontent.com/MohammadBahemmat/V2ray-Collector/main/servers/trojan_servers.txt',
  'https://raw.githubusercontent.com/rzashakeri/v2ray-configs/main/configs/all.txt',
  'https://raw.githubusercontent.com/ALIILAPRO/v2rayNG-Config/main/sub.txt',
  'https://raw.githubusercontent.com/kfwle/sub/main/212.txt',
  'https://raw.githubusercontent.com/iampedii/whitedns-sub/refs/heads/main/base64.txt',
  'https://raw.githubusercontent.com/iampedii/whitedns-sub/refs/heads/main/cloudflare-base64.txt',
  'https://raw.githubusercontent.com/4n0nymou3/multi-proxy-config-fetcher/refs/heads/main/configs/proxy_configs_tested.txt',
  'https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY_RAW.txt',
  'https://raw.githubusercontent.com/zieng2/wl/main/vless_universal.txt',
  'https://raw.githubusercontent.com/v2FreeHub/v2hub-configs/refs/heads/main/Sub-AutoUpdate',
  'https://raw.githubusercontent.com/Mahdi0024/ProxyCollector/master/sub/proxies.txt',
  'https://raw.githubusercontent.com/luxxuria/harvester/refs/heads/main/speed_tested.txt',
  'https://raw.githubusercontent.com/barry-far/V2ray-Config/main/All_Configs_Sub.txt',
  'https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/refs/heads/main/all_configs.txt',
  'https://raw.githubusercontent.com/ripaojiedian/freenode/main/sub',
  'https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub',
  'https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/vless',
  'https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt',
  'https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list.txt',
  'https://raw.githubusercontent.com/HnCgs/HomayounConfigs/refs/heads/main/configs.txt'
].map((url) => [url])

/**
 * What makes two configs the same server: the address and port, and behind a CDN also the Host and
 * path, since many different servers share one Cloudflare address.
 */
export function publicKey(s: ServerProfile): string {
  const t = (s.outbound as { transport?: { headers?: { Host?: string }; host?: string; path?: string; service_name?: string } }).transport
  const x = (s.xray as XrayOutbound | undefined)?.streamSettings
  const front = x?.wsSettings ?? x?.httpupgradeSettings ?? x?.xhttpSettings
  const host = t?.headers?.Host ?? t?.host ?? front?.host
  return host ? `${s.server}:${s.port}|${host}|${t?.path ?? t?.service_name ?? front?.path ?? ''}` : `${s.server}:${s.port}`
}

/** The middle value, which one odd reading can't move. */
export function middleOf(values: number[]): number {
  return [...values].sort((a, b) => a - b)[Math.floor((values.length - 1) / 2)]
}

/** Best first, by everything that was measured (see publicScore). */
export function rankPublic<T extends PublicMeasured & { latency: number }>(found: T[]): T[] {
  const score = (f: T) => publicScore({ latency: f.latency, publicConfig: f })
  return [...found].sort((a, b) => score(b) - score(a) || a.latency - b.latency)
}

/**
 * Which of the configs that answered (lowest ping first) get a try of real traffic: the ones already held,
 * then the lowest pings for half of the places, and for the other half an even pick from the rest. The
 * lowest pings are mostly servers behind a CDN that everyone uses, and those are often the slow ones.
 */
export function pickSample(answering: ServerProfile[], latency: Map<string, number>, max: number): ServerProfile[] {
  const held = answering.filter((s) => s.publicConfig).slice(0, Math.floor(max / 2))
  const others = answering.filter((s) => !held.includes(s))
  const near = spreadOut(others, Math.ceil((max - held.length) / 2))
  const far = others.filter((s) => !near.includes(s) && latency.get(s.id)! <= SLOW_PING_MS)
  const places = max - held.length - near.length
  const even = far.length <= places ? far : Array.from({ length: places }, (_, i) => far[Math.floor((i * far.length) / places)])
  const picked = [...held, ...near, ...even]
  return [...picked, ...others.filter((s) => !picked.includes(s))].slice(0, max)
}

/**
 * Downloads every list it can. A list that fails is skipped; no links at all means nothing got
 * through. The two kinds are kept apart from the download on: `poolLinks` is only the Android
 * list (mixed_iran.txt), which alone feeds Public exits; `freeLinks` is every other list, which
 * feeds the Free configs, with any link the Android list also holds taken out of it. `first` is
 * what came from Bulldozer's own daily lists and from Anonymous, tested first within the Free
 * configs' share of the budget.
 */
export async function fetchPublicLinks(get: (url: string) => Promise<string>, log: (text: string) => void, sources = [PUBLIC_CLEAN_LIST, PUBLIC_CLOUDFLARE_LIST, PUBLIC_ANONYMOUS_LIST, PUBLIC_ANDROID_LIST, ...PUBLIC_SOURCE_LISTS]): Promise<{ poolLinks: string[]; freeLinks: string[]; first: { links: string[]; share: number }[] }> {
  const lists = await Promise.all(
    sources.map(async (urls) => {
      for (const url of urls) {
        try {
          const links = extractLinks(await get(url))
          // The Android list is ~20k links and the pool's only source: taking just its first
          // 5,000 would bias the pool to whatever countries happen to sit at the top.
          if (links.length) return links.slice(0, urls === PUBLIC_ANDROID_LIST ? 30_000 : MAX_LINKS_PER_LIST)
        } catch (e) {
          log(`Public configs: ${new URL(url).hostname} didn't answer (${e instanceof Error ? e.message : e})`)
        }
      }
      return []
    })
  )
  const from = (...urls: string[][]) => [...new Set(urls.flatMap((u) => lists[sources.indexOf(u)] ?? []))]
  const poolLinks = from(PUBLIC_ANDROID_LIST)
  const inPool = new Set(poolLinks)
  const freeLinks = [...new Set(lists.flat())].filter((l) => !inPool.has(l))
  // Within the Free configs' half of the budget: Bulldozer's own lists and Anonymous a quarter
  // each of it, the rest of the lists the other half.
  const first = [
    { links: from(PUBLIC_CLEAN_LIST, PUBLIC_CLOUDFLARE_LIST).filter((l) => !inPool.has(l)), share: 0.25 },
    { links: from(PUBLIC_ANONYMOUS_LIST).filter((l) => !inPool.has(l)), share: 0.25 }
  ].filter((g) => g.links.length)
  return { poolLinks, freeLinks, first }
}

/** Addresses on the user's own machine or network, which a list has no business pointing at. */
export function isPrivateAddress(ip: string): boolean {
  const host = ip.replace(/^\[|\]$/g, '')
  if (isIP(host) === 6) {
    const h = host.toLowerCase()
    // IPv4-mapped and IPv4-compatible forms of a private address are the same address.
    const mapped = h.match(/^::(?:ffff:)?(\d+\.\d+\.\d+\.\d+)$/)?.[1]
    if (mapped) return isPrivateAddress(mapped)
    const hexMapped = h.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/)?.slice(1).map((g) => parseInt(g, 16))
    if (hexMapped) return isPrivateAddress(`${hexMapped[0] >> 8}.${hexMapped[0] & 255}.${hexMapped[1] >> 8}.${hexMapped[1] & 255}`)
    const first = parseInt(h.split(':')[0] || '0', 16)
    return h === '::' || h === '::1' || (first >= 0xfe80 && first <= 0xfebf) || (first >= 0xfc00 && first <= 0xfdff) || first >= 0xff00
  }
  if (isIP(host) !== 4) return false
  const [a, b, c] = host.split('.').map(Number)
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && (b === 168 || (b === 0 && c === 0))) ||
    (a === 198 && (b === 18 || b === 19)) ||
    a >= 224
  )
}

/** The /24 of an IPv4 address, the /64 of an IPv6 one, for telling one operator's exits apart; undefined for a name. */
export function subnetOf(host: string): string | undefined {
  const h = host.replace(/^\[|\]$/g, '').toLowerCase()
  if (isIP(h) === 4) return h.split('.').slice(0, 3).join('.')
  if (isIP(h) === 6) {
    const mapped = h.match(/^::(?:ffff:)?(\d+\.\d+\.\d+\.\d+)$/)?.[1]
    if (mapped) return subnetOf(mapped)
    // Expand "::" so the first four groups are really the /64.
    const [left, right] = h.split('::')
    const groups = [...(left ? left.split(':') : []), ...Array.from({ length: 8 - (left ? left.split(':').length : 0) - (right ? right.split(':').length : 0) }, () => '0'), ...(right ? right.split(':') : [])]
    return groups.slice(0, 4).map((g) => parseInt(g || '0', 16).toString(16)).join(':')
  }
  return undefined
}

/**
 * The host a config really goes to, for the anti-flood cap: behind a CDN that is the Host it
 * asks for (many different servers share one CDN address, and one operator's many names on it
 * are still one operator's), otherwise the server address itself.
 */
export function publicHost(s: ServerProfile): string {
  const t = (s.outbound as { transport?: { headers?: { Host?: string }; host?: string } }).transport
  const x = (s.xray as XrayOutbound | undefined)?.streamSettings
  const front = x?.wsSettings ?? x?.httpupgradeSettings ?? x?.xhttpSettings
  return (t?.headers?.Host ?? t?.host ?? front?.host ?? s.server).replace(/^\[|\]$/g, '').toLowerCase()
}

const LOCAL_HOST = /(^|\.)(localhost|local|lan|internal|home|ir)$/i

/** Why a config can't be used, or undefined if it can. */
export function publicRefusal(s: ServerProfile): string | undefined {
  if (s.warp) return 'a WARP config'
  const host = s.server.replace(/^\[|\]$/g, '')
  if (isIP(host) ? isPrivateAddress(host) : LOCAL_HOST.test(host) || !host.includes('.')) return 'a local or Iranian address'
  const o = s.outbound as { tls?: { enabled?: boolean; insecure?: boolean }; security?: string; method?: string }
  if (s.protocol === 'vmess' && /^(none|zero)$/.test(o.security ?? '')) return 'not encrypted'
  if (s.protocol === 'shadowsocks' && /^(none|plain)$/.test(o.method ?? '')) return 'not encrypted'
  const xray = s.xray as XrayOutbound | undefined
  if (o.tls?.insecure || xray?.streamSettings?.tlsSettings?.allowInsecure) return "doesn't check the server's certificate"
  // VLESS and Trojan encrypt nothing themselves: without TLS the network can read the traffic.
  if ((s.protocol === 'vless' || s.protocol === 'trojan') && !o.tls?.enabled && (!xray || needsRelay(xray))) return 'not encrypted'
  return undefined
}

/**
 * `publicRefusal`, with the candidate's hostname actually resolved: a name that doesn't
 * resolve — or resolves to an address on the user's own machine or network — is refused,
 * never waved through for the core to resolve again on its own (where a poisoned or
 * rebound answer could point a public list's config at something local). Fail closed:
 * no answer from the resolver means no connection. An address written out in the link
 * needs no lookup and is judged by `publicRefusal` alone. `resolveHost` returns the
 * address a name resolves to, or undefined when it doesn't.
 */
export async function publicRefusalResolved(
  s: ServerProfile,
  resolveHost: (host: string) => Promise<string | undefined>,
  /** The host the core will really dial, when it differs from the profile's server (Xray). */
  dialHost?: string
): Promise<string | undefined> {
  const refusal = publicRefusal(s)
  if (refusal) return refusal
  const host = (dialHost ?? s.server).replace(/^\[|\]$/g, '')
  if (!host) return "its name doesn't resolve"
  if (isIP(host)) return isPrivateAddress(host) ? 'a local or Iranian address' : undefined
  if (LOCAL_HOST.test(host) || !host.includes('.')) return 'a local or Iranian address'
  let ip: string | undefined
  try {
    ip = await resolveHost(host)
  } catch {
    ip = undefined
  }
  if (!ip || !isIP(ip)) return "its name doesn't resolve"
  if (isPrivateAddress(ip)) return 'a local or Iranian address'
  return undefined
}

/**
 * Takes the first `max` of `servers` (best first) while spreading them out: filtering often hits a
 * whole operator's address range or a whole protocol at once, and the fastest are often neighbours.
 * If that leaves too few, the rest fill up in order.
 */
export function spreadOut(servers: ServerProfile[], max: number): ServerProfile[] {
  const ranges = new Map<string, number>()
  const protocols = new Map<string, number>()
  const picked: ServerProfile[] = []
  for (const s of servers) {
    if (picked.length >= max) break
    const range = isIP(s.server) === 4 ? s.server.split('.').slice(0, 3).join('.') : s.server
    if ((ranges.get(range) ?? 0) >= 2 || (protocols.get(s.protocol) ?? 0) >= Math.ceil(max / 2)) continue
    ranges.set(range, (ranges.get(range) ?? 0) + 1)
    protocols.set(s.protocol, (protocols.get(s.protocol) ?? 0) + 1)
    picked.push(s)
  }
  return [...picked, ...servers.filter((s) => !picked.includes(s))].slice(0, max)
}

function shuffled<T>(items: T[], random: () => number): T[] {
  const a = [...items]
  for (let i = a.length - 1; i > 0; i--) {
    const j = Math.floor(random() * (i + 1))
    ;[a[i], a[j]] = [a[j], a[i]]
  }
  return a
}

/** TLS or Reality, or a protocol built on QUIC. */
function isStrong(s: ServerProfile): boolean {
  return !!(s.outbound as { tls?: { enabled?: boolean } }).tls?.enabled || !!(s.xray as XrayOutbound | undefined)?.streamSettings?.security || s.protocol === 'hysteria2' || s.protocol === 'tuic'
}

/** The anti-flood counters, shared across the lists that go first and the rest. */
interface FloodCaps {
  perHost: Map<string, number>
  perSubnet: Map<string, number>
}

/** Whether this config is within the anti-flood caps; taking it counts it. */
function withinCaps(s: ServerProfile, caps: FloodCaps): boolean {
  const host = publicHost(s)
  if ((caps.perHost.get(host) ?? 0) >= PUBLIC_MAX_PER_HOST) return false
  const subnet = subnetOf(s.server)
  if (subnet && (caps.perSubnet.get(subnet) ?? 0) >= PUBLIC_MAX_PER_SUBNET) return false
  caps.perHost.set(host, (caps.perHost.get(host) ?? 0) + 1)
  if (subnet) caps.perSubnet.set(subnet, (caps.perSubnet.get(subnet) ?? 0) + 1)
  return true
}

/** The configs in these links that could be used at all: parse, pass `publicRefusal`, one per address, within the anti-flood caps. */
function usablePublic(links: string[], skip: Set<string>, caps: FloodCaps): ServerProfile[] {
  const seen = new Set(skip)
  const usable: ServerProfile[] = []
  for (const link of links) {
    if (!/^(vless|vmess|trojan|ss|hysteria2|hy2|tuic):\/\//i.test(link)) continue
    try {
      const s = parseLink(link)
      const key = publicKey(s)
      if (seen.has(key) || publicRefusal(s)) continue
      seen.add(key)
      if (withinCaps(s, caps)) usable.push(s)
    } catch {
      // Lists are full of links that don't parse.
    }
  }
  return usable
}

/**
 * How many usable configs a download holds, counted the same way candidates are picked
 * (refusals, repeats and the anti-flood caps all applied), for the list-replacement guard.
 */
export function countUsablePublic(links: string[]): number {
  return usablePublic(links, new Set(), { perHost: new Map(), perSubnet: new Map() }).length
}

/**
 * Whether a freshly downloaded set of lists may replace what was kept: at least PUBLIC_MIN_LIST
 * usable configs, and at least a quarter of the previous accepted download's usable count.
 * With nothing kept before (`previous` 0 and no configs held) a small list is still taken —
 * Windows has no bundled seed list to fall back on, unlike Android — but it does not become
 * the baseline the next download is judged against unless it passes the guard itself.
 */
export function publicListAccepted(usable: number, previous: number, held: number): boolean {
  if (usable >= PUBLIC_MIN_LIST && (previous === 0 || usable * 4 >= previous)) return true
  return previous === 0 && held === 0 && usable > 0
}


/** Strong transports first (see STRONG_SHARE), the rest after, up to `limit`. */
function pickStrongFirst(usable: ServerProfile[], limit: number): ServerProfile[] {
  const strong = usable.filter(isStrong)
  const rest = usable.filter((s) => !isStrong(s))
  const leading = strong.slice(0, Math.ceil(limit * STRONG_SHARE))
  const others = rest.slice(0, limit - leading.length)
  return [...leading, ...others, ...strong.slice(leading.length)].slice(0, limit)
}

/**
 * Picks which configs to test: one for each address, none that `publicRefusal` turns down and none
 * in `skip` (their publicKey, the ones already held), at random so that each try looks at different ones.
 * The anti-flood caps (PUBLIC_MAX_PER_HOST / PUBLIC_MAX_PER_SUBNET) apply across the whole pick.
 * The lists in `first` take their places before the rest, each up to its share of the budget
 * (together no more than half): filtering can kill a list that looked fine from abroad, and the
 * others are the way out of that. A share is a guarantee, not a cap on the whole pick: a list's
 * configs can still be taken again from the rest.
 */
export function choosePublicCandidates(links: string[], skip: Set<string>, max = PUBLIC_TEST_MAX, random: () => number = Math.random, first: { links: string[]; share: number }[] = []): ServerProfile[] {
  const caps: FloodCaps = { perHost: new Map(), perSubnet: new Map() }
  const pick = (from: string[], held: Set<string>, limit: number): ServerProfile[] => pickStrongFirst(usablePublic(shuffled(from, random), held, caps), limit)
  if (!first.length) return pick(links, skip, max)
  const chosen: ServerProfile[] = []
  const held = new Set(skip)
  for (const group of first) {
    for (const s of pick(group.links, held, Math.floor(max * group.share))) {
      chosen.push(s)
      held.add(publicKey(s))
    }
  }
  return [...chosen, ...pick(links, held, max - chosen.length)]
}

/**
 * The kept exits, best first, with at most PUBLIC_MAX_READY_PER_SUBNET of them leaving from one
 * subnet: spares from one /24 are one operator's, however well they measured. `exitIp` is the
 * address the exit reported; without one its server address stands in. Ones over the cap are
 * dropped, not held back, so the next best from elsewhere takes the place.
 */
export function capReadyPerSubnet<T extends { server: ServerProfile; exitIp?: string }>(found: T[], max: number): T[] {
  const perSubnet = new Map<string, number>()
  const kept: T[] = []
  for (const f of found) {
    if (kept.length >= max) break
    const subnet = subnetOf(f.exitIp ?? f.server.server)
    if (subnet && (perSubnet.get(subnet) ?? 0) >= PUBLIC_MAX_READY_PER_SUBNET) continue
    if (subnet) perSubnet.set(subnet, (perSubnet.get(subnet) ?? 0) + 1)
    kept.push(f)
  }
  return kept
}

/** Country names as list makers write them in config names, for the countries people ask for. */
const COUNTRY_NAMES: Record<string, string[]> = {
  US: ['united states', 'usa', 'america'],
  DE: ['germany', 'deutschland'],
  NL: ['netherlands', 'holland'],
  GB: ['united kingdom', 'britain', 'england'],
  FR: ['france'],
  CA: ['canada'],
  CH: ['switzerland'],
  SE: ['sweden'],
  FI: ['finland'],
  AT: ['austria'],
  PL: ['poland'],
  ES: ['spain'],
  IT: ['italy'],
  TR: ['turkey', 'türkiye', 'turkiye'],
  AE: ['united arab emirates', 'uae', 'dubai'],
  SG: ['singapore'],
  JP: ['japan'],
  AU: ['australia'],
  BR: ['brazil'],
  IN: ['india']
}

/**
 * The country a config's name claims, from its flag emoji or a country name/code in it.
 * Only a hint for picking candidates to test: the exit country that counts is the one
 * measured through the config itself, and a lying name just wastes one test.
 */
export function countryHintOfName(name: string): string | undefined {
  const flag = name.match(/[\u{1F1E6}-\u{1F1FF}]{2}/u)?.[0]
  if (flag) return [...flag].map((c) => String.fromCharCode(c.codePointAt(0)! - 0x1f1e6 + 65)).join('')
  const lower = ` ${name.toLowerCase()} `
  for (const [code, names] of Object.entries(COUNTRY_NAMES)) {
    if (names.some((n) => lower.includes(n))) return code
    if (new RegExp(`[^a-z]${code.toLowerCase()}[^a-z]`).test(lower)) return code
  }
  return undefined
}

/** The country hint in a link's own name (its #fragment), without parsing the whole link. */
export function countryHintOfLink(link: string): string | undefined {
  const hashAt = link.indexOf('#')
  if (hashAt < 0) return undefined
  let name = link.slice(hashAt + 1)
  try {
    name = decodeURIComponent(name)
  } catch {
    // A malformed escape keeps the name as it is; the flag may still be readable.
  }
  return countryHintOfName(name)
}

/**
 * Candidates for a targeted country search: only links whose name claims that country,
 * through the same refusals and anti-flood caps as the general pick, strong transports
 * first. A far country (the US from Iran, ~400 ms) loses every general ranking to nearby
 * ones (~150 ms), so without this its exits are never kept however many the list holds.
 */
export function chooseCountryCandidates(links: string[], skip: Set<string>, country: string, max = PUBLIC_COUNTRY_TEST_MAX, random: () => number = Math.random): ServerProfile[] {
  const claimed = links.filter((l) => countryHintOfLink(l) === country)
  const caps: FloodCaps = { perHost: new Map(), perSubnet: new Map() }
  return pickStrongFirst(usablePublic(shuffled(claimed, random), skip, caps), max)
}

/**
 * Which of the measured exits to keep, best first, with country diversity reserved: the
 * top half overall stays whatever it is, then the best remaining exits of each represented
 * country (up to `perCountry` per country, counting ones already in) take the next places
 * round-robin, then the rest overall. Tradeoff, deliberate: a spare slot may hold a slower
 * far-country exit instead of the next nearby one, so the country picker is not empty for
 * common countries; the best exit overall is never displaced.
 */
export function keepDiverse<T>(ranked: T[], max: number, perCountry = 2, exitOf: (f: T) => string | undefined = (f) => (f as { exit?: string }).exit): T[] {
  const kept: T[] = []
  const take = (f: T) => {
    if (kept.length < max && !kept.includes(f)) kept.push(f)
  }
  ranked.slice(0, Math.ceil(max / 2)).forEach(take)
  const countries = [...new Set(ranked.map(exitOf).filter((c): c is string => !!c))]
  for (let round = 0; round < perCountry; round++) {
    for (const country of countries) {
      if (kept.filter((f) => exitOf(f) === country).length > round) continue
      const next = ranked.find((f) => exitOf(f) === country && !kept.includes(f))
      if (next) take(next)
    }
  }
  ranked.forEach(take)
  return ranked.filter((f) => kept.includes(f))
}

/**
 * Merges a targeted country search's exits into the pool: protected exits (starred, or the
 * one in use) always stay, then the best `countryKeep` of the searched country, then the
 * best of the rest with diversity reserved, up to `max` in all. The worst non-country
 * exits are what a country search replaces.
 */
export function mergePoolExits(existing: ServerProfile[], fresh: ServerProfile[], country: string, protectedLinks: Set<string>, max = PUBLIC_POOL_KEEP, countryKeep = PUBLIC_COUNTRY_KEEP): ServerProfile[] {
  const byLink = new Map<string, ServerProfile>()
  for (const s of [...existing, ...fresh]) byLink.set(s.link, s)
  const ranked = rankedPublicExits([...byLink.values()])
  const kept: ServerProfile[] = []
  const take = (s: ServerProfile) => {
    if (kept.length < max && !kept.includes(s)) kept.push(s)
  }
  ranked.filter((s) => protectedLinks.has(s.link)).forEach(take)
  ranked.filter((s) => s.publicConfig?.exit === country).slice(0, countryKeep).forEach(take)
  keepDiverse(ranked, max, 2, (x) => x.publicConfig?.exit).forEach(take)
  ranked.forEach(take)
  return ranked.filter((s) => kept.includes(s))
}
