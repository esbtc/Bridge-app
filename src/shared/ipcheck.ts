// How clean an exit's IP address looks to the sites that judge them, scored the way
// ipcheck.ing's "IP Quality" explains its own score: four dimensions (network type, anonymity,
// reputation, the ASN's neighbourhood) plus whether the network is registered where the
// address is placed (ASN-geo match). ipcheck.ing computes its score on its own server behind a
// sign-in, so this is Bulldozer's own reimplementation of that method from what its score
// details say (no code of ipcheck.ing's/MyIP's is used), fed by sources that need no key or
// sign-in. Ported from Bulldozer for Android (IpCheck.kt), same formula and same sources:
//
//  - ip-api.com (plain HTTP only on its free plan): place, ISP/org/AS names, proxy, hosting, mobile
//  - proxycheck.io (by the address, 100 a day keyless): proxy yes/no, its type and risk
//  - api.ip2location.io (by the address, 1,000 a day keyless): is_proxy
//  - StopForumSpam (by the address): reported spam/abuse
//  - DNS blocklists asked over DNS-over-HTTPS (dns.google): DroneBL, s5h, UCEPROTECT-1,
//    SpamCop, blocklist.de, and dan.me.uk's Tor exit list
//  - RIPEstat (by the AS number): the country the AS is registered in, for the ASN-geo match
//  - PeeringDB (by the AS number): what kind of network it is (Cable/DSL/ISP, Content, NSP...)
//  - the names themselves (ISP, org, AS): proxy, vpn, hosting, server, cloud, datacenter, LIR/leasing...
//
// Optional keys the user brings (free tiers, in Settings): ipapi.is, IPQualityScore,
// Scamalytics ("user:key"), IP2Location.io. Every request goes through the exit itself; a
// source that doesn't answer is left out, and what no source said is shown as unavailable,
// never invented. Pure logic, no Electron, so the offline tests can check parsing and score.

/** Plain http (no https on its free plan): only ever fetched through the tunnel itself. */
export const IP_API_URL = 'http://ip-api.com/json/?fields=status,message,query,country,countryCode,city,isp,org,as,mobile,proxy,hosting'
export const proxycheckUrl = (ip: string) => `https://proxycheck.io/v2/${ip}?vpn=1&asn=1&risk=1`
export const ip2locationUrl = (ip: string) => `https://api.ip2location.io/?ip=${ip}`
export const stopForumSpamUrl = (ip: string) => `https://api.stopforumspam.org/api?ip=${ip}&json`
export const asnCountryUrl = (asn: string) => `https://stat.ripe.net/data/rir-stats-country/data.json?resource=${asn.replace(/^AS/, '')}&sourceapp=bulldozer`
export const peeringDbUrl = (asn: string) => `https://www.peeringdb.com/api/net?asn=${asn.replace(/^AS/, '')}`
export const ipapiIsUrl = (ip: string) => `https://api.ipapi.is/?q=${ip}`
export const ipqsUrl = (ip: string) => `https://ipqualityscore.com/api/json/ip?ip=${ip}&strictness=1&allow_public_access_points=true`

/**
 * The user's keys go in headers, never in the address (which servers and proxies log):
 * IPQualityScore's IPQS-KEY, IP2Location.io's and ipapi.is's Bearer token. Scamalytics takes
 * its key only in the address; that request is over https too.
 */
export const ipqsHeaders = (key: string) => ({ 'IPQS-KEY': key })
export const bearerHeaders = (key: string) => ({ Authorization: `Bearer ${key}` })
export function scamalyticsUrl(ip: string, userKey: string): string | undefined {
  const [user, key] = userKey.split(':', 2).map((p) => p?.trim())
  if (!user || !key) return undefined
  return `https://api11.scamalytics.com/v3/${encodeURIComponent(user)}/?key=${encodeURIComponent(key)}&ip=${ip}`
}

/** The DNS blocklists asked, with what a listing means. */
export const DNSBL_ZONES = ['dnsbl.dronebl.org', 'all.s5h.net', 'dnsbl-1.uceprotect.net', 'bl.spamcop.net', 'bl.blocklist.de', 'torexit.dan.me.uk'] as const
export type DnsblZone = (typeof DNSBL_ZONES)[number]
export const dohUrl = (name: string) => `https://dns.google/resolve?name=${name}&type=A`
export function dnsblName(ip: string, zone: string): string | undefined {
  const parts = ip.split('.')
  if (parts.length !== 4 || parts.some((p) => !/^\d+$/.test(p) || Number(p) > 255)) return undefined
  return `${[...parts].reverse().join('.')}.${zone}`
}

/** Free keys the user brought; empty = not used. Kept encrypted in state.json (see store.ts). */
export interface IpCheckKeys {
  ipapiIs: string
  ipqs: string
  scamalytics: string
  ip2location: string
}
export const NO_IP_KEYS: IpCheckKeys = { ipapiIs: '', ipqs: '', scamalytics: '', ip2location: '' }

export type IpRisk = 'low' | 'medium' | 'high'
/** Abuse evidence, as ipcheck.ing words it: none, occasional, moderate, frequent. */
export type IpAbuse = 'none' | 'low' | 'medium' | 'high'

/**
 * What the sources said; undefined where none said. The *Votes count the sources that said so
 * (two that agree weigh more, like ipcheck.ing's "multiple independent sources"). `sources`
 * names the ones that answered.
 */
export interface IpReport {
  ip: string
  country?: string
  city?: string
  org?: string
  asn?: string
  hosting?: boolean
  proxy?: boolean
  vpn?: boolean
  tor?: boolean
  abuser?: boolean
  mobile?: boolean
  sources: string[]
  at: number
  isp?: string
  asName?: string
  /** The country the AS is registered in (RIPEstat). */
  asnCountry?: string
  /** Positive evidence of a home (or business broadband) line. */
  residential?: boolean
  residentialProxy?: boolean
  hostingVotes: number
  anonVotes: number
  abuseVotes: number
  /** How much proxy/VPN/abuse activity its network (ASN) shows: 0 typical to 3 very high. */
  asnLevel?: number
  /** The sources' own scores, shown under their names, never the score itself: name to "value/max". */
  metrics: Record<string, string>
  /** Computed by ipScore() when the report is made; undefined when no source answered on flags. */
  score?: number
}

const REPUTATION_SOURCES = new Set(['StopForumSpam', 'DNSBL', 'ipapi.is', 'IPQS', 'Scamalytics'])

/** ipcheck.ing's tiers: 80 and up low risk, 50 and up moderate, below high. */
export function ipRiskOf(score: number): IpRisk {
  return score >= 80 ? 'low' : score >= 50 ? 'medium' : 'high'
}

/** ASN-geo match: the AS is registered in the country the address is placed in; undefined when either isn't known. */
export function ipNative(r: IpReport): boolean | undefined {
  return r.asnCountry && r.country ? r.asnCountry.toUpperCase() === r.country.toUpperCase() : undefined
}

export function ipAbuse(r: IpReport): IpAbuse | undefined {
  if (r.abuseVotes >= 3) return 'high'
  if (r.abuseVotes === 2) return 'medium'
  if (r.abuseVotes === 1 || r.abuser === true) return 'low'
  if (r.abuser === false || r.sources.some((s) => REPUTATION_SOURCES.has(s))) return 'none'
  return undefined
}

/** Not flagged as a data centre, a proxy or a VPN by any source that answered. */
export const ipClean = (r: IpReport): boolean => r.hosting !== true && r.proxy !== true && r.vpn !== true && r.tor !== true

// ---------- the score ----------

/** What each dimension takes off 100 (calibrated against ipcheck.ing's scores, as on Android). */
export const IP_DEDUCTIONS = {
  datacenter: 22,
  noLineEvidence: 5,
  anonSingle: 12,
  anonMulti: 20,
  tor: 45,
  residentialProxy: 10,
  abuse: { none: 0, low: 6, medium: 12, high: 20 } as Record<IpAbuse, number>,
  asn: [0, 3, 6, 10],
  notNative: 5
}

/** One dimension of the score, for the details the screen shows. `off` is what it took off 100. */
export interface IpDimension {
  id: 'network' | 'anonymity' | 'abuse' | 'asn' | 'geo'
  /** What the sources said, as a short key the screen translates; 'unavailable' when none said. */
  said: string
  off: number
}

/**
 * The score's dimensions: 100, less for each. Network: a data centre 22; no positive sign of
 * a home or mobile line 5 (so 100 needs that sign). Anonymity: Tor 45, else a proxy/VPN by
 * one source 12, by two or more 20, a residential proxy 10 more. Reputation: occasional 6,
 * moderate 12, frequent 20. ASN neighbourhood: 3, 6 or 10. ASN-geo mismatch: 5.
 */
export function ipDimensions(r: IpReport): IpDimension[] {
  const d = IP_DEDUCTIONS
  const dc = r.hosting === true || r.hostingVotes > 0
  const network: IpDimension = dc
    ? { id: 'network', said: 'datacenter', off: d.datacenter }
    : r.mobile === true
      ? { id: 'network', said: 'mobile', off: 0 }
      : r.residential === true
        ? { id: 'network', said: 'residential', off: 0 }
        : { id: 'network', said: 'no-line-evidence', off: d.noLineEvidence }
  const anon = Math.max(r.anonVotes, r.proxy === true || r.vpn === true ? 1 : 0)
  const anonymity: IpDimension =
    r.tor === true
      ? { id: 'anonymity', said: 'tor', off: d.tor }
      : anon >= 2
        ? { id: 'anonymity', said: 'proxy-vpn-multi', off: d.anonMulti + (r.residentialProxy === true ? d.residentialProxy : 0) }
        : anon === 1
          ? { id: 'anonymity', said: 'proxy-vpn-single', off: d.anonSingle + (r.residentialProxy === true ? d.residentialProxy : 0) }
          : r.residentialProxy === true
            ? { id: 'anonymity', said: 'residential-proxy', off: d.residentialProxy }
            : { id: 'anonymity', said: 'none-seen', off: 0 }
  const abuse = ipAbuse(r)
  const reputation: IpDimension = abuse
    ? { id: 'abuse', said: abuse, off: d.abuse[abuse] }
    : { id: 'abuse', said: 'unavailable', off: 0 }
  const asn: IpDimension =
    r.asnLevel === undefined
      ? { id: 'asn', said: 'unavailable', off: 0 }
      : { id: 'asn', said: ['typical', 'raised', 'high', 'very-high'][Math.min(3, Math.max(0, r.asnLevel))], off: d.asn[Math.min(3, Math.max(0, r.asnLevel))] }
  const native = ipNative(r)
  const geo: IpDimension =
    native === undefined ? { id: 'geo', said: 'unavailable', off: 0 } : native ? { id: 'geo', said: 'native', off: 0 } : { id: 'geo', said: 'not-native', off: d.notNative }
  return [network, anonymity, reputation, asn, geo]
}

/** 0 (surely flagged) to 100 (looks like a home line); undefined when no source answered on flags. */
export function ipScore(r: IpReport): number | undefined {
  if ([r.hosting, r.proxy, r.vpn, r.tor, r.abuser, r.mobile, r.residential].every((v) => v === undefined) && r.abuseVotes === 0) return undefined
  const off = ipDimensions(r).reduce((sum, dim) => sum + dim.off, 0)
  return Math.min(100, Math.max(0, 100 - off))
}

/** The report with its score computed. */
export function scored(r: IpReport): IpReport {
  return { ...r, score: ipScore(r) }
}

// ---------- names ----------

const PROXY_WORDS = /(proxy|proxies|\bsocks|packetstream|luminati|bright ?data|oxylabs|iproyal|\bsoax|netnut)/i
const VPN_WORDS = /(vpn|nordvpn|expressvpn|surfshark|mullvad|private internet access|proton ?ag|windscribe|hide\.me|ipvanish|cyberghost)/i
const HOSTING_WORDS =
  /(hosting|\bhost\b|hoster|server|\bcloud|data ?cent(er|re)|datacenter|\bdc\b|\bvps\b|vds|dedicated|colo(cation)?\b|\bidc\b|amazon|\baws\b|google llc|microsoft|azure|digitalocean|linode|akamai|ovh|hetzner|contabo|vultr|choopa|leaseweb|m247|gthost|datacamp|cdn77|scaleway|oracle|alibaba|tencent|g-core|gcore|stark industries|aeza|pq hosting|frantech|buyvm|ionos|selectel|timeweb)/i
const LEASING_WORDS = /(\blir\b|interlir|ipxo|ip ?leasing|\blease\b|ipv4 ?(broker|market))/i

/** What the names (ISP, org, AS) give away. */
export interface IpHints {
  proxy: boolean
  vpn: boolean
  hosting: boolean
  leasing: boolean
}

export function ipHints(...names: (string | undefined)[]): IpHints {
  const text = names.filter(Boolean).join(' | ')
  return { proxy: PROXY_WORDS.test(text), vpn: VPN_WORDS.test(text), hosting: HOSTING_WORDS.test(text), leasing: LEASING_WORDS.test(text) }
}

const blank = (ip: string): IpReport => ({ ip, sources: [], at: 0, hostingVotes: 0, anonVotes: 0, abuseVotes: 0, metrics: {} })

/** The names' report: leased address space counts as a data centre (it is rented out to hosts and proxy sellers). */
export function reportFromNames(ip: string, isp?: string, org?: string, asName?: string): IpReport | undefined {
  const h = ipHints(isp, org, asName)
  if (!h.proxy && !h.vpn && !h.hosting && !h.leasing) return undefined
  return {
    ...blank(ip),
    hosting: h.hosting || h.leasing ? true : undefined,
    proxy: h.proxy ? true : undefined,
    vpn: h.vpn ? true : undefined,
    hostingVotes: h.hosting || h.leasing ? 1 : 0,
    anonVotes: h.proxy || h.vpn ? 1 : 0,
    asnLevel: h.proxy || h.vpn || h.leasing ? 3 : h.hosting ? 2 : 0,
    sources: ['names']
  }
}

// ---------- the sources ----------

type Json = Record<string, any>
const json = (text: string): Json | undefined => {
  try {
    const o = JSON.parse(text)
    return o && typeof o === 'object' ? o : undefined
  } catch {
    return undefined
  }
}
const bool = (o: Json, k: string): boolean | undefined => {
  const v = o[k]
  if (typeof v === 'boolean') return v
  if (typeof v === 'string') return v.toLowerCase() === 'true' || v.toLowerCase() === 'yes' ? true : v.toLowerCase() === 'false' || v.toLowerCase() === 'no' ? false : undefined
  if (typeof v === 'number') return v !== 0
  return undefined
}
const text = (o: Json, k: string): string | undefined => (typeof o[k] === 'string' && o[k] ? o[k] : undefined)
const cc = (s: unknown): string | undefined => (typeof s === 'string' && /^[A-Za-z]{2}$/.test(s) ? s.toUpperCase() : undefined)

/** ip-api.com's answer; undefined when it failed. */
export function parseIpApi(body: string, now = 0): IpReport | undefined {
  const o = json(body)
  if (!o || o.status !== 'success' || !text(o, 'query')) return undefined
  const asText = typeof o.as === 'string' ? o.as : ''
  const hosting = bool(o, 'hosting')
  const proxy = bool(o, 'proxy')
  return {
    ...blank(o.query),
    country: cc(o.countryCode),
    city: text(o, 'city'),
    org: text(o, 'org') ?? text(o, 'isp'),
    asn: asText.split(' ')[0]?.startsWith('AS') ? asText.split(' ')[0] : undefined,
    hosting,
    proxy,
    mobile: bool(o, 'mobile'),
    sources: ['ip-api.com'],
    at: now,
    isp: text(o, 'isp'),
    asName: asText.slice(asText.indexOf(' ') + 1) || undefined,
    hostingVotes: hosting ? 1 : 0,
    anonVotes: proxy ? 1 : 0
  }
}

/** proxycheck.io's answer for `ip`; its type says the network or the kind of proxy. */
export function parseProxycheck(body: string, ip: string, now = 0): IpReport | undefined {
  const o = json(body)
  if (!o || !['ok', 'warning'].includes(o.status)) return undefined
  const e = o[ip] as Json | undefined
  if (!e || typeof e !== 'object') return undefined
  const proxy = typeof e.proxy === 'string' && e.proxy ? e.proxy.toLowerCase() === 'yes' : undefined
  const type = typeof e.type === 'string' ? e.type.toLowerCase() : ''
  const vpn = type === 'vpn'
  const tor = type === 'tor'
  const hosting = type === 'hosting'
  const home = type === 'residential' || type === 'wireless'
  const risk = typeof e.risk === 'number' ? e.risk : -1
  return {
    ...blank(ip),
    country: cc(e.isocode),
    city: text(e, 'city'),
    org: text(e, 'organisation') ?? text(e, 'provider'),
    asn: typeof e.asn === 'string' && e.asn.startsWith('AS') ? e.asn : undefined,
    hosting: hosting ? true : undefined,
    proxy: proxy === true && !vpn && !tor ? true : proxy === false ? false : undefined,
    vpn: proxy === true && vpn ? true : proxy === false ? false : undefined,
    tor: tor ? true : undefined,
    mobile: type === 'wireless' ? true : undefined,
    residential: home && proxy !== true ? true : undefined,
    residentialProxy: home && proxy === true ? true : undefined,
    sources: ['proxycheck.io'],
    at: now,
    hostingVotes: hosting ? 1 : 0,
    anonVotes: proxy === true && !tor ? 1 : 0,
    metrics: risk >= 0 ? { 'proxycheck.io risk': `${risk}/100` } : {}
  }
}

/** api.ip2location.io's answer (keyless: is_proxy only; with a key also proxy kinds where the plan has them). */
export function parseIp2Location(body: string, now = 0): IpReport | undefined {
  const o = json(body)
  if (!o || !text(o, 'ip')) return undefined
  const p = (o.proxy ?? {}) as Json
  const isProxy = bool(o, 'is_proxy')
  const vpn = bool(p, 'is_vpn')
  const tor = bool(p, 'is_tor')
  const dc = bool(p, 'is_data_center')
  const usage = typeof o.usage_type === 'string' ? o.usage_type.toUpperCase() : ''
  return {
    ...blank(o.ip),
    country: cc(o.country_code),
    city: text(o, 'city_name'),
    asn: typeof o.asn === 'string' && /^\d+$/.test(o.asn) ? `AS${o.asn}` : undefined,
    hosting: dc ?? (usage.includes('DCH') || usage.includes('CDN') ? true : undefined),
    proxy: isProxy === undefined ? undefined : isProxy && vpn !== true && tor !== true,
    vpn,
    tor,
    mobile: usage.includes('MOB') ? true : undefined,
    residential: usage.includes('ISP') && !usage.includes('DCH') ? true : undefined,
    residentialProxy: bool(p, 'is_residential_proxy'),
    sources: ['ip2location.io'],
    at: now,
    asName: text(o, 'as'),
    hostingVotes: dc === true || usage.includes('DCH') ? 1 : 0,
    anonVotes: isProxy === true && tor !== true ? 1 : 0
  }
}

/** StopForumSpam's answer: reported at all counts as abuse evidence. */
export function parseStopForumSpam(body: string, ip: string): IpReport | undefined {
  const o = json(body)
  if (!o || o.success !== 1 || !o.ip || typeof o.ip !== 'object') return undefined
  const appears = Number(o.ip.appears) > 0
  return { ...blank(ip), abuser: appears, abuseVotes: appears ? 1 : 0, sources: ['StopForumSpam'] }
}

/** A DNS-over-HTTPS answer for a blocklist name: the 127.0.0.x codes it returned (empty = not listed); undefined when it failed. */
export function parseDoh(body: string): number[] | undefined {
  const o = json(body)
  if (!o) return undefined
  if (o.Status === 3) return []
  if (o.Status !== 0) return undefined
  const answers = Array.isArray(o.Answer) ? o.Answer : []
  return answers
    .filter((a: Json) => a?.type === 1 && typeof a.data === 'string' && a.data.startsWith('127.'))
    .map((a: Json) => Number(String(a.data).split('.').pop()))
    .filter((n: number) => Number.isInteger(n))
}

/** DroneBL codes for open proxies and abused VPNs. */
const DRONEBL_PROXY = new Set([8, 9, 10, 11, 14, 19])

/** What the blocklists said together: each list that has the address is one piece of abuse evidence. */
export function reportFromDnsbl(ip: string, answers: Partial<Record<DnsblZone, number[]>>): IpReport | undefined {
  const zones = Object.keys(answers) as DnsblZone[]
  if (!zones.length) return undefined
  const abuse = zones.filter((z) => z !== 'torexit.dan.me.uk' && (answers[z]?.length ?? 0) > 0).length
  const proxy = answers['dnsbl.dronebl.org']?.some((code) => DRONEBL_PROXY.has(code)) === true
  const torAnswers = answers['torexit.dan.me.uk']
  return {
    ...blank(ip),
    proxy: proxy ? true : undefined,
    tor: torAnswers ? torAnswers.length > 0 : undefined,
    abuser: abuse > 0,
    abuseVotes: abuse,
    anonVotes: proxy ? 1 : 0,
    sources: ['DNSBL']
  }
}

/** RIPEstat rir-stats-country for an AS: the country it is registered in. */
export function parseAsnCountry(body: string): string | undefined {
  const o = json(body)
  const list = o?.data?.located_resources
  if (!Array.isArray(list)) return undefined
  for (const entry of list) {
    const found = cc(entry?.location)
    if (found) return found
  }
  return undefined
}

/** PeeringDB's kind of network for an AS ("Cable/DSL/ISP", "Content", "NSP", ...); undefined when not listed. */
export function parsePeeringDb(body: string): string | undefined {
  const o = json(body)
  const d = o?.data?.[0] as Json | undefined
  if (!d) return undefined
  return text(d, 'info_type') ?? (Array.isArray(d.info_types) && typeof d.info_types[0] === 'string' && d.info_types[0] ? d.info_types[0] : undefined)
}

/** The network kind's report: an access ISP is a home line, a content network is a host. */
export function reportFromNetworkKind(ip: string, kind: string | undefined): IpReport | undefined {
  switch (kind?.toLowerCase()) {
    case undefined:
      return undefined
    case 'cable/dsl/isp':
      return { ...blank(ip), residential: true, sources: ['PeeringDB'] }
    case 'content':
      return { ...blank(ip), hosting: true, hostingVotes: 1, asnLevel: 1, sources: ['PeeringDB'] }
    default:
      return { ...blank(ip), sources: ['PeeringDB'] }
  }
}

/** api.ipapi.is with the user's key: its flags, company/ASN kinds and abuser scores. */
export function parseIpapiIs(body: string, now = 0): IpReport | undefined {
  const o = json(body)
  if (!o || !text(o, 'ip')) return undefined
  // Without a key it answers without flags; nothing to score then.
  if (!('is_datacenter' in o) && !('is_vpn' in o)) return undefined
  const company = (o.company ?? {}) as Json
  const asnO = (o.asn ?? {}) as Json
  const loc = (o.location ?? {}) as Json
  const dc = bool(o, 'is_datacenter')
  const proxy = bool(o, 'is_proxy')
  const vpn = bool(o, 'is_vpn')
  const abuser = bool(o, 'is_abuser')
  const kind = typeof company.type === 'string' ? company.type.toLowerCase() : undefined
  const abuserScore = (j: Json): number | undefined => {
    const n = Number(String(j.abuser_score ?? '').split(' ')[0])
    return Number.isFinite(n) && j.abuser_score !== undefined ? n : undefined
  }
  const asnScore = abuserScore(asnO) ?? abuserScore(company)
  const companyScore = abuserScore(company)
  return {
    ...blank(o.ip),
    country: cc(loc.country_code),
    city: text(loc, 'city'),
    org: text(company, 'name'),
    asn: Number(asnO.asn) > 0 ? `AS${Number(asnO.asn)}` : undefined,
    hosting: dc,
    proxy,
    vpn,
    tor: bool(o, 'is_tor'),
    abuser,
    mobile: bool(o, 'is_mobile'),
    sources: ['ipapi.is'],
    at: now,
    asName: text(asnO, 'org'),
    asnCountry: cc(asnO.country),
    residential: kind === 'isp' && dc !== true ? true : undefined,
    hostingVotes: dc ? 1 : 0,
    anonVotes: [proxy, vpn].filter((v) => v === true).length,
    abuseVotes: abuser ? 1 : 0,
    asnLevel: asnScore === undefined ? undefined : asnScore >= 0.1 ? 3 : asnScore >= 0.01 ? 2 : asnScore >= 0.002 ? 1 : 0,
    metrics: companyScore === undefined ? {} : { 'ipapi.is abuser score': String(companyScore) }
  }
}

/** IPQualityScore with the user's key. */
export function parseIpqs(body: string, ip: string): IpReport | undefined {
  const o = json(body)
  if (!o || bool(o, 'success') !== true) return undefined
  const kind = typeof o.connection_type === 'string' ? o.connection_type.toLowerCase() : ''
  const proxy = bool(o, 'proxy')
  const vpn = bool(o, 'vpn') === true || bool(o, 'active_vpn') === true
  const tor = bool(o, 'tor') === true || bool(o, 'active_tor') === true
  const abuse = bool(o, 'recent_abuse')
  const fraud = typeof o.fraud_score === 'number' ? o.fraud_score : undefined
  return {
    ...blank(ip),
    country: cc(o.country_code),
    city: text(o, 'city'),
    org: text(o, 'organization') ?? text(o, 'ISP'),
    asn: Number(o.ASN) > 0 ? `AS${Number(o.ASN)}` : undefined,
    hosting: kind === 'data center' ? true : undefined,
    proxy: proxy === undefined ? undefined : proxy && !vpn && !tor,
    vpn,
    tor,
    abuser: abuse,
    mobile: kind === 'mobile' ? true : undefined,
    sources: ['IPQS'],
    residential: kind === 'residential' && proxy !== true ? true : undefined,
    hostingVotes: kind === 'data center' ? 1 : 0,
    anonVotes: proxy === true || vpn ? 1 : 0,
    abuseVotes: (abuse ? 1 : 0) + ((fraud ?? 0) >= 85 ? 1 : 0),
    metrics: fraud === undefined ? {} : { 'IPQS fraud score': `${fraud}/100` }
  }
}

/** Scamalytics v3 with the user's account and key. */
export function parseScamalytics(body: string, ip: string): IpReport | undefined {
  const root = json(body)
  if (!root) return undefined
  const o = (root.scamalytics ?? root) as Json
  if (typeof o.status === 'string' && o.status && o.status !== 'ok') return undefined
  const px = (o.scamalytics_proxy ?? undefined) as Json | undefined
  const score = typeof o.scamalytics_score === 'number' ? o.scamalytics_score : undefined
  if (score === undefined && !px) return undefined
  const dc = px ? bool(px, 'is_datacenter') : undefined
  const vpn = px ? bool(px, 'is_vpn') : undefined
  const proxyParts = px ? [bool(px, 'is_proxy'), bool(px, 'is_amazon_aws'), bool(px, 'is_google')].filter((v) => v !== undefined) : []
  const proxy = proxyParts.length ? proxyParts.some(Boolean) : undefined
  const risk = typeof o.scamalytics_risk === 'string' ? o.scamalytics_risk.toLowerCase() : ''
  return {
    ...blank(ip),
    hosting: dc,
    proxy,
    vpn,
    sources: ['Scamalytics'],
    hostingVotes: dc ? 1 : 0,
    anonVotes: vpn === true || proxy === true ? 1 : 0,
    abuseVotes: risk === 'high' || risk === 'very high' ? 1 : 0,
    metrics: score === undefined ? {} : { 'Scamalytics fraud score': `${score}/100` }
  }
}

// ---------- together ----------

/**
 * What the sources said together: the first that said a place or a name gives it (ip-api
 * first); a flag is set when any source set it, cleared when one cleared it and none set it;
 * votes add up; the ASN level is the highest said. Reports about another address are left out.
 */
export function mergeIpReports(reports: (IpReport | undefined)[]): IpReport | undefined {
  const all = reports.filter((r): r is IpReport => !!r)
  const ip = all[0]?.ip
  if (!ip) return undefined
  const same = all.filter((r) => r.ip === ip)
  const flag = (get: (r: IpReport) => boolean | undefined): boolean | undefined => {
    const said = same.map(get).filter((v) => v !== undefined)
    return said.length ? said.some(Boolean) : undefined
  }
  const hosting = flag((r) => r.hosting)
  const first = <T>(get: (r: IpReport) => T | undefined): T | undefined => same.map(get).find((v) => v !== undefined)
  return scored({
    ip,
    country: first((r) => r.country),
    city: first((r) => r.city),
    org: first((r) => r.org),
    asn: first((r) => r.asn),
    hosting,
    proxy: flag((r) => r.proxy),
    vpn: flag((r) => r.vpn),
    tor: flag((r) => r.tor),
    abuser: flag((r) => r.abuser),
    mobile: flag((r) => r.mobile),
    sources: [...new Set(same.flatMap((r) => r.sources))],
    at: Math.max(...same.map((r) => r.at)),
    isp: first((r) => r.isp),
    asName: first((r) => r.asName),
    asnCountry: first((r) => r.asnCountry),
    // A home line is only a home line when no one sees a data centre.
    residential: hosting === true ? undefined : flag((r) => r.residential),
    residentialProxy: flag((r) => r.residentialProxy),
    hostingVotes: same.reduce((n, r) => n + r.hostingVotes, 0),
    anonVotes: same.reduce((n, r) => n + r.anonVotes, 0),
    abuseVotes: same.reduce((n, r) => n + r.abuseVotes, 0),
    asnLevel: same.map((r) => r.asnLevel).filter((v) => v !== undefined).reduce((a, b) => Math.max(a ?? 0, b!), undefined as number | undefined),
    metrics: Object.assign({}, ...same.map((r) => r.metrics))
  })
}

/** Fetches one address through the exit and returns its body, or undefined. Headers carry the user's keys. */
export type IpFetcher = (url: string, headers?: Record<string, string>) => Promise<string | undefined>

/**
 * Asks the sources through `get` (which fetches through the exit) and merges what they said.
 * `full`: every source, several at once; without, only ip-api.com and the names (quick, for
 * ranking the public exits — and self-reported by the exit, since the answer comes through it).
 */
export async function checkIpQuality(get: IpFetcher, opts: { full?: boolean; keys?: IpCheckKeys; now?: number } = {}): Promise<IpReport | undefined> {
  const { full = true, keys = NO_IP_KEYS, now = Date.now() } = opts
  const firstBody = await get(IP_API_URL).catch(() => undefined)
  const first = firstBody ? parseIpApi(firstBody, now) : undefined
  if (!full) return first ? mergeIpReports([first, reportFromNames(first.ip, first.isp, first.org, first.asName)]) : undefined
  // Without ip-api, the address comes from ip2location asked about the exit itself.
  let ip = first?.ip
  if (!ip) {
    const body = await get(ip2locationUrl('')).catch(() => undefined)
    ip = body ? parseIp2Location(body, now)?.ip : undefined
    if (!ip) return undefined
  }
  const ask = async (url: string, headers?: Record<string, string>): Promise<string | undefined> => get(url, headers).catch(() => undefined)
  const jobs: Promise<IpReport | undefined>[] = [
    ask(proxycheckUrl(ip)).then((b) => (b ? parseProxycheck(b, ip!, now) : undefined)),
    ask(ip2locationUrl(ip), keys.ip2location.trim() ? bearerHeaders(keys.ip2location.trim()) : undefined).then((b) => (b ? parseIp2Location(b, now) : undefined)),
    ask(stopForumSpamUrl(ip)).then((b) => (b ? parseStopForumSpam(b, ip!) : undefined)),
    (async () => {
      const answers: Partial<Record<DnsblZone, number[]>> = {}
      await Promise.all(
        DNSBL_ZONES.map(async (zone) => {
          const name = dnsblName(ip!, zone)
          if (!name) return
          const body = await ask(dohUrl(name))
          const codes = body ? parseDoh(body) : undefined
          if (codes) answers[zone] = codes
        })
      )
      return reportFromDnsbl(ip!, answers)
    })()
  ]
  if (first?.asn) {
    const asn = first.asn
    jobs.push(
      (async () => {
        const [countryBody, kindBody] = await Promise.all([ask(asnCountryUrl(asn)), ask(peeringDbUrl(asn))])
        const country = countryBody ? parseAsnCountry(countryBody) : undefined
        const kind = kindBody ? parsePeeringDb(kindBody) : undefined
        return mergeIpReports([
          country ? { ...blank(ip!), asnCountry: country, sources: ['RIPEstat'] } : undefined,
          reportFromNetworkKind(ip!, kind)
        ])
      })()
    )
  }
  if (keys.ipapiIs.trim()) jobs.push(ask(ipapiIsUrl(ip), bearerHeaders(keys.ipapiIs.trim())).then((b) => (b ? parseIpapiIs(b, now) : undefined)))
  if (keys.ipqs.trim()) jobs.push(ask(ipqsUrl(ip), ipqsHeaders(keys.ipqs.trim())).then((b) => (b ? parseIpqs(b, ip!) : undefined)))
  const scamalytics = scamalyticsUrl(ip, keys.scamalytics)
  if (scamalytics) jobs.push(ask(scamalytics).then((b) => (b ? parseScamalytics(b, ip!) : undefined)))
  const found = await Promise.all(jobs)
  const head = first ?? found.find((r) => r?.country) ?? { ...blank(ip), at: now }
  const names = reportFromNames(ip, head.isp, head.org, head.asName ?? found.find((r) => r?.asName)?.asName)
  return mergeIpReports([head, ...found, names])
}
