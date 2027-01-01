import { httpResponseBody } from '../src/main/speedtest'
// Offline test of the IP quality check (shared/ipcheck.ts) and the ipcheck.ing window's rules
// (shared/ipchecking.ts): parsing, the score's dimensions, merging, and what the window may
// load. No network, no Electron: sources are scripted answers.
// Usage: tsx scripts/ipchecktest.ts
import {
  checkIpQuality,
  dnsblName,
  ipAbuse,
  ipDimensions,
  ipHints,
  ipNative,
  ipRiskOf,
  ipScore,
  mergeIpReports,
  parseAsnCountry,
  parseDoh,
  parseIp2Location,
  parseIpApi,
  parseIpapiIs,
  parseIpqs,
  parsePeeringDb,
  parseProxycheck,
  parseScamalytics,
  parseStopForumSpam,
  reportFromDnsbl,
  reportFromNames,
  reportFromNetworkKind,
  scamalyticsUrl,
  type IpReport
} from '../src/shared/ipcheck'
import { chromeUserAgent, isAllowedIpcheckPage, isBlockedIpcheckTarget, isOwnIpcheckProxy, isSignInHost, parseIpcheckScore, ProxyAsks } from '../src/shared/ipchecking'

let failed = 0
const check = (cond: boolean, msg: string) => {
  console.log(`  ${cond ? 'ok  ' : 'FAIL'} ${msg}`)
  if (!cond) failed++
}

const IP = '203.0.113.7'
const report = (over: Partial<IpReport>): IpReport => ({
  ip: IP,
  sources: ['test'],
  at: 1,
  hostingVotes: 0,
  anonVotes: 0,
  abuseVotes: 0,
  metrics: {},
  ...over
})

console.log('The score')
{
  check(ipScore(report({ residential: true, proxy: false, abuser: false })) === 100, 'a home line with nothing against it scores 100')
  check(ipScore(report({ hosting: true, hostingVotes: 1 })) === 78, 'a data centre: 100 - 22 (the network dimension takes one deduction or the other)')
  // Datacenter alone: network dimension is the 22, not 22+5.
  check(ipDimensions(report({ hosting: true }))[0].off === 22, 'the network dimension takes the data-centre deduction alone')
  check(ipScore(report({ residential: true, proxy: true, anonVotes: 1 })) === 88, 'a proxy by one source takes 12')
  check(ipScore(report({ residential: true, proxy: true, anonVotes: 2 })) === 80, 'a proxy/VPN by two sources takes 20')
  check(ipScore(report({ residential: true, tor: true, anonVotes: 3 })) === 55, 'Tor takes 45, not the proxy deduction as well')
  check(ipScore(report({ residential: true, residentialProxy: true, proxy: true, anonVotes: 1 })) === 78, 'a residential proxy takes 10 more')
  check(ipScore(report({ residential: true, abuseVotes: 1 })) === 94, 'occasional abuse takes 6')
  check(ipScore(report({ residential: true, abuseVotes: 2 })) === 88, 'moderate abuse takes 12')
  check(ipScore(report({ residential: true, abuseVotes: 3 })) === 80, 'frequent abuse takes 20')
  check(ipScore(report({ residential: true, asnLevel: 1 })) === 97 && ipScore(report({ residential: true, asnLevel: 2 })) === 94 && ipScore(report({ residential: true, asnLevel: 3 })) === 90, 'the ASN neighbourhood takes 3, 6 or 10')
  check(ipScore(report({ residential: true, country: 'DE', asnCountry: 'NL' })) === 95, 'an ASN registered elsewhere takes 5')
  check(ipScore(report({ residential: true, country: 'DE', asnCountry: 'de' })) === 100, 'an ASN registered where the address is takes nothing')
  check(ipScore(report({})) === undefined, 'no source answering on flags gives no score, not a made-up one')
  check(ipScore(report({ mobile: true })) === 100, 'a mobile line needs no other evidence')
  check(ipRiskOf(80) === 'low' && ipRiskOf(79) === 'medium' && ipRiskOf(50) === 'medium' && ipRiskOf(49) === 'high', 'risk bands are 80+ low, 50+ medium, below high')
  const dims = ipDimensions(report({ residential: true }))
  check(dims.find((d) => d.id === 'abuse')?.said === 'unavailable' && dims.find((d) => d.id === 'geo')?.said === 'unavailable', 'what no source said is unavailable, with no deduction')
  check(ipAbuse(report({ sources: ['StopForumSpam'], abuser: false })) === 'none' && ipAbuse(report({})) === undefined, 'a reputation source answering clean means none; silence means unavailable')
  check(ipNative(report({ country: 'DE' })) === undefined, 'ASN-geo match is unavailable without both countries')
}

console.log('Names')
{
  check(ipHints('M247 Europe', undefined, undefined).hosting, 'a hosting name is seen')
  check(ipHints('NordVPN', undefined, undefined).vpn && ipHints('Bright Data', undefined, undefined).proxy, 'VPN and proxy names are seen')
  check(reportFromNames(IP, 'Some ISP', undefined, 'AS123 Some ISP') === undefined, 'an ordinary ISP name says nothing')
  const leased = reportFromNames(IP, 'IPXO LIR', undefined, undefined)
  check(leased?.hosting === true && leased.asnLevel === 3, 'leased address space counts as a data centre in a bad neighbourhood')
}

console.log('Parsers')
{
  const ipApi = parseIpApi(JSON.stringify({ status: 'success', query: IP, countryCode: 'DE', city: 'Berlin', isp: 'Hetzner', org: 'Hetzner Online', as: 'AS24940 Hetzner Online GmbH', mobile: false, proxy: false, hosting: true }))
  check(ipApi?.asn === 'AS24940' && ipApi.hosting === true && ipApi.hostingVotes === 1 && ipApi.asName === 'Hetzner Online GmbH', 'ip-api.com')
  check(parseIpApi(JSON.stringify({ status: 'fail', message: 'reserved range' })) === undefined && parseIpApi('not json') === undefined, 'a failed ip-api answer is left out')
  const pc = parseProxycheck(JSON.stringify({ status: 'ok', [IP]: { proxy: 'yes', type: 'VPN', isocode: 'NL', asn: 'AS9009', risk: 66 } }), IP)
  check(pc?.vpn === true && pc.anonVotes === 1 && pc.metrics['proxycheck.io risk'] === '66/100', 'proxycheck.io VPN')
  const pcHome = parseProxycheck(JSON.stringify({ status: 'ok', [IP]: { proxy: 'no', type: 'Residential' } }), IP)
  check(pcHome?.residential === true && pcHome.proxy === false, 'proxycheck.io residential')
  const i2l = parseIp2Location(JSON.stringify({ ip: IP, country_code: 'DE', is_proxy: true, usage_type: 'DCH', asn: '24940', proxy: { is_vpn: true, is_data_center: true } }))
  check(i2l?.asn === 'AS24940' && i2l.hosting === true && i2l.vpn === true && i2l.proxy === false, 'ip2location.io')
  check(parseStopForumSpam(JSON.stringify({ success: 1, ip: { appears: 3 } }), IP)?.abuseVotes === 1, 'StopForumSpam reported')
  check(parseStopForumSpam(JSON.stringify({ success: 1, ip: { appears: 0 } }), IP)?.abuser === false, 'StopForumSpam clean')
  check(JSON.stringify(parseDoh(JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '127.0.0.2' }, { type: 5, data: 'x' }] }))) === '[2]', 'DoH blocklist answer')
  check((parseDoh(JSON.stringify({ Status: 3 }))?.length ?? -1) === 0 && parseDoh(JSON.stringify({ Status: 2 })) === undefined, 'DoH NXDOMAIN is not listed; a failure is unavailable')
  check(dnsblName(IP, 'bl.spamcop.net') === '7.113.0.203.bl.spamcop.net' && dnsblName('not-an-ip', 'bl.spamcop.net') === undefined, 'blocklist names reverse the address')
  const dnsbl = reportFromDnsbl(IP, { 'dnsbl.dronebl.org': [9], 'bl.spamcop.net': [2], 'torexit.dan.me.uk': [] })
  check(dnsbl?.proxy === true && dnsbl.abuseVotes === 2 && dnsbl.tor === false, 'blocklists together: proxy code, two abuse listings, not Tor')
  check(parseAsnCountry(JSON.stringify({ data: { located_resources: [{ location: 'DE' }] } })) === 'DE', 'RIPEstat ASN country')
  check(parsePeeringDb(JSON.stringify({ data: [{ info_type: 'Cable/DSL/ISP' }] })) === 'Cable/DSL/ISP', 'PeeringDB network kind')
  check(reportFromNetworkKind(IP, 'Cable/DSL/ISP')?.residential === true && reportFromNetworkKind(IP, 'Content')?.hosting === true && reportFromNetworkKind(IP, undefined) === undefined, 'network kind meanings')
  const ipapi = parseIpapiIs(JSON.stringify({ ip: IP, is_datacenter: true, is_proxy: false, is_vpn: true, is_tor: false, is_abuser: true, is_mobile: false, company: { name: 'Host', type: 'hosting', abuser_score: '0.05 (High)' }, asn: { asn: 24940, org: 'Hetzner', country: 'DE', abuser_score: '0.02' }, location: { country_code: 'DE', city: 'Berlin' } }))
  check(ipapi?.asnLevel === 2 && ipapi.anonVotes === 1 && ipapi.abuseVotes === 1 && ipapi.asnCountry === 'DE', 'ipapi.is with a key')
  check(parseIpapiIs(JSON.stringify({ ip: IP })) === undefined, 'ipapi.is without flags is left out')
  const ipqs = parseIpqs(JSON.stringify({ success: true, country_code: 'DE', connection_type: 'Data Center', proxy: true, vpn: false, tor: false, recent_abuse: true, fraud_score: 90, ASN: 24940 }), IP)
  check(ipqs?.hosting === true && ipqs.abuseVotes === 2 && ipqs.metrics['IPQS fraud score'] === '90/100', 'IPQualityScore with a key')
  const scam = parseScamalytics(JSON.stringify({ scamalytics: { status: 'ok', scamalytics_score: 40, scamalytics_risk: 'high', scamalytics_proxy: { is_datacenter: true, is_vpn: false, is_proxy: true } } }), IP)
  check(scam?.hosting === true && scam.abuseVotes === 1 && scam.anonVotes === 1, 'Scamalytics with a key')
  check(scamalyticsUrl(IP, 'user:key')?.includes('/v3/user/?key=key') === true && scamalyticsUrl(IP, 'nokey') === undefined, 'Scamalytics needs user:key')
}

console.log('Merging')
{
  const merged = mergeIpReports([
    report({ country: 'DE', hosting: true, hostingVotes: 1, sources: ['ip-api.com'] }),
    report({ country: 'NL', proxy: true, anonVotes: 1, sources: ['proxycheck.io'] }),
    report({ ip: '198.51.100.9', tor: true, sources: ['other'] }),
    undefined
  ])
  check(merged?.country === 'DE' && merged.proxy === true && merged.tor === undefined && merged.sources.join() === 'ip-api.com,proxycheck.io', 'first place wins, flags combine, another address is left out')
  check(merged?.score === 66, `the merged score follows the dimensions (${merged?.score})`)
  const homeButHosted = mergeIpReports([report({ residential: true }), report({ hosting: true, hostingVotes: 1 })])
  check(homeButHosted?.residential === undefined, 'a home line is not one when a source sees a data centre')
}

async function fullCheck() {
  console.log('A full check through scripted sources')
  const asked: { url: string; headers?: Record<string, string> }[] = []
  const answers = (url: string): string | undefined => {
    if (url.startsWith('http://ip-api.com')) return JSON.stringify({ status: 'success', query: IP, countryCode: 'DE', isp: 'Hetzner', org: 'Hetzner', as: 'AS24940 Hetzner', mobile: false, proxy: true, hosting: true })
    if (url.includes('proxycheck.io')) return JSON.stringify({ status: 'ok', [IP]: { proxy: 'yes', type: 'Hosting', risk: 50 } })
    if (url.includes('ip2location')) return JSON.stringify({ ip: IP, country_code: 'DE', is_proxy: true, usage_type: 'DCH' })
    if (url.includes('stopforumspam')) return JSON.stringify({ success: 1, ip: { appears: 0 } })
    if (url.includes('dns.google')) return JSON.stringify({ Status: 3 })
    if (url.includes('stat.ripe.net')) return JSON.stringify({ data: { located_resources: [{ location: 'DE' }] } })
    if (url.includes('peeringdb')) return JSON.stringify({ data: [{ info_type: 'Content' }] })
    if (url.includes('ipqualityscore')) return JSON.stringify({ success: true, connection_type: 'Data Center', proxy: true, vpn: false, tor: false, recent_abuse: false, fraud_score: 70 })
    return undefined
  }
  const get = async (url: string, headers?: Record<string, string>) => {
    asked.push({ url, headers })
    return answers(url)
  }
  const full = await checkIpQuality(get, { full: true, keys: { ipapiIs: '', ipqs: 'secret-key', scamalytics: '', ip2location: '' }, now: 5 })
  check(!!full && full.score !== undefined && full.score < 60, `a hosted proxy exit scores well under a home line (${full?.score})`)
  check(asked.some((a) => a.headers?.['IPQS-KEY'] === 'secret-key') && asked.every((a) => !a.url.includes('secret-key')), 'the key rides in a header, never in the address')
  check(!!full && full.sources.includes('DNSBL') && full.sources.includes('RIPEstat'), 'keyless sources are asked too')
  const quick = await checkIpQuality(get, { full: false })
  check(quick?.sources.join() === 'ip-api.com,names' && quick.score !== undefined, 'the quick check is ip-api and the names only (self-reported)')
  const nothing = await checkIpQuality(async () => undefined, { full: true })
  check(nothing === undefined, 'no source answering gives no report')
}

console.log('The ipcheck.ing window rules')
{
  check(isAllowedIpcheckPage('https://ipcheck.ing/') && isAllowedIpcheckPage('https://www.ipcheck.ing/zh'), 'ipcheck.ing itself')
  check(isAllowedIpcheckPage('https://ipcheck-ing.firebaseapp.com/__/auth/handler') && isAllowedIpcheckPage('https://accounts.google.com/signin') && isAllowedIpcheckPage('https://github.com/login'), 'its sign-in pages')
  check(!isAllowedIpcheckPage('https://github.com/someone') && !isAllowedIpcheckPage('https://example.com/') && !isAllowedIpcheckPage('http://ipcheck.ing/') && !isAllowedIpcheckPage('https://ipcheck.ing.evil.example/'), 'nothing else, and https only')
  check(isAllowedIpcheckPage('https://ipcheck-ing.web.app/__/auth/handler') && isAllowedIpcheckPage('https://ipcheck-ing.firebaseapp.com/__/auth/iframe'), 'the Firebase auth handler on either suffix')
  check(!isAllowedIpcheckPage('https://someone-elses.firebaseapp.com/') && !isAllowedIpcheckPage('https://someone-elses.web.app/page') && !isAllowedIpcheckPage('https://ipcheck-ing.firebaseapp.com/__/authx') && !isAllowedIpcheckPage('https://ipcheck-ing.web.app/__/firebase/init.json'), 'firebaseapp/web.app hosts open only under /__/auth/, whoever owns the site')
  check(!isAllowedIpcheckPage('https://www.google.com/') && !isAllowedIpcheckPage('https://www.google.com/search?q=x'), 'www.google.com is not a sign-in page and does not open')
  check(isBlockedIpcheckTarget('http://127.0.0.1:2080/') && isBlockedIpcheckTarget('https://192.168.1.1/') && isBlockedIpcheckTarget('https://[::1]/') && isBlockedIpcheckTarget('https://[::ffff:127.0.0.1]/') && isBlockedIpcheckTarget('https://localhost/') && isBlockedIpcheckTarget('file:///etc/passwd'), 'loopback, private and non-web requests are blocked')
  check(!isBlockedIpcheckTarget('https://ipcheck.ing/') && !isBlockedIpcheckTarget('data:text/plain,x') && !isBlockedIpcheckTarget('blob:https://ipcheck.ing/x'), 'the site and its inline data are not')
  check(isOwnIpcheckProxy('127.0.0.1', 2080, 2080) && !isOwnIpcheckProxy('127.0.0.1', 9999, 2080) && !isOwnIpcheckProxy('localhost', 2080, 2080) && !isOwnIpcheckProxy('', 2080, 2080), 'the proxy password goes only to the exact local proxy')
  const asks = new ProxyAsks(3, 10_000)
  check(asks.allow(0) && asks.allow(1) && asks.allow(2) && !asks.allow(3) && asks.allow(20_000), 'a refused password stops being given, then may be tried again later')
  check(parseIpcheckScore('Your IP 203.0.113.7\nIP Quality\n74/100') === 74, 'the score is read off the page')
  check(parseIpcheckScore('IP Quality 74') === 74 && parseIpcheckScore('nothing here') === undefined, 'a bare score, and none')
  check(parseIpcheckScore('198.51.100.1 IP Quality 10/100\n203.0.113.7 IP Quality 88/100', IP) === 88, "the score after the current exit's address comes first")
  check(parseIpcheckScore('کیفیت آی‌پی ۷۴/۱۰۰') === 74, 'Persian digits are read')
  check(isSignInHost('https://identitytoolkit.googleapis.com/v1/accounts') && !isSignInHost('https://example.com/'), 'sign-in hosts are known')
  check(!chromeUserAgent('Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/140.0 Safari/537.36 Electron/38.0 Bulldozer/1.0').includes('Electron'), 'the window does not call itself Electron')
}

void fullCheck().then(() => {
  check(httpResponseBody('HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n') === 'hello world', 'a chunked ip-api answer is read whole')
check(httpResponseBody('HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}') === '{}', 'a plain answer passes through')

console.log(failed ? `\n${failed} failed` : '\nAll passed')
  process.exit(failed ? 1 : 0)
})
