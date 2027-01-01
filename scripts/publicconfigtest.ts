// Public configs test. Offline part: which links are refused and how candidates are picked. Live
// part (safe on a VPS, no TUN or system proxy): downloads the real lists and tests them through
// separate local cores, the way the app does. Prints counts only, never the servers' addresses.
// Usage: tsx scripts/publicconfigtest.ts [--offline]
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Core } from '../src/main/core'
import { parseLink } from '../src/main/parser'
import { capReadyPerSubnet, chooseCountryCandidates, choosePublicCandidates, countryHintOfLink, countryHintOfName, keepDiverse, mergePoolExits, countUsablePublic, fetchPublicLinks, isPrivateAddress, middleOf, pickSample, PUBLIC_ANDROID_LIST, PUBLIC_ANDROID_SHARE, PUBLIC_ANONYMOUS_LIST, PUBLIC_CLEAN_LIST, PUBLIC_CLOUDFLARE_LIST, PUBLIC_KEEP, PUBLIC_SOURCE_LISTS, publicListAccepted, publicRefusal, publicRefusalResolved, rankPublic, spreadOut, subnetOf } from '../src/main/publicconfigs'
import { addFavorite, favoriteStale, removeFavorite, renameFavorite, type Favorite } from '../src/shared/favorites'
import { SlowWatch, type SlowSample } from '../src/main/slowwatch'
import { DEFAULT_SETTINGS } from '../src/main/store'
import { bandedRank, byPublicScore, ipFactor, publicScore, rankedPublicExits, scoreBand } from '../src/shared/publicscore'
import { effectiveThrough } from '../src/shared/ways'

const root = join(__dirname, '..')
let failed = 0
const check = (cond: boolean, msg: string) => {
  console.log(`  ${cond ? 'ok  ' : 'FAIL'} ${msg}`)
  if (!cond) failed++
}

const UUID = '11111111-2222-3333-4444-555555555555'
const reality = (host: string) => `vless://${UUID}@${host}:443?security=reality&sni=example.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=ab&fp=chrome&type=tcp#ad%20%40channel`
const tls = (host: string, extra = '') => `trojan://secret@${host}:443?security=tls&sni=example.com${extra}#x`

function offline() {
  console.log('Public exits are relayed by default')
  const pub = { id: 'p1', publicConfig: {} }
  const own = { id: 'o1' }
  check(effectiveThrough(pub, '') === 'warp', 'public exit, no choice anywhere: through free WARP')
  check(effectiveThrough(pub, undefined) === 'warp', 'public exit, setting missing: through free WARP')
  check(effectiveThrough(own, '') === '', 'own config, no choice: straight as before')
  check(effectiveThrough(pub, 'none') === '', 'public exit, global Straight chosen: straight')
  check(effectiveThrough(pub, 'opera') === 'opera', 'public exit, global relay chosen: that relay')
  check(effectiveThrough({ ...pub, through: '' }, '') === '', 'public exit, its own Straight chosen: straight')
  check(effectiveThrough({ ...pub, through: 'auto' }, 'none') === 'auto', "public exit, its own relay beats the global choice")
  check(effectiveThrough({ ...pub, through: 'server:o1' }, '') === 'server:o1', 'public exit through another config, as chosen')
  check(effectiveThrough(pub, 'server:o1') === 'server:o1', 'public exit, own server chosen as the relay setting: that server')
  console.log('Public poolExits mode picks the best exit')
  const poolExits = [
    { id: 'de-fast-dirty', link: 'l1', latency: 100, publicConfig: { exit: 'DE', ipScore: 40, downMbps: 30 } },
    { id: 'de-clean', link: 'l2', latency: 300, publicConfig: { exit: 'DE', ipScore: 90, downMbps: 30 } },
    { id: 'nl-clean-fast', link: 'l3', latency: 150, publicConfig: { exit: 'NL', ipScore: 85, downMbps: 30 } },
    { id: 'de-dead', link: 'l4', latency: -1, publicConfig: { exit: 'DE', ipScore: 99, downMbps: 30 } }
  ]
  check(rankedPublicExits(poolExits)[0].id === 'nl-clean-fast', 'any country: cleanest band, fastest ping inside it')
  check(rankedPublicExits(poolExits, new Set(), 'DE')[0].id === 'de-clean', 'chosen country: best exit there, dead ones last')
  check(rankedPublicExits(poolExits, new Set(['l1']), 'DE')[0].id === 'de-fast-dirty', 'a pinned exit wins over the ranking')
  check(rankedPublicExits(poolExits, new Set(), 'FR').length === 0, 'no exit in the chosen country: none picked')
  check(DEFAULT_SETTINGS.publicExitMode === false, 'Public poolExits mode is off until chosen')
  console.log('Refused links')
  const refusal = (link: string) => publicRefusal(parseLink(link))
  check(!refusal(reality('203.0.113.1')), 'VLESS with Reality is fine')
  check(!refusal(tls('203.0.113.1')), 'Trojan with TLS is fine')
  check(refusal(`vless://${UUID}@203.0.113.1:443?security=none&type=tcp#x`) === 'not encrypted', 'VLESS without TLS is refused: the network could read it')
  check(refusal(`trojan://secret@203.0.113.1:80?security=none#x`) === 'not encrypted', 'Trojan without TLS is refused')
  check(refusal(tls('203.0.113.1', '&allowInsecure=1')) === "doesn't check the server's certificate", "a config that doesn't check the certificate is refused")
  for (const host of ['127.0.0.1', '10.1.2.3', '192.168.1.1', '172.16.0.9', '169.254.1.1', 'localhost', 'router.local', 'example.ir']) check(!!refusal(reality(host)), `${host} is refused`)
  check(isPrivateAddress('100.64.0.1') && !isPrivateAddress('8.8.8.8') && isPrivateAddress('::1') && !isPrivateAddress('2606:4700::1'), 'private addresses are told from public ones')
  check(
    isPrivateAddress('::ffff:127.0.0.1') && isPrivateAddress('::ffff:7f00:1') && isPrivateAddress('::ffff:192.168.0.1') && !isPrivateAddress('::ffff:8.8.8.8') && isPrivateAddress('fe80::1') && isPrivateAddress('fd00::1') && isPrivateAddress('ff02::1') && isPrivateAddress('192.0.0.1') && isPrivateAddress('198.18.0.1') && isPrivateAddress('224.0.0.1'),
    'mapped, link-local, unique-local and multicast forms are private too'
  )
  for (const host of ['[::ffff:127.0.0.1]', 'printer.lan', 'host.internal']) check(!!refusal(reality(host)), `${host} is refused`)
  check(subnetOf('203.0.113.9') === '203.0.113' && subnetOf('2001:db8:1:2:3:4:5:6') === '2001:db8:1:2' && subnetOf('2001:db8::1') === '2001:db8:0:0' && subnetOf('example.com') === undefined, 'subnets are /24 and /64')

  console.log('Picking what to test')
  const links = [
    ...Array.from({ length: 30 }, (_, i) => reality(`203.0.${i + 1}.1`)),
    ...Array.from({ length: 30 }, (_, i) => `ss://${Buffer.from('aes-128-gcm:pw').toString('base64')}@198.51.${i + 1}.1:8388#y`),
    reality('203.0.1.1').replace('#ad', '#copy'),
    `vless://${UUID}@127.0.0.1:443?security=none#z`,
    'bridge://warp?m=h2&a=AAAA',
    'not a link://',
    'vless://broken'
  ]
  const picked = choosePublicCandidates(links, new Set(), 20)
  check(picked.length === 20, `stops at the limit (${picked.length})`)
  check(picked.filter((s) => s.protocol === 'vless').length === 16, 'mostly TLS and Reality, but not only')
  check(new Set(picked.map((s) => `${s.server}:${s.port}`)).size === 20, 'one for each address')
  check(picked.every((s) => !s.warp), 'never a WARP link from a list')
  const all = choosePublicCandidates(links, new Set(['203.0.2.1:443']), 1000)
  check(all.length === 59 && !all.some((s) => s.server === '203.0.2.1' || s.server === '127.0.0.1'), `what it holds and what is refused are left out (${all.length})`)
  let calls = 0
  const seeded = () => ((calls = (calls * 9301 + 49297) % 233280), calls / 233280)
  check(choosePublicCandidates(links, new Set(), 5, seeded)[0].server !== choosePublicCandidates(links, new Set(), 5, seeded)[0].server, 'each try looks at different ones')
  const neighbours = Array.from({ length: 10 }, (_, i) => parseLink(reality(`203.0.113.${i + 1}`)))
  const others = Array.from({ length: 4 }, (_, i) => parseLink(tls(`198.51.100.${i * 0 + 1}`).replace('@198.51.100.1', `@192.0.${i + 2}.1`)))
  const spread = spreadOut([...neighbours, ...others], 6)
  check(spread.length === 6 && spread.filter((s) => s.server.startsWith('203.0.113.')).length === 3 && spread.slice(0, 2).every((s) => s.server.startsWith('203.0.113.')), `the best stay first, but neighbours don't fill the list (${spread.filter((s) => s.server.startsWith('203.0.113.')).length} of 6 from one range)`)
  check(spreadOut(neighbours, 6).length === 6, 'with nothing else to take, neighbours fill up')
  const firstUp = choosePublicCandidates(links, new Set(), 10, Math.random, [{ links: Array.from({ length: 8 }, (_, i) => reality('192.0.2.' + (i + 1))), share: 0.5 }])
  check(firstUp.length === 10 && firstUp.slice(0, 5).every((s) => s.server.startsWith('192.0.2.')) && firstUp.slice(5).every((s) => !s.server.startsWith('192.0.2.')), 'a list that goes first takes its share, no more')
  const android = Array.from({ length: 40 }, (_, i) => reality(`192.0.${10 + Math.floor(i / 8)}.${(i % 8) + 1}`))
  const poolPicked = choosePublicCandidates(android, new Set(), 40)
  check(poolPicked.length === 40 && poolPicked.every((s) => android.some((l) => l.includes('@' + s.server + ':'))), 'the pool tests only the Android list')
  check(PUBLIC_ANDROID_SHARE === 0.5 && PUBLIC_ANDROID_LIST[0].includes('justVisiting992/xray-Config-Collector/main/mixed_iran.txt'), 'the pool gets half the test budget, from mixed_iran.txt alone')
  const answered = Array.from({ length: 100 }, (_, i) => parseLink(reality(`10${Math.floor(i / 10)}.${i % 10}.5.1`)))
  const times = new Map(answered.map((s, i) => [s.id, 50 + i * 20]))
  answered[90].publicConfig = { downMbps: 30 }
  const tried = pickSample(answered, times, 20)
  check(tried.length === 20 && new Set(tried).size === 20 && tried[0] === answered[90] && tried.filter((s) => times.get(s.id)! > 500).length >= 6, 'the ones already held get a try, and so do higher pings')
  check(tried.slice(1).every((s) => times.get(s.id)! <= 1500), 'a ping that makes pages crawl gets none while there are others')
  console.log('Country search and diversity')
  check(countryHintOfName('🇺🇸 US | fast') === 'US' && countryHintOfName('🇩🇪 Frankfurt') === 'DE' && countryHintOfName('Netherlands 3') === 'NL' && countryHintOfName('no country here') === undefined, 'a flag or country name in the config name is the hint')
  check(countryHintOfLink(reality('203.0.120.1').replace('#ad%20%40channel', '#' + encodeURIComponent('🇺🇸 United States'))) === 'US', 'the hint is read from the link name, encoded or not')
  const mixed = [
    ...Array.from({ length: 30 }, (_, i) => reality(`203.0.${130 + Math.floor(i / 8)}.${(i % 8) + 1}`).replace('#ad%20%40channel', '#' + encodeURIComponent('🇺🇸 US'))),
    ...Array.from({ length: 30 }, (_, i) => reality(`198.51.${130 + Math.floor(i / 8)}.${(i % 8) + 1}`).replace('#ad%20%40channel', '#' + encodeURIComponent('🇩🇪 DE')))
  ]
  const usPicked = chooseCountryCandidates(mixed, new Set(), 'US', 10)
  check(usPicked.length === 10 && usPicked.every((x) => x.server.startsWith('203.0.')), 'a country search tests only that country\'s configs, up to its budget')
  check(chooseCountryCandidates(mixed, new Set(), 'FR', 10).length === 0, 'a country the list does not claim gives no candidates')
  const rankedFound = [
    ...Array.from({ length: 10 }, (_, i) => ({ exit: 'DE', n: i })),
    ...Array.from({ length: 4 }, (_, i) => ({ exit: 'US', n: 10 + i })),
    ...Array.from({ length: 4 }, (_, i) => ({ exit: 'NL', n: 20 + i }))
  ]
  const diverse = keepDiverse(rankedFound, 12)
  check(diverse.length === 12 && diverse[0].n === 0 && diverse.filter((f) => f.exit === 'US').length === 2 && diverse.filter((f) => f.exit === 'NL').length === 2, 'diversity reserves two places per represented country; the best overall stays')
  const profile = (id: string, exit: string, latency: number) => ({ id, name: id, protocol: 'vless' as const, server: '203.0.121.1', port: 443, link: `link-${id}`, latency, outbound: {}, publicConfig: { origin: 'pool' as const, exit, ipScore: 90 } })
  const existing = [profile('de-starred', 'DE', 100), ...Array.from({ length: 15 }, (_, i) => profile(`de-${i}`, 'DE', 110 + i))]
  const freshUs = Array.from({ length: 14 }, (_, i) => profile(`us-${i}`, 'US', 400 + i))
  const merged = mergePoolExits(existing as never, freshUs as never, 'US', new Set(['link-de-starred']))
  check(merged.length === 16 && merged.some((x) => x.id === 'de-starred') && merged.filter((x) => x.publicConfig?.exit === 'US').length === 12, 'a country search keeps up to 12 of its exits, replaces the worst others, never drops a starred exit')
  console.log('Anti-flood caps and the list guard')
  const floodHost = Array.from({ length: 20 }, (_, i) => reality('203.0.114.1').replace(':443', `:${443 + i}`))
  check(choosePublicCandidates(floodHost, new Set(), 100).length === 4, 'one host gives at most 4 configs, however many ports it lists')
  const floodSubnet = Array.from({ length: 40 }, (_, i) => reality(`203.0.115.${i + 1}`))
  check(choosePublicCandidates(floodSubnet, new Set(), 100).length === 8, 'one /24 gives at most 8 configs')
  const floodV6 = Array.from({ length: 20 }, (_, i) => reality(`[2001:db8:9:9::${i + 1}]`))
  check(choosePublicCandidates(floodV6, new Set(), 100).length === 8, 'one IPv6 /64 gives at most 8 configs')
  check(countUsablePublic(floodSubnet) === 8 && countUsablePublic(links) === 60, 'usable counts apply the same caps')
  check(publicListAccepted(50, 0, 0) && publicListAccepted(100, 400, 12) && !publicListAccepted(99, 400, 12) && !publicListAccepted(49, 0, 12) && publicListAccepted(10, 0, 0) && !publicListAccepted(0, 0, 0), 'a download replaces the kept list only with 50+ usable and a quarter of the last good one')
  const ready = Array.from({ length: 6 }, (_, i) => ({ server: parseLink(reality(`203.0.116.${i + 1}`)), exitIp: `198.51.100.${i + 1}` }))
  const readyKept = capReadyPerSubnet([...ready, { server: parseLink(reality('203.0.117.1')), exitIp: '192.0.2.1' }], 12)
  check(readyKept.length === 3 && readyKept[2].exitIp === '192.0.2.1', 'at most 2 ready exits leave from one /24; the next from elsewhere takes the place')
  console.log('Banded ranking and favorites')
  check(scoreBand(80) === 2 && scoreBand(79) === 1 && scoreBand(50) === 1 && scoreBand(49) === 0 && scoreBand(undefined) === -1, 'bands are 80+, 50+, under 50, unknown')
  const exits = [
    { name: 'unknown fast', score: undefined, ping: 10 },
    { name: 'clean slow', score: 100, ping: 900 },
    { name: 'clean fast', score: 81, ping: 100 },
    { name: 'middling', score: 60, ping: 50 },
    { name: 'poor', score: 10, ping: 20 },
    { name: 'clean unmeasured', score: 90, ping: undefined },
    { name: 'clean unmeasured 2', score: 85, ping: -1 }
  ]
  let seed = 7
  const rand = () => ((seed = (seed * 9301 + 49297) % 233280), seed / 233280)
  const banded = bandedRank(exits, (e) => e.score, (e) => e.ping, rand).map((e) => e.name)
  check(banded.slice(0, 2).join() === 'clean fast,clean slow' && banded[4] === 'middling' && banded[5] === 'poor' && banded[6] === 'unknown fast', `cleanest band first, ping inside it, unknown last (${banded.join(', ')})`)
  check(new Set(banded.slice(2, 4)).size === 2 && banded.slice(2, 4).every((n) => n.startsWith('clean unmeasured')), 'unmeasured ones go last in their band')
  check(bandedRank(exits, (e) => e.score, (e) => e.ping, rand).indexOf(exits[1]) > 0, 'a faked perfect score wins no fixed place: the faster clean exit still leads')
  const fav = (over: Partial<Favorite>): Favorite => ({ id: 'f1', name: 'Public 1', kind: 'pool', link: 'vless://x', savedAt: 1000, ...over })
  let favs = addFavorite([], fav({}))
  favs = addFavorite(favs, fav({ id: 'f2', name: 'Renamed by the app', ip: '203.0.113.1' }))
  check(favs.length === 1 && favs[0].id === 'f1' && favs[0].name === 'Public 1' && favs[0].ip === '203.0.113.1', 'starring the same exit again updates it, keeping its id and name')
  favs = renameFavorite(favs, 'f1', '  My exit  ')
  check(favs[0].name === 'My exit' && removeFavorite(favs, 'f1').length === 0, 'a favorite can be renamed and removed')
  check(!favoriteStale(fav({ savedAt: 0 }), Date.now()) && favoriteStale(fav({ savedAt: Date.now() - 15 * 86400_000 }), Date.now()) && !favoriteStale(fav({ savedAt: Date.now() - 13 * 86400_000 }), Date.now()), 'the stale hint comes after 14 days')
  check(addFavorite(Array.from({ length: 100 }, (_, i) => fav({ id: `x${i}`, link: `vless://${i}` })), fav({ id: 'new', link: 'vless://new' })).length === 100, 'at most 100 favorites are kept')
  console.log('Ranking')
  const names = (list: { name: string }[]) => list.map((x) => x.name).join()
  const good = { probes: 12, lost: 0, jitterMs: 20, sites: { ok: 5, of: 5 } }
  const ranked = rankPublic([
    { name: 'crawls', latency: 2500, downMbps: 90, ...good },
    { name: 'near but slow', latency: 80, downMbps: 2, ...good },
    { name: 'far but fast', latency: 700, downMbps: 40, ...good },
    { name: 'drops', latency: 120, downMbps: 40, ...good, lost: 3 },
    { name: 'no sites', latency: 120, downMbps: 40, ...good, sites: { ok: 0, of: 5 } },
    { name: 'best', latency: 300, downMbps: 40, ...good }
  ])
  check(names(ranked) === 'best,far but fast,drops,near but slow,no sites,crawls', `speed, steadiness and sites decide, not the ping alone (${names(ranked)})`)
  const upload = rankPublic([
    { name: 'held back', latency: 100, downMbps: 50, upMbps: 0, ...good },
    { name: 'slow upload', latency: 100, downMbps: 50, upMbps: 1, ...good },
    { name: 'both ways', latency: 300, downMbps: 30, upMbps: 10, ...good }
  ])
  check(names(upload) === 'both ways,slow upload,held back', `an upload that is held back counts (${names(upload)})`)
  check(publicScore({ latency: 100, publicConfig: { downMbps: 50 } }) === publicScore({ latency: 100, publicConfig: { downMbps: 50, upMbps: 20 } }), 'an upload that could not be measured is not held against it')
  check(publicScore({ latency: -1, publicConfig: { downMbps: 90 } }) === 0 && publicScore({}) === 0, 'one that does not answer is worth nothing')
  check(ipFactor({ ipScore: 95 }) === 1 && ipFactor({ ipScore: 60 }) === 0.7 && ipFactor({ ipScore: 20 }) === 0.45 && ipFactor({}) === 0.85, 'IP quality counts by broad band only')
  check(ipFactor({ ipScore: 95, ipProxy: true }) === 0.6 && ipFactor({ ipScore: 20, ipProxy: true }) < ipFactor({ ipScore: 20 }), 'a proxy/VPN/Tor flag is penalised on top of the score')
  const cleanVsDirty = rankPublic([
    { name: 'fast dirty', latency: 100, downMbps: 40, ipScore: 20, ipProxy: true, ...good },
    { name: 'slower clean', latency: 300, downMbps: 40, ipScore: 90, ...good }
  ])
  check(names(cleanVsDirty) === 'slower clean,fast dirty', 'a clean exit outranks a faster flagged one for the kept places')
  check(publicScore({ latency: 100, publicConfig: { downMbps: 40, ipScore: 100 } }) / publicScore({ latency: 100, publicConfig: { downMbps: 40, ipScore: 0 } }) < 2.5, 'a faked perfect score gains a bounded factor, not the crown')
  check(names(byPublicScore([{ name: 'dead', latency: -1 }, { name: 'untested' }, { name: 'ok', latency: 900, publicConfig: { downMbps: 3 } }])) === 'ok,untested,dead', 'the list shows the ones that do not answer last')

  console.log('Leaving a config that has become slow')
  const run = (samples: Partial<SlowSample>[], usual = 200, step = 1000) => {
    const w = new SlowWatch()
    const said = samples.map((s, i) => w.note('a', usual, { at: 1e6 + i * step, down: 0, ms: 200, internet: { ok: true, ms: 30 }, ...s }))
    return said.findIndex(Boolean)
  }
  const many = (n: number, s: Partial<SlowSample>) => Array.from({ length: n }, () => s)
  check(run(many(60, {})) === -1, 'a good one stays')
  check(run(many(60, { ms: 3000 })) === 30, 'slow answers for half a minute are enough')
  check(run([...many(60, {}), ...many(5, { ms: 5000 }), ...many(60, {})]) === -1, 'a bad moment is not')
  check(run(Array.from({ length: 60 }, (_, i) => (i % 2 ? {} : { ms: undefined }))) === 30, 'one that loses half of its checks is not kept')
  check(run(many(60, { ms: 3000, down: 2_000_000 })) === -1, 'a big download slows the checks, not the server')
  check(run(many(60, { ms: 3000, internet: { ok: true, ms: 900 } })) === -1 && run(many(60, { ms: undefined, internet: { ok: false } })) === -1, "nor is it the server's fault when the own internet is slow or down")
  check(run(many(60, { ms: 2000 }), 900) === -1, 'one that always was far away may take longer')
  check(run(many(12, { ms: 4000 }), 200, 4000) === 8, 'checks that each take long still count')
  const rested = new SlowWatch()
  for (let i = 0; i < 31; i++) rested.note('a', 200, { at: 1e6 + i * 1000, down: 0, ms: 3000 })
  rested.rest(1e6 + 31_000)
  let again = -1
  for (let i = 32; i < 400 && again < 0; i++) if (rested.note('a', 200, { at: 1e6 + i * 1000, down: 0, ms: 3000 })) again = i
  check(again >= 331, `then it is left alone for five minutes (${again} s)`)
  check(middleOf([900, 120, 150]) === 150 && middleOf([100, 300]) === 100, 'one odd ping does not count')
  check([PUBLIC_CLEAN_LIST, PUBLIC_CLOUDFLARE_LIST, PUBLIC_ANONYMOUS_LIST, PUBLIC_ANDROID_LIST, ...PUBLIC_SOURCE_LISTS].every((urls) => urls.length === 2 && urls[0].startsWith('https://raw.githubusercontent.com/') && urls[1].startsWith('https://cdn.jsdelivr.net/gh/')), 'every list has a second place to download it')
}

async function fallback() {
  console.log('Downloading')
  const asked: string[] = []
  const links = await fetchPublicLinks(
    async (url) => {
      asked.push(url)
      if (url.includes('raw.githubusercontent.com')) throw new Error('blocked')
      return `${reality('203.0.113.1')}\n${reality('203.0.113.2')}`
    },
    () => undefined
  )
  check(asked.filter((u) => u.includes('jsdelivr')).length === PUBLIC_SOURCE_LISTS.length + 4, 'a blocked GitHub falls back to the CDN')
  check(links.poolLinks.length === 2 && links.freeLinks.length === 0 && links.first.length === 0, 'a link the Android list holds is the pool\'s alone, never a Free config')
  check((await fetchPublicLinks(() => Promise.reject(new Error('blocked')), () => undefined)).poolLinks.length === 0, 'nothing reachable gives no links instead of an error')
}

async function live() {
  console.log('Live: the real lists on this network')
  const started = Date.now()
  const { poolLinks, freeLinks, first } = await fetchPublicLinks(
    async (url) => {
      const res = await fetch(url, { signal: AbortSignal.timeout(20000) })
      if (!res.ok) throw new Error(`HTTP ${res.status}`)
      return res.text()
    },
    (t) => console.log(`  ${t}`)
  )
  check(poolLinks.length > 100 && freeLinks.length > 500 && first.length === 2 && !freeLinks.some((l) => poolLinks.includes(l)), `the Android list gives ${poolLinks.length} pool links, the other lists ${freeLinks.length} free ones, none shared`)
  const candidates = choosePublicCandidates(freeLinks, new Set(), undefined, undefined, first)
  const anonymous = new Set(first[1]?.links)
  check(candidates.length > 100, `${candidates.length} candidates after the filters (${candidates.filter((s) => s.engine === 'xray').length} on Xray)`)

  const dataDir = mkdtempSync(join(tmpdir(), 'bulldozer-public-'))
  const core = new Core({
    singBox: join(root, 'resources/core/sing-box.exe'),
    xray: join(root, 'resources/xray/xray.exe'),
    aether: join(root, 'resources/aether/aether.exe'),
    rulesDir: join(root, 'resources/rules'),
    dataDir
  })
  core.on('log', (l: { text: string }) => /^Public configs/.test(l.text) && console.log(`  ${l.text}`))
  const marks: string[] = []
  const found = await core.findPublicConfigs(candidates, DEFAULT_SETTINGS.testUrl, (step, n) => marks.push(`${step} ${n} at ${Math.round((Date.now() - started) / 1000)} s`))
  const seconds = Math.round((Date.now() - started) / 1000)
  console.log(`  ${marks.join(', ')}; finished at ${seconds} s`)
  console.log(`  kept: ${found.map((f) => `${f.server.protocol} ${f.exit} ${f.latency} ms ${f.downMbps ?? '?'}/${f.upMbps ?? '?'} Mbps, jitter ${f.jitterMs}, lost ${f.lost}/${f.probes}, sites ${f.sites?.ok}${anonymous.has(f.server.link) ? ', Anonymous' : ''}`).join(' | ')}`)
  check(found.length > 0, `${found.length} configs carry real HTTPS traffic`)
  check(found.length <= PUBLIC_KEEP, 'keeps no more than the limit')
  check(found.every((f) => f.exit !== 'IR'), 'none leaves in Iran')
  check(found.every((f, i) => !i || publicScore({ latency: found[i - 1].latency, publicConfig: found[i - 1] }) >= publicScore({ latency: f.latency, publicConfig: f })), 'best first')
  check(seconds < 240, `done in ${seconds} s`)
  await core.stop().catch(() => undefined)
  rmSync(dataDir, { recursive: true, force: true })
}

async function resolvedRefusals() {
  console.log('A candidate name that does not resolve is refused, not waved through')
  const named = parseLink(reality('vpn.example.com'))
  check((await publicRefusalResolved(named, async () => undefined)) === "its name doesn't resolve", 'no answer from the resolver: refused')
  check(
    (await publicRefusalResolved(named, async () => {
      throw new Error('DNS said no')
    })) === "its name doesn't resolve",
    'the resolver failing: refused, not accepted'
  )
  check((await publicRefusalResolved(named, async () => '192.168.1.1')) === 'a local or Iranian address', 'resolving to the local network: refused')
  check((await publicRefusalResolved(named, async () => '127.0.0.1')) === 'a local or Iranian address', 'resolving to this PC: refused')
  check((await publicRefusalResolved(named, async () => 'not-an-address')) === "its name doesn't resolve", 'a nonsense answer: refused')
  check((await publicRefusalResolved(named, async () => '203.0.113.9')) === undefined, 'resolving to a public address: allowed')
  let asked = false
  const addressed = parseLink(reality('203.0.113.1'))
  check(
    (await publicRefusalResolved(addressed, async () => {
      asked = true
      return undefined
    })) === undefined && !asked,
    'an address written out needs no lookup'
  )
  check((await publicRefusalResolved(addressed, async () => '203.0.113.9', '10.0.0.1')) === 'a local or Iranian address', 'the host the core would really dial is the one judged')
}

async function main() {
  offline()
  await resolvedRefusals()
  await fallback()
  if (!process.argv.includes('--offline')) await live()
  console.log(failed ? `\n${failed} failed` : '\nAll passed')
  process.exit(failed ? 1 : 0)
}

void main()
