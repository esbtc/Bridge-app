import { app, BrowserWindow, clipboard, dialog, ipcMain, Menu, nativeImage, net, Notification, powerMonitor, shell, Tray } from 'electron'
import { networkInterfaces } from 'node:os'
import { cpSync, existsSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { randomUUID } from 'node:crypto'
import { dirname, join } from 'node:path'
import { Core } from './core'
import { DiscordPresence, type DiscordActivity } from './discord'
import { fetcherVia, fetchTextVia, lookupExit } from './geo'
import { SNI_LIST_FETCH_MS, SniList } from './snilist'
import { describeLink, extractLinks, parseLink } from './parser'
import { chooseCountryCandidates, choosePublicCandidates, countUsablePublic, fetchPublicLinks, mergePoolExits, PUBLIC_ANDROID_LIST, PUBLIC_ANDROID_SHARE, PUBLIC_COUNTRY_KEEP, PUBLIC_COUNTRY_MIN, PUBLIC_KEEP, PUBLIC_POOL_KEEP, PUBLIC_TEST_MAX, publicKey, publicListAccepted, publicRefusal } from './publicconfigs'
import { SlowWatch } from './slowwatch'
import { bandedRank, byPublicScore, isFreeConfig, isPoolExit, publicScore, rankedPublicExits } from '../shared/publicscore'
import { addFavorite, favoriteForLink, removeFavorite as dropFavorite, renameFavorite as renameFav, type Favorite } from '../shared/favorites'
import { checkIpQuality, type IpReport } from '../shared/ipcheck'
import { IpcheckWindow } from './ipcheckwindow'
import { installPerAppDriver, perAppDriverReady, removeOldProxiFyre, restoreDns } from './perapp'
import { Store } from './store'
import { electronSafeStorageBox } from './safestorage'
import { generateLocalProxyPassword } from './localproxy'
import { fetchSubscription, SubscriptionAnswer, type SubscriptionResult } from './subscription'
import { forgetLan } from './lan'
import { clearSystemProxy, flushDns, isAdmin, listProcesses, networkInfo, relaunchAsAdmin, setAutoStart, stopLeftoverEngines } from './system'
import { KillSwitch, blockedApps, killCover, shouldReconnect } from '../shared/killswitch'
import { FirewallKillSwitch } from './killswitch'
import { ConnectionSounds } from './sounds'
import { checkForUpdate, latestRelease, runInstaller, type Release } from './updater'
import { downloadTo, type Fetcher } from './download'
import { LIST_MAX_BYTES, readTextCapped, safeFetch } from './safefetch'
import { CloudflareError, makeCloudServer } from './cloudflare'
import { KIT_MAX_BYTES, kitReadme, readKit, type Kit } from './kit'
import { isWarp, isWarpConfig, newWarpConfig, newWarpServer } from './warp'
import { isFirefox, newFirefoxServer } from './firefox'
import { isAutoFree, isEmergency, isWay, newAutoFreeServer, newWayServer } from './ways'
import { dnsServerScript } from './ownways'
import { showProtonCheck } from './protoncheck'
import { AmneziaUnreachable, checkConf, confSummary, confToLink, isAmnezia, isConf, isVpnKey, PendingCaptchas, registerVpnKey, selfHostedLinks } from './amnezia'
import { canNest, cleanRelay, relayHop, FREE_KINDS, hopsKey, INNER_KINDS, isConfigThrough, OWN_KINDS, waysToTest, wayTitle, type FreeKind, type Hop, type OwnKind, type Relay } from '../shared/ways'
import { normalizeSite } from '../shared/sites'
import { AUTO_SERVER, PUBLIC_EXITS, PSIPHON_REGIONS, usesTun } from '../shared/types'
import type { AppRule, AppState, CoreStatus, DnsSetup, Engine, ImportResult, LogLine, PlacesKind, RunningProcess, ServerProfile, Settings, SkippedConfig, SpeedTestStatus, PrepareInfo, KitResult, Subscription, TrafficStats, UpdateStatus, WarpOptions } from '../shared/types'

if (!app.requestSingleInstanceLock()) app.quit()
// WebRTC must never send UDP outside a proxy: the ipcheck.ing window's page would otherwise
// show this PC's real address. Its WebRTC is also removed before page scripts (ipcheckwindow.ts).
app.commandLine.appendSwitch('webrtc-ip-handling-policy', 'disable_non_proxied_udp')

const resourcesDir = app.isPackaged ? process.resourcesPath : join(app.getAppPath(), 'resources')
const dataDir = app.getPath('userData')
/**
 * Bulldozer is Bridge renamed, so its data folder moved (%APPDATA%\Bridge -> %APPDATA%\Bulldozer).
 * First run only: if Bulldozer has no state yet and Bridge's folder is there, copy it over —
 * servers, subscriptions, settings and the WARP account identity come along. The Bridge folder
 * is left exactly as it was; nothing is deleted, and Bridge itself keeps working.
 */
try {
  const bridgeDataDir = join(dirname(dataDir), 'Bridge')
  if (!existsSync(join(dataDir, 'state.json')) && existsSync(join(bridgeDataDir, 'state.json'))) {
    cpSync(bridgeDataDir, dataDir, { recursive: true, force: false, errorOnExist: false })
  }
} catch {
  // A failed copy only means starting fresh; the old folder is untouched either way.
}
// Servers, subscriptions and passwords in state.json are encrypted with DPAPI (safeStorage).
const store = new Store(join(dataDir, 'state.json'), electronSafeStorageBox())
const perAppHelper = join(resourcesDir, 'perapp', 'bulldozer-perapp.exe')
const helloHelper = join(resourcesDir, 'hello', 'bulldozer-hello.exe')
const freeHelper = join(resourcesDir, 'free', 'bulldozer-free.exe')
const torExe = join(resourcesDir, 'tor', 'tor.exe')
const lanternExe = join(resourcesDir, 'lantern', 'bulldozer-lantern.exe')
const protonExe = join(resourcesDir, 'proton', 'bulldozer-proton.exe')
const awgExe = join(resourcesDir, 'awg', 'bulldozer-awg.exe')
const core = new Core({
  singBox: join(resourcesDir, 'core', 'sing-box.exe'),
  xray: join(resourcesDir, 'xray', 'xray.exe'),
  aether: join(resourcesDir, 'aether', 'aether.exe'),
  psiphon: join(resourcesDir, 'aether', 'pt', 'psiphon-tunnel-core.exe'),
  perApp: perAppHelper,
  fox: join(resourcesDir, 'fox', 'bulldozer-fox.exe'),
  hello: helloHelper,
  free: freeHelper,
  ownways: join(resourcesDir, 'ownways'),
  tor: torExe,
  lantern: lanternExe,
  proton: protonExe,
  awg: awgExe,
  rulesDir: join(resourcesDir, 'rules'),
  dataDir: join(dataDir, 'core')
})
void core.setSites(store.state.vpnSites ?? [])

/** The local proxy's password, generated once and kept, so the Settings page can always show it. */
function ensureLocalProxyPassword(): void {
  const { localProxyAuth, localProxyPassword } = store.state.settings
  if (localProxyAuth && !localProxyPassword) store.update((s) => (s.settings.localProxyPassword = generateLocalProxyPassword()))
}
ensureLocalProxyPassword()

/** Bulldozer's own engine programs: the only ones the kill switch lets out while it blocks. */
const ENGINE_PATHS = [
  join(resourcesDir, 'core', 'sing-box.exe'),
  join(resourcesDir, 'xray', 'xray.exe'),
  join(resourcesDir, 'aether', 'aether.exe'),
  join(resourcesDir, 'aether', 'pt', 'psiphon-tunnel-core.exe'),
  perAppHelper,
  helloHelper,
  freeHelper,
  torExe,
  join(resourcesDir, 'tor', 'lyrebird.exe'),
  lanternExe,
  protonExe,
  awgExe,
  join(resourcesDir, 'fox', 'bulldozer-fox.exe'),
  join(resourcesDir, 'ownways', 'masterdnsvpn.exe'),
  join(resourcesDir, 'ownways', 'mhrv-rs.exe')
]

// ---------- kill switch ----------
// The state machine (shared/killswitch.ts, Android's semantics) decides; the firewall
// (main/killswitch.ts) holds traffic back. This shell connects the two to connect/disconnect.
const ks = new KillSwitch(() => store.state.settings.killSwitch)
const firewall = new FirewallKillSwitch(dataDir)
const sounds = new ConnectionSounds(dataDir, (text, level) => core.log(text, level))
/** The last core state, for the connect/disconnect sounds. */
let prevCoreState: CoreStatus['state'] = 'stopped'
let ksError: string | undefined
let ksRetryAt: number | undefined
let ksRetryTimer: NodeJS.Timeout | undefined
/** The user asked to disconnect: a stop now is theirs, not a drop to recover from. */
let userDisconnecting = false
/** A connect() is running: its failure is handled there, not again by the status watcher. */
let connecting = false

/** The core's status with the kill switch's own state beside it, for the window. */
function statusOut(): CoreStatus {
  const show = store.state.settings.killSwitch || ks.blocking || !!ksError
  return {
    ...core.status,
    killSwitch: show ? { blocking: !!firewall.engaged || ks.blocking, error: ksError, retryAt: ksRetryAt } : undefined
  }
}

function pushKillSwitch(): void {
  send('status', statusOut())
  updateTray()
}

function notify(title: string, body: string): void {
  try {
    if (!Notification.isSupported()) return
    const n = new Notification({ title, body })
    n.on('click', showWindow)
    n.show()
  } catch {
    // A notification that can't show must never break connecting; the log and Home still say it.
  }
}

const fa = () => store.state.settings.language === 'fa'

/**
 * Puts the firewall block up for the current mode. Another VPN tool already carrying traffic
 * is never fought: the block stays down and the user is told why. A failure (no admin rights
 * above all) is surfaced on Home, in a notification and in the log; connecting goes on, but
 * nobody is told traffic is held when it isn't.
 */
async function engageKillSwitch(): Promise<void> {
  if (!store.state.settings.killSwitch) return
  const { mode } = store.state.settings
  const driver = mode === 'per-app' && (await perAppDriverReady(perAppHelper).catch(() => false))
  const cover = killCover(mode, driver)
  if (cover === 'all') {
    const net = await networkInfo().catch(() => undefined)
    if (net?.otherTunnels.length) {
      ksError = `Another VPN is active (${net.otherTunnels.join(', ')}), so the kill switch is not blocking; Bulldozer does not fight it. Close it, or turn the kill switch off.`
      core.log(`Kill switch: ${ksError}`, 'warn')
      notify(fa() ? 'کیل‌سوییچ فعال نشد' : 'Kill switch not blocking', ksError)
      pushKillSwitch()
      return
    }
  }
  try {
    await firewall.engage(cover, [...ENGINE_PATHS, process.execPath], blockedApps(store.state.appRules))
    if (ksError) ksError = undefined
    core.log(
      cover === 'all'
        ? 'Kill switch: holding all traffic back except Bulldozer itself until the tunnel is up'
        : 'Kill switch: holding the VPN apps back until the tunnel is up (other apps stay direct, as Per-App means)'
    )
  } catch (e) {
    const admin = await isAdmin().catch(() => false)
    ksError = admin
      ? `The kill switch could not block traffic: ${e instanceof Error ? e.message : e}`
      : 'The kill switch needs administrator rights to block traffic. Use "Restart as admin", or turn the kill switch off.'
    core.log(`Kill switch: ${ksError}`, 'error')
    notify(fa() ? 'کیل‌سوییچ نتوانست ترافیک را نگه دارد' : 'Kill switch could not block traffic', ksError)
  }
  pushKillSwitch()
}

/** Lets the firewall go. The state machine is the caller's to settle. */
async function releaseKillSwitch(): Promise<void> {
  clearTimeout(ksRetryTimer)
  ksRetryTimer = undefined
  ksRetryAt = undefined
  if (firewall.engaged || (await firewall.hasLeftover().catch(() => false))) {
    await firewall.release().catch((e) => core.log(`Kill switch: could not let traffic go: ${e instanceof Error ? e.message : e}`, 'error'))
    core.log('Kill switch: traffic let go')
  }
  pushKillSwitch()
}

/** While blocking after a drop or a failed reconnect: try again after a pause, for as long as it takes. */
function scheduleKillRetry(): void {
  clearTimeout(ksRetryTimer)
  const wait = ks.retryInMs()
  ksRetryAt = Date.now() + wait
  core.log(`Kill switch: traffic stays blocked; Bulldozer tries to connect again in ${Math.round(wait / 1000)} s`, 'warn')
  pushKillSwitch()
  ksRetryTimer = setTimeout(() => {
    ksRetryAt = undefined
    if (!store.state.settings.killSwitch || !ks.blocking || core.status.state !== 'stopped' || userDisconnecting) return
    void connect({ again: true }).catch((e) => core.log(`Kill switch: connecting again failed: ${e instanceof Error ? e.message : e}`, 'error'))
  }, wait)
}

/** A connect failed, or the tunnel dropped: block and retry, or let go (Android's rule). */
async function killSwitchFailed(again: boolean): Promise<void> {
  if (ks.failed(again) === 'block') {
    await engageKillSwitch()
    scheduleKillRetry()
    notify(
      fa() ? 'اتصال قطع شد؛ کیل‌سوییچ ترافیک را نگه داشته' : 'Connection lost; the kill switch is holding traffic',
      fa() ? 'بولدوزر خودش دوباره وصل می‌شود. برای آزاد کردن اینترنت، قطع اتصال را بزنید.' : 'Bulldozer reconnects by itself. Press Disconnect to let traffic go.'
    )
  } else {
    ksError = undefined
    await releaseKillSwitch()
  }
}

/** The user's own Disconnect: the one thing that always lets go. */
/** The connection intention, kept across restarts: Connect sets it, Disconnect clears it. */
function setWantConnected(want: boolean): void {
  if (!!store.state.wantConnected === want) return
  store.update((st) => (st.wantConnected = want))
}

async function disconnect(): Promise<void> {
  userDisconnecting = true
  setWantConnected(false)
  try {
    ks.stopped()
    ksError = undefined
    clearTimeout(ksRetryTimer)
    ksRetryAt = undefined
    await core.stop()
    await releaseKillSwitch()
  } finally {
    userDisconnecting = false
  }
}

let win: BrowserWindow | undefined
let tray: Tray | undefined
let quitting = false

/**
 * What changes many times a second. A hidden or minimized window skips it, so Bulldozer in the tray
 * doesn't redraw a page nobody sees; when the window shows again it asks for all of it once (resync).
 */
const LIVE = new Set(['status', 'stats', 'logs'])
let missed = false

function send(channel: string, payload: unknown): void {
  if (!win || win.isDestroyed()) return
  if (LIVE.has(channel) && (!win.isVisible() || win.isMinimized())) {
    missed = true
    return
  }
  win.webContents.send(channel, payload)
}

/** The window is on screen again: it fetches the status and log lines it skipped. */
function resync(): void {
  if (!missed || !win || win.isDestroyed()) return
  missed = false
  win.webContents.send('resync', null)
}

/** Servers being pinged right now, so their latency shows a loading animation. */
const pinging = new Set<string>()
let publicStatus: AppState['publicStatus']
let preparing: AppState['preparing']
let speedTest: SpeedTestStatus = { running: false }
let speedAbort: AbortController | undefined
function setSpeedTest(s: SpeedTestStatus): void {
  speedTest = s
  send('speedTest', s)
}

function pushState(): void {
  send('state', { ...store.state, pinging: [...pinging], publicStatus, preparing })
  updateTray()
}

/** Tests these servers' latency, saves the results, and shows them as pinging meanwhile. */
async function ping(targets: ServerProfile[]): Promise<void> {
  targets = targets.filter((s) => !isWarp(s) && !isFirefox(s) && !isWay(s))
  const ids = targets.map((s) => s.id)
  for (const id of ids) pinging.add(id)
  pushState()
  // Each server shows its result as soon as it has one, not all of them when the slowest is done.
  let shown: NodeJS.Timeout | undefined
  const onResult = (id: string, ms: number) => {
    pinging.delete(id)
    // Saved to disk once, when all are done: writing the whole state for each server would be slow.
    const server = store.state.servers.find((x) => x.id === id)
    if (server) server.latency = ms
    shown ??= setTimeout(() => {
      shown = undefined
      pushState()
    }, 300)
  }
  try {
    const results = await core.testLatency(targets, store.state.settings.testUrl, { onResult })
    store.update((s) => {
      for (const server of s.servers) if (results.has(server.id)) server.latency = results.get(server.id)
    })
  } finally {
    clearTimeout(shown)
    for (const id of ids) pinging.delete(id)
    pushState()
  }
}

// Connected through Tor: the Tor Project can be asked for fresh bridges now, also where it is blocked.
core.on('status', (s: CoreStatus) => {
  if (s.state === 'running' && s.proxyPort && s.hops?.some((h) => h.kind === 'tor')) void core.free.refreshBridges(fetcherVia(s.proxyPort))
})

// Look up the VPN's exit location once per connection (keyed by its start time).
let exitLookedUpFor: number | undefined
const discord = new DiscordPresence((text, level) => core.log(text, level))

/** The app icon, from the public repo, so the activity shows it without uploading it to Discord. */
const DISCORD_ICON = 'https://raw.githubusercontent.com/esbtc/Bridge-app/main/resources/icon.png'
/** Cloudflare's own icon, shown small over the Bulldozer icon while on WARP. */
const CLOUDFLARE_ICON = 'https://www.cloudflare.com/img/favicon/apple-touch-icon.png'
/** Iran's flag as plain stripes, as the app shows it (resources/flag-ir.png); other countries come from flagcdn. */
const IRAN_FLAG = 'https://raw.githubusercontent.com/esbtc/Bridge-app/main/resources/flag-ir.png'
/** The fox the app shows for Firefox VPN (not Mozilla's logo), for when its exit isn't known yet. */
const FOX_ICON = 'https://raw.githubusercontent.com/esbtc/Bridge-app/main/src/renderer/src/assets/emoji/fox.webp'
const flagImage = (code: string) => (code.toUpperCase() === 'IR' ? IRAN_FLAG : `https://flagcdn.com/w80/${code.toLowerCase()}.png`)

/**
 * What Discord shows while connecting or connected: the server Bulldozer is on, the mode, where
 * traffic exits (with that country's flag, small, over the Bulldozer icon) and for how long.
 * The exit's IP address is never shown.
 */
function discordActivity(): DiscordActivity | null {
  const s = core.status
  if (s.state !== 'running' && s.state !== 'starting') return null
  const server = store.state.servers.find((x) => x.id === s.serverId)
  const warp = !!server && isWarp(server)
  const firefox = !!server && isFirefox(server)
  // Psiphon, Opera, VeePN, Tor and the advanced connection: the tunnels really in use, once they are open.
  const way = server?.way && (s.state === 'running' && s.hops?.length ? s.hops : server.way.hops)
  const name = !server
    ? 'a VPN server'
    : way && !way.length && isAutoFree(server)
      ? 'Auto connection'
      : way
      ? wayTitle(way, server.protocol !== 'chain' || server.way!.hops.length === 1)
      : warp
        ? s.warpFirefox
          ? 'Free WARP inside Firefox VPN'
          : 'Free WARP (Cloudflare)'
        : firefox
          ? s.firefoxPsiphon === 'on'
            ? 'Psiphon inside Firefox VPN'
            : 'Firefox VPN (free)'
          : server.name
  const mode = { 'per-app': 'Per-App', tun: 'Full VPN', 'system-proxy': 'System Proxy', 'proxy-only': 'Proxy only' }[s.mode ?? 'per-app'] ?? 'VPN'
  // Firefox VPN: until the exit is looked up (or if the lookup fails), the location picked in the app.
  const picked = firefox ? server?.firefox?.location : undefined
  const exit = s.exit ?? (picked ? { ip: '', countryCode: picked, country: new Intl.DisplayNames(['en'], { type: 'region' }).of(picked.toUpperCase()) || picked } : undefined)
  // On WARP the exit is Cloudflare's network, so its logo stands in for the country flag (as in the app).
  const badge = warp
    ? { small_image: CLOUDFLARE_ICON, small_text: exit ? `Cloudflare WARP · Exit in ${exit.country}` : 'Cloudflare WARP' }
    : firefox
      ? {
          small_image: exit ? flagImage(exit.countryCode) : FOX_ICON,
          small_text: exit ? `Firefox VPN · Exit in ${exit.city ? `${exit.city}, ` : ''}${exit.country}` : 'Firefox VPN · Location picked by Mozilla'
        }
      : exit
      ? { small_image: flagImage(exit.countryCode), small_text: way ? `${name} · Exit in ${exit.city ? `${exit.city}, ` : ''}${exit.country}` : exit.city ? `${exit.city}, ${exit.country}` : exit.country }
      : {}
  return {
    details: s.state === 'starting' ? `Connecting to ${name}` : `Connected to ${name}`,
    state: s.state === 'starting' ? mode : exit ? `${mode} · Exit in ${exit.country}` : mode,
    timestamps: s.state === 'running' && s.startedAt ? { start: s.startedAt } : undefined,
    assets: {
      large_image: DISCORD_ICON,
      large_text: `Bulldozer ${app.getVersion()}`,
      ...badge
    },
    buttons: [{ label: 'Get Bulldozer', url: 'https://github.com/esbtc/Bridge-app/releases/latest' }]
  }
}

/**
 * Looks up the exit for the connection that started at `startedAt`. A tunnel can be slow for
 * its first seconds (WARP often is), so it tries again a few times before giving up; on WARP,
 * the exit country Aether reported is used if every lookup fails.
 */
async function findExit(port: number, startedAt: number): Promise<void> {
  const serverId = core.status.serverId
  const current = () => core.status.state === 'running' && core.status.startedAt === startedAt && core.status.serverId === serverId
  for (const wait of [1000, 4000, 10000, 30000]) {
    await new Promise((r) => setTimeout(r, wait))
    if (!current()) return
    const exit = await lookupExit(port)
    if (!current()) return
    if (exit) {
      core.log(`VPN exit: ${exit.ip} (${exit.city ? exit.city + ', ' : ''}${exit.country})`)
      // Cloudflare's own word on whether this tunnel is on WARP+ ("plus") or free WARP ("on").
      if (store.state.warpPlus && store.state.servers.some((s) => s.id === core.status.serverId && isWarp(s))) {
        void fetchTextVia(port, 'https://www.cloudflare.com/cdn-cgi/trace').then(
          (trace) => core.log(`Free WARP: Cloudflare reports this tunnel as warp=${trace.match(/^warp=(\w+)/m)?.[1] ?? 'unknown'}`),
          () => undefined
        )
      }
      core.setExit(exit)
      void refreshIpQuality()
      return
    }
  }
  const code = core.warpExit
  if (code) {
    const country = new Intl.DisplayNames(['en'], { type: 'region' }).of(code) || code
    core.log(`Could not look up the VPN exit location; using the country WARP reported (${country})`, 'warn')
    core.setExit({ ip: '', countryCode: code, country })
  } else core.log('Could not look up the VPN exit location', 'warn')
}


// ---------- IP quality ----------

/** A report this young for the same exit address is shown again instead of asking every source. */
const IP_REPORT_FRESH_MS = 6 * 3600_000
let ipCheckRun: Promise<void> | undefined

/** One source's answer through the exit itself; undefined when it doesn't answer. Keys ride in headers. */
function ipFetcher(port: number): (url: string, headers?: Record<string, string>) => Promise<string | undefined> {
  return async (url, headers) => {
    try {
      const res = await fetcherVia(port)(url, { headers, signal: AbortSignal.timeout(20_000) })
      if (!res.ok) return undefined
      return await readTextCapped(res, 256 * 1024)
    } catch {
      return undefined
    }
  }
}

/**
 * The current exit's IP quality, checked through the exit itself (every source is asked from
 * the exit's address, so the sources judge that address). Cached per address for six hours;
 * `force` asks again, e.g. after the user adds a key. A source that doesn't answer is left
 * out of the report, never guessed.
 */
async function refreshIpQuality(force = false): Promise<void> {
  const exit = core.status.exit
  const port = core.probePort
  if (core.status.state !== 'running' || !exit?.ip || !port) return
  const ipcheckScore = store.state.ipcheckScores?.[exit.ip]?.score
  const cached = store.state.ipReports?.[exit.ip]
  if (!force && cached && Date.now() - cached.at < IP_REPORT_FRESH_MS) {
    core.setIpQuality(cached, ipcheckScore)
    return
  }
  if (ipCheckRun) return ipCheckRun
  const serverId = core.status.serverId
  const startedAt = core.status.startedAt
  ipCheckRun = (async () => {
    const report: IpReport | undefined = await checkIpQuality(ipFetcher(port), { full: true, keys: store.state.settings.ipKeys }).catch(() => undefined)
    if (!report) return core.log('IP quality: no source answered through this exit', 'warn')
    store.update((st) => {
      const reports = { ...(st.ipReports ?? {}), [report.ip]: report }
      // Keep the newest fifty addresses; older reports are of exits long gone.
      st.ipReports = Object.fromEntries(Object.entries(reports).sort((a, b) => b[1].at - a[1].at).slice(0, 50))
    })
    core.log(
      `IP quality: ${report.score === undefined ? 'unavailable' : `${report.score}/100`} for ${report.ip} (${report.sources.join(', ') || 'no sources'})`
    )
    if (core.status.state === 'running' && core.status.serverId === serverId && core.status.startedAt === startedAt && core.status.exit?.ip === report.ip) {
      core.setIpQuality(report, store.state.ipcheckScores?.[report.ip]?.score)
    }
  })().finally(() => (ipCheckRun = undefined))
  return ipCheckRun
}
handle('recheckIpQuality', () => refreshIpQuality(true))

/** ipcheck.ing itself, through the tunnel in use only (see ipcheckwindow.ts). */
const ipcheckWindow = new IpcheckWindow({
  dataDir,
  parent: () => win,
  fa: () => store.state.settings.language === 'fa',
  proxy: () => core.ipcheckProxy,
  exitIp: () => core.status.exit?.ip || undefined,
  onScore: (ip, score) => {
    store.update((st) => {
      const scores = { ...(st.ipcheckScores ?? {}), [ip]: { score, at: Date.now() } }
      st.ipcheckScores = Object.fromEntries(Object.entries(scores).sort((a, b) => b[1].at - a[1].at).slice(0, 50))
    })
    if (core.status.exit?.ip === ip) core.setIpQuality(core.status.ipQuality, score)
  },
  log: (text, level) => core.log(text, level)
})
handle('openIpcheck', () => ipcheckWindow.open())
handle('clearIpcheckData', () => ipcheckWindow.clearData())

// The server names the SNI finder goes through, from the list shared with Bulldozer for Android:
// through the VPN while connected (it may be blocked otherwise), else on the user's own network.
const sniList = new SniList(join(dataDir, 'core', 'sni-list.json'), join(resourcesDir, 'sni.txt'))
async function refreshSniList(port = core.probePort): Promise<boolean> {
  const fresh = await sniList.refresh(async (url) => {
    if (port) return fetchTextVia(port, url)
    const res = await safeFetch(fetch, url, { signal: AbortSignal.timeout(SNI_LIST_FETCH_MS) })
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    return readTextCapped(res, LIST_MAX_BYTES)
  })
  if (fresh) core.log(`SNI finder: the online list has ${sniList.names().length} server names now`)
  return fresh
}
core.sniList = { names: () => sniList.names(), refresh: () => refreshSniList() }
/** A few seconds after connecting, once the tunnel has settled. */
function refreshSniListSoon(port: number): void {
  if (!sniList.old()) return
  setTimeout(() => {
    if (core.status.state === 'running' && core.probePort === port) void refreshSniList(port)
  }, 5000)
}

core.on('status', (s) => {
  // A short sound when the connection comes up, and another when it goes down (the user's
  // Disconnect or a drop). A first connect that fails never came up, so it stays quiet.
  if (store.state.settings.connectionSounds) {
    if (s.state === 'running' && prevCoreState !== 'running') sounds.play('connect')
    else if (s.state === 'stopped' && prevCoreState === 'running') sounds.play('disconnect')
    else if (s.state === 'stopped' && prevCoreState === 'stopping') sounds.play('disconnect')
  }
  prevCoreState = s.state
  // The kill switch follows the tunnel: up lets the block go; a stop nobody asked for, after
  // the tunnel was up, puts it up and starts the retries. A connect() in flight settles its
  // own failure, and the user's Disconnect settles itself.
  if (s.state === 'running' && (ks.blocking || firewall.engaged)) {
    ks.up()
    ksError = undefined
    void releaseKillSwitch()
  } else if (s.state === 'stopping' && !userDisconnecting && !connecting && ks.wasUp && store.state.settings.killSwitch) {
    ks.lost()
    void engageKillSwitch()
  } else if (s.state === 'stopped' && s.error && !userDisconnecting && !connecting && ks.wasUp && store.state.settings.killSwitch) {
    void killSwitchFailed(true)
  }
  send('status', statusOut())
  updateTray()
  discord.update(discordActivity())
  watchHealth(s)
  // Once per connection, and again after switching servers without reconnecting.
  const exitKey = s.switchedAt ?? s.startedAt
  if (s.state === 'running' && s.startedAt && exitKey !== exitLookedUpFor && core.probePort) {
    exitLookedUpFor = exitKey
    void findExit(core.probePort, s.startedAt)
    refreshSniListSoon(core.probePort)
  }
})
core.on('stats', (s: TrafficStats) => {
  downSpeed = s.downSpeed
  send('stats', s)
})
// The SNI finder Bulldozer runs by itself while connected (see Core.keepSniReserve).
core.on('warpDiagnosis', (d) => send('warpDiagnosis', d))
core.on('firefoxInfo', (i) => send('firefoxInfo', i))
core.proton.onChange = (i) => send('protonInfo', i)
core.proton.showCheck = (url, port, signal) => showProtonCheck(url, port, signal, win, store.state.settings.language === 'fa', (line) => core.log(line, 'warn'))
// Free WARP found no way through: Bulldozer looks for server names that get through, and once it has
// one, connects again, unless the user has done something else meanwhile.
core.on('warpFailed', () => {
  const tried = store.state.selectedServerId
  void core.findWarpNamesAfterFailure().then((found) => {
    const still = store.state.servers.find((s) => s.id === store.state.selectedServerId)
    if (!found || core.status.state !== 'stopped' || store.state.selectedServerId !== tried || !still || !isWarp(still)) return
    core.log('Free WARP: the SNI finder found a way that gets through, so Bulldozer connects again')
    void connect().catch((e) => core.log(`Free WARP: connecting again failed: ${e instanceof Error ? e.message : e}`, 'error'))
  })
})
// Under load sing-box prints hundreds of lines a second; sending each one made the
// whole UI re-render per line. Batch them instead.
let logBatch: LogLine[] = []
let logTimer: NodeJS.Timeout | undefined
core.on('log', (l: LogLine) => {
  logBatch.push(l)
  logTimer ??= setTimeout(() => {
    send('logs', logBatch.slice(-1000))
    logBatch = []
    logTimer = undefined
  }, 250)
})

// ---------- servers ----------

/**
 * Parses links into servers, collecting the ones that can't be used (with the reason).
 * Servers whose link is in `keep` keep their id and last latency, so a subscription
 * update doesn't lose the selection or test results.
 */
function parseLinks(links: string[], keep = new Map<string, ServerProfile>()): { servers: ServerProfile[]; skipped: SkippedConfig[] } {
  const servers: ServerProfile[] = []
  const skipped: SkippedConfig[] = []
  const seen = new Set<string>()
  for (const link of links) {
    if (seen.has(link)) continue
    seen.add(link)
    try {
      const p = parseLink(link)
      const old = keep.get(link)
      // What the config goes through, chosen for it alone, stays with it across updates.
      servers.push(old ? { ...p, id: old.id, latency: old.latency, ...(old.through !== undefined ? { through: old.through } : {}) } : p)
    } catch (e) {
      skipped.push({ ...describeLink(link), reason: e instanceof Error ? e.message : String(e) })
    }
  }
  return { servers, skipped }
}

function importResult(added: number, skipped: SkippedConfig[]): ImportResult {
  return { added, errors: skipped.map((s) => `${s.name}: ${s.reason}`) }
}

/** Passes a result through, pinging the servers in the background when something was added. */
function withAutoPing(result: ImportResult, reason: string): ImportResult {
  if (result.added) autoPing(reason)
  return result
}

function addLinks(links: string[]): ImportResult {
  const existing = new Set(store.state.servers.map((s) => s.link))
  const { servers, skipped } = parseLinks(links.filter((l) => !existing.has(l)))
  store.update((s) => {
    const received = servers.filter(isWarp)
    s.servers.push(...servers.filter((x) => !isWarp(x)))
    if (received.length) {
      // Received WARP configs live under the Free WARP card, like the ones Bulldozer finds itself.
      let at = s.servers.findIndex((x) => isWarp(x) && !isWarpConfig(x))
      if (at < 0) s.servers.unshift(newWarpServer()), (at = 0)
      s.servers.splice(at + 1, 0, ...received)
      if (!s.selectedServerId) s.selectedServerId = received[0].id
    }
    if (!s.selectedServerId && s.servers.length) s.selectedServerId = s.servers[0].id
  })
  pushState()
  const summary = servers.filter(isAmnezia).map((s) => confSummary(s.amnezia!.conf))
  return { ...importResult(servers.length, skipped), ...(summary.length ? { summary } : {}) }
}

/**
 * Directly first. Many panels sit on Cloudflare addresses that time out on a filtered network,
 * so if the server didn't answer, it goes through the VPN or, disconnected, a temporary WARP tunnel.
 */
async function fetchSubscriptionAnyRoute(url: string): Promise<SubscriptionResult> {
  try {
    return await fetchSubscription(url)
  } catch (e) {
    if (e instanceof SubscriptionAnswer) throw e
    const port = core.vpnPort
    if (port) {
      core.log(`Subscription: no answer directly (${e instanceof Error ? e.message : e}), trying through the VPN`)
      return fetchSubscription(url, fetcherVia(port))
    }
    if (core.status.state !== 'stopped') throw e
    core.log(`Subscription: no answer directly (${e instanceof Error ? e.message : e}), trying through WARP`)
    return core.withWarpProxy((warp) => fetchSubscription(url, fetcherVia(warp)))
  }
}

async function refreshSubscription(id: string): Promise<ImportResult> {
  const sub = store.state.subscriptions.find((s) => s.id === id)
  if (!sub) throw new Error('Subscription not found')
  try {
    const { links, usage, title, updateHours } = await fetchSubscriptionAnyRoute(sub.url)
    const old = store.state.servers.filter((x) => x.subscriptionId === id)
    const { servers, skipped } = parseLinks(links, new Map(old.map((x) => [x.link, x])))
    for (const s of servers) s.subscriptionId = id
    store.update((s) => {
      // Put the subscription's servers back where they were in the list.
      const at = s.servers.findIndex((x) => x.subscriptionId === id)
      const others = s.servers.filter((x) => x.subscriptionId !== id)
      const insertAt = at < 0 ? others.length : s.servers.slice(0, at).filter((x) => x.subscriptionId !== id).length
      s.servers = [...others.slice(0, insertAt), ...servers, ...others.slice(insertAt)]
      if (!s.servers.some((x) => x.id === s.selectedServerId)) s.selectedServerId = s.servers[0]?.id
      Object.assign(sub, {
        name: sub.name || title || new URL(sub.url).hostname,
        updatedAt: Date.now(),
        usage,
        lastError: undefined,
        total: links.length,
        skipped,
        updateHours: updateHours ?? sub.updateHours
      })
    })
    pushState()
    return importResult(servers.length, skipped)
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e)
    store.update(() => (sub.lastError = msg))
    pushState()
    throw new Error(`Could not update "${sub.name || sub.url}": ${msg}`)
  }
}

const DEFAULT_UPDATE_HOURS = 12

// ---------- public configs ----------

/** Fewer than this still answering, and it's time to look for more. */
const PUBLIC_MIN_ALIVE = 4
const PUBLIC_RETRY_MS = 3600_000
const PUBLIC_REFRESH_MS = 24 * 3600_000
let publicRun: Promise<ImportResult> | undefined

function setPublicStatus(status: AppState['publicStatus']): void {
  publicStatus = status
  pushState()
}

async function directText(url: string): Promise<string> {
  const res = await safeFetch(fetch, url, { signal: AbortSignal.timeout(20000) })
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return readTextCapped(res, LIST_MAX_BYTES)
}

/** The lists, from the network itself if it lets them through, otherwise through the VPN or a temporary WARP tunnel. */
async function downloadPublicLinks(): Promise<{ poolLinks: string[]; freeLinks: string[]; first: { links: string[]; share: number }[] }> {
  const log = (text: string) => core.log(text)
  setPublicStatus({ step: 'download' })
  const direct = await fetchPublicLinks(directText, log)
  if (direct.poolLinks.length || direct.freeLinks.length) return direct
  const port = core.vpnPort
  if (port) return fetchPublicLinks((url) => fetchTextVia(port, url), log)
  if (core.status.state !== 'stopped') return direct
  core.log("Public configs: the lists can't be reached directly, trying through WARP")
  setPublicStatus({ step: 'warp' })
  return core.withWarpProxy((port) => fetchPublicLinks((url) => fetchTextVia(port, url), log))
}

/** Looks for public configs, starting from the ones already held. Overlapping calls share one run. */
function refreshPublicConfigs(): Promise<ImportResult> {
  publicRun ??= (async () => {
    let sub = store.state.subscriptions.find((s) => s.public)
    if (!sub) {
      sub = { id: randomUUID(), name: 'Public configs', url: '', public: true }
      const created = sub
      store.update((s) => s.subscriptions.push(created))
    }
    const { id } = sub
    try {
      const { poolLinks, freeLinks, first } = await downloadPublicLinks()
      const old = store.state.servers.filter((s) => s.subscriptionId === id)
      // The two kinds stay apart: Public exits only ever from the Android list, Free configs
      // from the other lists. Ones kept from before the separation have no origin and count
      // as Free configs, so the pool refills from mixed_iran.txt alone.
      const groups = [
        { origin: 'pool' as const, links: poolLinks, old: old.filter(isPoolExit), budget: Math.floor(PUBLIC_TEST_MAX * PUBLIC_ANDROID_SHARE), first: [] as { links: string[]; share: number }[], keep: PUBLIC_POOL_KEEP, name: (i: number) => `Public exit ${i + 1}` },
        { origin: 'free' as const, links: freeLinks, old: old.filter(isFreeConfig), budget: PUBLIC_TEST_MAX - Math.floor(PUBLIC_TEST_MAX * PUBLIC_ANDROID_SHARE), first, keep: PUBLIC_KEEP, name: (i: number) => `Public ${i + 1}` }
      ]
      if (!poolLinks.length && !freeLinks.length && !old.length) throw new Error("The public lists can't be reached on this network right now")
      const keptAll: ServerProfile[] = []
      const stayAll: ServerProfile[] = []
      let tested = 0
      let usableTotal = 0
      for (const g of groups) {
        // The replacement guard, as on Android: a download that no longer holds a real list
        // must not wipe out the ones already kept; those are still retested.
        const usable = g.links.length ? countUsablePublic(g.links) : 0
        usableTotal += usable
        const trusted = g.links.length > 0 && publicListAccepted(usable, 0, g.old.length)
        if (g.links.length && !trusted) core.log(`Public configs: the ${g.origin === 'pool' ? 'Android list' : 'free lists'} came back with only ${usable} usable configs, so they are not trusted to replace the ones already kept`, 'warn')
        const skip = new Set([...old, ...keptAll].map(publicKey))
        const candidates = trusted ? choosePublicCandidates(g.links, skip, g.budget, undefined, g.first) : []
        tested += candidates.length + g.old.length
        const found =
          g.old.length || candidates.length
            ? await core.findPublicConfigs([...g.old, ...candidates], store.state.settings.testUrl, (step, n) => setPublicStatus({ step, n }), { keep: g.keep, diverse: g.origin === 'pool' })
            : []
        const kept: ServerProfile[] = found.slice(0, g.keep).map((f, i) => ({
          ...f.server,
          // The names in the lists are mostly adverts, and nobody checks them.
          name: g.name(i),
          subscriptionId: id,
          latency: f.latency,
          publicConfig: { origin: g.origin, downMbps: f.downMbps, upMbps: f.upMbps, exit: f.exit, exitIp: f.exitIp, ipScore: f.ipScore, ipProxy: f.ipProxy, jitterMs: f.jitterMs, probes: f.probes, lost: f.lost, sites: f.sites }
        }))
        keptAll.push(...kept)
        // The test can miss the config this PC is connected through; it stays until the user moves.
        // A starred (pinned) exit stays too, exactly as starred: a refresh never drops it.
        stayAll.push(...g.old.filter((x) => (x.id === core.status.serverId || !trusted || !!favoriteForLink(store.state.favorites, x.link)) && !kept.some((k) => k.id === x.id)))
      }
      if (!keptAll.length && !stayAll.length) throw new Error('None of the public configs works on this network right now')
      store.update((s) => {
        s.servers = [...s.servers.filter((x) => x.subscriptionId !== id), ...keptAll, ...stayAll]
        // Public exits mode is not one config: after a refresh it stands on the best pool exit
        // now held (unless the connection is running through one, which stays until the user moves).
        if (s.settings.publicExitMode && core.status.state !== 'running' && core.status.state !== 'starting') {
          const pinned = new Set((s.favorites ?? []).filter((f) => f.kind === 'pool' && f.link).map((f) => f.link!))
          s.selectedServerId = rankedPublicExits(s.servers.filter(isPoolExit), pinned, s.settings.publicExitCountry ?? '')[0]?.id ?? keptAll[0]?.id ?? s.selectedServerId
        } else if (!s.servers.some((x) => x.id === s.selectedServerId)) s.selectedServerId = keptAll[0]?.id ?? stayAll[0]?.id
        Object.assign(s.subscriptions.find((x) => x.id === id)!, { updatedAt: Date.now(), lastError: undefined, total: tested, ...(usableTotal >= 50 ? { publicListUsable: usableTotal } : {}) })
      })
      return importResult(keptAll.length, [])
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e)
      // The time is kept too, so a failure doesn't send hundreds of test connections again in ten minutes.
      store.update((s) => Object.assign(s.subscriptions.find((x) => x.id === id) ?? {}, { updatedAt: Date.now(), lastError: msg }))
      throw new Error(msg)
    } finally {
      setPublicStatus(undefined)
    }
  })().finally(() => (publicRun = undefined))
  // A chosen country the general ranking still left short (a far one, usually) gets its
  // own targeted search right after, so picking it is enough.
  void publicRun.then(() => maybeSearchChosenCountry()).catch(() => undefined)
  return publicRun
}


/** The Android list alone, whole: a country search needs all of it, not the first slice. */
async function downloadAndroidLinks(country: string): Promise<string[]> {
  const get = async (fetchText: (url: string) => Promise<string>): Promise<string[]> => {
    for (const url of PUBLIC_ANDROID_LIST) {
      try {
        const links = extractLinks(await fetchText(url))
        if (links.length) return links.slice(0, 30_000)
      } catch (e) {
        core.log(`Public exits: ${new URL(url).hostname} didn't answer (${e instanceof Error ? e.message : e})`)
      }
    }
    return []
  }
  setPublicStatus({ step: 'download', country })
  const direct = await get(directText)
  if (direct.length) return direct
  const port = core.vpnPort
  if (port) return get((url) => fetchTextVia(port, url))
  if (core.status.state !== 'stopped') return direct
  setPublicStatus({ step: 'warp', country })
  return core.withWarpProxy((warpPort) => get((url) => fetchTextVia(warpPort, url)))
}

/**
 * A targeted search for one exit country in the Android list. The general ranking keeps
 * the best-measured exits overall, and a far country's ping (~400 ms for the US from Iran)
 * loses to nearby ones (~150 ms) however many of its configs the list holds, so its exits
 * were never kept. Candidates are the links whose name claims the country; only exits
 * measured to leave from there are kept, merged into the pool in place of its worst
 * non-country exits (starred and in-use exits always stay). Shares the one public run
 * with the general refresh, so the two never test at once.
 */
function searchCountryExits(country: string): Promise<ImportResult> {
  publicRun ??= (async () => {
    const sub = store.state.subscriptions.find((x) => x.public)
    if (!sub) throw new Error('Find public exits first')
    try {
      const links = await downloadAndroidLinks(country)
      const existing = poolServers()
      const skip = new Set(store.state.servers.filter((x) => x.publicConfig).map(publicKey))
      const candidates = chooseCountryCandidates(links, skip, country)
      core.log(`Public exits: looking for ${country} exits among ${candidates.length} of its configs in the Android list`)
      const held = existing.filter((x) => x.publicConfig?.exit === country)
      const found = await core.findPublicConfigs([...held, ...candidates], store.state.settings.testUrl, (step, n) => setPublicStatus({ step, n, country }), {
        keep: PUBLIC_COUNTRY_KEEP,
        sampleMax: 48,
        measureMax: 24
      })
      // The name only claimed the country; the measured exit decides.
      const fresh: ServerProfile[] = found
        .filter((f) => f.exit === country)
        .map((f) => ({
          ...f.server,
          name: 'Public exit',
          subscriptionId: sub.id,
          latency: f.latency,
          publicConfig: { origin: 'pool' as const, downMbps: f.downMbps, upMbps: f.upMbps, exit: f.exit, exitIp: f.exitIp, ipScore: f.ipScore, ipProxy: f.ipProxy, jitterMs: f.jitterMs, probes: f.probes, lost: f.lost, sites: f.sites }
        }))
      const protectedLinks = new Set<string>()
      for (const x of existing) if (x.id === core.status.serverId || favoriteForLink(store.state.favorites, x.link)) protectedLinks.add(x.link)
      const merged = mergePoolExits(existing, fresh, country, protectedLinks).map((x, i) => ({ ...x, name: `Public exit ${i + 1}` }))
      store.update((st) => {
        st.servers = [...st.servers.filter((x) => !isPoolExit(x)), ...merged]
        if (st.settings.publicExitMode && core.status.state !== 'running' && core.status.state !== 'starting') {
          const pinned = new Set((st.favorites ?? []).filter((f) => f.kind === 'pool' && f.link).map((f) => f.link!))
          st.selectedServerId = rankedPublicExits(merged, pinned, st.settings.publicExitCountry ?? '')[0]?.id ?? st.selectedServerId
        } else if (!st.servers.some((x) => x.id === st.selectedServerId)) st.selectedServerId = merged[0]?.id ?? st.servers[0]?.id
      })
      pushState()
      const kept = merged.filter((x) => x.publicConfig?.exit === country).length
      core.log(`Public exits: ${kept} ${country} exit${kept === 1 ? '' : 's'} ready`)
      return importResult(kept, [])
    } finally {
      setPublicStatus(undefined)
    }
  })().finally(() => (publicRun = undefined))
  return publicRun
}

/** The chosen country is short of kept exits: search for it. Nothing chosen, nothing to do. */
function maybeSearchChosenCountry(): void {
  const country = store.state.settings.publicExitCountry
  if (!country || publicRun || !store.state.subscriptions.some((x) => x.public)) return
  if (poolServers().filter((x) => x.publicConfig?.exit === country).length >= PUBLIC_COUNTRY_MIN) return
  void searchCountryExits(country).catch((e) => core.log(`Public exits: the ${country} search failed (${e instanceof Error ? e.message : e})`, 'warn'))
}

/** Testing hundreds of servers stands out on a network, so it happens only when the configs have run low, or once a day. */
function publicRefreshDue(sub: Subscription): boolean {
  if (!sub.updatedAt) return true
  const age = Date.now() - sub.updatedAt
  const alive = store.state.servers.filter((s) => s.subscriptionId === sub.id && (s.latency ?? -1) >= 0).length
  return age >= PUBLIC_REFRESH_MS || (age >= PUBLIC_RETRY_MS && alive < PUBLIC_MIN_ALIVE)
}

/** Updates every subscription whose update interval has passed. Errors are kept on the subscription. */
async function refreshDueSubscriptions(): Promise<void> {
  for (const sub of store.state.subscriptions) {
    if (sub.public) {
      if (publicRefreshDue(sub)) await refreshPublicConfigs().catch((e) => core.log(`Public configs: ${e instanceof Error ? e.message : e}`, 'warn'))
      continue
    }
    const hours = sub.updateHours || DEFAULT_UPDATE_HOURS
    if (sub.updatedAt && Date.now() - sub.updatedAt < hours * 3600_000) continue
    await refreshSubscription(sub.id).catch((e) => core.log(String(e instanceof Error ? e.message : e), 'warn'))
  }
}

// ---------- auto ping / best server ----------

const AUTO_PING_EVERY_MS = 10 * 60_000
/** Ping results younger than this are trusted when Auto picks a server. */
const PING_FRESH_MS = 3 * 60_000
let pingRun: Promise<void> | undefined
let lastPingAt = 0

/** Tests every server's latency and saves the results. Overlapping calls share one run. */
function pingAll(reason: string): Promise<void> {
  pingRun ??= (async () => {
    if (!store.state.servers.length) return
    core.log(`Testing all servers (${reason})`)
    await ping(store.state.servers)
    lastPingAt = Date.now()
  })().finally(() => (pingRun = undefined))
  return pingRun
}

/** Background ping, when the user has it on (Settings, "Ping servers automatically"). */
function autoPing(reason: string): void {
  if (store.state.settings.autoPing) void pingAll(reason).catch((e) => core.log(`Auto ping failed: ${e instanceof Error ? e.message : e}`, 'warn'))
}

/** The responding server with the lowest latency, among these. */
function lowestLatency(servers: ServerProfile[], exclude?: string): ServerProfile | undefined {
  return servers.filter((s) => s.id !== exclude && s.latency !== undefined && s.latency >= 0).sort((a, b) => a.latency! - b.latency!)[0]
}

/** The ways in that come with Bulldozer, which have no address to ping and are never Auto's choice. */
const isBuiltIn = (s: ServerProfile) => isWarp(s) || isFirefox(s) || isWay(s)
const ownServers = () => store.state.servers.filter((s) => !s.publicConfig)
const publicServers = () => store.state.servers.filter(isFreeConfig)
const poolServers = () => store.state.servers.filter(isPoolExit)

/**
 * The public config Auto (or a move off a dead/slow one) goes to. The cleanest IP-score band
 * first, fastest measured ping inside it (see bandedRank): the IP score is self-reported by
 * the exit, so it only ever sorts into broad bands. Which configs are kept at all is still
 * decided by Bulldozer's own measured performance when the lists are refreshed.
 */
function bestPublic(exclude?: string): ServerProfile | undefined {
  const answering = publicServers().filter((s) => s.id !== exclude && publicScore(s) > 0)
  return bandedRank(answering, (s) => s.publicConfig?.ipScore, (s) => s.latency)[0]
}

/**
 * The server Auto should use. Public configs only count for someone who has no server of their
 * own: traffic must never move from a server they chose to one nobody knows, without them asking.
 */
/** The exit Public exits mode connects to: best-ranked for the chosen country, pinned first. */
function bestPublicExit(): ServerProfile | undefined {
  const pinned = new Set((store.state.favorites ?? []).filter((f) => f.kind === 'pool' && f.link).map((f) => f.link!))
  return rankedPublicExits(poolServers(), pinned, store.state.settings.publicExitCountry ?? '')[0]
}

/** An exit picked by hand (Next exit) that the next connect must keep instead of re-picking the best. */
let publicOverrideId: string | undefined

/** Public exits mode: stand on the best exit held now. False when there is none to stand on. */
function pickPublicExit(): boolean {
  const best = bestPublicExit()
  if (!best) return false
  store.update((s) => {
    s.selectedServerId = best.id
    s.settings.autoServer = false
  })
  return true
}

function bestServer(exclude?: string): ServerProfile | undefined {
  const own = ownServers().filter((s) => !isBuiltIn(s))
  return own.length ? lowestLatency(own, exclude) : bestPublic(exclude)
}

/** Auto: selects the best-ping server, pinging first unless the last results are fresh. */
async function pickBestServer(): Promise<void> {
  if (Date.now() - lastPingAt > PING_FRESH_MS || !bestServer()) await pingAll('choosing the best server')
  const best = bestServer()
  if (!best) throw new Error('Auto: no server answered the ping test. Check your internet, or pick a server yourself.')
  if (best.id !== store.state.selectedServerId) {
    store.update((s) => (s.selectedServerId = best.id))
    pushState()
  }
  core.log(`Auto: using ${best.name} (${best.latency} ms)`)
}

// Auto failover: after the server failed its health checks for FAILOVER_AFTER_MS, ping everything and
// move to the best other server. A slightly faster server alone is no reason to switch,
// because switching drops open connections.
let failedChecks = 0
/** The health check runs every second, so a few lost answers are not yet a dead server. */
const FAILOVER_AFTER_MS = 15_000
/**
 * The free ways and tunnels inside each other get longer: an Iranian line holds everything for up to 15 s and
 * then goes on with nothing lost (logs of 2026-12-17), while connecting again cuts every open connection.
 */
const WAY_FAILOVER_AFTER_MS = 22_000
let failingSince = 0
let lastCheckAt = 0
let failingOver = false
// Free WARP without Auto: after the same two failed checks, Bulldozer connects it again (a new tunnel,
// and Psiphon again inside it), since a WARP tunnel the network dropped doesn't always come back by
// itself. When that keeps failing, it waits longer before each next try.
const WARP_RECOVERY_WAIT_MS = [0, 60_000, 120_000, 300_000, 600_000]
let warpRecoveries = 0
let warpRecoveredAt = 0
function recoverTunnel(name: string): void {
  const wait = WARP_RECOVERY_WAIT_MS[Math.min(warpRecoveries, WARP_RECOVERY_WAIT_MS.length - 1)]
  if (Date.now() - warpRecoveredAt < wait) return
  failingOver = true
  warpRecoveries++
  warpRecoveredAt = Date.now()
  core.log(`${name} stopped carrying traffic, so Bulldozer connects it again${warpRecoveries > 1 ? ` (try ${warpRecoveries})` : ''}`, 'warn')
  if (core.status.warp) core.markDeadWarpName()
  core.relayDied()
  void connect()
    .catch((e) => core.log(`${name}: connecting again failed: ${e instanceof Error ? e.message : e}`, 'error'))
    .finally(() => {
      failingOver = false
      failedChecks = 0
    })
}
const slowWatch = new SlowWatch()
let downSpeed = 0

/** The public config in use answers, but badly, and that is how most of them end: moves to one that is clearly better now. */
async function leaveSlowPublic(current: ServerProfile, slow: { why: string; ms: number }): Promise<void> {
  core.log(`${current.name} has become slow (${slow.why}), looking for a better public config`, 'warn')
  await ping(publicServers())
  // The user may have picked something else, or disconnected, meanwhile.
  if (core.status.state !== 'running' || core.status.serverId !== current.id || store.state.selectedServerId !== current.id) return
  const best = bestPublic(current.id)
  if (!best || best.latency! > slow.ms / 2) return core.log('No other public config is clearly better now, so Bulldozer stays on this one')
  // Not by reconnecting: one that can't be switched to at once isn't worth an interruption.
  if (!(await core.switchServer(best).catch(() => false))) return
  store.update((st) => (st.selectedServerId = best.id))
  pushState()
  core.log(`Switched to ${best.name} (${best.latency} ms)`)
}

/**
 * Right after the computer moved to another network (Wi-Fi to cable, another Wi-Fi, a phone's hotspot) or woke
 * from sleep, a tunnel that stops answering is the old network's and won't come back: it is connected again
 * after a few seconds instead of the usual wait for an Iranian line that is only holding traffic for a while.
 */
const NETWORK_CHANGED_FAILOVER_MS = 5_000
/** How long after a network change or waking the short wait applies. */
const NETWORK_CHANGED_WINDOW_MS = 45_000
let networkChangedAt = 0
/** The computer's own network addresses (not Bulldozer's adapter), to see when it moves to another network. */
function networkSignature(): string {
  return Object.entries(networkInterfaces())
    .filter(([name]) => !/^(Bulldozer|Bridge|tun|utun|wintun|sing|wg|lo)|vEthernet|VMware|VirtualBox|Hyper-V|Tailscale|ZeroTier|Npcap|Loopback|Bluetooth|docker|WSL/i.test(name))
    .flatMap(([, list]) => (list ?? []).filter((a) => !a.internal && a.family === 'IPv4' && !a.address.startsWith('169.254.')).map((a) => a.address))
    .sort()
    .join(',')
}
let lastNetwork = networkSignature()
function networkChanged(why: string): void {
  networkChangedAt = Date.now()
  core.networkChanged()
  if (core.status.state !== 'running') return
  core.log(`${why}: if the connection stops answering now, Bulldozer connects again within ${NETWORK_CHANGED_FAILOVER_MS / 1000} s`)
  // Answers cached on the old network may point where this one can't reach.
  void flushDns()
}
setInterval(() => {
  const now = networkSignature()
  if (now === lastNetwork) return
  const was = lastNetwork
  lastNetwork = now
  // Losing the network altogether is no move to another; the one that comes next is.
  if (now && was) networkChanged('The computer moved to another network')
  else if (now) networkChanged('The computer is back on a network')
}, 3000).unref()
app.whenReady().then(() => powerMonitor.on('resume', () => networkChanged('The computer woke from sleep')))

function watchHealth(s: CoreStatus): void {
  const h = s.health?.server
  if (s.state !== 'running') {
    failedChecks = 0
    return
  }
  if (!h || h.checkedAt === lastCheckAt) return
  lastCheckAt = h.checkedAt
  failedChecks = h.ok ? 0 : failedChecks + 1
  if (h.ok || failedChecks === 1) failingSince = h.checkedAt
  if (h.ok) warpRecoveries = 0
  // Public configs come and go, so someone on one moves to the next public one, even with Auto off.
  const selected = store.state.servers.find((x) => x.id === store.state.selectedServerId)
  // A starred public exit is the one the user chose: slowness alone never moves off it
  // (Android keeps a pinned exit that stalls; only the user, or a dead tunnel, moves it).
  const onPublic =
    !!selected?.publicConfig && !favoriteForLink(store.state.favorites, selected.link) && !ipcheckWindow.isOpen()
  if (selected && onPublic && s.serverId === selected.id && !failingOver) {
    const internet = s.health?.internet
    const slow = slowWatch.note(selected.id, selected.latency, { at: h.checkedAt, ms: h.ok ? h.latency : undefined, down: downSpeed, internet: internet && { ok: internet.ok, ms: internet.latency } })
    if (slow) {
      failingOver = true
      void leaveSlowPublic(selected, slow)
        .catch((e) => core.log(`Public configs: ${e instanceof Error ? e.message : e}`, 'warn'))
        .finally(() => {
          slowWatch.rest(Date.now())
          failingOver = false
          failedChecks = 0
        })
      return
    }
  }
  // Emergency mode moves to another way by itself, without disconnecting (see Core.emergencyFailing).
  if (selected && isEmergency(selected) && s.serverId === selected.id) return
  const justMoved = Date.now() - networkChangedAt < NETWORK_CHANGED_WINDOW_MS
  // An AmneziaWG server gets longer: its handshake may legitimately take up to the helper's
  // silence window (20 s direct, 30 s through a relay) before it is known dead, and
  // reconnecting inside that window would only restart the wait.
  const onAmnezia = !!selected && isAmnezia(selected) && s.serverId === selected.id
  const failAfter = justMoved ? NETWORK_CHANGED_FAILOVER_MS : onAmnezia ? 35_000 : s.hops ? WAY_FAILOVER_AFTER_MS : FAILOVER_AFTER_MS
  if (failedChecks < 2 || h.checkedAt - failingSince < failAfter || failingOver) return
  if (!(store.state.settings.autoServer || onPublic)) {
    // Connecting again can't help when the computer's own internet is down too.
    // Not while Free WARP moves to another tunnel in place, or opens one: that is the fix already under way.
    // An AmneziaWG tunnel that carries nothing (no handshake, or a handshake and then silence)
    // is connected again too, with the same growing wait between tries, instead of sitting
    // "connected" while every app's connection is refused.
    if ((s.warp || s.firefoxPsiphon || s.hops || onAmnezia) && s.health?.internet?.ok !== false && !core.warpSwapping && !core.warpRescuing)
      recoverTunnel(s.warp ? 'Free WARP' : onAmnezia ? 'AmneziaWG' : (s.hops && store.state.servers.find((x) => x.id === s.serverId)?.name) || 'Firefox VPN')
    return
  }
  failingOver = true
  void (async () => {
    const current = store.state.selectedServerId
    core.log('Auto: the server stopped responding, looking for another one', 'warn')
    await pingAll('server stopped responding')
    if ((store.state.servers.find((x) => x.id === current)?.latency ?? -1) >= 0) return core.log('Auto: the server responds again, staying on it')
    let best = onPublic ? bestPublic(current) : bestServer(current)
    if (!best && onPublic) {
      await refreshPublicConfigs().catch((e) => core.log(`Public configs: ${e instanceof Error ? e.message : e}`, 'warn'))
      best = bestPublic(current)
    }
    if (!best) return core.log('Auto: no other server responds either, staying on the current one', 'warn')
    store.update((st) => (st.selectedServerId = best.id))
    pushState()
    core.log(`Auto: switching to ${best.name} (${best.latency} ms)`)
    if (!(await core.switchServer(best).catch(() => false))) await core.start(best, store.state.settings, store.state.appRules, switchableServers(best.id))
  })()
    .catch((e) => core.log(`Auto: switching failed: ${e instanceof Error ? e.message : e}`, 'error'))
    .finally(() => {
      failingOver = false
      failedChecks = 0
    })
}

// When Cloudflare's WARP service is blocked, Free WARP creates its account through one of the
// user's own servers: the one with the best ping, or else the first one.
// A public config never gets to see the account being created.
// Emergency mode: the user's own servers that answered last, then public configs, whose operators nobody knows.
core.emergencyServers = () => {
  const answered = (s: ServerProfile) => s.latency === undefined || s.latency >= 0
  const own = ownServers().filter((s) => !isBuiltIn(s) && answered(s)).sort((a, b) => (a.latency ?? 1e7) - (b.latency ?? 1e7))
  return [...own.slice(0, 3), ...byPublicScore(publicServers().filter((s) => publicScore(s) > 0)).slice(0, 2)]
}
core.hasFirefox = () => store.state.servers.some(isFirefox)
core.warpHelper = () => lowestLatency(ownServers().filter((s) => !isAmnezia(s))) ?? ownServers().find((s) => !isBuiltIn(s) && !isAmnezia(s))
core.findServer = (id) => store.state.servers.find((s) => s.id === id)
// "Auto connection" and the way the user's configs go through open each free way with its own location and relay.
core.savedWay = (kind) => {
  if (kind === 'firefox') return { location: store.state.servers.find(isFirefox)?.firefox?.location }
  const server = store.state.servers.find((s) => s.protocol === kind && !!s.way)
  return server?.way ? { location: server.way.hops[0]?.location, relay: server.way.relay } : undefined
}
// A saved WARP config's gateway stopped answering and the scan found another: keep the new one.
core.onWarpPeer = (id, peer, method) => {
  const server = store.state.servers.find((s) => s.id === id)
  if (!server?.warp) return
  store.update(() => (server.warp = { ...server.warp!, peer, method }))
  pushState()
}

// ---------- updates ----------

const UPDATE_CHECK_EVERY_MS = 6 * 3600_000
const RELEASES_PAGE = 'https://github.com/esbtc/Bridge-app/releases/latest'
let update: UpdateStatus = { state: 'idle', current: app.getVersion() }

function setUpdate(u: UpdateStatus): void {
  update = u
  send('update', u)
}

/**
 * Asks a site on this network itself, then through the VPN when connected. `open`: the user waits for it, so
 * when neither answers Bulldozer also opens a way only for this.
 */
async function reach<T>(what: string, open: boolean, use: (get: Fetcher, signal?: AbortSignal) => Promise<T>): Promise<T> {
  try {
    // net.fetch uses Chromium's network stack, so it follows the Windows proxy settings.
    // safeFetch keeps its redirects honest (no https down to http, no headers to other hosts).
    return await use((url, init) => safeFetch((u, i) => net.fetch(u, i), url, init))
  } catch (e) {
    if ((!core.vpnPort && !open) || e instanceof CloudflareError) throw e
    core.log(`${what}: no answer directly (${e instanceof Error ? e.message : e}), trying ${core.vpnPort ? 'through the VPN' : 'every other way'}`)
    return core.withAnyWay((port, signal) => use(fetcherVia(port), signal))
  }
}

/** Into `file`, going on over the next way where the last one stopped, and checked against GitHub's own hash. */
async function downloadInstaller(r: Pick<Release, 'installerUrl' | 'size' | 'sha256'>, file: string, onProgress?: (fraction: number) => void): Promise<void> {
  await reach('Bulldozer download', true, (get, signal) => downloadTo(r.installerUrl!, file, get, { size: r.size, sha256: r.sha256, signal, onProgress }))
}

/** Background checks stay quiet on failure (no internet, GitHub blocked); the UI check shows the error. */
async function checkUpdate(quiet: boolean): Promise<void> {
  if (['checking', 'downloading', 'installing'].includes(update.state)) return
  const before = update
  setUpdate({ ...update, state: 'checking', error: undefined })
  try {
    const result = await reach('Update check', !quiet, (get) => withTime(checkForUpdate(get), 15_000))
    if (result.update && result.update.version !== before.update?.version) core.log(`Bulldozer ${result.update.version} is available (this is ${result.current})`)
    setUpdate(result)
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e)
    core.log(`Update check failed: ${msg}`, 'warn')
    setUpdate(quiet ? before : { ...before, state: 'error', error: `Could not check for updates: ${msg}` })
  }
}

async function installUpdate(): Promise<void> {
  const u = update.update
  if (update.state !== 'available' && update.state !== 'error') return
  if (!u?.installerUrl) {
    await shell.openExternal(u?.pageUrl ?? RELEASES_PAGE)
    return
  }
  setUpdate({ ...update, state: 'downloading', progress: 0, error: undefined })
  const file = join(app.getPath('temp'), `Bulldozer-Setup-${u.version}.exe`)
  let shown = 0
  try {
    await downloadInstaller(u, file, (p) => {
      // One message per percent is plenty for a progress bar.
      if (p - shown >= 0.01) setUpdate({ ...update, progress: (shown = p) })
    })
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e)
    setUpdate({ ...update, state: 'error', error: `Update download failed: ${msg}` })
    throw new Error(`Update download failed: ${msg}`)
  }
  setUpdate({ ...update, state: 'installing', progress: 1 })
  core.log(`Installing Bulldozer ${u.version}; Bulldozer restarts when it's done`)
  await core.stop()
  runInstaller(file)
  quitting = true
  app.quit()
}

// ---------- preparing for a shutdown ----------

function setPreparing(step: AppState['preparing']): void {
  preparing = step
  pushState()
}
const withTime = <T>(p: Promise<T>, ms: number): Promise<T> => Promise.race([p, new Promise<T>((_, no) => setTimeout(() => no(new Error(`no answer within ${ms / 1000} s`)), ms))])

function prepareInfo(): PrepareInfo {
  const answers = (list: ServerProfile[]) => ({ ok: list.filter((s) => (s.latency ?? -1) >= 0).length, of: list.length })
  return { servers: answers(ownServers().filter((s) => !isBuiltIn(s))), publicConfigs: answers(publicServers()), bridges: core.free.bridgesAnswered, ways: core.own.ready() }
}

/** The Tor Project's bridges for Iran, at most once a day; through the VPN when its site is blocked here. */
async function refreshBridges(): Promise<void> {
  await core.free.refreshBridges()
  if (core.vpnPort) await core.free.refreshBridges(fetcherVia(core.vpnPort))
}

/** Brings every way in up to date while the internet is open. One part that fails doesn't hold up the others. */
async function prepare(): Promise<PrepareInfo> {
  if (preparing) throw new Error('Bulldozer is already preparing')
  const step = async (name: NonNullable<AppState['preparing']>, work: () => Promise<unknown>) => {
    setPreparing(name)
    await work().catch((e) => core.log(`Preparing (${name}): ${e instanceof Error ? e.message : e}`, 'warn'))
  }
  core.log('Preparing for a shutdown: bringing every way in up to date')
  try {
    await step('servers', async () => {
      for (const sub of store.state.subscriptions.filter((s) => !s.public)) await refreshSubscription(sub.id).catch(() => undefined)
    })
    // Only for someone who chose to use them, and not again an hour after the last look.
    const sub = store.state.subscriptions.find((s) => s.public)
    if (sub && Date.now() - (sub.updatedAt ?? 0) > PUBLIC_RETRY_MS) await step('public', refreshPublicConfigs)
    await step('bridges', async () => {
      await refreshBridges()
      await core.free.testBridges()
    })
    // Through the VPN it would find the VPN's DNS servers, not this network's.
    if (core.own.info().dns && core.status.state === 'stopped') await step('dns', () => core.own.findDns())
    await step('ping', () => pingAll('preparing'))
    store.update((s) => (s.preparedAt = Date.now()))
  } finally {
    setPreparing(undefined)
  }
  return prepareInfo()
}

const KIT_MINE = 'Bulldozer - برای خودم (خصوصی).bulldozerkit'
const KIT_FRIENDS = 'Bulldozer - برای دوستان.bulldozerkit'

function makeKit(who: Kit['for']): Kit {
  const mine = who === 'me'
  const own = ownServers().filter((s) => !s.way && !isFirefox(s) && (!isWarp(s) || isWarpConfig(s)))
  return {
    bulldozerKit: 1,
    version: app.getVersion(),
    madeAt: Date.now(),
    for: who,
    servers: mine ? own.filter((s) => !s.subscriptionId).map((s) => s.link) : [],
    subscriptions: mine ? store.state.subscriptions.filter((s) => !s.public).map((sub) => ({ name: sub.name, url: sub.url, links: own.filter((s) => s.subscriptionId === sub.id).map((s) => s.link) })) : [],
    publicConfigs: byPublicScore(publicServers()).map((s) => s.link),
    bridges: core.free.suggestedBridges,
    ownBridges: mine ? core.free.ownBridges : [],
    ways: mine ? core.own.export() : undefined
  }
}

async function saveKit(): Promise<{ folder: string; installer: boolean } | undefined> {
  if (preparing) throw new Error('Bulldozer is already preparing')
  const fa = store.state.settings.language === 'fa'
  const r = await dialog.showOpenDialog(win!, { title: fa ? 'پوشه‌ای که بسته در آن ذخیره شود (مثلاً فلش)' : 'Where to save the kit (a USB stick, for example)', properties: ['openDirectory', 'createDirectory'] })
  if (r.canceled || !r.filePaths[0]) return undefined
  const folder = r.filePaths[0]
  const write = (name: string, text: string) => writeFileSync(join(folder, name), text)
  write(KIT_MINE, JSON.stringify(makeKit('me'), null, 1))
  write(KIT_FRIENDS, JSON.stringify(makeKit('friends'), null, 1))
  let installer: string | undefined
  setPreparing('installer')
  try {
    const latest = await reach('Installer for the kit', true, (get) => withTime(latestRelease(get), 15_000))
    if (latest.installerUrl) {
      const name = `Bulldozer Setup ${latest.version}.exe`
      await downloadInstaller(latest, join(folder, name))
      installer = name
    }
  } catch (e) {
    core.log(`The kit is saved, but without Bulldozer's installer: ${e instanceof Error ? e.message : e}`, 'warn')
  } finally {
    setPreparing(undefined)
  }
  // With its mark, so every Notepad shows the Persian right.
  write('راهنما.txt', `\ufeff${kitReadme({ mine: KIT_MINE, friends: KIT_FRIENDS, installer })}`)
  return { folder, installer: !!installer }
}

/** Takes in a kit. Whoever made it, its links are checked like any pasted ones, and its public configs stay marked as such. */
function importKit(text: string): KitResult {
  const kit = readKit(text)
  let servers = addLinks(kit.servers).added
  for (const sub of kit.subscriptions) {
    if (store.state.subscriptions.some((s) => s.url === sub.url)) continue
    const id = randomUUID()
    const parsed = parseLinks(sub.links).servers.map((s) => ({ ...s, subscriptionId: id }))
    // Without a time it was updated, the next look fetches it anew when its address opens.
    store.update((s) => (s.subscriptions.push({ id, name: sub.name || new URL(sub.url).hostname, url: sub.url }), s.servers.push(...parsed)))
    servers += parsed.length
  }
  const have = new Set(store.state.servers.map(publicKey))
  const publicOnes = parseLinks(kit.publicConfigs).servers.filter((s) => !publicRefusal(s) && !have.has(publicKey(s)))
  if (publicOnes.length)
    store.update((s) => {
      let sub = s.subscriptions.find((x) => x.public)
      if (!sub) s.subscriptions.push((sub = { id: randomUUID(), name: 'Public configs', url: '', public: true, updatedAt: Date.now() }))
      const at = s.servers.filter((x) => x.subscriptionId === sub!.id).length
      s.servers.push(...publicOnes.map((x, i) => ({ ...x, name: `Public ${at + i + 1}`, subscriptionId: sub!.id, publicConfig: { origin: 'free' as const } })))
    })
  if (kit.bridges.length) core.free.addSuggestedBridges(kit.bridges)
  if (kit.ownBridges.length) core.free.setOwnBridges([...new Set([...core.free.ownBridges, ...kit.ownBridges])].join('\n'))
  const ways = kit.ways ? core.own.import(kit.ways) : []
  store.update((s) => (s.selectedServerId ??= s.servers[0]?.id))
  pushState()
  void pingAll('kit opened').catch(() => undefined)
  return { servers, publicConfigs: publicOnes.length, bridges: kit.bridges.length + kit.ownBridges.length, ways }
}

// ---------- connect ----------

/** What is left of cleaning up after a previous run when Bulldozer starts (see app.whenReady). */
let startupCleanup: Promise<void> = Promise.resolve()
/**
 * This start brings back a kill-switch connection the user never disconnected: after a
 * restart (started by Windows with --boot) or after Bulldozer was quit while connected.
 * Quitting is not Disconnect; only Disconnect clears the intention.
 */
const bootStart = process.argv.includes('--boot')
let bootReconnect = shouldReconnect(store.state.settings.killSwitch, !!store.state.wantConnected)

async function connect(opts?: { again?: boolean }): Promise<void> {
  // `again`: Bulldozer connecting by itself (a retry, boot, failover) or switching while up.
  // A first connect the user starts that fails lets the block go; the others keep it.
  const again = opts?.again ?? (ks.wasUp || core.status.state === 'running' || core.status.state === 'starting')
  connecting = true
  try {
    await startupCleanup
    const { settings, appRules } = store.state
    // Block first, then connect: no window where apps fall back to the PC's own network.
    if (settings.killSwitch && ks.starting(again)) await engageKillSwitch()
    if (usesTun(settings.mode) && !(await isAdmin())) {
      throw new Error('VPN (TUN) and Per-App modes need administrator rights. Use "Restart as admin".')
    }
    if (settings.autoServer) await pickBestServer()
    // Public exits is a tunnel of its own, not one config: every connect (boot, retry,
    // reconnect) re-picks the best exit held now, unless Next exit just picked one by hand.
    else if (settings.publicExitMode && publicOverrideId !== store.state.selectedServerId) {
      if (!pickPublicExit()) throw new Error('No public exits are ready yet. Find public exits first.')
    }
    publicOverrideId = undefined
    const server = store.state.servers.find((s) => s.id === store.state.selectedServerId)
    if (!server) throw new Error('Select a server first')
    await core.start(server, settings, appRules, switchableServers(server.id))
  } catch (e) {
    connecting = false
    if (store.state.settings.killSwitch && !userDisconnecting) await killSwitchFailed(again)
    throw e
  } finally {
    connecting = false
  }
}

/** Most servers kept ready next to the one in use; each is one outbound in the config. */
const MAX_ALTERNATES = 100

/**
 * Servers to keep ready in the running config, so picking one of them while connected switches
 * at once (see Core.switchServer): only those sing-box runs itself, and only those that answered
 * their last test, fastest first.
 */
function switchableServers(currentId: string): ServerProfile[] {
  // The ones that answered their last test first (fastest first), then untested, then failed ones.
  const rank = (s: ServerProfile) => (s.latency === undefined ? 1e7 : s.latency < 0 ? 2e7 : s.latency)
  return store.state.servers
    .filter((s) => s.id !== currentId && !isBuiltIn(s) && (s.engine !== 'xray' || !!s.xray))
    .sort((a, b) => rank(a) - rank(b))
    .slice(0, MAX_ALTERNATES)
}

/** Moves a running connection to the selected server: at once when it is ready, else by reconnecting. */
async function moveToSelected(): Promise<void> {
  const server = store.state.servers.find((s) => s.id === store.state.selectedServerId)
  if (server && (await core.switchServer(server).catch(() => false))) return
  await connect()
}

/** Restarts the core when the server or settings change while connected. */
async function reconnectIfRunning(): Promise<void> {
  if (core.status.state === 'running') await connect()
}

/** Another way was picked: also while still connecting, instead of finishing with the old one. */
async function connectToPicked(): Promise<void> {
  if (core.status.state === 'running' || core.status.state === 'starting') await connect()
}

// ---------- IPC ----------

const iconCache = new Map<string, string>()
async function withIcon(p: RunningProcess): Promise<RunningProcess> {
  if (!iconCache.has(p.path)) {
    try {
      iconCache.set(p.path, (await app.getFileIcon(p.path, { size: 'normal' })).toDataURL())
    } catch {
      iconCache.set(p.path, '')
    }
  }
  return { ...p, icon: iconCache.get(p.path) || undefined }
}

function handle(channel: string, fn: (...args: any[]) => unknown): void {
  ipcMain.handle(channel, (_e, ...args) => fn(...args))
}

handle('getState', () => store.state)
handle('getStatus', () => statusOut())
handle('getLogs', () => core.logs)


/** True when the key carries its servers (or is refused offline); false only for Free/Premium. */
function selfHostedLinksSafe(keyLine: string): boolean {
  try {
    return selfHostedLinks(keyLine) !== undefined
  } catch {
    return true
  }
}

/** Share links are added as they are; an https:// address among them is a subscription or a panel. */
async function importLinks(text: string): Promise<ImportResult> {
  // A Free/Premium vpn:// key needs Amnezia's API (and maybe a captcha): it goes its own way.
  const keyLine = text.split(/\r?\n/).map((l) => l.trim()).find((l) => isVpnKey(l))
  if (keyLine && !selfHostedLinksSafe(keyLine)) {
    const rest = text.split(/\r?\n/).filter((l) => l.trim() !== keyLine).join('\n')
    const result = rest.trim() ? await importLinks(rest) : { added: 0, errors: [] }
    const asked = await importAmnezia(keyLine)
    return { added: result.added + asked.added, errors: [...result.errors, ...asked.errors], summary: asked.summary, amneziaCaptcha: asked.amneziaCaptcha }
  }
  const links = extractLinks(text)
  const isUrl = (l: string) => /^https?:\/\//i.test(l)
  const result = addLinks(links.filter((l) => !isUrl(l)))
  for (const url of links.filter(isUrl)) {
    const known = store.state.subscriptions.find((s) => s.url === url)
    const added = known ? await refreshSubscription(known.id) : await addSubscription('', url)
    result.added += added.added
    result.errors.push(...added.errors)
  }
  return withAutoPing(result, 'new servers')
}

async function addSubscription(name: string, url: string): Promise<ImportResult> {
  const id = randomUUID()
  // An empty name is filled from the panel's own title on the first update.
  store.update((s) => s.subscriptions.push({ id, name, url }))
  pushState()
  return refreshSubscription(id)
}

/**
 * AmneziaVPN keys and AmneziaWG / WireGuard configs. A .conf and a self-hosted vpn:// key
 * become servers at once, offline. A Free/Premium key asks Amnezia's API through the
 * helper: straight first, and when nothing of Amnezia's answered, through the VPN (when
 * connected) or a temporary WARP tunnel. A captcha comes back to the UI; the key and the
 * generated private key stay in memory here, never stored or logged.
 */
// Bounded and expiring (see PendingCaptchas): a captcha nobody answers must not keep
// its key text and generated private key in memory for the life of the app.
const pendingCaptchas = new PendingCaptchas()

function amneziaInstallationId(): string {
  let id = store.state.settings.amneziaInstallationId
  if (!id) {
    id = randomUUID()
    store.update((s) => (s.settings.amneziaInstallationId = id))
  }
  return id
}

async function askAmneziaApi(keyText: string, captcha?: { id: string; privateKey: string; solution: string }): Promise<ImportResult> {
  const log = (text: string, level?: 'info' | 'warn' | 'error') => core.log(text, level)
  const ask = (viaPort?: number) => registerVpnKey(awgExe, keyText, { uuid: amneziaInstallationId(), viaPort, captcha, log })
  let outcome
  try {
    outcome = await ask()
  } catch (e) {
    if (!(e instanceof AmneziaUnreachable)) throw e
    core.log("AmneziaVPN key: Amnezia's API isn't reachable straight; trying another way")
    const port = core.vpnPort
    if (port) outcome = await ask(port)
    else if (core.status.state === 'stopped') outcome = await core.withWarpProxy((warp) => ask(warp))
    else throw e
  }
  if ('captcha' in outcome) {
    pendingCaptchas.set(outcome.captcha.id, { keyText, captcha: outcome.captcha })
    const { id, image, hint, message } = outcome.captcha
    return { added: 0, errors: [], amneziaCaptcha: { id, image, hint, message } }
  }
  return withAutoPing(addLinks(outcome.links), 'new servers')
}

async function importAmnezia(text: string, name?: string): Promise<ImportResult> {
  const trimmed = text.trim()
  if (!trimmed) throw new Error('Paste a vpn:// key or the .conf text first')
  if (isConf(trimmed)) {
    checkConf(trimmed) // refused with its reason, before anything is stored
    return withAutoPing(addLinks([confToLink(trimmed, name)]), 'new servers')
  }
  // The first vpn:// line, as on Android; other share links in the same paste still count.
  const keyLine = trimmed.split(/\r?\n/).map((l) => l.trim()).find((l) => isVpnKey(l))
  if (keyLine) {
    const links = selfHostedLinks(keyLine)
    if (links) return withAutoPing(addLinks(links), 'new servers')
    core.log('Getting the servers of the AmneziaVPN key…')
    return askAmneziaApi(keyLine)
  }
  if (/^awg:\/\//i.test(trimmed)) return withAutoPing(addLinks([trimmed.split(/\s+/)[0]]), 'new servers')
  throw new Error("That doesn't look like a vpn:// key or an AmneziaWG / WireGuard .conf")
}

handle('importAmnezia', (text: string, name?: string) => importAmnezia(String(text ?? ''), name ? String(name) : undefined))
handle('importAmneziaFile', async () => {
  const fa = store.state.settings.language === 'fa'
  const r = await dialog.showOpenDialog(win!, {
    title: fa ? 'فایل کانفیگ AmneziaWG یا WireGuard' : 'An AmneziaWG or WireGuard .conf file',
    properties: ['openFile'],
    filters: [{ name: 'WireGuard config', extensions: ['conf', 'txt'] }, { name: 'All files', extensions: ['*'] }]
  })
  if (r.canceled || !r.filePaths[0]) return { added: 0, errors: [] }
  const file = r.filePaths[0]
  if (statSync(file).size > 256 * 1024) throw new Error('This config is too large')
  const name = file.split(/[\\/]/).pop()?.replace(/\.conf$/i, '')
  return importAmnezia(readFileSync(file, 'utf8'), name)
})
handle('answerAmneziaCaptcha', async (id: string, solution: string) => {
  const pending = pendingCaptchas.get(String(id))
  if (!pending) throw new Error('That captcha is no longer waiting; add the key again')
  pendingCaptchas.delete(String(id))
  return askAmneziaApi(pending.keyText, { id: pending.captcha.id, privateKey: pending.captcha.privateKey, solution: String(solution ?? '') })
})
handle('cancelAmneziaCaptcha', (id: string) => {
  pendingCaptchas.delete(String(id))
})
handle('importText', (text: string) => importLinks(text))
handle('importClipboard', () => importLinks(clipboard.readText()))
function removeServer(id: string): void {
  if (store.state.servers.find((x) => x.id === id)?.warp?.shared) core.removeSharedWarpAccount(id)
  store.update((s) => {
    s.servers = s.servers.filter((x) => x.id !== id)
    if (s.selectedServerId === id) s.selectedServerId = s.servers[0]?.id
  })
  pushState()
}
handle('removeServer', (id: string) => removeServer(id))
handle('selectServer', async (id: string) => {
  const auto = id === AUTO_SERVER
  const pool = id === PUBLIC_EXITS
  const before = store.state.selectedServerId
  const picked = store.state.servers.find((s) => s.id === id)
  // Next exit: in Public exits mode, picking another public exit while connected through
  // one moves the connection and keeps the mode (the override survives the reconnect).
  const nextExit =
    !auto && !pool && !!store.state.settings.publicExitMode && !!picked && isPoolExit(picked) &&
    core.status.state === 'running' && isPoolExit(store.state.servers.find((s) => s.id === core.status.serverId) ?? {})
  if (pool && !bestPublicExit()) throw new Error('No public exits are ready yet. Find public exits first.')
  store.update((s) => {
    s.settings.autoServer = auto
    s.settings.publicExitMode = pool || nextExit
    if (!auto && !pool) s.selectedServerId = id
  })
  if (pool) pickPublicExit()
  if (nextExit) publicOverrideId = id
  pushState()
  // Picked while still connecting: start again with the new one instead of finishing the old.
  if (core.status.state === 'starting') {
    if (store.state.selectedServerId !== before || auto || pool) await connect()
    return
  }
  if (core.status.state !== 'running') return
  if (auto) await pickBestServer()
  // Move only if the server actually changed.
  if (store.state.selectedServerId !== before) await moveToSelected()
})
handle('setServerEngine', async (id: string, engine: Engine) => {
  const server = store.state.servers.find((s) => s.id === id)
  if (!server) throw new Error('Server not found')
  if (isWarp(server) || engine === 'aether') throw new Error('Only the free WARP server runs on the WARP core')
  if (isAmnezia(server) || engine === 'amnezia') throw new Error('AmneziaWG and WireGuard configs run on the AmneziaWG core')
  if (engine === 'xray' && !server.xray) throw new Error('Xray cannot run this server')
  if (engine === 'sing-box' && server.xrayOnly) throw new Error('sing-box cannot run this server')
  store.update(() => {
    server.engine = engine
    server.latency = undefined
  })
  pushState()
  if (store.state.selectedServerId === id) await reconnectIfRunning()
})
handle('setServerThrough', async (id: string, through?: string) => {
  const server = store.state.servers.find((s) => s.id === id)
  if (!server) throw new Error('Server not found')
  if (isBuiltIn(server)) throw new Error('Only your own configs can go through another way')
  const value = through === undefined || through === null ? undefined : isConfigThrough(through) && through !== `server:${id}` ? through : undefined
  // Another config as the relay must exist and not itself go through this one.
  const other = value?.startsWith('server:') ? store.state.servers.find((s) => s.id === value.slice(7)) : undefined
  if (value?.startsWith('server:') && (!other || isBuiltIn(other) || other.through === `server:${id}`)) throw new Error('That config can\'t carry this one')
  if (server.through === value) return
  store.update(() => {
    if (value === undefined) delete server.through
    else server.through = value
  })
  pushState()
  if (core.status.serverId === id && (core.status.state === 'running' || core.status.state === 'starting')) await connect()
})
handle('addWarpServer', async () => {
  let server = store.state.servers.find((s) => isWarp(s) && !isWarpConfig(s))
  store.update((s) => {
    if (!server) s.servers.unshift((server = newWarpServer()))
    s.selectedServerId = server.id
    s.settings.autoServer = false
    s.settings.publicExitMode = false
  })
  pushState()
  await connectToPicked()
})
handle('firefoxInfo', async () => {
  const info = await core.firefox.info()
  // The card is open: measure the locations by itself, without connecting, when the last measurement is old.
  void core.pingFirefoxIfOld()
  return info
})
handle('firefoxSignIn', (email: string, password: string) => core.firefox.signIn(String(email ?? '').trim(), String(password ?? '')))
handle('firefoxSignInStep', (id: string) => core.firefox.signInStep(String(id)))
handle('firefoxSignInAnswer', (id: string, value: string) => core.firefox.signInAnswer(String(id), String(value ?? '').trim()))
handle('firefoxSignInCancel', (id: string) => core.firefox.signInCancel(String(id)))
handle('firefoxRemoveAccount', (id: string) => core.firefox.removeAccount(String(id)))
handle('firefoxPingLocations', () => core.pingFirefox(true))
handle('addFirefoxServer', async () => {
  let server = store.state.servers.find(isFirefox)
  store.update((s) => {
    if (!server) s.servers.unshift((server = newFirefoxServer(randomUUID())))
    s.selectedServerId = server.id
    s.settings.autoServer = false
    s.settings.publicExitMode = false
  })
  pushState()
  await reconnectIfRunning()
})
handle('setFirefoxLocation', async (code: string) => {
  const location = String(code ?? '').toUpperCase() || undefined
  store.update((s) => {
    const server = s.servers.find(isFirefox)
    if (server) server.firefox = { ...server.firefox, location }
  })
  pushState()
  const server = store.state.servers.find((s) => s.id === store.state.selectedServerId)
  if (server && isFirefox(server)) await reconnectIfRunning()
})
handle('setFirefoxPsiphon', async (choice: string) => {
  const c = String(choice ?? '')
  const psiphon = c === 'auto' || PSIPHON_REGIONS.includes(c) ? c : undefined
  store.update((s) => {
    const server = s.servers.find(isFirefox)
    if (server) server.firefox = { ...server.firefox, psiphon }
  })
  pushState()
  const server = store.state.servers.find((s) => s.id === store.state.selectedServerId)
  if (server && isFirefox(server)) await reconnectIfRunning()
})

// ---------- Opera, VeePN, Tor and the combined tunnel (see ways.ts) ----------

/** Puts this way in use: its server entry is made the first time, and changed after that. The advanced connection has an entry of its own. */
async function selectWay(hops: Hop[], relay?: Relay, chain = hops.length > 1): Promise<void> {
  const same = (s: ServerProfile) => s.protocol === (chain ? 'chain' : (hops[0]?.kind ?? 'emergency')) && !!s.way
  const before = store.state.servers.find(same)
  const unchanged = !!before && before.id === store.state.selectedServerId && !store.state.settings.autoServer && hopsKey(before.way!.hops) === hopsKey(hops) && before.way!.relay === relay
  store.update((s) => {
    let server = s.servers.find(same)
    if (server) server.way = { hops, relay }
    else s.servers.unshift((server = newWayServer(randomUUID(), hops, relay, chain)))
    s.selectedServerId = server.id
    s.settings.autoServer = false
    s.settings.publicExitMode = false
  })
  pushState()
  if (!unchanged) await connectToPicked()
}

/** A hop from the window, with nothing in it that Bulldozer doesn't know. */
function cleanHop(h: Hop): Hop {
  const location = /^[A-Za-z0-9_-]{1,32}$/.test(String(h?.location ?? '')) ? String(h.location) : undefined
  return { kind: h?.kind, location, serverId: h?.kind === 'server' ? String(h.serverId ?? '') : undefined }
}


handle('useFreeWay', (kind: FreeKind, location?: string, relay?: Relay) => {
  if (!FREE_KINDS.includes(kind)) throw new Error('Unknown network')
  const now = store.state.servers.find((s) => s.protocol === kind)?.way?.relay
  const asked = cleanRelay(relay)
  // A relay chosen by hand must be able to carry this network (Proton VPN only ways that carry UDP).
  const pinned = relayHop(asked)
  if (pinned && (!canNest(pinned, { kind }) || (pinned.kind === 'server' && !store.state.servers.some((s) => s.id === pinned.serverId && !isBuiltIn(s))))) throw new Error("That relay can't carry this way")
  const kept = relayHop(now) && !canNest(relayHop(now)!, { kind }) ? undefined : now
  return selectWay([cleanHop({ kind, location })], asked ?? kept)
})
handle('useEmergency', () => selectWay([], undefined, false))
handle('useAutoFree', async () => {
  let server = store.state.servers.find(isAutoFree)
  const unchanged = !!server && server.id === store.state.selectedServerId && !store.state.settings.autoServer
  store.update((s) => {
    if (!server) s.servers.unshift((server = newAutoFreeServer(randomUUID())))
    s.selectedServerId = server.id
    s.settings.autoServer = false
    s.settings.publicExitMode = false
  })
  pushState()
  if (!unchanged) await connectToPicked()
})
handle('getOwnWays', async () => {
  if (core.own.info().google) await core.own.checkCert()
  return core.own.info()
})
handle('setFriend', (link: string) => {
  core.own.setFriend(String(link ?? ''))
  return core.own.info()
})
handle('copyGoogleScript', () => clipboard.writeText(core.own.googleScript()))
handle('setGoogle', async (address: string) => {
  core.own.setGoogle(String(address ?? ''))
  await core.own.checkCert()
  return core.own.info()
})
handle('setGoogleCert', async (install: boolean) => {
  await core.own.setCert(!!install)
  return core.own.info()
})
handle('setDns', (setup: string | DnsSetup) => {
  core.own.setDns(typeof setup === 'string' ? setup : { domain: String(setup?.domain ?? ''), key: String(setup?.key ?? '') })
  return core.own.info()
})
handle('copyDnsScript', (domain: string) => clipboard.writeText(dnsServerScript(String(domain ?? ''))))
/** The token is used for this and forgotten; the result is a server like any other. */
handle('makeCloudServer', async (token: string, domain: string) => {
  const idFor = (hosts: string[]) => store.state.servers.map((s) => s.outbound).find((x) => x.type === 'vless' && x.network === 'tcp' && hosts.includes(String(x.server)))?.uuid as string | undefined
  const made = await reach('Cloudflare', true, (get) => makeCloudServer({ token: String(token), domain: String(domain ?? ''), idFor }, get))
  addLinks([made.link])
  core.log(`Your server on Cloudflare is ready: ${made.host}`)
  return { host: made.host, shared: made.shared }
})
handle('getPrepareInfo', () => prepareInfo())
handle('prepare', () => prepare())
handle('saveKit', () => saveKit())
handle('openKit', async () => {
  const r = await dialog.showOpenDialog(win!, { title: 'Bulldozer', filters: [{ name: 'Bulldozer kit', extensions: ['bulldozerkit', 'bridgekit'] }], properties: ['openFile'] })
  if (r.canceled || !r.filePaths[0]) return undefined
  if (statSync(r.filePaths[0]).size > KIT_MAX_BYTES) throw new Error("This isn't a Bulldozer kit")
  return importKit(readFileSync(r.filePaths[0], 'utf8'))
})
handle('findDns', (near: boolean) => core.own.findDns(!!near, (f) => send('dnsFound', f)))
handle('removeOwnWay', async (kind: OwnKind) => {
  if (!OWN_KINDS.includes(kind)) throw new Error('Unknown way')
  // The certificate goes with the relay: nothing else needs it.
  if (kind === 'google' && (await core.own.checkCert())) await core.own.setCert(false)
  const entry = store.state.servers.find((s) => s.protocol === kind && s.way)
  if (entry && core.status.serverId === entry.id) await core.stop()
  if (entry) removeServer(entry.id)
  core.own.remove(kind)
  return core.own.info()
})
handle('useOwnWay', (kind: OwnKind) => {
  if (!OWN_KINDS.includes(kind)) throw new Error('Unknown way')
  return selectWay([{ kind }], 'none', false)
})
handle('useAdvanced', (hops: Hop[], relay?: Relay) => {
  const clean = (Array.isArray(hops) ? hops : []).map(cleanHop)
  if (clean.length === 2 ? !canNest(clean[0], clean[1]) : clean.length !== 1 || !INNER_KINDS.includes(clean[0].kind)) throw new Error('These two can not run one inside the other')
  return selectWay(clean, clean.length === 1 ? (cleanRelay(relay) ?? 'auto') : undefined, true)
})
handle('freePlaces', (kind: PlacesKind | 'proton') => (kind === 'proton' ? core.proton.findPlaces() : kind === 'opera' || kind === 'veepn' || kind === 'onevpn' || kind === 'vpngate' || kind === 'lantern' ? core.free.findPlaces(kind) : []))
// Proton VPN with the user's own account: the password goes to Proton's sign-in once and is never kept.
handle('protonInfo', () => core.proton.info())
handle('protonSignIn', (user: string, password: string, via?: string) => core.proton.signIn(String(user ?? ''), String(password ?? ''), typeof via === 'string' ? via : 'auto'))
handle('protonCode', (code: string) => {
  const clean = String(code ?? '').replace(/\s/g, '')
  if (!/^[\x21-\x7e]{6,40}$/.test(clean)) throw new Error('The code is 6 to 40 letters and digits')
  core.proton.code(clean)
})
handle('protonCancel', () => core.proton.cancel())
handle('protonSignOut', async () => {
  // Signed out, Proton VPN can't stay the connection in use.
  const entry = store.state.servers.find((s) => s.protocol === 'proton' && s.way)
  if (entry && core.status.serverId === entry.id && core.status.state !== 'stopped') await core.stop()
  core.proton.signOut()
})
handle('getTorBulldozers', () => ({ own: core.free.ownBridges }))
handle('setTorBulldozers', (text: string) => ({ own: core.free.setOwnBridges(String(text ?? '')) }))
handle('testTorBulldozers', async () => {
  const answered = await core.free.testBridges()
  return { own: core.free.ownBridges, answered }
})

handle('getWayTest', () => core.waysTested)
handle('stopWayTest', () => core.stopWayTest())
handle('testWays', async () => {
  // Firefox VPN only for someone who is signed in to it. Never their own servers or public configs.
  const firefox = store.state.servers.some(isFirefox) && (await core.firefox.info().then((i) => i.accounts.some((a) => a.status === 'ready' || a.active), () => false))
  // Proton VPN, likewise, only for someone signed in to it with their own account; and only by itself.
  const test = await core.testWays(waysToTest(firefox, core.proton.installed && !!core.proton.user), (t) => send('wayTest', t))
  const best = test.best === undefined ? undefined : test.tries[test.best]
  // Not when Bulldozer was told to connect meanwhile: that choice stays.
  if (best && core.status.state === 'stopped') await useHops(best.hops)
  return test
})

/** Selects a way the test found, whichever entry it belongs to. */
async function useHops(hops: Hop[]): Promise<void> {
  const [first] = hops
  if (hops.length === 1 && (first.kind === 'warp' || first.kind === 'firefox')) {
    store.update((s) => {
      let server = s.servers.find((x) => (first.kind === 'warp' ? isWarp(x) && !isWarpConfig(x) : isFirefox(x)))
      if (!server && first.kind === 'warp') s.servers.unshift((server = newWarpServer()))
      if (!server) return
      // What was tested is WARP alone.
      if (first.kind === 'warp') s.settings.warpPsiphon = ''
      s.selectedServerId = server.id
      s.settings.autoServer = false
      s.settings.publicExitMode = false
    })
    return pushState()
  }
  await selectWay(hops)
}

handle('findWarpConfigs', async () => {
  const found = await core.findWarpConfigs()
  // Exits outside Iran first, since those open the sites that refuse Iranian users. Then the
  // fastest; those whose speed couldn't be measured go by how fast they connected.
  const inIran = (f: (typeof found)[number]) => (f.exit && f.exit !== 'IR' ? 0 : 1)
  found.sort((a, b) => inIran(a) - inIran(b) || (b.downMbps ?? 0) - (a.downMbps ?? 0) || a.readyMs - b.readyMs)
  store.update((s) => {
    // Configs someone sent stay: their accounts can't be found again.
    const old = new Set(s.servers.filter((x) => isWarpConfig(x) && !x.warp?.shared).map((x) => x.id))
    const configs = found.map(newWarpConfig)
    let at = s.servers.findIndex((x) => isWarp(x) && !isWarpConfig(x))
    if (at < 0) s.servers.unshift(newWarpServer()), (at = 0)
    s.servers = s.servers.filter((x) => !old.has(x.id))
    s.servers.splice(at + 1, 0, ...configs)
    // The selected config was replaced: pick the best new one, or plain Free WARP.
    if (s.selectedServerId && old.has(s.selectedServerId)) s.selectedServerId = (configs[0] ?? s.servers[at]).id
  })
  pushState()
  return found.length
})
handle('diagnoseWarp', (names?: string[]) => core.diagnoseWarp(Array.isArray(names) ? names.map(String) : undefined, (d) => send('warpDiagnosis', d)))
handle('stopWarpDiagnosis', () => core.stopWarpDiagnosis())
handle('getWarpNames', () => core.warpNames())
handle('findWarpNames', (extra?: string[]) => core.diagnoseWarp(Array.isArray(extra) ? extra.map(String) : undefined, (d) => send('warpDiagnosis', d), true))
handle('forgetWarpName', (name: string) => core.forgetWarpName(String(name ?? '')))
handle('findWarpSpeed', () => core.findWarpSpeed((f) => send('warpSpeed', f)))
handle('getWarpSpeed', () => core.lastSpeedFind)
handle('forgetWarpSpeed', () => core.forgetWarpSpeed())
handle('setWarpName', async (name: string) => {
  const names = core.setWarpName(String(name ?? ''))
  // Every WARP connection uses the name, a received config's too.
  const server = store.state.servers.find((s) => s.id === store.state.selectedServerId)
  if (server && isWarp(server)) await reconnectIfRunning()
  return names
})
handle('shareWarp', async (id: string) => {
  const server = store.state.servers.find((s) => s.id === id)
  if (!server) throw new Error('Server not found')
  const link = await core.shareWarpLink(server)
  clipboard.writeText(link)
  return link
})
/** A running WARP connection on the user's own account gets the new plan by connecting again. */
async function reconnectIfOnOwnWarp(): Promise<void> {
  const server = store.state.servers.find((s) => s.id === store.state.selectedServerId)
  if (server && isWarp(server) && !server.warp?.shared) await reconnectIfRunning()
}
handle('setWarpKey', async (key: string) => {
  const account = await core.setWarpKey(String(key).trim())
  store.update((s) => (s.warpPlus = { accountType: account.accountType, at: Date.now() }))
  pushState()
  await reconnectIfOnOwnWarp()
})
handle('clearWarpKey', async () => {
  await core.clearWarpKey()
  store.update((s) => delete s.warpPlus)
  pushState()
  await reconnectIfOnOwnWarp()
})
handle('setWarpMethod', async (id: string, method: WarpOptions['method']) => {
  const server = store.state.servers.find((s) => s.id === id)
  if (!server || !isWarp(server)) throw new Error('Not the WARP server')
  store.update(() => (server.warp = { method }))
  pushState()
  if (store.state.selectedServerId === id) await reconnectIfRunning()
})
handle('testLatency', async (ids?: string[]) => {
  await ping(store.state.servers.filter((s) => !ids || ids.includes(s.id)))
  if (!ids) lastPingAt = Date.now()
})

handle('addSubscription', async (name: string, url: string) => withAutoPing(await addSubscription(name, url), 'subscription added'))
handle('updateSubscription', async (id: string) => {
  if (store.state.subscriptions.find((s) => s.id === id)?.public) return refreshPublicConfigs()
  return withAutoPing(await refreshSubscription(id), 'subscription updated')
})
handle('addPublicConfigs', () => refreshPublicConfigs())
// ---------- favorites ----------

/** Stars the exit in use (or the selected server, when not connected). */
handle('starCurrentExit', (): Favorite => {
  const serverId = core.status.state === 'running' || core.status.state === 'starting' ? core.status.serverId : store.state.selectedServerId
  const server = store.state.servers.find((x) => x.id === serverId) ?? store.state.servers.find((x) => x.id === store.state.selectedServerId)
  if (!server) throw new Error('Choose a server first')
  const exit = core.status.state === 'running' && core.status.serverId === server.id ? core.status.exit : undefined
  const fav: Favorite = {
    id: randomUUID(),
    name: server.name,
    kind: isPoolExit(server) ? 'pool' : isBuiltIn(server) ? 'way' : 'config',
    link: isBuiltIn(server) ? undefined : server.link,
    serverId: server.id,
    way: isBuiltIn(server)
      ? server.way
        ? { hops: server.way.hops, relay: server.way.relay }
        : { place: server.firefox?.location ?? store.state.settings.warpPsiphon }
      : undefined,
    ip: exit?.ip || undefined,
    country: exit?.countryCode ?? server.publicConfig?.exit,
    score: core.status.state === 'running' && core.status.serverId === server.id ? (core.status.ipQuality?.score ?? server.publicConfig?.ipScore) : server.publicConfig?.ipScore,
    savedAt: Date.now()
  }
  store.update((st) => (st.favorites = addFavorite(st.favorites ?? [], fav)))
  pushState()
  return store.state.favorites!.find((f) => f.link === fav.link && f.kind === fav.kind) ?? fav
})

/** Connects straight to a favorite: a pinned config exactly as starred, a way by its settings. */
handle('connectFavorite', async (id: string) => {
  setWantConnected(true)
  const fav = (store.state.favorites ?? []).find((f) => f.id === String(id))
  if (!fav) throw new Error('That favorite is gone')
  if (fav.kind !== 'way') {
    if (!fav.link) throw new Error('That favorite has no config kept with it')
    let server = store.state.servers.find((x) => x.link === fav.link)
    if (!server) {
      // It was dropped by a refresh or deleted: the exact starred config comes back.
      server = parseLink(fav.link)
      if (fav.kind === 'pool') {
        if (publicRefusal(server)) throw new Error('That starred public config is no longer one Bulldozer will use')
        let sub = store.state.subscriptions.find((x) => x.public)
        if (!sub) {
          sub = { id: randomUUID(), name: 'Public configs', url: '', public: true }
          const created = sub
          store.update((st) => st.subscriptions.push(created))
        }
        server = { ...server, name: fav.name, subscriptionId: sub.id, publicConfig: { origin: 'pool' } }
      } else {
        server = { ...server, name: fav.name }
      }
      const added = server
      store.update((st) => st.servers.push(added))
    }
    const before = store.state.selectedServerId
    store.update((st) => {
      st.selectedServerId = server!.id
      st.settings.autoServer = false
      st.settings.publicExitMode = false
    })
    pushState()
    if (core.status.state === 'running' && before !== server.id) await moveToSelected()
    else await connect()
    return
  }
  // A way: its settings are kept, its exit address may differ.
  let server = store.state.servers.find((x) => x.id === fav.serverId)
  if (!server && fav.way?.hops?.length) {
    await selectWay(fav.way.hops.map(cleanHop), cleanRelay(fav.way.relay))
    if (core.status.state === 'stopped') await connect()
    return
  }
  if (!server) {
    // Free WARP or Firefox VPN was deleted: make it again with the place that was starred.
    const firefox = fav.name.toLowerCase().includes('firefox')
    server = firefox ? newFirefoxServer(randomUUID()) : newWarpServer()
    if (server.firefox && fav.way?.place) server.firefox.location = fav.way.place
    const added = server
    store.update((st) => {
      st.servers.unshift(added)
      if (!firefox && fav.way?.place !== undefined) st.settings.warpPsiphon = fav.way.place
    })
  }
  store.update((st) => {
    st.selectedServerId = server!.id
    st.settings.autoServer = false
    st.settings.publicExitMode = false
  })
  pushState()
  if (core.status.state === 'running') await moveToSelected()
  else await connect()
})
handle('renameFavorite', (id: string, name: string) => {
  store.update((st) => (st.favorites = renameFav(st.favorites ?? [], String(id), String(name ?? ''))))
  pushState()
})
handle('removeFavorite', (id: string) => {
  store.update((st) => (st.favorites = dropFavorite(st.favorites ?? [], String(id))))
  pushState()
})

handle('removeSubscription', (id: string) => {
  if (publicRun && store.state.subscriptions.find((s) => s.id === id)?.public) throw new Error('Still looking for public configs; try again when it finishes')
  store.update((s) => {
    s.subscriptions = s.subscriptions.filter((x) => x.id !== id)
    s.servers = s.servers.filter((x) => x.subscriptionId !== id)
    if (!s.servers.some((x) => x.id === s.selectedServerId)) s.selectedServerId = s.servers[0]?.id
  })
  pushState()
})

handle('updateSettings', async (patch: Partial<Settings>) => {
  // Auto ping, Auto server, the Discord activity, the language and the button's look don't change the running connection.
  // What the user's configs go through only changes a connection to one of those configs (below).
  const connectionPart = ({ autoPing: _p, cutoffWays: _c, autoServer: _a, showInDiscord: _d, discordClientId: _dc, language: _l, buttonStyle: _b, through: _t, ipKeys: _k, killSwitch: _ks, killOffered: _ko, autoStart: _as, connectionSounds: _cs, publicExitCountry: _pec, professionalPath: _pp, ...rest }: Settings) => JSON.stringify(rest)
  if ('through' in patch && !isConfigThrough(patch.through)) patch = { ...patch, through: '' }
  const before = connectionPart(store.state.settings)
  const throughBefore = store.state.settings.through
  const pingWasOn = store.state.settings.autoPing
  const lanWasOn = store.state.settings.lanShare
  const killWasOn = store.state.settings.killSwitch
  const autoStartWasOn = store.state.settings.autoStart
  store.update((s) => {
    Object.assign(s.settings, patch)
    // Turning it on anywhere answers the one-time offer too.
    if (patch.killSwitch) s.settings.killOffered = true
  })
  if (!killWasOn && store.state.settings.killSwitch && !store.state.settings.autoStart) {
    // A kill-switch connection must be able to come back after a restart, so turning the
    // kill switch on also starts Bulldozer with Windows. It can be turned off on its own.
    store.update((s) => (s.settings.autoStart = true))
    pushState()
    core.log('Kill switch on: Bulldozer will also start with Windows, so the connection can come back after a restart (Settings can turn that off)')
  }
  if (store.state.settings.autoStart !== autoStartWasOn || (!killWasOn && store.state.settings.killSwitch)) {
    void setAutoStart(store.state.settings.autoStart, process.execPath).catch((e) => {
      core.log(`Could not ${store.state.settings.autoStart ? 'make Bulldozer start with Windows' : 'stop Bulldozer starting with Windows'}: ${e instanceof Error ? e.message : e}`, 'error')
      notify(fa() ? 'شروع با ویندوز تنظیم نشد' : 'Start with Windows could not be set', String(e instanceof Error ? e.message : e))
    })
  }
  if (killWasOn && !store.state.settings.killSwitch) {
    // Turned off while it holds traffic back: the attempt ends and the network is let go.
    const holding = ks.blocking || !!firewall.engaged
    ks.stopped()
    ksError = undefined
    if (holding && core.status.state !== 'running') void disconnect()
    else void releaseKillSwitch()
    if (holding) core.log('Kill switch turned off; traffic let go')
  }
  ensureLocalProxyPassword()
  pushState()
  discord.setClientId(store.state.settings.discordClientId)
  discord.setEnabled(store.state.settings.showInDiscord)
  updateTray()
  if (!pingWasOn) autoPing('turned on')
  if (lanWasOn && !store.state.settings.lanShare) void forgetLan()
  if (connectionPart(store.state.settings) !== before) await reconnectIfRunning()
  else if (store.state.settings.through !== throughBefore && (core.status.state === 'running' || core.status.state === 'starting')) {
    const server = store.state.servers.find((s) => s.id === core.status.serverId)
    // A config with a relay of its own doesn't follow the setting.
    if (server && !isBuiltIn(server) && server.through === undefined) await connect()
  }
  else if ('publicExitCountry' in patch) {
    // A country with too few kept exits gets a targeted search of the Android list;
    // when it lands, a running Public exits connection moves to the best exit there.
    const country = store.state.settings.publicExitCountry
    if (country && poolServers().filter((x) => x.publicConfig?.exit === country).length < PUBLIC_COUNTRY_MIN && store.state.subscriptions.some((x) => x.public) && !publicRun) {
      void searchCountryExits(country)
        .then(async () => {
          if (store.state.settings.publicExitCountry !== country || !store.state.settings.publicExitMode || core.status.state !== 'running') return
          const beforeId = store.state.selectedServerId
          if (pickPublicExit() && store.state.selectedServerId !== beforeId) await moveToSelected()
        })
        .catch((e) => core.log(`Public exits: the ${country} search failed (${e instanceof Error ? e.message : e})`, 'warn'))
    }
    if (store.state.settings.publicExitMode && core.status.state === 'running') {
      // Another exit country in Public exits mode: move to the best exit there.
      const beforeId = store.state.selectedServerId
      if (pickPublicExit() && store.state.selectedServerId !== beforeId) await moveToSelected()
    }
  }
})

// App rule changes are applied live (no core restart, so the connection never drops).
handle('saveAppRule', async (rule: AppRule) => {
  let oldPath: string | undefined
  store.update((s) => {
    const i = s.appRules.findIndex((r) => r.id === rule.id || r.path.toLowerCase() === rule.path.toLowerCase())
    if (i >= 0) {
      oldPath = s.appRules[i].path
      s.appRules[i] = { ...rule, id: s.appRules[i].id }
    } else s.appRules.push(rule)
  })
  pushState()
  // true: more apps on the VPN than the Per-App driver's inbounds, so reconnect to make more.
  if (await core.updateAppRules(store.state.appRules, oldPath ? [oldPath, rule.path] : [rule.path])) await reconnectIfRunning()
})
handle('removeAppRule', async (id: string) => {
  const removed = store.state.appRules.find((r) => r.id === id)
  store.update((s) => (s.appRules = s.appRules.filter((r) => r.id !== id)))
  pushState()
  await core.updateAppRules(store.state.appRules, removed ? [removed.path] : [])
})
// Sites on the VPN apply live too: sing-box reloads their rule-set file.
handle('setVpnSites', async (sites: string[]) => {
  const clean = [...new Set(sites.map((s) => normalizeSite(String(s))).filter((s): s is string => !!s))]
  store.update((s) => (s.vpnSites = clean))
  pushState()
  await core.setSites(clean)
})
handle('listProcesses', async () => Promise.all((await listProcesses()).map(withIcon)))
handle('pickExe', async () => {
  const r = await dialog.showOpenDialog(win!, { title: 'Choose an app', filters: [{ name: 'Programs', extensions: ['exe'] }], properties: ['openFile'] })
  if (r.canceled || !r.filePaths[0]) return undefined
  const path = r.filePaths[0]
  return withIcon({ name: path.split('\\').pop()!, path })
})

handle('getUpdate', () => update)
handle('checkUpdate', () => checkUpdate(false))
handle('installUpdate', () => installUpdate())
handle('openUpdatePage', () => shell.openExternal(update.update?.pageUrl ?? RELEASES_PAGE))

handle('connect', () => { setWantConnected(true); return connect() })
handle('disconnect', () => disconnect())
handle('checkHealth', () => core.checkHealth())
handle('getSpeedTest', () => speedTest)
handle('runSpeedTest', async () => {
  if (speedTest.running) return
  const server = store.state.servers.find((s) => s.id === core.status.serverId)
  if (core.status.state !== 'running' || !server) throw new Error('Connect first, then run the speed test')
  speedAbort = new AbortController()
  const previous = speedTest.result
  setSpeedTest({ running: true, result: previous })
  try {
    const result = await core.speedTest(server, (path, phase, mbps) => setSpeedTest({ running: true, result: previous, path, phase, mbps }), speedAbort.signal)
    setSpeedTest({ running: false, result })
  } catch (e) {
    const stopped = speedAbort.signal.aborted
    setSpeedTest({ running: false, result: previous, error: stopped ? undefined : e instanceof Error ? e.message : String(e) })
  }
})
handle('stopSpeedTest', () => speedAbort?.abort())
handle('findMtu', () => core.findMtu(store.state.servers.find((s) => s.id === (core.status.serverId ?? store.state.selectedServerId))))
handle('isAdmin', () => isAdmin())
handle('perAppDriver', () => perAppDriverReady(perAppHelper))
let installingDriver: Promise<boolean> | undefined
handle('installPerAppDriver', () => {
  installingDriver ??= installPerAppDriver(join(resourcesDir, 'perapp', 'install-driver.ps1'), perAppHelper, (text, level) => core.log(text, level)).finally(() => (installingDriver = undefined))
  return installingDriver
})
handle('relaunchAsAdmin', async () => {
  await core.stop()
  await relaunchAsAdmin(process.execPath, process.argv.slice(1))
  quitting = true
  app.quit()
})

/**
 * After a restart, a kill-switch connection the user never disconnected comes back by
 * itself: the block goes up first, then Bulldozer reconnects as before. Without admin
 * rights it cannot block or (in TUN modes) connect at all: then it says so, lets go, and
 * clears the intention, instead of blocking the PC and failing again at every boot.
 */
async function reconnectAfterRestart(): Promise<void> {
  core.log('Kill switch: bringing back the connection that was on before the restart; blocking traffic first')
  if (!(await isAdmin().catch(() => false))) {
    const msg = 'Bulldozer could not bring the connection back after the restart: it needs administrator rights for the kill switch. The intention is cleared, so it will not try again at the next boot; connect by hand (Restart as admin) when ready.'
    core.log(msg, 'error')
    notify(fa() ? 'اتصال بعد از ری‌استارت برنگشت' : 'Connection not restored after restart', msg)
    setWantConnected(false)
    ks.stopped()
    bootReconnect = false
    await releaseKillSwitch()
    return
  }
  await engageKillSwitch()
  await connect({ again: true }).catch((e) => core.log(`Kill switch: reconnecting after the restart failed: ${e instanceof Error ? e.message : e}; traffic stays blocked and Bulldozer keeps trying`, 'error'))
}

// ---------- window & tray ----------

function iconPath(): string {
  return join(resourcesDir, 'icon.png')
}

function createWindow(show = true): void {
  win = new BrowserWindow({
    width: 1040,
    height: 700,
    minWidth: 860,
    minHeight: 560,
    title: 'Bulldozer',
    icon: iconPath(),
    autoHideMenuBar: true,
    show: false,
    webPreferences: { preload: join(__dirname, '../preload/index.js'), sandbox: false }
  })
  if (show) win.once('ready-to-show', () => win?.show())
  win.on('show', resync)
  win.on('restore', resync)
  win.on('close', (e) => {
    if (!quitting) {
      e.preventDefault()
      win?.hide()
    }
  })
  win.webContents.setWindowOpenHandler(({ url }) => {
    void shell.openExternal(url)
    return { action: 'deny' }
  })
  if (process.env.ELECTRON_RENDERER_URL) void win.loadURL(process.env.ELECTRON_RENDERER_URL)
  else void win.loadFile(join(__dirname, '../renderer/index.html'))
}

function showWindow(): void {
  if (!win) return createWindow()
  win.show()
  win.focus()
}

function updateTray(): void {
  if (!tray) return
  const running = core.status.state === 'running'
  const server = store.state.servers.find((s) => s.id === store.state.selectedServerId)
  const fa = store.state.settings.language === 'fa'
  tray.setToolTip(ks.blocking && !running ? (fa ? 'Bulldozer: کیل‌سوییچ ترافیک را نگه داشته' : 'Bulldozer: kill switch holding traffic') : running ? (fa ? `Bulldozer: وصل (${server?.name ?? ''})` : `Bulldozer: connected (${server?.name ?? ''})`) : fa ? 'Bulldozer: قطع' : 'Bulldozer: disconnected')
  tray.setContextMenu(
    Menu.buildFromTemplate([
      { label: fa ? 'باز کردن Bulldozer' : 'Open Bulldozer', click: showWindow },
      { type: 'separator' },
      running
        ? { label: fa ? 'قطع اتصال' : 'Disconnect', click: () => void disconnect() }
        : core.status.state === 'starting'
          ? { label: fa ? 'لغو اتصال' : 'Cancel connecting', click: () => void disconnect() }
          : { label: fa ? 'اتصال' : 'Connect', enabled: !!server, click: () => { setWantConnected(true); void connect().catch((e) => core.log(String(e.message ?? e), 'error')) } },
      { type: 'separator' },
      { label: fa ? 'خروج' : 'Quit', click: () => { quitting = true; app.quit() } }
    ])
  )
}

app.on('second-instance', showWindow)

app.whenReady().then(async () => {
  // DPAPI only answers from now on (safeStorage before ready says unavailable), so the state
  // file is re-read and its secrets encrypted now; only a still-unavailable box is worth a warning.
  store.refreshEncryption()
  if (process.platform === 'win32' && !store.encryptionAvailable) {
    core.log('Windows DPAPI is not available, so servers and passwords stay unencrypted in state.json for now; Bulldozer tries again on the next start', 'warn')
  }
  // If a previous run crashed while connected, undo what it left behind: its engines (a sing-box
  // left in a TUN mode would keep slowing every app), the system proxy setting, and fake IPs in
  // Windows' DNS cache.
  const engines = ENGINE_PATHS
  // The rest of the cleanup goes on beside it and while the window opens, which no longer waits for it;
  // connecting waits for it (see connect), since it could undo the proxy setting or DNS rule a new connection makes.
  startupCleanup = (async () => {
    // A block a previous run left up (crash, power cut, shutdown while blocking) comes down
    // before anything else, unless this start is bringing that connection back (see below).
    if (!bootReconnect && (await firewall.hasLeftover().catch(() => false))) {
      await firewall.release().catch((e) => core.log(`Kill switch: could not remove the block a previous run left: ${e instanceof Error ? e.message : e}`, 'error'))
      core.log('Kill switch: removed the block a previous run left behind', 'warn')
    }
    await clearSystemProxy(store.state.settings.mixedPort).catch(() => undefined)
    // and Per-App's DNS rule (its watchdog normally removes it); this needs admin rights. The ProxiFyre
    // older versions installed goes too, in the background.
    if (await isAdmin()) {
      if (await restoreDns().catch(() => false)) core.log('Removed the DNS rule a previous run left behind')
      void removeOldProxiFyre((text, level) => core.log(text, level)).catch(() => undefined)
    }
    await flushDns()
  })()
  // Engines left running go before the window opens: anything the user starts there could start one of them.
  const leftover = await stopLeftoverEngines(engines).catch(() => 0)
  if (leftover) core.log(`Stopped ${leftover} engine program(s) a previous run of Bulldozer left running`, 'warn')
  createWindow(!bootStart)
  tray = new Tray(nativeImage.createFromPath(iconPath()).resize({ width: 16, height: 16 }))
  tray.on('click', showWindow)
  updateTray()
  discord.setClientId(store.state.settings.discordClientId)
  discord.setEnabled(store.state.settings.showInDiscord)
  // Keep subscriptions (configs, usage, expiry) and every server's ping current without the
  // user pressing Update or Test.
  setTimeout(() => void refreshDueSubscriptions().then(() => autoPing('startup')), 10_000)
  setInterval(() => void refreshDueSubscriptions().then(() => autoPing('every 10 minutes')), AUTO_PING_EVERY_MS)
  // Look for a new Bulldozer shortly after start and then a few times a day.
  setTimeout(() => void checkUpdate(true), 20_000)
  setInterval(() => void checkUpdate(true), UPDATE_CHECK_EVERY_MS)
  // The Run key points at this exe (an update may have moved it).
  if (store.state.settings.autoStart) void setAutoStart(true, process.execPath).catch(() => undefined)
  if (bootReconnect) void reconnectAfterRestart()
  // Bulldozers for Iran, kept for the day their own site doesn't open.
  setTimeout(() => void refreshBridges(), 60_000)
  setInterval(() => void refreshBridges(), UPDATE_CHECK_EVERY_MS)
})

app.on('before-quit', (e) => {
  quitting = true
  discord.dispose()
  void core.firefox.quit()
  // A sign-in still going ends with Bulldozer: its program and its way in.
  core.proton.cancel()
  if (core.status.state !== 'stopped' || firewall.engaged) {
    e.preventDefault()
    // Quitting lets the firewall go (the watchdog would anyway); the connection's intent is
    // kept, so a kill-switch connection comes back at the next start (see bootReconnect).
    void core.stop().then(() => releaseKillSwitch()).finally(() => app.quit())
  } else if (core.testsWays) {
    e.preventDefault()
    void core.endWayTest().finally(() => app.quit())
  }
})

app.on('window-all-closed', () => {
  // Keep running in the tray.
})
