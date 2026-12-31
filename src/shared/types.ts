// Types shared by the main process (Node) and the renderer (UI).
import type { FreeKind, Hop, OwnKind, Relay, WayKind, WayTest } from './ways'
import type { PublicMeasured } from './publicscore'
import type { Favorite } from './favorites'
import type { IpCheckKeys, IpReport } from './ipcheck'

export type { IpCheckKeys, IpReport } from './ipcheck'

export type { Favorite } from './favorites'

export type Protocol = 'amneziawg' | 'wireguard' | 'vless' | 'vmess' | 'trojan' | 'shadowsocks' | 'hysteria2' | 'tuic' | 'warp' | 'firefox' | 'psiphon' | 'lantern' | 'proton' | 'opera' | 'veepn' | 'onevpn' | 'vpngate' | 'tor' | 'friend' | 'google' | 'dns' | 'emergency' | 'chain' | 'autofree'

/** A sing-box outbound object, without its `tag` (the tag is assigned when the config is built). */
export type Outbound = Record<string, unknown> & { type: Protocol }

export interface ServerProfile {
  id: string
  name: string
  protocol: Protocol
  server: string
  port: number
  /** The original share link this profile was imported from. */
  link: string
  outbound: Outbound
  subscriptionId?: string
  /** Last measured latency in ms; -1 means the test failed, undefined means never tested. */
  latency?: number
  /**
   * Which core talks to this server. "xray" is chosen automatically for configs only
   * Xray understands (xhttp, VLESS Encryption...); the user can also switch manually.
   * Missing means "sing-box".
   */
  engine?: Engine
  /** The Xray outbound for this server, when Xray can run it. */
  xray?: Record<string, unknown>
  /** True when sing-box can't run this server at all (then `outbound` is only a placeholder). */
  xrayOnly?: boolean
  /** Set on the built-in free WARP server (engine "aether"); its `outbound` is only a placeholder. */
  warp?: WarpOptions
  /** Set on configs from public lists, whose operators nobody knows: what was measured when found. Auto only uses them when there is nothing else. */
  publicConfig?: PublicMeasured
  /** Set on the Firefox VPN server (Mozilla's free proxies through Arman VPN's core); `outbound` is only a placeholder. `location` is a country code, missing for the recommended one. `psiphon`: Psiphon runs inside it, leaving from that country ('auto': any). */
  firefox?: { location?: string; psiphon?: string }
  /**
   * Set on Psiphon, Opera, VeePN and Tor, and on the advanced connection (protocol "chain"); `outbound` is
   * only a placeholder. Two hops: the outer one first. One hop: `relay` says what carries it, 'auto' when missing.
   * Emergency mode (protocol "emergency") has none: Bulldozer picks them as it goes.
   */
  way?: { hops: Hop[]; relay?: Relay }
  /**
   * One of the user's own configs: what it goes through, over Settings.through (see isConfigThrough in
   * shared/ways.ts). '' straight, 'auto', a free way's kind or `server:<id>`; missing follows the setting.
   */
  through?: string
  /** Set on AmneziaWG / WireGuard configs (engine "amnezia"); `outbound` is only a placeholder. */
  amnezia?: AmneziaOptions
}

/**
 * An AmneziaWG or plain WireGuard config of the user's own, run by bulldozer-awg.exe.
 * `conf` is the whole .conf (private key included), the same text the awg:// link holds;
 * it lives inside `servers`, so it is DPAPI-encrypted at rest with the other servers.
 */
export interface AmneziaOptions {
  conf: string
  /** True when the config has AmneziaWG's obfuscation settings; false is plain WireGuard. */
  amnezia: boolean
  /** The endpoint address already resolved before TUN started; missing lets the helper look it up (DoH first). */
  endpointIp?: string
}

/** A Mozilla account signed in to Firefox VPN, with what is left of its monthly data. */
export interface FirefoxAccount {
  id: string
  email: string
  /** ready, reserved, reauth_required or unavailable. */
  status: string
  active: boolean
  unlimited: boolean
  limitBytes?: number
  remainingBytes?: number
  resetAt?: string
}

export interface FirefoxLocation {
  code: string
  name: string
  city?: string
  pingMs?: number
  recommended: boolean
}

export interface FirefoxInfo {
  /** The core ships with Bulldozer; false only in a broken install. */
  installed: boolean
  accounts: FirefoxAccount[]
  locations: FirefoxLocation[]
  /** Bulldozer is measuring every location's ping right now (by itself or from the button). */
  pinging?: boolean
}

/** A sign-in in progress: `step` says what it needs from the user next. */
export interface FirefoxSignIn {
  id: string
  step: 'working' | 'need_email_code' | 'need_totp' | 'need_unblock_code' | 'need_captcha' | 'need_email_link' | 'done' | 'failed' | 'cancelled'
  message?: string
  error?: string
  errorCode?: string
  /** A data: URL of the CAPTCHA image, for need_captcha. */
  captcha?: string
}

/**
 * Where signing in to Proton VPN stands. `routing`: Proton's site is blocked here, so Bulldozer opens another of its
 * ways to reach it (`via` is the one being tried). `code`: a code from an authenticator app is needed (`again`:
 * the last one didn't work). `check`: Proton's own check that a person is signing in, in a window of its own.
 * `failed`: `code` is Proton's number for the error, or -1 (Proton unreachable) or -2 (it took too long).
 */
export type ProtonStep =
  | { state: 'idle' }
  | { state: 'working' }
  | { state: 'routing'; via?: string }
  | { state: 'code'; again?: boolean }
  | { state: 'check' }
  | { state: 'failed'; why: string; code?: number }

/** Proton VPN with the user's own account: who is signed in (never the password), and where signing in stands. */
export interface ProtonInfo {
  /** bulldozer-proton.exe ships with Bulldozer; false only in a broken install. */
  installed: boolean
  user?: string
  step: ProtonStep
}

/** "aether" runs the built-in free WARP server (Cloudflare WARP, through the Aether core). */
/** "amnezia" runs an AmneziaWG / WireGuard config in bulldozer-awg.exe, behind a local SOCKS hop. */
export type Engine = 'sing-box' | 'xray' | 'aether' | 'amnezia'

/** How the free WARP server reaches Cloudflare. Which ones get through depends on the network. */
export type WarpMethod = 'gool' | 'gool-h3' | 'mim-h2' | 'mim' | 'h3' | 'h2' | 'h2-fragment' | 'h2-hidden' | 'h2-ipv6' | 'h3-ipv6' | 'wireguard'

export interface WarpOptions {
  /**
   * The two Auto modes try the methods at the same time. "auto" keeps the fastest one that works,
   * usually with an exit Cloudflare registers in Iran. "auto-foreign" waits for a method with two
   * hops, whose exit is outside Iran but which is slower, and uses another if none gets through.
   */
  method: WarpMethod | 'auto' | 'auto-foreign'
  /**
   * Set on configs found by "Find configs": the Cloudflare gateway ("ip:port") this method got
   * through on, so connecting skips the scan. Bulldozer scans again if it stops answering.
   */
  peer?: string
  /** Exit country Aether reported when the config was found, e.g. "DE". */
  exit?: string
  /** How long the tunnel took to come up when the config was found. */
  readyMs?: number
  /** Speed measured through this config when it was found. */
  downMbps?: number
  upMbps?: number
  /** Came from someone else's share link: it has a WARP account of its own, carried in its link. */
  shared?: boolean
}

/** One way through to WARP that "Find configs" proved on this network. */
export interface WarpFound {
  method: WarpMethod
  peer: string
  exit?: string
  readyMs: number
  downMbps?: number
  upMbps?: number
}

export type WarpCheckState = 'waiting' | 'running' | 'ok' | 'fail' | 'skipped'

/** One step of the network test. */
export interface WarpCheck {
  /** `hidden`: a tunnel whose server name the firewall can't read (see hello.ts). */
  id: 'internet' | 'address' | 'udp' | 'hidden'
  state: WarpCheckState
  /** How long it took, when it worked. */
  ms?: number
  /** Only the IPv6 address answered. */
  ipv6?: boolean
}

/**
 * One server name the network test tried in a real WARP tunnel (MASQUE over HTTP/2). `cut`: the
 * tunnel connected, then lost its traffic, which is how the firewall treats a name it has learned.
 */
export interface WarpNameResult {
  name: string
  state: 'waiting' | 'running' | 'works' | 'cut' | 'no-tunnel'
  /** Time to a working tunnel. */
  readyMs?: number
  /** Requests through the tunnel over half a minute, and how many got an answer. */
  probes?: number
  okProbes?: number
  /** Seconds after connecting that the traffic stopped, for `cut`. */
  cutAfterS?: number
  /** Over IPv6; otherwise over IPv4. */
  ipv6?: boolean
}

export interface WarpDiagnosis {
  running: boolean
  startedAt: number
  finishedAt?: number
  checks: WarpCheck[]
  names: WarpNameResult[]
  /** The name Free WARP uses after the test. */
  current: string
  error?: string
  /** The SNI finder: a quick TLS check of a long list first, then a real tunnel for the names that pass. */
  finder?: { total: number; checked: number; passed: number }
  /** Bulldozer started it by itself while connected, because few clean names were left. */
  background?: boolean
  /** That search gave up: every name it tried was cut or did not connect. */
  hopeless?: boolean
}

export interface WarpNames {
  current: string
  /** The user picked it; otherwise Bulldozer chooses, and moves on when the firewall learns one. */
  chosen: boolean
  last?: WarpDiagnosis
  /** Clean names the last test or SNI finder kept, best first; Free WARP moves through these first. */
  working: string[]
  /** The fastest way the WARP speed finder found, while Free WARP still connects with it. */
  fast?: WarpFastWay
}

/** A way into WARP the speed finder measured: Fastest connects with it first, on its gateway. */
export interface WarpFastWay {
  method: WarpMethod
  /** The server name in its ClientHello. */
  name: string
  /** The Cloudflare gateway it reached, ip:port. */
  peer: string
  mbps: number
  at: number
  /** The network it was measured on (see networkCode in hello.ts). */
  net?: string
}

/**
 * One way the WARP speed finder tried: a transport and a server name, on the gateway its scan
 * found. `cut`: it connected, then stopped carrying traffic within half a minute.
 */
export interface WarpSpeedTry {
  method: WarpMethod
  name: string
  state: 'waiting' | 'running' | 'ok' | 'cut' | 'no-tunnel'
  /** Another gateway for the best way of the first round. */
  again?: boolean
  peer?: string
  readyMs?: number
  pingMs?: number
  mbps?: number
}

export interface WarpSpeedFind {
  running: boolean
  startedAt: number
  finishedAt?: number
  tries: WarpSpeedTry[]
  /** What Free WARP connects with from now on, when something carried traffic. */
  best?: WarpFastWay
  error?: string
}

/** `auto`: raced by the "fastest" Auto mode. Gool joins only the "exit outside Iran" one. */
export const WARP_METHODS: { id: WarpMethod; label: string; hint: string; auto: boolean }[] = [
  { id: 'gool', label: 'Gool (WARP in WARP)', hint: 'Exits outside Iran: a second WARP hop is opened from inside the first, so Cloudflare gives a foreign address. Much slower than the others, upload most of all.', auto: false },
  { id: 'gool-h3', label: 'Gool over HTTP/3', hint: 'Gool with a faster download than plain Gool. Needs UDP, which some networks block.', auto: false },
  { id: 'mim-h2', label: 'MASQUE in MASQUE over HTTP/2', hint: 'Exits outside Iran another way: a second MASQUE hop inside the first, over TCP. Slower than a single tunnel.', auto: false },
  { id: 'mim', label: 'MASQUE in MASQUE over HTTP/3', hint: 'Exits outside Iran another way: a second MASQUE hop inside the first. Needs UDP, which some networks block.', auto: false },
  { id: 'h3', label: 'MASQUE over HTTP/3', hint: 'Fastest. Needs UDP, which some networks block (often Irancell).', auto: true },
  { id: 'wireguard', label: 'WireGuard', hint: 'As fast as HTTP/3 and shows no server name. Gets through on Irancell, usually not on Hamrah-e Aval. Needs UDP.', auto: true },
  { id: 'h2', label: 'MASQUE over HTTP/2', hint: 'Runs over TCP, for networks that block QUIC / UDP.', auto: true },
  { id: 'h2-fragment', label: 'HTTP/2 + fragment', hint: 'Splits the TLS handshake, for networks that reset it (some home internet).', auto: true },
  { id: 'h2-hidden', label: 'HTTP/2, hidden name', hint: "Hides the server name from the firewall, so it doesn't depend on a clean one.", auto: true },
  { id: 'h2-ipv6', label: 'HTTP/2 over IPv6', hint: "For Hamrah-e Aval (MCI), which filters Cloudflare's IPv4 addresses. Needs IPv6.", auto: true },
  { id: 'h3-ipv6', label: 'HTTP/3 over IPv6', hint: 'For Hamrah-e Aval (MCI) too, and faster than HTTP/2. Needs IPv6 and UDP.', auto: true }
]

/** The countries offered for Psiphon's exit through Free WARP. Psiphon decides which it really has at any time. */
export const PSIPHON_REGIONS = ['DE', 'NL', 'GB', 'FR', 'SE', 'FI', 'CH', 'AT', 'CA', 'US', 'JP', 'SG']

/**
 * Settings.warpPsiphon values for an exit abroad at full speed (Aether's --handshake-via): only
 * the HTTP/3 handshake goes through Psiphon in that country, then the same tunnel moves to the
 * user's own line, and Cloudflare keeps the country it saw at the handshake. From Iran, which
 * lands on Cloudflare's Frankfurt node, only Germany works. Needs UDP.
 */
export const WARP_FULL_SPEED = 'fast:'
export const WARP_FULL_SPEED_REGIONS = ['DE']

/**
 * Settings.warpPsiphon's value for WARP through Firefox VPN. With any other, Free WARP never uses it.
 */
export const WARP_FIREFOX = 'firefox'

/**
 * How a WARP tunnel uses Firefox VPN. start: only its handshake goes through it, then the tunnel runs
 * on the user's own line at full speed (HTTP/3, needs UDP). all: the whole tunnel runs inside it, so
 * everything counts against the Mozilla account's monthly data.
 */
export type WarpFirefox = 'start' | 'all'

/** The country of a full-speed exit (see WARP_FULL_SPEED), or undefined for any other setting. */
export function warpFullSpeedRegion(setting: string | undefined): string | undefined {
  const region = setting?.startsWith(WARP_FULL_SPEED) ? setting.slice(WARP_FULL_SPEED.length) : undefined
  return region && WARP_FULL_SPEED_REGIONS.includes(region) ? region : undefined
}

/** A config in a subscription that Bulldozer can't use, and why. */
export interface SkippedConfig {
  name: string
  /** Protocol and transport as far as they could be read, e.g. "vless / xhttp". */
  kind: string
  reason: string
}

export interface Subscription {
  id: string
  name: string
  url: string
  updatedAt?: number
  /**
   * Traffic info from the `subscription-userinfo` response header, when the panel sends it.
   * Panels that don't send it often put "120 GB Left / 26 Days" in a config name instead;
   * then only `remaining` and `expire` are known (total is 0).
   */
  usage?: { upload: number; download: number; total: number; expire?: number; remaining?: number }
  lastError?: string
  /** How many configs the subscription contained last time (supported or not). */
  total?: number
  skipped?: SkippedConfig[]
  /** Auto-update interval in hours (from the panel's `profile-update-interval` header, default 12). */
  updateHours?: number
  /** The one that holds configs from public lists. It has no URL of its own. */
  public?: boolean
  /** Usable configs in the last accepted public-list download, for the replacement guard. */
  publicListUsable?: number
}

/**
 * system-proxy: only apps that respect the Windows proxy setting go through the VPN.
 * tun:          everything goes through the VPN (except apps marked direct/block).
 * per-app:      only apps marked "proxy" go through the VPN, everything else is direct.
 * proxy-only:   just a local SOCKS5/HTTP proxy; nothing on the system is changed.
 */
export type ConnectionMode = 'system-proxy' | 'tun' | 'per-app' | 'proxy-only'

/**
 * Modes that need administrator rights. Full VPN creates the TUN adapter; Per-App runs through
 * Bulldozer's Per-App driver when it is installed, and through the TUN adapter when it isn't.
 */
export function usesTun(mode: ConnectionMode): boolean {
  return mode === 'tun' || mode === 'per-app'
}

/**
 * proxy:  through Bulldozer's VPN server.
 * direct: straight out of the real Wi-Fi / Ethernet adapter.
 * other:  handed to another VPN tool's adapter (e.g. EZConnect for Discord / games).
 * block:  no network.
 */
export type AppAction = 'proxy' | 'direct' | 'other' | 'block'

export interface AppRule {
  id: string
  name: string
  /** Full path to the .exe. Matching is case-insensitive. */
  path: string
  action: AppAction
  enabled: boolean
  /** Icon as a data: URL, captured when the app was added. */
  icon?: string
}

export interface Settings {
  mode: ConnectionMode
  /** Send Iranian sites (.ir, geosite-ir, geoip-ir) direct instead of through the VPN. */
  bypassIran: boolean
  /** Send Russian sites (.ru, .su, .рф, geosite-category-ru, geoip-ru) direct. Off by default. */
  bypassRussia?: boolean
  /** Send Chinese sites (.cn, geosite-cn, geoip-cn) direct. Off by default. */
  bypassChina?: boolean
  /** Local HTTP+SOCKS port used in system-proxy mode. */
  mixedPort: number
  /** Share the VPN with other devices on the local network, through a proxy they can reach (see shared/lan.ts). */
  lanShare: boolean
  /** The password they need, with the name LAN_USER; '' asks for none. */
  lanPassword: string
  /**
   * The local proxy (127.0.0.1:mixedPort) asks for a password, so other programs on this PC
   * can't quietly use the VPN. On by default; the one exception is System Proxy mode, where
   * Windows itself can't send a password (see localProxyUsers).
   */
  localProxyAuth: boolean
  /**
   * That password, generated by Bulldozer and kept (encrypted in state.json) so apps pointed
   * at the proxy by hand keep working across restarts. '' until first generated.
   */
  localProxyPassword: string
  /** URL used for real latency tests. */
  testUrl: string
  /**
   * sing-box strict_route: blocks DNS outside the TUN adapter (stops DNS leaks and censored
   * answers) but also breaks other VPN / game tools running alongside Bulldozer. On by default.
   */
  strictRoute: boolean
  /**
   * How names are answered in TUN modes.
   * fakeip: instant fake IPs (198.18.x.x), and the VPN server looks up the sites of VPN apps.
   *         Breaks tools that work by IP (game boosters like EZConnect). Default.
   * real:   real IPs from a clean DNS-over-HTTPS resolver. Those tools keep working.
   */
  dnsMode: 'real' | 'fakeip'
  /** How the VPN adapter turns packets into connections. See TunStack. */
  tunStack: TunStack
  /** The VPN adapter's MTU. 0 is automatic (9000, the fastest for most servers). */
  tunMtu: number
  logLevel: 'debug' | 'info' | 'warn' | 'error'
  /** Ping every server on its own: at startup, after subscription updates and every 10 minutes. */
  autoPing: boolean
  /** The section for days when the internet is cut off, on the Servers page. Off until asked for: it is long. */
  cutoffWays: boolean
  /**
   * "Auto (best ping)": connect to the server with the lowest ping, and move to the best other
   * server if the current one stops responding. Chosen with selectServer(AUTO_SERVER).
   */
  autoServer: boolean
  /**
   * Show the connection status as the user's Discord activity (while the Discord app runs). Off by
   * default, and only works with the user's own Discord application id (discordClientId): Bulldozer
   * ships no id of its own, so it never shows another app's name.
   */
  showInDiscord: boolean
  /** The user's own Discord application (client) id for Rich Presence; '' means Discord stays off. */
  discordClientId: string
  /** The app's language: English, Persian (right to left, Yekan Bakh), Russian or Simplified Chinese. */
  language: 'en' | 'fa' | 'ru' | 'zh'
  /** The look of the connect button on the Dashboard. */
  buttonStyle: ButtonStyle
  /**
   * Free WARP leaves through Psiphon, carried inside the WARP tunnel, for an exit outside Iran:
   * '' is off, 'auto' lets Psiphon pick the country, or a country code such as 'DE'.
   * 'fast:DE' is Germany at full speed, WARP alone (see WARP_FULL_SPEED). 'firefox' is WARP started
   * through Firefox VPN (see WARP_FIREFOX).
   */
  warpPsiphon: string
  /**
   * What the user's own configs go through (see Through in shared/ways.ts): '' no choice (own configs
   * straight, public exits through free WARP), 'none' straight on purpose, 'auto'
   * the free way "Auto connection" finds, or one free way, opened first as a local SOCKS port.
   */
  through?: string
  /** This installation's id, sent to Amnezia's API with a Free/Premium vpn:// key, as the AmneziaVPN app sends its own. Made once, kept plain (an identifier, not a credential). */
  amneziaInstallationId?: string
  /**
   * The user's own free keys for the IP quality check (ipapi.is, IPQualityScore, Scamalytics
   * as "user:key", IP2Location.io). Empty ones aren't used; the check works without any.
   * Encrypted in state.json with the other secrets.
   */
  ipKeys: IpCheckKeys
  /**
   * Kill switch: while connecting, switching, or bringing a dropped tunnel back, Windows
   * Firewall holds traffic back so it can't leak outside the VPN (see shared/killswitch.ts).
   * Off by default; offered once after the first connection that works. Needs admin rights.
   */
  killSwitch: boolean
  /** The one-time kill-switch offer was answered (either way it isn't asked again). */
  killOffered: boolean
  /**
   * Start with Windows (the Run key, with --boot). Off by default; turning the kill switch
   * on turns this on too, so a kill-switch connection can come back after a restart, and it
   * can be turned off again here on its own.
   */
  autoStart: boolean
  /** A short soft sound when the connection comes up, and another when it goes down. On by default, as on Android. */
  connectionSounds: boolean
  /** The Dashboard's Public exits card leaves from this country (a code such as 'DE'); '' is any country. */
  publicExitCountry?: string
  /**
   * Public exits as its own tunnel (as on Android, where the pool is a core of its own, not the
   * upstream free-configs list): the connection uses the best-ranked public exit for
   * publicExitCountry, re-picked on every connect, instead of one fixed Public N config.
   * Chosen with selectServer(PUBLIC_EXITS); picking any single server or way turns it off.
   */
  publicExitMode?: boolean
  /**
   * "Professional" in the Dashboard's Connection path: each part of the way (relay, server,
   * exit country) can be changed right in the drawing. On by default; turning it off is kept.
   */
  professionalPath?: boolean
  /** Which defaults the saved settings have been moved to (see Store.load). */
  settingsVersion?: number
}

/** sing-box's TUN stacks. mixed: Windows' own TCP with gVisor's UDP (default). system: Windows' own for both. gvisor: gVisor for both. */
export type TunStack = 'mixed' | 'system' | 'gvisor'

/** dashboard: a round key with a status light, like a car's dashboard (default). classic: the glowing blue disc of 0.4.6-0.4.8. */
export type ButtonStyle = 'dashboard' | 'classic'

/** Server id the UI passes to selectServer() to turn on Auto (best ping). */
export const AUTO_SERVER = 'auto'

/** Server id the UI passes to selectServer() to use Public exits (the best exit, re-picked each connect). */
export const PUBLIC_EXITS = 'public-exits'

export interface AppState {
  servers: ServerProfile[]
  subscriptions: Subscription[]
  selectedServerId?: string
  appRules: AppRule[]
  /** Sites every program reaches through the VPN in Per-App mode, e.g. "youtube.com" (see shared/sites.ts). */
  vpnSites?: string[]
  settings: Settings
  /** Servers whose ping is being tested right now. Only in what the window sees; never saved. */
  pinging?: string[]
  /** Set while the user's own WARP+ key is on the Free WARP account. The key itself isn't kept. */
  warpPlus?: { accountType: string; at: number }
  /** What finding public configs is doing right now, with how many it is looking at. Never saved. */
  publicStatus?: { step: 'download' | 'warp' | 'test' | 'measure' | 'speed'; n?: number; country?: string }
  /** Exits the user starred (see shared/favorites.ts). Encrypted at rest with the servers. */
  favorites?: Favorite[]
  /**
   * The user connected and never disconnected. With the kill switch on, Bulldozer brings
   * that connection back by itself after a restart (block first, then connect); the user's
   * own Disconnect is what clears it. Kept plain: it is an intention, not a secret.
   */
  wantConnected?: boolean
  /** IP quality reports by exit address, fresh for six hours (see shared/ipcheck.ts). */
  ipReports?: Record<string, IpReport>
  /** ipcheck.ing's own IP Quality score by exit address, read off its page in Bulldozer's window. */
  ipcheckScores?: Record<string, { score: number; at: number }>
  /** When the user last had Bulldozer prepare for a shutdown. */
  preparedAt?: number
  /** What preparing, or writing the kit, is doing right now. Never saved. */
  preparing?: PrepareStep
}

export type PrepareStep = 'servers' | 'public' | 'bridges' | 'dns' | 'ping' | 'installer'

/** What would be there if the internet were cut off now. */
export interface PrepareInfo {
  servers: { ok: number; of: number }
  publicConfigs: { ok: number; of: number }
  bridges: number
  ways: OwnKind[]
}
/** What was taken in from a kit. */
export interface KitResult {
  servers: number
  publicConfigs: number
  bridges: number
  ways: OwnKind[]
}

export type CoreState = 'stopped' | 'starting' | 'running' | 'stopping'

export interface HealthCheck {
  ok: boolean
  /** Round-trip time of a real request, in ms. */
  latency?: number
  error?: string
  checkedAt: number
}

/**
 * How often Bulldozer checks the VPN server while connected: every second, so the card shows the line
 * as it is. A check still running is not started again; direct internet is checked less often (core.ts).
 */
export const HEALTH_INTERVAL_MS = 1_000

export interface Health {
  /** A request through the VPN server. */
  server?: HealthCheck
  /** A request over the normal internet (what Direct apps use). */
  internet?: HealthCheck
}

export interface CoreStatus {
  state: CoreState
  mode?: ConnectionMode
  serverId?: string
  startedAt?: number
  /** When the VPN last moved to another server without reconnecting (see Core.switchServer). */
  switchedAt?: number
  /** While connecting: when it began, and what Bulldozer is doing right now ("Finding a way through your network"). */
  connectingAt?: number
  progress?: string
  error?: string
  /** Checked right after connecting and then every 20 seconds while connected. */
  health?: Health
  /** AmneziaWG in use but no WireGuard handshake yet: the server isn't answering on this path. */
  amneziaNoHandshake?: boolean
  /** Other tunnels (VPNs, game boosters) that were active when connecting. */
  otherTunnels?: string[]
  /** Local SOCKS5/HTTP proxy port while running. */
  proxyPort?: number
  /** Shared with the local network: this computer's addresses there and the port. */
  lan?: { addresses: string[]; port: number }
  /** Where traffic leaves the VPN, looked up through the VPN shortly after connecting. */
  exit?: ExitLocation
  /** The exit's IP quality, checked through the exit itself (see shared/ipcheck.ts). */
  ipQuality?: IpReport
  /** ipcheck.ing's own score for this exit address, when its page showed one. */
  ipcheckScore?: number
  /** Connected through Free WARP (or one of its saved configs). */
  warp?: boolean
  /** The WARP tunnel in use was started through Firefox VPN, or runs inside it. */
  warpFirefox?: WarpFirefox
  /** On Firefox VPN with Psiphon chosen inside it: whether it runs, or didn't connect and Firefox VPN is used alone. */
  firefoxPsiphon?: 'on' | 'failed'
  /** On Psiphon, Opera, VeePN, Tor or the advanced connection: the tunnels it goes through, the outer one first; while connecting, the ones being tried. */
  hops?: Hop[]
  /** The relays (or the computer's own line, 'none') that didn't answer before the one in use did. */
  relaysFailed?: (WayKind | 'none')[]
  /** In emergency mode: what each way did, in the order Bulldozer tried them. */
  emergency?: EmergencyTry[]
  /**
   * The kill switch right now: holding traffic back while the tunnel is down, why it could
   * not (no admin rights, another VPN in the way), and when Bulldozer tries again.
   */
  killSwitch?: { blocking: boolean; error?: string; retryAt?: number }
}

/** A DNS tunnel to the user's own server: its domain, and the key both ends share. */
export interface DnsSetup {
  domain: string
  key: string
}
/** How the search for DNS servers that reach it goes. */
export interface DnsFound {
  tried: number
  total: number
  found: number
}
export interface GoogleSetup {
  scripts: number
  /** Windows trusts the relay's certificate. */
  trusted: boolean
}
/** Which of the ways the user sets up are set up. */
export interface OwnWaysInfo {
  friend?: { name?: string }
  google?: GoogleSetup
  /** `resolvers`: how many DNS servers reached it last; missing before the first search. */
  dns?: { domain: string; link: string; resolvers?: number }
}

export interface EmergencyTry {
  hops: Hop[]
  state: 'trying' | 'failed' | 'on'
}

/** The networks that say where they can leave from. */
export type PlacesKind = 'opera' | 'veepn' | 'onevpn' | 'vpngate' | 'lantern'

/** Opera's, VeePN's or VPN Gate's locations, as the network named them last. */
export interface WayPlace {
  code: string
  country?: string
  name: string
}

export interface TorBulldozers {
  /** The user's own, one line each. */
  own: string[]
  /** The ones that answered the last test. */
  answered?: { line: string; ms: number }[]
}

export interface ExitLocation {
  ip: string
  /** ISO 3166-1 alpha-2, e.g. "DE". */
  countryCode: string
  country: string
  city?: string
}

/** Where an app's open connections go: through the VPN, direct, or some of each. */
export type AppRoute = 'vpn' | 'direct' | 'mixed'

export interface AppTraffic {
  path: string
  name: string
  upload: number
  download: number
  connections: number
  route?: AppRoute
}

export interface TrafficStats {
  /** Bytes per second. */
  upSpeed: number
  downSpeed: number
  /** Bytes since connect. */
  upTotal: number
  downTotal: number
  apps: AppTraffic[]
}

export interface RunningProcess {
  name: string
  path: string
  icon?: string
}

export interface LogLine {
  time: number
  level: 'info' | 'warn' | 'error'
  text: string
}

export interface ImportResult {
  added: number
  errors: string[]
  /** One line per AmneziaWG / WireGuard config added: kind, server, addresses, AllowedIPs. */
  summary?: string[]
  /** Amnezia's gateway asks for the digits in this picture before it makes a config for the key. */
  amneziaCaptcha?: { id: string; image: string; hint: string; message: string }
}

/** The API the preload script exposes to the UI as `window.bulldozer`. */
/** Bulldozer's own updates, from GitHub Releases. */
export interface UpdateStatus {
  state: 'idle' | 'checking' | 'latest' | 'available' | 'downloading' | 'installing' | 'error'
  /** This build's version. */
  current: string
  checkedAt?: number
  update?: { version: string; title: string; notes: string; pageUrl: string; installerUrl?: string; size?: number; sha256?: string }
  /** Download progress, 0 to 1. */
  progress?: number
  error?: string
}

/** The two ways the speed test reaches the VPN server. adapter: like an app, through the VPN adapter. core: straight into sing-box, skipping the adapter. */
export type SpeedPath = 'adapter' | 'core'

export interface SpeedResult {
  /** Megabits per second; missing if that direction could not be measured. */
  downMbps?: number
  upMbps?: number
  usedBytes: number
  error?: string
}

export interface SpeedTestResult {
  /** Only in Per-App and Full VPN: Proxy only has no adapter. */
  adapter?: SpeedResult
  core: SpeedResult
  serverName: string
  mode: ConnectionMode
  tunStack: TunStack
  tunMtu: number
  at: number
}

export interface SpeedTestStatus {
  running: boolean
  /** What is being measured right now. */
  path?: SpeedPath
  phase?: 'download' | 'upload'
  /** Megabits per second, right now. */
  mbps?: number
  result?: SpeedTestResult
  error?: string
}

export interface MtuResult {
  /** The largest packet that reaches the target without being split, in bytes. */
  pathMtu: number
  target: string
  /** The adapter MTU to use; missing when the path carries full-size packets and nothing needs changing. */
  recommended?: number
}

export interface BulldozerApi {
  getState(): Promise<AppState>
  getStatus(): Promise<CoreStatus>
  getLogs(): Promise<LogLine[]>

  importText(text: string): Promise<ImportResult>
  importClipboard(): Promise<ImportResult>
  /** Adds an AmneziaVPN vpn:// key or an AmneziaWG / WireGuard .conf (pasted, or a picked file's text and name). */
  importAmnezia(text: string, name?: string): Promise<ImportResult>
  /** Opens a file picker for a .conf and adds it. */
  importAmneziaFile(): Promise<ImportResult>
  /** The digits from Amnezia's captcha picture; the same key is asked again with them. */
  answerAmneziaCaptcha(id: string, solution: string): Promise<ImportResult>
  cancelAmneziaCaptcha(id: string): Promise<void>
  removeServer(id: string): Promise<void>
  selectServer(id: string): Promise<void>
  /** Switch which core runs a server (only when both can). */
  setServerEngine(id: string, engine: Engine): Promise<void>
  /** What one config goes through, over "Your configs go through"; undefined follows that setting again. Reconnects if it is in use. */
  setServerThrough(id: string, through?: string): Promise<void>
  /** Adds the built-in free WARP server (or returns the existing one) and selects it. */
  addWarpServer(): Promise<void>
  setWarpMethod(id: string, method: WarpOptions['method']): Promise<void>
  /** Tries every WARP method on this network (while disconnected) and saves the ones that work as configs. Returns how many. */
  findWarpConfigs(): Promise<number>
  /**
   * The network test (while disconnected): finds where WARP is blocked on this network and which
   * server names get through, and moves Free WARP to the best one. With `names`, tests only those.
   * Progress arrives through onWarpDiagnosis.
   */
  diagnoseWarp(names?: string[]): Promise<WarpDiagnosis>
  stopWarpDiagnosis(): Promise<void>
  /** The server name Free WARP uses now, and the last network test. */
  getWarpNames(): Promise<WarpNames>
  /** Makes Free WARP use this server name; empty goes back to choosing by itself. */
  setWarpName(name: string): Promise<WarpNames>
  onWarpDiagnosis(cb: (d: WarpDiagnosis) => void): () => void
  /** Firefox VPN's locations, measured again by Bulldozer after connecting through it. */
  onFirefoxInfo(cb: (info: FirefoxInfo) => void): () => void
  /** The SNI finder: checks a long list of names (and the user's own), keeps the clean ones for Free WARP. */
  findWarpNames(extra?: string[]): Promise<WarpDiagnosis>
  /** Drops a name from the clean ones. */
  forgetWarpName(name: string): Promise<WarpNames>
  /**
   * The WARP speed finder: measures the download of each transport with each clean name, keeps
   * the fastest that holds for half a minute, and Free WARP connects with it. Bulldozer must be
   * disconnected; stopped with stopWarpDiagnosis. Progress arrives through onWarpSpeed.
   */
  findWarpSpeed(): Promise<WarpSpeedFind>
  /** The last speed finder run, if any. */
  getWarpSpeed(): Promise<WarpSpeedFind | undefined>
  onWarpSpeed(cb: (f: WarpSpeedFind) => void): () => void
  /** Free WARP goes back to racing every way instead of the saved fastest one. */
  forgetWarpSpeed(): Promise<WarpNames>
  /** Firefox VPN: accounts and locations (starts its core if needed). */
  firefoxInfo(): Promise<FirefoxInfo>
  firefoxSignIn(email: string, password: string): Promise<FirefoxSignIn>
  firefoxSignInStep(id: string): Promise<FirefoxSignIn>
  firefoxSignInAnswer(id: string, value: string): Promise<FirefoxSignIn>
  firefoxSignInCancel(id: string): Promise<void>
  firefoxRemoveAccount(id: string): Promise<void>
  /** Each location's delay through the tunnel; only while Firefox VPN is connected. Up to two minutes. */
  firefoxPingLocations(): Promise<FirefoxInfo>
  /** Adds the Firefox VPN server (once) and selects it. */
  addFirefoxServer(): Promise<void>
  /** A country code, or '' for the recommended one. Reconnects if Firefox VPN is in use. */
  setFirefoxLocation(code: string): Promise<void>
  /** Psiphon inside Firefox VPN: '' is off, 'auto' any country, or a country code. Reconnects if it is in use. */
  setFirefoxPsiphon(choice: string): Promise<void>
  /** Adds Psiphon, Opera, VeePN or Tor (once) and selects it. Location: '' lets the network pick. Reconnects if it is in use. */
  useFreeWay(kind: FreeKind, location?: string, relay?: Relay): Promise<void>
  /** Sets the advanced connection and selects it: two hops (the outer one first), or one with its relay. */
  useAdvanced(hops: Hop[], relay?: Relay): Promise<void>
  /** Puts emergency mode in use. */
  useEmergency(): Promise<void>
  /** Puts "Auto connection" in use: the installed free ways in turn, the one that worked last first. */
  useAutoFree(): Promise<void>
  getOwnWays(): Promise<OwnWaysInfo>
  /** Each takes what the user pasted and throws when it isn't right. */
  setFriend(link: string): Promise<OwnWaysInfo>
  setGoogle(address: string): Promise<OwnWaysInfo>
  setDns(setup: string | DnsSetup): Promise<OwnWaysInfo>
  removeOwnWay(kind: OwnKind): Promise<OwnWaysInfo>
  useOwnWay(kind: OwnKind): Promise<void>
  /** Puts the script for Google on the clipboard. */
  copyGoogleScript(): Promise<void>
  /** Puts a server of the user's own on their Cloudflare account and adds it. `domain` may be empty. The token isn't kept. */
  makeCloudServer(token: string, domain: string): Promise<{ host: string; shared: boolean }>
  /** Has Windows trust the Google relay's certificate, or forget it; Windows asks the user itself. */
  setGoogleCert(install: boolean): Promise<OwnWaysInfo>
  /** Puts the command for the user's server on the clipboard. */
  copyDnsScript(domain: string): Promise<void>
  getPrepareInfo(): Promise<PrepareInfo>
  /** Brings every way in up to date while the internet is open. */
  prepare(): Promise<PrepareInfo>
  /** Asks for a folder and writes the kits and Bulldozer's installer there. The folder, or undefined when cancelled; `installer` false when that couldn't be downloaded. */
  saveKit(): Promise<{ folder: string; installer: boolean } | undefined>
  /** Asks for a kit and takes it in. Undefined when cancelled. */
  openKit(): Promise<KitResult | undefined>
  findDns(near: boolean): Promise<DnsFound>
  onDnsFound(cb: (f: DnsFound) => void): () => void
  /** Opera's, VeePN's and VPN Gate's locations. Asks the network when none are known yet. */
  freePlaces(kind: PlacesKind | 'proton'): Promise<WayPlace[]>
  /** Proton VPN: who is signed in, and where a sign-in stands. Changes arrive through onProtonInfo. */
  protonInfo(): Promise<ProtonInfo>
  /** Starts signing in; the password goes to Proton's sign-in once and is never kept. */
  /** `via`: what Proton's sign-in goes through: 'auto', 'direct', a way ('warp', 'psiphon', 'lantern', 'tor') or 'server:<id>'. */
  protonSignIn(user: string, password: string, via?: string): Promise<void>
  /** The code from the authenticator app, or a recovery code. */
  protonCode(code: string): Promise<void>
  protonCancel(): Promise<void>
  protonSignOut(): Promise<void>
  onProtonInfo(cb: (info: ProtonInfo) => void): () => void
  getTorBulldozers(): Promise<TorBulldozers>
  setTorBulldozers(text: string): Promise<TorBulldozers>
  /** Each bridge's real handshake, fastest first. */
  testTorBulldozers(): Promise<TorBulldozers>
  /** The full test: opens every free way, alone and inside each other, with real traffic (while disconnected) and selects the best. Progress arrives through onWayTest. */
  testWays(): Promise<WayTest>
  stopWayTest(): Promise<void>
  getWayTest(): Promise<WayTest | undefined>
  onWayTest(cb: (t: WayTest) => void): () => void
  /** Makes a share link for a WARP server or config, with a new WARP account made just for it. */
  shareWarp(id: string): Promise<string>
  /** Puts the user's own WARP+ key on the Free WARP account. */
  setWarpKey(key: string): Promise<void>
  clearWarpKey(): Promise<void>
  testLatency(ids?: string[]): Promise<void>

  addSubscription(name: string, url: string): Promise<ImportResult>
  updateSubscription(id: string): Promise<ImportResult>
  removeSubscription(id: string): Promise<void>
  /** Downloads public config lists, tests them on this network and keeps the best. */
  addPublicConfigs(): Promise<ImportResult>
  /** Stars the exit in use (or the selected server) as a favorite; returns it. */
  starCurrentExit(): Promise<Favorite>
  /** Connects straight to a favorite: a pinned config exactly, a way by its settings. */
  connectFavorite(id: string): Promise<void>
  renameFavorite(id: string, name: string): Promise<void>
  removeFavorite(id: string): Promise<void>
  /** Opens ipcheck.ing itself in a Bulldozer window, through the active tunnel only. */
  openIpcheck(): Promise<void>
  /** Signs out of ipcheck.ing in that window and clears its cookies and storage. */
  clearIpcheckData(): Promise<void>
  /** Checks the current exit's IP quality again now (through the exit itself). */
  recheckIpQuality(): Promise<void>

  updateSettings(patch: Partial<Settings>): Promise<void>

  saveAppRule(rule: AppRule): Promise<void>
  removeAppRule(id: string): Promise<void>
  /** Replaces the sites on the VPN; applied at once, without reconnecting. */
  setVpnSites(sites: string[]): Promise<void>
  listProcesses(): Promise<RunningProcess[]>
  pickExe(): Promise<RunningProcess | undefined>

  connect(): Promise<void>
  disconnect(): Promise<void>
  /** Re-checks server and internet health now (result arrives through onStatus). */
  checkHealth(): Promise<void>

  getSpeedTest(): Promise<SpeedTestStatus>
  /** Measures the connected server's speed; progress and the result arrive through onSpeedTest. */
  runSpeedTest(): Promise<void>
  stopSpeedTest(): Promise<void>
  onSpeedTest(cb: (status: SpeedTestStatus) => void): () => void
  /** Finds the largest packet this network carries. */
  findMtu(): Promise<MtuResult>

  isAdmin(): Promise<boolean>
  relaunchAsAdmin(): Promise<void>
  /** Whether the Per-App driver is installed, so Per-App leaves other apps alone. */
  perAppDriver(): Promise<boolean>
  /** Installs the Per-App driver that comes with Bulldozer; resolves with perAppDriver() once done. */
  installPerAppDriver(): Promise<boolean>

  onState(cb: (state: AppState) => void): () => void
  onStatus(cb: (status: CoreStatus) => void): () => void
  onStats(cb: (stats: TrafficStats) => void): () => void
  /** New log lines, delivered in batches (a few times a second) to keep the UI light under heavy traffic. */
  onLogs(cb: (lines: LogLine[]) => void): () => void
  /** The window was hidden and skipped the status and log lines: fetch them again. */
  onResync(cb: () => void): () => void
  getUpdate(): Promise<UpdateStatus>
  /** Asks GitHub for a newer version now. */
  checkUpdate(): Promise<void>
  /** Downloads the new installer, closes Bulldozer and installs it; Bulldozer starts again afterwards. */
  installUpdate(): Promise<void>
  openUpdatePage(): Promise<void>
  onUpdate(cb: (u: UpdateStatus) => void): () => void
}
