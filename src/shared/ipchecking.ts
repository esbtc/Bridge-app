// The ipcheck.ing site itself, opened by the user in Bulldozer's own window (see
// main/ipcheckwindow.ts): the page loads through the tunnel, so the site checks the exit's
// address. Only the rules are here — where the page may go, what it must not request, when
// the local proxy's password may be given, and reading its score off the page — ported from
// Bulldozer for Android (IpChecking.kt). ipcheck.ing's own score is worked out on its
// servers, behind the user's own sign-in and free monthly quota.

export const IPCHECK_HOME = 'https://ipcheck.ing/'

/**
 * Run before the page's own scripts, in every frame: WebRTC is taken away. Its connections
 * (STUN, over UDP) don't follow the window's proxy, so they would show the PC's real
 * address. The page's WebRTC test then simply finds nothing. On Windows this is injected
 * through the session's preload script (see ipcheckwindow.ts) and backed by Chromium's
 * disable_non_proxied_udp policy, so even a script that ran first can't send UDP direct.
 */
export const NO_WEBRTC_JS = `(function(){var n=['RTCPeerConnection','webkitRTCPeerConnection','mozRTCPeerConnection','RTCDataChannel','RTCIceCandidate','RTCSessionDescription','RTCRtpSender','RTCRtpReceiver','RTCRtpTransceiver'];for(var i=0;i<n.length;i++){try{Object.defineProperty(window,n[i],{value:undefined,writable:false,configurable:false});}catch(e){try{window[n[i]]=undefined;}catch(f){}}}})();`

/** Reads the page's visible text, for the score readback. */
export const READ_TEXT_JS = `(function(){try{return (document.body&&document.body.innerText||'').slice(0,300000);}catch(e){return '';}})()`

/** The score's label, in the languages ipcheck.ing offers (English first). */
const LABEL = /IP\s*Quality|IP\s*质量|IP\s*品質|IP\s*Kalitesi|Qualit[ée]\s*(?:de\s+l['’]\s*)?IP|Качество\s*IP|کیفیت\s*آی\s*‌?پی/i
const OUT_OF_100 = /(?<![\d.])(\d{1,3})\s*\/\s*100(?![\d.])/
/** Just a number straight after the label ("IP Quality\n74"), not one inside a sentence or a version. */
const BARE = /^(?:\s*score)?[\s:：\-–—]*(\d{1,3})(?=\s|$|\/|分|points?)/i
const IPV4 = /(?<![\d.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![\d.])/g
/** How far after its label the score may be. */
const REACH = 160

/** Persian and Arabic digits as Latin ones. */
function latinDigits(s: string): string {
  return s.replace(/[۰-۹٠-٩]/g, (c) => String('۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩'.indexOf(c) % 10))
}

function scoreFrom(text: string, from: number): number | undefined {
  const label = new RegExp(LABEL.source, 'gi')
  label.lastIndex = from
  for (let m = label.exec(text); m; m = label.exec(text)) {
    const after = text.slice(m.index + m[0].length, m.index + m[0].length + REACH)
    const out = after.match(OUT_OF_100)?.[1]
    if (out !== undefined && Number(out) <= 100) return Number(out)
    const bare = after.match(BARE)?.[1]
    if (bare !== undefined && Number(bare) <= 100) return Number(bare)
  }
  return undefined
}

/**
 * The "IP Quality N/100" the page shows, or undefined when there is none (not signed in, not
 * worked out yet, or the page changed beyond recognition). With `ip`, a score after that
 * address on the page comes first, since the page can show more than one address — so the
 * readback follows the current exit.
 */
export function parseIpcheckScore(pageText: string, ip?: string): number | undefined {
  const text = latinDigits(pageText)
  if (ip) {
    for (const m of text.matchAll(IPV4)) {
      if (m[1] === ip) {
        const found = scoreFrom(text, m.index)
        if (found !== undefined) return found
        break
      }
    }
  }
  return scoreFrom(text, 0)
}

/** Whether the page shows this address anywhere (the exit's address, when the page went through the tunnel). */
export function ipcheckShows(pageText: string, ip: string): boolean {
  return [...latinDigits(pageText).matchAll(IPV4)].some((m) => m[1] === ip)
}

/** Whether a sign-in page asked for is Google's, which refuses some embedded browsers: then the screen points at GitHub sign-in. */
export function isGoogleSignIn(url: string): boolean {
  try {
    const host = new URL(url).hostname.toLowerCase()
    return host === 'accounts.google.com' || host.endsWith('.accounts.google.com')
  } catch {
    return false
  }
}

/**
 * The window's user agent without the markers that say "an app's embedded browser"
 * ("Electron/…", "Bulldozer/…"), so it reads as Chrome on Windows. Google refuses OAuth in
 * embedded browsers ("disallowed_useragent") and looks for exactly these. Only this
 * window's session uses it.
 */
export function chromeUserAgent(ua: string): string {
  return ua
    .replace(/\s+(Electron|Bulldozer|Bridge)\/[\d.]+/g, '')
    .replace(/\s{2,}/g, ' ')
    .trim()
}

/** The hosts ipcheck.ing's sign-in (Firebase Auth, Google, GitHub) talks to; a failed request to one is shown. */
export function isSignInHost(url: string): boolean {
  let parsed: URL
  try {
    parsed = new URL(url)
  } catch {
    return false
  }
  const host = parsed.hostname.toLowerCase()
  if ((host === 'ipcheck.ing' || host.endsWith('.ipcheck.ing')) && parsed.pathname.startsWith('/__/auth')) return true
  const suffixes = [
    'firebaseapp.com',
    'web.app',
    'identitytoolkit.googleapis.com',
    'securetoken.googleapis.com',
    'www.googleapis.com',
    'apis.google.com',
    'accounts.google.com',
    'accounts.youtube.com',
    'gstatic.com',
    'github.com',
    'githubassets.com'
  ]
  return suffixes.some((d) => host === d || host.endsWith(`.${d}`))
}

/**
 * How often the local proxy's password is given. Chromium asks once per connection that has
 * no saved password yet, and a page (and its sign-in) opens many at once, so there is no
 * fixed number of times: the password is given every time, unless the proxy keeps refusing
 * it (more than `max` asks in `windowMs`), which means a wrong password and would loop.
 */
export class ProxyAsks {
  private times: number[] = []
  constructor(
    private max = 60,
    private windowMs = 10_000
  ) {}
  allow(now: number): boolean {
    this.times = this.times.filter((t) => now - t <= this.windowMs)
    if (this.times.length >= this.max) return false
    this.times.push(now)
    return true
  }
}

/** The address the window's session proxy points at. */
export const IPCHECK_PROXY_HOST = '127.0.0.1'

/**
 * Whether a password request is from this connection's own local proxy, which gets the
 * tunnel's password: the exact loopback address and port the session proxy names. Nothing
 * else (no "localhost", no other port, no empty host) is answered, and pages can't reach
 * loopback at all (isBlockedIpcheckTarget).
 */
export function isOwnIpcheckProxy(host: string | undefined, port: number, proxyPort: number): boolean {
  return host?.trim().toLowerCase() === IPCHECK_PROXY_HOST && port === proxyPort
}

/** Whether a literal IPv4/IPv6 address is loopback, private, link-local, CGNAT, unspecified or multicast. */
export function isLocalAddress(host: string): boolean {
  const v4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/)
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])]
    return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224
  }
  if (!host.includes(':')) return false
  const h = host.toLowerCase()
  if (h === '::1' || h === '::' || h.startsWith('fe80:') || h.startsWith('fc') || h.startsWith('fd') || h.startsWith('ff')) return true
  // IPv4-mapped (::ffff:127.0.0.1 and ::ffff:7f00:1)
  const mapped = h.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/)?.[1]
  if (mapped) return isLocalAddress(mapped)
  const hex = h.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/)?.slice(1).map((g) => parseInt(g, 16))
  if (hex) return isLocalAddress(`${hex[0] >> 8}.${hex[0] & 255}.${hex[1] >> 8}.${hex[1] & 255}`)
  return false
}

/**
 * A request the page must not make: to this PC (loopback, which is where Bulldozer's local
 * ports are), or to a private, link-local or otherwise local address written out in the
 * URL, or a non-web scheme.
 */
export function isBlockedIpcheckTarget(url: string): boolean {
  let parsed: URL
  try {
    parsed = new URL(url)
  } catch {
    return true
  }
  const scheme = parsed.protocol.replace(':', '').toLowerCase()
  if (scheme === 'data' || scheme === 'blob' || scheme === 'about') return false
  if (!['https', 'http', 'wss', 'ws'].includes(scheme)) return true
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '')
  if (!host) return true
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal') || host.endsWith('.lan')) return true
  return isLocalAddress(host)
}

/**
 * Where the page and its sign-in window may go: ipcheck.ing, its Firebase sign-in
 * (firebaseapp.com / web.app), Google's and GitHub's sign-in pages, and Cloudflare's
 * challenge. Any other page is refused, so a link on the site can't take the
 * tunnel-proxied, signed-in window elsewhere.
 */
export function isAllowedIpcheckPage(url: string): boolean {
  if (url === 'about:blank') return true
  let parsed: URL
  try {
    parsed = new URL(url)
  } catch {
    return false
  }
  if (parsed.protocol !== 'https:') return false
  const host = parsed.hostname.toLowerCase()
  const under = (domain: string) => host === domain || host.endsWith(`.${domain}`)
  if (under('ipcheck.ing')) return true
  // Firebase Auth's handler lives under /__/auth/ on the project's firebaseapp.com /
  // web.app host. Those suffixes host anybody's site, so nothing else on them may open
  // in this signed-in, tunnel-proxied window — only the auth handler's own path.
  if (host.endsWith('.firebaseapp.com') || host.endsWith('.web.app')) return parsed.pathname === '/__/auth' || parsed.pathname.startsWith('/__/auth/')
  // www.google.com is deliberately not here: it is the whole of Google search, not a
  // sign-in page, and nothing in the sign-in flow needs to land on it.
  if (['accounts.google.com', 'accounts.youtube.com', 'myaccount.google.com', 'gds.google.com', 'consent.google.com'].includes(host)) return true
  if (host === 'github.com') return ['/login', '/session', '/sessions', '/auth', '/password_reset', '/settings/two_factor_authentication'].some((p) => parsed.pathname === p || parsed.pathname.startsWith(`${p}/`))
  if (host === 'challenges.cloudflare.com') return true
  return false
}
