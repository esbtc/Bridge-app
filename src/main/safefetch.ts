// Downloads that follow redirects by hand, under rules the platform fetch doesn't offer:
// at most a few hops, never from https down to http, and credentials (and a resume Range)
// are not carried to a different host. Subscription panels and list hosts redirect all the
// time — panels to their real address, GitHub to its file storage — so redirects stay, but
// a compromised or impersonated first hop can't quietly downgrade the connection or collect
// headers meant for the original host. Bodies are read with a size cap, so a hostile or
// broken server can't fill memory or disk with an endless answer.
//
// Used for subscriptions, config/SNI/starter/bridge lists, the exit lookup and updates.
// API calls to a known service (Cloudflare, Firefox, Proton, DNS-over-HTTPS) and loopback
// calls to Bulldozer's own cores still use the platform fetch directly.

export type SafeFetcher = (url: string, init?: RequestInit) => Promise<Response>

/** Subscription answers hold share links; even a huge panel stays far below this. */
export const SUBSCRIPTION_MAX_BYTES = 8 * 1024 * 1024
/** Public config lists, the SNI list, starter accounts, Tor bridges. */
export const LIST_MAX_BYTES = 16 * 1024 * 1024

const MAX_REDIRECTS = 5
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308])
/** Headers that belong to the first host only. */
const HOST_ONLY_HEADERS = ['authorization', 'cookie', 'proxy-authorization', 'range']

/**
 * `get` with the redirect rules above. The body, if any, must be reusable across hops
 * (a string, as every caller here sends). Throws on a refused redirect; the caller sees
 * the same errors `get` itself would throw otherwise.
 */
export async function safeFetch(get: SafeFetcher, url: string, init: RequestInit = {}): Promise<Response> {
  let current = new URL(url)
  if (current.protocol !== 'https:' && current.protocol !== 'http:') throw new Error(`refusing to download over ${current.protocol}`)
  let method = (init.method ?? 'GET').toUpperCase()
  let body = init.body
  const headers = new Headers(init.headers)
  for (let hop = 0; ; hop++) {
    const res = await get(current.toString(), { ...init, method, body, headers, redirect: 'manual' })
    const location = res.headers.get('location')
    if (!REDIRECT_STATUSES.has(res.status) || !location) return res
    if (hop >= MAX_REDIRECTS) throw new Error(`too many redirects (more than ${MAX_REDIRECTS})`)
    const next = new URL(location, current)
    if (next.protocol !== 'https:' && next.protocol !== 'http:') throw new Error(`refusing a redirect to ${next.protocol}`)
    if (current.protocol === 'https:' && next.protocol === 'http:') {
      throw new Error('refusing a redirect from https down to http')
    }
    if (next.host !== current.host) for (const name of HOST_ONLY_HEADERS) headers.delete(name)
    // 303 always, and 301/302 for anything but GET/HEAD, continue as a plain GET (what browsers do).
    if (res.status === 303 || ((res.status === 301 || res.status === 302) && method !== 'GET' && method !== 'HEAD')) {
      method = 'GET'
      body = undefined
      headers.delete('content-type')
      headers.delete('content-length')
    }
    await res.body?.cancel().catch(() => undefined)
    current = next
  }
}

/** The whole body as text, refusing anything over `maxBytes` instead of reading it all first. */
export async function readTextCapped(res: Response, maxBytes: number): Promise<string> {
  const tooBig = () => new Error(`the answer is bigger than ${Math.round(maxBytes / 1024 / 1024)} MB, so Bulldozer stopped reading it`)
  if (Number(res.headers.get('content-length')) > maxBytes) {
    await res.body?.cancel().catch(() => undefined)
    throw tooBig()
  }
  if (!res.body) return ''
  const reader = res.body.getReader()
  const chunks: Uint8Array[] = []
  let total = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    total += value.length
    if (total > maxBytes) {
      await reader.cancel().catch(() => undefined)
      throw tooBig()
    }
    chunks.push(value)
  }
  return Buffer.concat(chunks).toString('utf8')
}
