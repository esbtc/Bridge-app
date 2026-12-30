// The password on Bulldozer's own local proxy (127.0.0.1:mixedPort, SOCKS5 + HTTP). Without
// one, any program on the PC can use the VPN through that port, including one the user never
// meant to. The password is generated once and kept (encrypted in state.json, see secrets.ts),
// because apps pointed at the port by hand — Telegram's proxy setting is the usual one — must
// keep working across restarts; a fresh password every run would break them silently. The
// Settings page shows it, so it can be copied into those apps, and can turn it off entirely.
import { randomBytes } from 'node:crypto'
import { LOCAL_PROXY_USER } from '../shared/lan'
import type { Settings } from '../shared/types'

/** No letters or digits that look alike, for typing it into an app by hand. */
const ALPHABET = 'abcdefghjkmnpqrstuvwxyz23456789'

export function generateLocalProxyPassword(): string {
  // Rejection sampling, so every character is equally likely.
  const limit = 256 - (256 % ALPHABET.length)
  let password = ''
  while (password.length < 16) {
    for (const byte of randomBytes(24)) {
      if (byte < limit && password.length < 16) password += ALPHABET[byte % ALPHABET.length]
    }
  }
  return password
}

/**
 * Who may use the local proxy, for the sing-box inbound. Undefined means no password is asked:
 * either the user turned it off, no password has been generated yet, or the mode is System
 * Proxy — Windows' proxy settings (WinINet) have nowhere to put a username and password, and
 * the browsers that follow them would only get a sign-in prompt they can't answer from the
 * registry. In that mode the port stays loopback-only and open to programs on this PC; the
 * Settings page and SECURITY.md say so plainly.
 */
export function localProxyUsers(settings: Settings): { username: string; password: string }[] | undefined {
  if (!settings.localProxyAuth || !settings.localProxyPassword) return undefined
  if (settings.mode === 'system-proxy') return undefined
  return [{ username: LOCAL_PROXY_USER, password: settings.localProxyPassword }]
}
