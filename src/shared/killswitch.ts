// The kill switch's decisions, without Windows or Electron in them, so an offline test can
// check them (scripts/killswitchtest.ts). The same state machine as Android's KillSwitch.kt:
// while a connect runs, while the tunnel is down and being brought back, and while the user
// switches server or settings, traffic that belongs on the VPN is held back so it cannot fall
// back to this PC's own network. A connect that fails after the connection was up (or one
// Bulldozer started by itself, e.g. after boot) keeps the block and tries again after a
// pause, for as long as it takes. Only the user's own Disconnect, turning the kill switch
// off, or another VPN taking over lets go. A first connect the user started that fails before
// it was ever up lets go too: the user sees the error instead of a PC that is offline for no
// reason they can see.
import type { AppRule, ConnectionMode } from './types'

export class KillSwitch {
  /** The connection came up since the user last connected. */
  wasUp = false
  /** Traffic is being held back now (or must be). */
  blocking = false
  /** Failed connects in a row while blocking, for the pause before the next. */
  tries = 0

  constructor(private enabled: () => boolean) {}

  /** A connect starts; `again` is Bulldozer connecting by itself. Returns whether to hold traffic back while it runs. */
  starting(again: boolean): boolean {
    if (!again) {
      this.wasUp = false
      this.tries = 0
    }
    this.blocking = this.enabled()
    return this.blocking
  }

  /** The tunnel is up and carrying traffic: the block is not needed any more. */
  up(): void {
    this.wasUp = true
    this.blocking = false
    this.tries = 0
  }

  /** The tunnel stopped carrying traffic, or the user switched: returns whether to hold traffic back until it is back. */
  lost(): boolean {
    this.blocking = this.enabled()
    return this.blocking
  }

  /** A connect failed, or a running tunnel dropped. `again`: Bulldozer was connecting by itself. */
  failed(again: boolean): 'release' | 'block' {
    if (this.enabled() && (this.wasUp || again)) {
      this.tries++
      this.blocking = true
      return 'block'
    }
    this.stopped()
    return 'release'
  }

  /** The user disconnected, or the kill switch was turned off, or another VPN took over. */
  stopped(): void {
    this.wasUp = false
    this.blocking = false
    this.tries = 0
  }

  /** How long to wait before the next try while blocking: a little longer each time, a minute at most. */
  retryInMs(): number {
    return RETRY_MS[Math.min(Math.max(this.tries - 1, 0), RETRY_MS.length - 1)]
  }
}

export const RETRY_MS = [3_000, 8_000, 15_000, 30_000, 60_000]

/**
 * What the block covers in each mode, honestly:
 * - 'all': every program's outbound traffic except Bulldozer's own engines (and DHCP, so the
 *   PC keeps its address). Full VPN and Per-App-through-the-adapter, where everything already
 *   belongs on the VPN — and System Proxy / Proxy only, where apps that ignore the proxy are
 *   direct by design while connected, so the kill switch is the only thing that stops them
 *   while the tunnel is down. The Settings text says so.
 * - 'apps': only the apps marked for the VPN, by program. Per-App through its driver, where
 *   the other apps are direct on purpose and must stay that way. Sites-on-VPN are not covered
 *   here: no program owns them.
 */
export type KillCover = 'all' | 'apps'

export function killCover(mode: ConnectionMode, perAppDriver: boolean): KillCover {
  return mode === 'per-app' && perAppDriver ? 'apps' : 'all'
}

/** The programs an 'apps' block holds back: the enabled VPN apps, once each. */
export function blockedApps(rules: AppRule[]): string[] {
  const seen = new Set<string>()
  const out: string[] = []
  for (const r of rules) {
    if (!r.enabled || r.action !== 'proxy') continue
    const key = r.path.toLowerCase()
    if (seen.has(key)) continue
    seen.add(key)
    out.push(r.path)
  }
  return out
}

/** Only a kill-switch connection the user never disconnected is brought back by itself. */
export function shouldReconnect(killSwitch: boolean, wantConnected: boolean): boolean {
  return killSwitch && wantConnected
}
