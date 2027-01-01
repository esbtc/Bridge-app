// The kill switch on Windows: Windows Firewall holds traffic back while the tunnel is down.
//
// A block rule beats an allow rule in Windows Firewall, so "block everything except our
// engines" cannot be written as rules. What works is the profiles' default outbound action:
// set it to Block and add allow rules for Bulldozer's own engines (and DHCP, so the PC keeps
// its address); everything else has no allow rule and stays home. The profiles' original
// actions are written to killswitch.json in the data folder BEFORE anything changes, so a
// crash, a power cut or a later start can put them back exactly; a watchdog process does the
// same if Bulldozer itself dies while blocking. In Per-App driver mode only the VPN apps are
// held, with one outbound block rule per program, and the profiles are never touched.
//
// All of this needs administrator rights. Without them the engage fails and the caller says
// so (Home, notification, log) instead of pretending traffic is held.
import { execFile, spawn, type ChildProcess } from 'node:child_process'
import { existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { promisify } from 'node:util'
import type { KillCover } from '../shared/killswitch'

const exec = promisify(execFile)

/** Every rule Bulldozer makes for the kill switch carries this group, so cleanup finds them all. */
export const KILL_GROUP = 'Bulldozer Kill Switch'

function psQuote(s: string): string {
  return "'" + s.replace(/'/g, "''") + "'"
}

/** A program path that may go into a firewall rule: a plain .exe path, nothing quotable. */
export function isRuleProgram(path: string): boolean {
  return /^[a-z]:\\[^'"\r\n;`$]+\.exe$/i.test(path)
}

const PROFILES = ['Domain', 'Private', 'Public'] as const
export type FirewallProfile = (typeof PROFILES)[number]
/** Each profile's DefaultOutboundAction before Bulldozer touched it ('Allow' normally). */
export type SavedPolicy = Partial<Record<FirewallProfile, string>>

interface SavedState {
  cover: KillCover
  policy: SavedPolicy
}

/** Reads the profiles' current default outbound actions as JSON, for the saved state. */
export function readPolicyScript(): string {
  return (
    `Get-NetFirewallProfile -PolicyStore ActiveStore | ` +
    `ForEach-Object { "$($_.Name)=$($_.DefaultOutboundAction)" }`
  )
}

export function parsePolicy(stdout: string): SavedPolicy {
  const out: SavedPolicy = {}
  for (const line of stdout.split(/\r?\n/)) {
    const m = line.trim().match(/^(Domain|Private|Public)=(Allow|Block|NotConfigured)$/)
    if (m) out[m[1] as FirewallProfile] = m[2]
  }
  return out
}

/**
 * Holds everything back except `engines`: their allow rules first, DHCP next, the profiles'
 * default outbound Block last, then a read-back so a half-applied block is reported, not
 * believed. Idempotent: old Bulldozer kill-switch rules go first.
 */
export function engageAllScript(engines: string[]): string {
  const allows = engines
    .filter(isRuleProgram)
    .map(
      (p, i) =>
        `New-NetFirewallRule -DisplayName ${psQuote(`${KILL_GROUP} allow ${i + 1}`)} -Group ${psQuote(KILL_GROUP)} -Direction Outbound -Action Allow -Program ${psQuote(p)} -Profile Any -Enabled True | Out-Null`
    )
  return [
    `$ErrorActionPreference = 'Stop'`,
    `Get-NetFirewallRule -Group ${psQuote(KILL_GROUP)} -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue`,
    ...allows,
    // DHCP: without it the PC can lose its address while blocked and never get one back.
    // Bound to the DHCP Client service itself, so no other program can borrow the hole
    // by sending from port 68 to port 67 while everything else is held.
    `New-NetFirewallRule -DisplayName ${psQuote(`${KILL_GROUP} DHCP`)} -Group ${psQuote(KILL_GROUP)} -Direction Outbound -Action Allow -Protocol UDP -LocalPort 68 -RemotePort 67 -Service Dhcp -Profile Any -Enabled True | Out-Null`,
    `Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction Block`,
    `$bad = @(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { $_.DefaultOutboundAction -ne 'Block' })`,
    `if ($bad.Count) { throw "the firewall still lets traffic out on: $($bad.Name -join ', ')" }`,
    `'engaged'`
  ].join('\n')
}

/** Holds only these programs back (Per-App driver mode); the profiles stay untouched. */
export function engageAppsScript(apps: string[]): string {
  const blocks = apps
    .filter(isRuleProgram)
    .map(
      (p, i) =>
        `New-NetFirewallRule -DisplayName ${psQuote(`${KILL_GROUP} app ${i + 1}`)} -Group ${psQuote(KILL_GROUP)} -Direction Outbound -Action Block -Program ${psQuote(p)} -Profile Any -Enabled True | Out-Null`
    )
  return [
    `$ErrorActionPreference = 'Stop'`,
    `Get-NetFirewallRule -Group ${psQuote(KILL_GROUP)} -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue`,
    ...blocks,
    `'engaged'`
  ].join('\n')
}

/**
 * Lets go: the profiles go back to exactly what they were (a profile Bulldozer never read
 * goes back to Allow, the Windows default), and every kill-switch rule is removed.
 */
export function releaseScript(policy: SavedPolicy): string {
  const restore = PROFILES.map((p) => {
    const was = policy[p] === 'Block' ? 'Block' : 'Allow'
    return `Set-NetFirewallProfile -Profile ${p} -DefaultOutboundAction ${was} -ErrorAction SilentlyContinue`
  })
  return [
    ...restore,
    `Get-NetFirewallRule -Group ${psQuote(KILL_GROUP)} -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue`,
    `'released'`
  ].join('\n')
}

/** Whether any kill-switch rule or a saved state is lying around from an earlier run. */
export function leftoverScript(): string {
  return `@(Get-NetFirewallRule -Group ${psQuote(KILL_GROUP)} -ErrorAction SilentlyContinue).Count`
}

/**
 * The watchdog's script: wait for Bulldozer itself to exit, then let go exactly like
 * release(). The process is identified by more than its PID — a PID is reused, and a
 * watchdog that starts (or looks) after Bulldozer died could otherwise wait on whatever
 * unrelated program took the number, holding the block up for as long as that program
 * lives. So the start time and the program path must both match the Bulldozer that
 * engaged the block; anything else means Bulldozer is already gone and the block comes
 * down at once. The start time is the one Node reports for this process, which can sit a
 * little after the operating system's, hence the few seconds of slack — a reused PID
 * belonging to a later Bulldozer still starts far outside it.
 */
export function watchdogScript(pid: number, startedAtMs: number, exePath: string, policy: SavedPolicy): string {
  const wait =
    `$p = Get-Process -Id ${Math.trunc(pid)} -ErrorAction SilentlyContinue; ` +
    `if ($p) { try { ` +
    `$expected = [DateTimeOffset]::FromUnixTimeMilliseconds(${Math.trunc(startedAtMs)}); ` +
    `$started = [DateTimeOffset]$p.StartTime; ` +
    `if ([Math]::Abs(($started - $expected).TotalSeconds) -le 5 -and $p.Path -eq ${psQuote(exePath)}) { $p.WaitForExit() } ` +
    `} catch {} }; `
  return wait + releaseScript(policy)
}

async function powershell(script: string): Promise<string> {
  const { stdout } = await exec(
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', script],
    { windowsHide: true, maxBuffer: 4 * 1024 * 1024 }
  )
  return stdout
}

export class FirewallKillSwitch {
  private watchdog?: ChildProcess
  /** What is engaged right now, so release knows what to undo. */
  engaged?: KillCover

  constructor(private dataDir: string) {}

  private get stateFile(): string {
    return join(this.dataDir, 'killswitch.json')
  }

  private saved(): SavedState | undefined {
    try {
      if (!existsSync(this.stateFile)) return undefined
      const s = JSON.parse(readFileSync(this.stateFile, 'utf8')) as SavedState
      return s && (s.cover === 'all' || s.cover === 'apps') ? s : undefined
    } catch {
      return undefined
    }
  }

  /**
   * Holds traffic back. `engines` are Bulldozer's own programs for an 'all' block; `apps`
   * the VPN apps for an 'apps' block. Throws when Windows refuses (no admin rights, the
   * firewall service off, ...): the caller surfaces that, never silently.
   */
  async engage(cover: KillCover, engines: string[], apps: string[]): Promise<void> {
    if (process.platform !== 'win32') throw new Error('the kill switch needs Windows Firewall')
    if (cover === 'all') {
      // The original policy is saved before the first change, and only once: re-engaging
      // while already blocked must not save 'Block' as the thing to restore.
      if (!this.saved()) {
        const policy = parsePolicy(await powershell(readPolicyScript()))
        if (!Object.keys(policy).length) throw new Error('Windows Firewall did not answer')
        writeFileSync(this.stateFile, JSON.stringify({ cover, policy } satisfies SavedState))
      }
      await powershell(engageAllScript(engines))
    } else {
      if (!this.saved()) writeFileSync(this.stateFile, JSON.stringify({ cover, policy: {} } satisfies SavedState))
      await powershell(engageAppsScript(apps))
    }
    this.engaged = cover
    this.startWatchdog()
  }

  /** Lets go and restores the profiles. Safe when nothing is engaged. */
  async release(): Promise<void> {
    this.watchdog?.kill()
    this.watchdog = undefined
    const saved = this.saved()
    this.engaged = undefined
    if (process.platform !== 'win32') return
    await powershell(releaseScript(saved?.policy ?? {}))
    rmSync(this.stateFile, { force: true })
  }

  /**
   * A previous run left the block up (crash, power cut, shutdown while blocking): true when
   * there is something to clean. The caller decides: clean it, or reconnect behind it.
   */
  async hasLeftover(): Promise<boolean> {
    if (this.saved()) return true
    if (process.platform !== 'win32') return false
    try {
      return Number((await powershell(leftoverScript())).trim()) > 0
    } catch {
      return false
    }
  }

  /**
   * If Bulldozer dies while blocking, the PC must not stay offline with nobody to let go:
   * a detached PowerShell waits for this process and then restores the profiles and removes
   * the rules, exactly like release(). It is killed on a normal release.
   */
  private startWatchdog(): void {
    this.watchdog?.kill()
    const saved = this.saved()
    const startedAtMs = Date.now() - process.uptime() * 1000
    const script = watchdogScript(process.pid, startedAtMs, process.execPath, saved?.policy ?? {})
    const child = spawn('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', script], {
      windowsHide: true,
      detached: true,
      stdio: 'ignore'
    })
    child.unref()
    this.watchdog = child
  }
}
