// Offline test of the kill switch: the state machine (shared/killswitch.ts, Android's
// semantics), what it covers per mode, and the firewall scripts it builds
// (main/killswitch.ts). No Windows, no Electron, no network: scripts are checked as text.
// Usage: tsx scripts/killswitchtest.ts
import { KillSwitch, blockedApps, killCover, shouldReconnect } from '../src/shared/killswitch'
import { engageAllScript, engageAppsScript, isRuleProgram, parsePolicy, releaseScript, watchdogScript } from '../src/main/killswitch'
import { autoStartCommand } from '../src/main/system'
import { SAMPLE_RATE, soundSamples } from '../src/shared/sounds'
import { soundWav } from '../src/main/sounds'
import type { AppRule } from '../src/shared/types'

let failed = 0
const check = (cond: boolean, msg: string) => {
  console.log(`  ${cond ? 'ok  ' : 'FAIL'} ${msg}`)
  if (!cond) failed++
}

console.log('The state machine')
{
  let on = true
  const ks = new KillSwitch(() => on)
  check(ks.starting(false) === true && ks.blocking, 'a connect holds traffic back while it runs')
  check(ks.failed(false) === 'release' && !ks.blocking, 'a first connect that never came up lets go')
  ks.starting(false)
  ks.up()
  check(!ks.blocking && ks.wasUp, 'up lets the block go')
  check(ks.lost() === true && ks.blocking, 'a drop holds traffic back again')
  check(ks.failed(true) === 'block' && ks.tries === 1 && ks.retryInMs() === 3_000, 'a failed reconnect keeps blocking, retry in 3 s')
  ks.starting(true)
  check(ks.failed(true) === 'block' && ks.retryInMs() === 8_000, 'the pause grows')
  ks.starting(true)
  ks.up()
  check(ks.tries === 0, 'coming back resets the pause')
  ks.lost()
  ks.stopped()
  check(!ks.blocking && !ks.wasUp, "the user's Disconnect lets go for good")
  on = false
  check(ks.starting(false) === false && ks.failed(true) === 'release', 'off means never blocking')
}

console.log('What it covers')
{
  check(killCover('tun', false) === 'all', 'Full VPN: everything')
  check(killCover('per-app', false) === 'all', 'Per-App through the adapter: everything')
  check(killCover('per-app', true) === 'apps', 'Per-App through its driver: only the VPN apps')
  check(killCover('system-proxy', false) === 'all', 'System Proxy: everything (apps ignoring the proxy are the leak)')
  check(killCover('proxy-only', false) === 'all', 'Proxy only: everything')
  const rules: AppRule[] = [
    { id: '1', name: 'a', path: 'C:\\Apps\\a.exe', action: 'proxy', enabled: true },
    { id: '2', name: 'a again', path: 'c:\\apps\\A.EXE', action: 'proxy', enabled: true },
    { id: '3', name: 'b', path: 'C:\\Apps\\b.exe', action: 'direct', enabled: true },
    { id: '4', name: 'c', path: 'C:\\Apps\\c.exe', action: 'proxy', enabled: false }
  ]
  check(JSON.stringify(blockedApps(rules)) === JSON.stringify(['C:\\Apps\\a.exe']), 'only enabled VPN apps, once each')
  check(shouldReconnect(true, true) && !shouldReconnect(true, false) && !shouldReconnect(false, true), 'boot reconnect: kill switch on and never disconnected')
}

console.log('The firewall scripts')
{
  check(isRuleProgram('C:\\Program Files\\Bulldozer\\sing-box.exe'), 'a plain exe path may be a rule')
  check(!isRuleProgram("C:\\x'; Remove-NetFirewallRule; '.exe"), 'a quotable path may not')
  check(!isRuleProgram('relative\\x.exe') && !isRuleProgram('C:\\x.dll'), 'only absolute exe paths')
  const all = engageAllScript(['C:\\Bulldozer\\sing-box.exe', "C:\\bad';x.exe"])
  check(all.includes("-Action Allow -Program 'C:\\Bulldozer\\sing-box.exe'"), 'engines are allowed out')
  check(!all.includes("bad'"), 'a bad engine path is dropped, not quoted in')
  check(all.includes('-LocalPort 68 -RemotePort 67'), 'DHCP stays, so the PC keeps its address')
  check(all.includes('-RemotePort 67 -Service Dhcp'), 'the DHCP hole belongs to the DHCP service alone, not to any program on those ports')
  check(all.indexOf('New-NetFirewallRule') < all.indexOf('DefaultOutboundAction Block'), 'allow rules land before the block')
  check(all.includes("DefaultOutboundAction -ne 'Block'"), 'the block is read back, not believed')
  const apps = engageAppsScript(['C:\\Apps\\a.exe'])
  check(apps.includes("-Action Block -Program 'C:\\Apps\\a.exe'") && !apps.includes('DefaultOutboundAction'), 'apps mode blocks programs and never touches the profiles')
  const rel = releaseScript({ Domain: 'Allow', Private: 'Block' })
  check(rel.includes('-Profile Private -DefaultOutboundAction Block'), 'a profile that was Block stays Block')
  check(rel.includes('-Profile Public -DefaultOutboundAction Allow'), 'an unread profile goes back to the Windows default')
  check(rel.includes('Remove-NetFirewallRule'), 'release removes the rules')
  const policy = parsePolicy('Domain=Allow\r\nPrivate=Block\nPublic=NotConfigured\ngarbage\n')
  check(policy.Domain === 'Allow' && policy.Private === 'Block' && policy.Public === 'NotConfigured', 'the saved policy parses')
  const watchdog = watchdogScript(4242, 1_700_000_000_000, 'C:\\Program Files\\Bulldozer\\Bulldozer.exe', { Private: 'Block' })
  check(watchdog.includes('Get-Process -Id 4242'), 'the watchdog looks the process up by PID')
  check(watchdog.includes('FromUnixTimeMilliseconds(1700000000000)') && watchdog.includes('$p.StartTime'), 'and checks when that process started, so a reused PID is not waited on')
  check(watchdog.includes("$p.Path -eq 'C:\\Program Files\\Bulldozer\\Bulldozer.exe'"), 'and that it is Bulldozer itself, by path')
  check(watchdog.indexOf('$p.StartTime') < watchdog.indexOf('WaitForExit'), 'identity is checked before waiting, never after')
  check(watchdog.includes('-Profile Private -DefaultOutboundAction Block') && watchdog.includes('Remove-NetFirewallRule'), 'then it lets go exactly like release')
}

console.log('Boot')
{
  check(autoStartCommand('C:\\Program Files\\Bulldozer\\Bulldozer.exe') === '"C:\\Program Files\\Bulldozer\\Bulldozer.exe" --boot', 'the Run key starts Bulldozer told it is a boot start')
}

console.log('Sounds')
{
  for (const kind of ['connect', 'disconnect'] as const) {
    const wav = soundWav(kind)
    const samples = soundSamples(kind)
    check(wav.toString('ascii', 0, 4) === 'RIFF' && wav.toString('ascii', 8, 12) === 'WAVE', `${kind}: a WAV file`)
    check(wav.readUInt32LE(24) === SAMPLE_RATE && wav.length === 44 + samples.length * 2, `${kind}: 16-bit mono at ${SAMPLE_RATE} Hz`)
    check(samples.length / SAMPLE_RATE > 0.3 && samples.length / SAMPLE_RATE < 0.6, `${kind}: short (${(samples.length / SAMPLE_RATE).toFixed(2)} s)`)
    check(Math.max(...samples.map(Math.abs)) <= 0.33, `${kind}: soft, never clipping`)
  }
  check(soundWav('connect').equals(soundWav('connect')) && !soundWav('connect').equals(soundWav('disconnect')), 'the two sounds differ and are stable')
}

console.log(failed ? `\n${failed} failed` : '\nall ok')
process.exit(failed ? 1 : 0)
