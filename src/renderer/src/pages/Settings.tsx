import { useEffect, useState, type ReactNode } from 'react'
import { LoaderCircle, Send } from 'lucide-react'
import { openTelegram } from '@/components/TelegramInvite'
import type { Settings, UpdateStatus } from '../../../shared/types'
import { LAN_USER, LOCAL_PROXY_USER } from '../../../shared/lan'
import { ago } from '../format'
import { api, type PageProps } from '../App'
import { cn } from '@/lib/utils'
import { t } from '@/i18n'
import { PageHeader } from '@/components/common'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Switch } from '@/components/ui/switch'

export function SettingsPage({ state, status, update, run }: PageProps) {
  const [draft, setDraft] = useState<Settings>(state.settings)
  useEffect(() => setDraft(state.settings), [state.settings])

  const lan = status.state === 'running' ? status.lan : undefined
  const dirty = JSON.stringify(draft) !== JSON.stringify(state.settings)
  const set = <K extends keyof Settings>(k: K, v: Settings[K]) => setDraft((d) => ({ ...d, [k]: v }))

  return (
    <div className={cn(dirty && 'pb-20')}>
      <PageHeader title={t('Settings')} description={t('Changes reconnect Bulldozer if it\'s connected.')} />

      <div className="flex flex-col gap-4">
        <Card>
          <CardHeader>
            <CardTitle>{t('Appearance')}</CardTitle>
          </CardHeader>
          <CardContent className="divide-y">
            <Row title={t('App language')} description={t('Persian reads right to left. Logs and server names stay as they are.')}>
              <Select value={draft.language} onValueChange={(v) => set('language', v as Settings['language'])}>
                <SelectTrigger className="w-40">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="en">English</SelectItem>
                  <SelectItem value="fa">فارسی</SelectItem>
                  <SelectItem value="ru">Русский</SelectItem>
                  <SelectItem value="zh">简体中文</SelectItem>
                </SelectContent>
              </Select>
            </Row>
            <Row title={t('Connect button')} description={t('Dashboard: a round key with a status light that turns green when connected. Classic: the glowing blue button.')}>
              <Select value={draft.buttonStyle} onValueChange={(v) => set('buttonStyle', v as Settings['buttonStyle'])}>
                <SelectTrigger className="w-40">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="dashboard">{t('Dashboard')}</SelectItem>
                  <SelectItem value="classic">{t('Classic')}</SelectItem>
                </SelectContent>
              </Select>
            </Row>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>{t('Routing')}</CardTitle>
            <CardDescription>{t('What goes through the VPN besides your app rules.')}</CardDescription>
          </CardHeader>
          <CardContent className="divide-y">
            <Row title={t('Open Iranian sites directly')} description={t('.ir domains and Iran\'s IP / domain lists skip the VPN, so local sites stay fast and reachable.')}>
              <Switch checked={draft.bypassIran} onCheckedChange={(v) => set('bypassIran', v)} />
            </Row>
            <Row title={t('Open Russian sites directly')} description={t('.ru, .su and .рф domains and Russia\'s IP / domain lists skip the VPN.')}>
              <Switch checked={!!draft.bypassRussia} onCheckedChange={(v) => set('bypassRussia', v)} />
            </Row>
            <Row title={t('Open Chinese sites directly')} description={t('.cn domains and China\'s IP / domain lists skip the VPN.')}>
              <Switch checked={!!draft.bypassChina} onCheckedChange={(v) => set('bypassChina', v)} />
            </Row>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>{t('Kill switch')}</CardTitle>
            <CardDescription>{t('If the tunnel drops, your traffic must not fall back to your own internet.')}</CardDescription>
          </CardHeader>
          <CardContent className="divide-y">
            <Row
              title={t('Kill switch')}
              description={t('While connecting, switching, or bringing a dropped tunnel back, Windows Firewall holds traffic back so nothing leaks outside the VPN, and Bulldozer reconnects by itself until it works. Only your own Disconnect lets go. Needs administrator rights. In Full VPN, System Proxy and Proxy only it holds every program except Bulldozer itself; in Per-App with its driver it holds only your VPN apps (sites on the VPN are not covered there). If another VPN is active, Bulldozer does not fight it and tells you instead.')}
            >
              <Switch checked={draft.killSwitch} onCheckedChange={(v) => set('killSwitch', v)} />
            </Row>
            <Row
              title={t('Start with Windows')}
              description={t('Bulldozer starts when you sign in, hidden in the tray. With the kill switch on and a connection you never disconnected, it blocks traffic first and reconnects by itself after a restart. Turning the kill switch on turns this on too; you can turn it off here on its own, and then a restart leaves you unconnected until you open Bulldozer.')}
            >
              <Switch checked={draft.autoStart} onCheckedChange={(v) => set('autoStart', v)} />
            </Row>
            <Row title={t('Connection sounds')} description={t('A short soft sound when the connection comes up, and another when it goes down, at the Windows volume.')}>
              <Switch checked={draft.connectionSounds} onCheckedChange={(v) => set('connectionSounds', v)} />
            </Row>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>{t('Discord')}</CardTitle>
            <CardDescription>{t('Off by default. Bulldozer ships no Discord application of its own, so this only works with your own application id below; without one, nothing is shown.')}</CardDescription>
          </CardHeader>
          <CardContent className="divide-y">
            <Row
              title={t('Show in Discord')}
              description={t('While connected, your Discord profile shows the server you\'re on, the mode, where traffic exits (with its flag) and for how long. Your IP address isn\'t shown. Friends will see that you use a VPN.')}
            >
              <Switch checked={draft.showInDiscord} disabled={!draft.discordClientId.trim()} onCheckedChange={(v) => set('showInDiscord', v)} />
            </Row>
            <Row
              title={t('Your Discord application id')}
              description={t('From discord.com/developers: create an application named as you like and paste its Application ID. Discord then shows that name. Bulldozer talks to the Discord app on this PC only; nothing is sent anywhere else.')}
            >
              <Input dir="ltr" className="w-64 font-mono text-xs" placeholder={t('No id, Discord stays off')} value={draft.discordClientId} onChange={(e) => set('discordClientId', e.target.value.trim())} />
            </Row>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>{t('Servers')}</CardTitle>
            <CardDescription>{t('Keeping ping results fresh. Pick “Auto” in the server list on the Dashboard to always use the best one.')}</CardDescription>
          </CardHeader>
          <CardContent className="divide-y">
            <Row title={t('Ping servers automatically')} description={t('Tests every server when Bulldozer starts, after subscription updates and every 10 minutes. Uses a little traffic on each server.')}>
              <Switch checked={draft.autoPing} onCheckedChange={(v) => set('autoPing', v)} />
            </Row>
            <Row
              title={t('Ways for days when the internet is cut off')}
              description={t('Adds a section to the Free page: emergency mode, a kit to take along, and ways to set up beforehand. Hiding it removes nothing you set up.')}
            >
              <Switch checked={draft.cutoffWays} onCheckedChange={(v) => set('cutoffWays', v)} />
            </Row>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>{t('DNS and compatibility')}</CardTitle>
            <CardDescription>{t('For Per-App and Full VPN. The defaults suit a PC with no other VPN or game tool open. If you use one, like EZConnect, choose Real IPs and turn Strict mode off.')}</CardDescription>
          </CardHeader>
          <CardContent className="divide-y">
            <Row title={t('DNS mode')} description={t('FakeIP answers instantly and lets the VPN server look up sites, but breaks tools that pick traffic by IP. Real IPs keep tools like EZConnect working.')}>
              <Select value={draft.dnsMode} onValueChange={(v) => set('dnsMode', v as Settings['dnsMode'])}>
                <SelectTrigger className="w-56">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="fakeip">{t('FakeIP (default)')}</SelectItem>
                  <SelectItem value="real">{t('Real IPs (for other tools)')}</SelectItem>
                </SelectContent>
              </Select>
            </Row>
            <Row title={t('Strict mode')} description={t('Blocks DNS outside Bulldozer\'s adapter to stop leaks and censored answers. Turn it off if another VPN or game tool is open.')}>
              <Switch checked={draft.strictRoute} onCheckedChange={(v) => set('strictRoute', v)} />
            </Row>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>{t('VPN adapter')}</CardTitle>
            <CardDescription>{t('For Per-App and Full VPN. Use the speed test on the Tools page to compare.')}</CardDescription>
          </CardHeader>
          <CardContent className="divide-y">
            <Row title={t('Network stack')} description={t('How the adapter hands traffic to Bulldozer. Which one is fastest depends on the PC, so change it only if the speed test says the adapter is costing speed.')}>
              <Select value={draft.tunStack} onValueChange={(v) => set('tunStack', v as Settings['tunStack'])}>
                <SelectTrigger className="w-56">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="mixed">{t('Mixed (default)')}</SelectItem>
                  <SelectItem value="system">System</SelectItem>
                  <SelectItem value="gvisor">gVisor</SelectItem>
                </SelectContent>
              </Select>
            </Row>
            <Row title={t('MTU')} description={t('Empty is automatic (9000), which suits most networks. Find MTU on the Tools page measures your line. Allowed: 1280 to 9000.')}>
              <Input
                type="number"
                min={1280}
                max={9000}
                placeholder={t('Automatic')}
                className="tabular w-28"
                value={draft.tunMtu || ''}
                onChange={(e) => set('tunMtu', Number(e.target.value) || 0)}
              />
            </Row>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>{t('Local proxy')}</CardTitle>
            <CardDescription>{t('SOCKS5 and HTTP on 127.0.0.1, available in every mode.')}</CardDescription>
          </CardHeader>
          <CardContent className="divide-y">
            <Row title={t('Port')} description={t('Point apps here in Proxy only mode, e.g. Telegram\'s proxy settings.')}>
              <Input type="number" min={1024} max={65535} className="tabular w-28" value={draft.mixedPort} onChange={(e) => set('mixedPort', Number(e.target.value))} />
            </Row>
            <Row
              title={t('Password')}
              description={t('Other programs on this PC need it to use the proxy, so nothing uses your VPN quietly. Apps you point here yourself need this name and password.')}
            >
              <div className="flex items-center gap-3">
                {draft.localProxyAuth && draft.localProxyPassword && (
                  <>
                    <span dir="ltr" className="font-mono text-xs select-text">{`${LOCAL_PROXY_USER} / ${draft.localProxyPassword}`}</span>
                    <Button variant="outline" size="sm" onClick={() => set('localProxyPassword', newPassword(16))}>
                      {t('New password')}
                    </Button>
                  </>
                )}
                <Switch
                  checked={draft.localProxyAuth}
                  onCheckedChange={(v) => {
                    set('localProxyAuth', v)
                    if (v && !draft.localProxyPassword) set('localProxyPassword', newPassword(16))
                  }}
                />
              </div>
            </Row>
            {draft.localProxyAuth && (
              <p className="text-muted-foreground py-4 text-xs leading-relaxed last:pb-0">
                {t('In System Proxy mode Windows can\'t send a password, so the proxy stays open to programs on this PC in that mode.')}
              </p>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>{t('Share with other devices')}</CardTitle>
            <CardDescription>{t('Phones, TVs and computers on the same modem or cable use this computer\'s VPN while Bulldozer is connected.')}</CardDescription>
          </CardHeader>
          <CardContent className="divide-y">
            <Row title={t('Share over LAN')} description={t('Works in every mode. Only devices on your own network get in, and they can\'t reach this computer\'s files or your modem through it.')}>
              <Switch checked={draft.lanShare} onCheckedChange={(v) => set('lanShare', v)} />
            </Row>
            {draft.lanShare && (
              <>
                <Row title={t('Password')} description={t('Turn it on if people you don\'t know use this network. Not every device can enter one: Android\'s Wi-Fi settings can\'t.')}>
                  <div className="flex items-center gap-3">
                    {draft.lanPassword && <span dir="ltr" className="font-mono text-xs select-text">{`${LAN_USER} / ${draft.lanPassword}`}</span>}
                    <Switch checked={!!draft.lanPassword} onCheckedChange={(v) => set('lanPassword', v ? newPassword() : '')} />
                  </div>
                </Row>
                <div className="space-y-2 py-4 text-xs leading-relaxed last:pb-0">
                  <div className="text-sm font-medium">{t('On the other device')}</div>
                  <p className="text-muted-foreground">{t('Open the settings of its Wi-Fi or network, set the proxy to Manual, and enter:')}</p>
                  {lan?.addresses.length ? (
                    <ul className="space-y-1">
                      {lan.addresses.map((a) => (
                        <li key={a}>
                          {t('Address')} <b dir="ltr" className="font-mono select-text">{a}</b> · {t('Port')} <b dir="ltr" className="font-mono select-text">{lan.port}</b>
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p>{lan ? t('This computer has no address on a local network right now.') : t('The address shows here once you save and connect.')}</p>
                  )}
                  <p className="text-muted-foreground">{t('Apps that ignore the device\'s proxy, and devices without a proxy setting (most game consoles\' games, some TVs), stay on their normal internet. Telegram has its own SOCKS5 setting for the same address.')}</p>
                </div>
              </>
            )}
          </CardContent>
        </Card>


        <Card>
          <CardHeader>
            <CardTitle>{t('IP quality')}</CardTitle>
            <CardDescription>
              {t('How clean your exit address looks, scored the way ipcheck.ing explains its score. The check asks public sources through the exit itself and works without any key; your own free keys from these services make it surer. Keys are kept encrypted on this PC and sent only to their own service, in a header over https (Scamalytics takes its key in the address).')}
            </CardDescription>
          </CardHeader>
          <CardContent className="divide-y">
            <Row title="ipapi.is" description={t('Free key from ipapi.is. Adds datacenter, proxy, VPN, Tor and abuser flags.')}>
              <Input type="password" dir="ltr" className="w-64 font-mono text-xs" placeholder={t('No key')} value={draft.ipKeys.ipapiIs} onChange={(e) => set('ipKeys', { ...draft.ipKeys, ipapiIs: e.target.value })} />
            </Row>
            <Row title="IPQualityScore" description={t('Free key from ipqualityscore.com. Adds proxy, VPN and fraud score.')}>
              <Input type="password" dir="ltr" className="w-64 font-mono text-xs" placeholder={t('No key')} value={draft.ipKeys.ipqs} onChange={(e) => set('ipKeys', { ...draft.ipKeys, ipqs: e.target.value })} />
            </Row>
            <Row title="Scamalytics" description={t('Your Scamalytics user and key, as user:key.')}>
              <Input type="password" dir="ltr" className="w-64 font-mono text-xs" placeholder="user:key" value={draft.ipKeys.scamalytics} onChange={(e) => set('ipKeys', { ...draft.ipKeys, scamalytics: e.target.value })} />
            </Row>
            <Row title="IP2Location.io" description={t('Free key from ip2location.io. Raises the keyless limit and adds proxy kinds.')}>
              <Input type="password" dir="ltr" className="w-64 font-mono text-xs" placeholder={t('No key')} value={draft.ipKeys.ip2location} onChange={(e) => set('ipKeys', { ...draft.ipKeys, ip2location: e.target.value })} />
            </Row>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>{t('Diagnostics')}</CardTitle>
            <CardDescription>{t('For latency tests, health checks and logs.')}</CardDescription>
          </CardHeader>
          <CardContent className="divide-y">
            <Row title={t('Test URL')} description={t('Fetched through each server for latency and health. Should return quickly and be reachable through the VPN.')}>
              <Input className="w-80 font-mono text-xs" value={draft.testUrl} onChange={(e) => set('testUrl', e.target.value)} />
            </Row>
            <Row title={t('Core log level')} description={t("Info leaves out the line for each connection apps open; Debug shows them and more. Use Debug only while chasing a problem.")}>
              <Select value={draft.logLevel} onValueChange={(v) => set('logLevel', v as Settings['logLevel'])}>
                <SelectTrigger className="w-32">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {(['debug', 'info', 'warn', 'error'] as const).map((l) => (
                    <SelectItem key={l} value={l}>
                      {l}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Row>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>{t('About and updates')}</CardTitle>
            <CardDescription>{t('Bulldozer looks for a new version on GitHub when it starts and a few times a day.')}</CardDescription>
          </CardHeader>
          <CardContent className="divide-y">
            <Row title={`Bulldozer ${update.current}`} description={updateText(update)}>
              {update.state === 'available' || (update.state === 'error' && update.update) ? (
                <Button size="sm" onClick={() => run(() => api.installUpdate())}>
                  {t('Install')}{" "}{update.update!.version}
                </Button>
              ) : (
                <Button variant="outline" size="sm" disabled={['checking', 'downloading', 'installing'].includes(update.state)} onClick={() => run(() => api.checkUpdate())}>
                  {update.state === 'checking' && <LoaderCircle className="animate-spin" />}
                  {t('Check for updates')}
                </Button>
              )}
            </Row>
            <Row title={t('Telegram channel')} description={t('News, new versions, and new ways through the filtering reach the channel first.')}>
              <Button variant="outline" size="sm" onClick={openTelegram}>
                <Send />
                {t('Join the channel')}
              </Button>
            </Row>
            <Row title={t('Made by')} description={t('Based on Bridge by m4hdisa: https://github.com/m4hdisa/Bridge-app — Bulldozer is a changed version of Bridge, not the official Bridge. Free software under the GPL-3.0 with added terms (ADDITIONAL-TERMS.md): a copy must keep this credit and have its own name and icon.')}>
              {null}
            </Row>
            <Row
              title={t('Cores')}
              description={t('sing-box (GPL-3.0) and Xray-core (MPL-2.0) run your servers. Free WARP runs on Aether by CluvexStudio (AGPL-3.0, unmodified; source github.com/CluvexStudio/Aether, channel t.me/CluvexStudio).')}
            >
              {null}
            </Row>
          </CardContent>
        </Card>
      </div>

      {dirty && (
        <div className="bg-popover/95 fixed bottom-5 left-1/2 z-40 flex -translate-x-1/2 items-center gap-4 rounded-xl border px-4 py-3 shadow-2xl backdrop-blur [margin-left:7rem] rtl:[margin-left:-7rem]">
          <span className="text-sm">{t('You have unsaved changes')}</span>
          <Button variant="ghost" size="sm" onClick={() => setDraft(state.settings)}>
            {t('Discard')}
          </Button>
          <Button size="sm" onClick={() => run(() => api.updateSettings(draft), () => t('Settings saved'))}>
            {t('Save changes')}
          </Button>
        </div>
      )}
    </div>
  )
}

/** Easy to type on a phone: no letters or digits that look alike. */
function newPassword(length = 10): string {
  const from = 'abcdefghjkmnpqrstuvwxyz23456789'
  return Array.from(crypto.getRandomValues(new Uint32Array(length)), (n) => from[n % from.length]).join('')
}

function updateText(u: UpdateStatus): string {
  switch (u.state) {
    case 'checking':
      return t('Checking for updates…')
    case 'latest':
      return t('You have the latest version (checked {when}).', { when: u.checkedAt ? ago(u.checkedAt) : t('just now') })
    case 'available':
      return t('Bulldozer {version} is available. Installing closes Bulldozer for a moment and opens it again; your servers and settings stay.', { version: u.update!.version })
    case 'downloading':
      return t('Downloading Bulldozer {version}… {pct}%', { version: u.update!.version, pct: Math.round((u.progress ?? 0) * 100) })
    case 'installing':
      return t('Installing; Bulldozer will reopen by itself.')
    case 'error':
      return u.error || t('Could not check for updates.')
    default:
      return t('Not checked yet.')
  }
}

function Row({ title, description, children }: { title: string; description: string; children: ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-6 py-4 first:pt-0 last:pb-0">
      <div className="min-w-0">
        <div className="text-sm font-medium">{title}</div>
        <p className="text-muted-foreground mt-0.5 max-w-lg text-xs leading-relaxed">{description}</p>
      </div>
      <div className="shrink-0">{children}</div>
    </div>
  )
}
