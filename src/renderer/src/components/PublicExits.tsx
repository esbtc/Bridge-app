// The public exits (free configs from public lists) as Android shows them: a tile on the
// Free page with the route and a country choice, a compact line inside the Dashboard's
// Connection path when it is the tunnel, and the one-time dialog that explains them
// before Bulldozer goes looking. The Free page keeps the full list.
import { useState } from 'react'
import { ArrowRight, LoaderCircle, RefreshCw, Shuffle, TriangleAlert, Unplug } from 'lucide-react'
import { PUBLIC_EXITS, type AppState, type CoreStatus, type ServerProfile } from '../../../shared/types'
import { rankedPublicExits } from '../../../shared/publicscore'
import { effectiveThrough, THROUGH_KINDS, WAY_NAMES, type FreeKind, type WayKind } from '../../../shared/ways'
import { api, type PageProps } from '../App'
import { cn } from '@/lib/utils'
import { t } from '@/i18n'
import { countryName, RoundFlag } from '@/components/common'
import { Emoji } from '@/components/Emoji'
import { relayConfigs, WayIcon, WayRow, type OpenWay } from '@/components/Ways'
import { importMessage } from '@/pages/Servers'
import { Alert, AlertDescription } from '@/components/ui/misc'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'

export const PUBLIC_WARNING =
  'Nobody knows who runs these servers. They can see your IP address and which sites you open, and any of them could be run by someone watching its users. Use them to get online and for ordinary browsing, not for logins, banking or anything sensitive.'

/** What finding public configs is doing right now, in one line. */
export function publicStepText(status: NonNullable<AppState['publicStatus']>): string {
  switch (status.step) {
    case 'download':
      return t('Downloading the public lists…')
    case 'warp':
      return t('The lists are blocked on this network. Downloading them through WARP…')
    case 'test':
      return t('Testing {n} configs on your network…', { n: status.n ?? 0 })
    case 'measure':
      return t('Trying real traffic through {n} of them…', { n: status.n ?? 0 })
    case 'speed':
      return t('Checking how fast and steady the best {n} are…', { n: status.n ?? 0 })
  }
}

/** Asked once, before the first search: what these servers are, and what the search costs. */
export function PublicDialog({ open, onOpenChange, run }: { open: boolean; onOpenChange: (v: boolean) => void; run: PageProps['run'] }) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t('Use free public configs?')}</DialogTitle>
          <DialogDescription>{t('Bulldozer downloads public lists from GitHub, tests about 400 configs on your network and keeps the {n} best: fast, steady, and able to open blocked sites. This takes up to 5 minutes and uses up to 125 MB.', { n: 12 })}</DialogDescription>
        </DialogHeader>
        <Alert>
          <TriangleAlert />
          <AlertDescription>{t(PUBLIC_WARNING)}</AlertDescription>
        </Alert>
        <DialogFooter>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            {t('Cancel')}
          </Button>
          <Button
            onClick={() => {
              onOpenChange(false)
              void run(() => api.addPublicConfigs(), importMessage)
            }}
          >
            {t('I understand, find configs')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

/**
 * The public exits' own facts for the Dashboard's Connection path, where the route and the
 * country are already drawn: how many exits are ready, the best one, Next exit, and looking
 * for new ones. No second card repeating the path.
 */
function usePublicExits({ state, status, run }: { state: AppState; status: CoreStatus; run: PageProps['run'] }) {
  const [dialogOpen, setDialogOpen] = useState(false)
  const [movedTo, setMovedTo] = useState<string>()
  const sub = state.subscriptions.find((s) => s.public)
  const exits = state.servers.filter((s) => s.publicConfig && (!sub || s.subscriptionId === sub.id))
  const searching = state.publicStatus
  const chosen = state.settings.publicExitCountry ?? ''
  const countries = [...new Set(exits.map((s) => s.publicConfig?.exit).filter((c): c is string => !!c))].sort((a, b) => countryName(a).localeCompare(countryName(b)))
  const candidates = chosen ? exits.filter((s) => s.publicConfig?.exit === chosen) : exits
  const pinnedLinks = new Set((state.favorites ?? []).filter((f) => f.kind === 'pool' && f.link).map((f) => f.link!))
  const best = rankedPublicExits(candidates, pinnedLinks)[0]
  const running = status.state === 'running'
  const busy = status.state === 'starting' || status.state === 'stopping'
  const connectedHere = running && !!best && status.serverId === best.id
  const responding = exits.filter((s) => s.latency !== undefined && s.latency >= 0).length
  // "Next exit", as on Android: only while the connection goes through a public exit.
  const current = running ? exits.find((s) => s.id === status.serverId) : undefined
  const ranked = rankedPublicExits(candidates, pinnedLinks)
  const currentAt = current ? ranked.findIndex((s) => s.id === current.id) : -1
  const next = current && ranked.length > 1 ? ranked[(currentAt + 1) % ranked.length] : undefined

  // The relay the best exit would really use: free WARP by default, or the user's own choice.
  // It is a choice here too, not locked to WARP: the dropdown writes the same
  // Settings.through the Connection path writes, so the two stay in sync, and changing it
  // while connected through a public exit reconnects through the new relay (main process).
  const relay = effectiveThrough(best ?? { publicConfig: {} }, state.settings.through)
  const relayValue = relay === '' ? 'none' : relay
  const ownRelays = relayConfigs(state.servers).filter((s) => s.id !== best?.id && s.id !== current?.id)
  const hasFirefox = state.servers.some((s) => s.firefox)
  const setRelay = (v: string) =>
    run(async () => {
      // A relay chosen for this one exit alone would keep winning over the setting:
      // choosing here lets it go, so the choice made here is the one that applies.
      const holder = current ?? best
      if (holder?.through !== undefined) await api.setServerThrough(holder.id, undefined)
      await api.updateSettings({ through: v })
    })

  const connect = () =>
    best &&
    run(async () => {
      // Public exits is its own tunnel, not this one config: the mode re-picks the best
      // exit on every connect, and the Connection path shows it as Public exits.
      await api.selectServer(PUBLIC_EXITS)
      if (!running) await api.connect()
    })

  const nextExit = () =>
    current &&
    next &&
    run(async () => {
      // Leaving a starred exit by hand lets the pin go, also for later connects (Android).
      const pin = (state.favorites ?? []).find((f) => f.kind === 'pool' && f.link === current.link)
      if (pin) await api.removeFavorite(pin.id)
      await api.selectServer(next.id)
      setMovedTo(next.publicConfig?.exit ? countryName(next.publicConfig.exit) : next.name)
    })

  return { dialogOpen, setDialogOpen, movedTo, sub, exits, searching, chosen, countries, best, busy, connectedHere, responding, current, next, relayValue, ownRelays, hasFirefox, setRelay, connect, nextExit, pinnedLinks }
}

type PublicExits = ReturnType<typeof usePublicExits>

/** The route, the best exit and the buttons: used by the Free page tile. */
function PublicExitsBody({ x, run }: { x: PublicExits; run: PageProps['run'] }) {
  const { dialogOpen, setDialogOpen, movedTo, sub, searching, chosen, countries, best, busy, connectedHere, current, next, relayValue, ownRelays, hasFirefox, setRelay, connect, nextExit, pinnedLinks } = x
  return (
    <div className="flex flex-col gap-3">

        {/* The route, as on Android: you, the relay (free WARP by default), the pool, then the country. */}
        <div className="flex flex-wrap items-center gap-2 text-sm">
          <span className="flex items-center gap-1.5">
            <RoundFlag code="IR" className="size-5" />
            {t('You')}
          </span>
          <ArrowRight className="text-muted-foreground size-4 rtl:rotate-180" />
          <Select value={relayValue} onValueChange={setRelay}>
            <SelectTrigger className="h-8 w-auto min-w-36" aria-label={t('Relay')}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectGroup>
                <SelectItem value="auto">
                  <span className="flex items-center gap-2">
                    <Shuffle className="text-brand size-4" />
                    {t('Automatic')}
                  </span>
                </SelectItem>
                <SelectItem value="none">
                  <span className="flex items-center gap-2">
                    <Unplug className="size-4" />
                    {t('No relay')}
                  </span>
                </SelectItem>
              </SelectGroup>
              <SelectGroup className="mt-1 border-t pt-1">
                {THROUGH_KINDS.map((k) => (
                  <SelectItem key={k} value={k} disabled={k === 'firefox' && !hasFirefox && relayValue !== 'firefox'}>
                    <span className="flex items-center gap-2">
                      <WayIcon kind={k as WayKind} small />
                      {k === 'warp' ? t('Free WARP') : t(WAY_NAMES[k as FreeKind | 'firefox'])}
                    </span>
                  </SelectItem>
                ))}
              </SelectGroup>
              {ownRelays.length > 0 && (
                <SelectGroup className="mt-1 border-t pt-1">
                  {ownRelays.map((s) => (
                    <SelectItem key={s.id} value={`server:${s.id}`}>
                      <span className="flex min-w-0 items-center gap-2">
                        <WayIcon kind="server" small />
                        <span className="truncate">{s.name}</span>
                      </span>
                    </SelectItem>
                  ))}
                </SelectGroup>
              )}
            </SelectContent>
          </Select>
          <ArrowRight className="text-muted-foreground size-4 rtl:rotate-180" />
          <span className="flex items-center gap-1.5">
            <Emoji name="compass" className="size-5" />
            {t('Public exits')}
          </span>
          <ArrowRight className="text-muted-foreground size-4 rtl:rotate-180" />
          <Select value={chosen || 'any'} onValueChange={(v) => run(() => api.updateSettings({ publicExitCountry: v === 'any' ? '' : v }))}>
            <SelectTrigger className="h-8 w-auto min-w-36" aria-label={t('Exit country')}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="any">{t('Any country')}</SelectItem>
              {countries.map((code) => (
                <SelectItem key={code} value={code}>
                  <span className="flex items-center gap-2">
                    <RoundFlag code={code} className="size-4" />
                    {countryName(code)}
                  </span>
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>

        {sub?.lastError && !searching && (
          <Alert variant="destructive">
            <TriangleAlert />
            <AlertDescription>{t('Last update failed: {error}', { error: t(sub.lastError) })}</AlertDescription>
          </Alert>
        )}

        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="text-muted-foreground min-w-0 text-sm">
            {!sub ? (
              t('Not set up yet. Bulldozer finds the best public exits on your network first.')
            ) : searching && !best ? (
              t('Still looking for public configs; try again when it finishes')
            ) : !best ? (
              chosen ? t('No public exit in {country} right now. Pick Any country, or look for new configs.', { country: countryName(chosen) }) : t('None of the public configs works on this network right now')
            ) : (
              <span className="flex min-w-0 items-center gap-2">
                <RoundFlag code={best.publicConfig?.exit} className="size-5 shrink-0" />
                <span className="truncate">
                  {[
                    t('Best exit: {country}', { country: best.publicConfig?.exit ? countryName(best.publicConfig.exit) : best.name }),
                    best.latency !== undefined && best.latency >= 0 ? `${best.latency} ms` : undefined,
                    best.publicConfig?.ipScore !== undefined ? t('IP score {n}/100 (self-reported by the exit)', { n: best.publicConfig.ipScore }) : undefined,
                    pinnedLinks.has(best.link) ? t('Pinned public exit') : undefined
                  ]
                    .filter(Boolean)
                    .join(' · ')}
                </span>
              </span>
            )}
          </div>
          {!sub ? (
            <Button size="sm" disabled={!!searching} onClick={() => setDialogOpen(true)}>
              {t('Find public exits')}
            </Button>
          ) : (
            <span className="flex shrink-0 items-center gap-2">
              {current && (
                <Button size="sm" variant="outline" disabled={!next || busy} title={!next ? t('Only one public exit is ready right now') : undefined} onClick={nextExit}>
                  {t('Next exit')}
                </Button>
              )}
              <Button size="sm" disabled={!best || busy || connectedHere} onClick={connect}>
                {connectedHere ? t('Connected') : t('Connect')}
              </Button>
            </span>
          )}
        </div>
        {movedTo && current && (
          <p className="text-muted-foreground text-xs" role="status">
            {t('Moved to the next exit: {country}', { country: movedTo })}
          </p>
        )}
            <PublicDialog open={dialogOpen} onOpenChange={setDialogOpen} run={run} />
    </div>
  )
}

export function PublicExitsPathInfo({ state, status, run }: { state: AppState; status: CoreStatus; run: PageProps['run'] }) {
  const x = usePublicExits({ state, status, run })
  const { sub, exits, searching, responding, best, current, next, busy, nextExit, movedTo, chosen, pinnedLinks, dialogOpen, setDialogOpen } = x
  return (
    <div className="mt-4 flex flex-wrap items-center gap-x-3 gap-y-2 border-t pt-3 text-sm">
      <Badge variant="warning" className="shrink-0">
        {t('Unknown servers')}
      </Badge>
      <span className="text-muted-foreground min-w-0">
        {searching ? (
          <span className="flex items-center gap-1.5" role="status">
            <LoaderCircle className="size-3.5 shrink-0 animate-spin" />
            <span className="truncate">{publicStepText(searching)}</span>
          </span>
        ) : sub ? (
          t('{n} exits ready', { n: exits.length }) + (responding !== exits.length ? ` · ${t('{n} responding', { n: responding })}` : '')
        ) : (
          t('Not set up yet. Bulldozer finds the best public exits on your network first.')
        )}
      </span>
      {sub && !searching && (
        <span className="text-muted-foreground flex min-w-0 items-center gap-2">
          {best ? (
            <>
              <RoundFlag code={best.publicConfig?.exit} className="size-5 shrink-0" />
              <span className="truncate">
                {[
                  t('Best exit: {country}', { country: best.publicConfig?.exit ? countryName(best.publicConfig.exit) : best.name }),
                  best.latency !== undefined && best.latency >= 0 ? `${best.latency} ms` : undefined,
                  best.publicConfig?.ipScore !== undefined ? t('IP score {n}/100 (self-reported by the exit)', { n: best.publicConfig.ipScore }) : undefined,
                  pinnedLinks.has(best.link) ? t('Pinned public exit') : undefined
                ]
                  .filter(Boolean)
                  .join(' · ')}
              </span>
            </>
          ) : chosen ? (
            t('No public exit in {country} right now. Pick Any country, or look for new configs.', { country: countryName(chosen) })
          ) : (
            t('None of the public configs works on this network right now')
          )}
        </span>
      )}
      <span className="ms-auto flex shrink-0 items-center gap-2">
        {current && (
          <Button size="sm" variant="outline" disabled={!next || busy} title={!next ? t('Only one public exit is ready right now') : undefined} onClick={nextExit}>
            {t('Next exit')}
          </Button>
        )}
        {sub ? (
          <Button variant="ghost" size="icon-sm" aria-label={t('Look for new configs')} disabled={!!searching} onClick={() => run(() => api.updateSubscription(sub.id), importMessage)}>
            <RefreshCw className={cn(searching && 'animate-spin')} />
          </Button>
        ) : (
          <Button size="sm" disabled={!!searching} onClick={() => setDialogOpen(true)}>
            {t('Find public exits')}
          </Button>
        )}
      </span>
      {sub?.lastError && !searching && (
        <Alert variant="destructive" className="w-full">
          <TriangleAlert />
          <AlertDescription>{t('Last update failed: {error}', { error: t(sub.lastError) })}</AlertDescription>
        </Alert>
      )}
      {movedTo && current && (
        <p className="text-muted-foreground w-full text-xs" role="status">
          {t('Moved to the next exit: {country}', { country: movedTo })}
        </p>
      )}
      <PublicDialog open={dialogOpen} onOpenChange={setDialogOpen} run={run} />
    </div>
  )
}

/**
 * "Public exits" among the free ways on the Free page, as on Android: a tile like the other
 * networks, its panel with the route, the country choice, the best exit, Connect and Next exit.
 * The full list of configs stays in the Free configs panel under the grid.
 */
export function PublicExitsTile({ state, status, run, open }: { state: AppState; status: CoreStatus; run: PageProps['run']; open: OpenWay }) {
  const x = usePublicExits({ state, status, run })
  const flags = [...new Set(x.exits.map((s) => s.publicConfig?.exit).filter((c): c is string => !!c))]
  const selected = !!state.settings.publicExitMode || !!x.current
  return (
    <WayRow
      id="public"
      icon={<Emoji name="compass" className="size-6" />}
      color="#E8A33D"
      title={t('Public exits')}
      badge={
        <Badge variant="warning" className="shrink-0">
          {t('Unknown servers')}
        </Badge>
      }
      description={
        x.searching ? publicStepText(x.searching) : x.sub ? t('{n} exits ready', { n: x.exits.length }) : t('Free servers shared online, tested on your network.')
      }
      place={x.chosen ? { code: x.chosen, name: countryName(x.chosen) } : undefined}
      flags={x.chosen ? undefined : flags.length ? flags : undefined}
      where={!x.chosen && !flags.length ? t('Any country') : undefined}
      selected={selected}
      onUse={x.sub && x.best && !selected ? x.connect : !x.sub ? () => x.setDialogOpen(true) : undefined}
      useLabel={!x.sub ? t('Find') : undefined}
      open={open}
    >
      <PublicExitsBody x={x} run={run} />
    </WayRow>
  )
}
