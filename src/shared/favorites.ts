// Favorite exits, as on Android: an exit the user starred on Home, to connect straight to it
// later. What can be pinned depends on the way:
//
// - pool: one config from the public lists, kept whole (`link`). Connecting to it uses exactly
//   that config, never a new pick from the list, and a refresh of the public lists never drops it.
// - config: one of the user's own configs, kept whole (`link`), so it comes back even if its
//   subscription dropped it or the config was deleted.
// - way: a free way (or WARP / Firefox VPN) whose exit Bulldozer can't choose: the server that
//   holds its settings is kept by id, with the settings themselves (`way` snapshot) so it can be
//   made again if it was deleted. The exit address may differ next time; the screen says so.
//
// `ip`, `country` and `score` are what Home showed when it was starred; `savedAt` is when.
// Kept in state.json encrypted with the servers (see store.ts), because a favorite holds a whole
// config link. Pure logic, no Electron, so the offline tests can check the rules.
import type { Hop, Relay } from './ways'

export type FavoriteKind = 'pool' | 'config' | 'way'

export interface Favorite {
  id: string
  name: string
  kind: FavoriteKind
  /** The exact config, for pool and config favorites. */
  link?: string
  /** The server it was starred from; for a way favorite, the server holding its settings. */
  serverId?: string
  /** A way favorite's settings, to remake its server if it is gone: hops and relay, or the
   *  Firefox VPN location / WARP method as `place`. */
  way?: { hops?: Hop[]; relay?: Relay; place?: string }
  /** What Home showed when it was starred. */
  ip?: string
  country?: string
  score?: number
  savedAt: number
}

/** At most this many are kept; the oldest go first. */
export const FAVORITES_MAX = 100

/** Fourteen days: a favorite older than this shows a hint that its address and score may have changed. */
export const FAVORITE_STALE_MS = 14 * 24 * 3600_000

export const favoriteStale = (f: Favorite, now: number): boolean => f.savedAt > 0 && now - f.savedAt > FAVORITE_STALE_MS

/** Whether connecting to it reaches the very same exit config (only when Bulldozer holds the exit's own config). */
export const favoritePinned = (f: Favorite): boolean => f.kind !== 'way'

/** What makes two favorites the same exit: starring it again updates it instead of adding a second. */
export function favoriteKey(f: Favorite): string {
  if (f.kind !== 'way') return `${f.kind}|${f.link ?? ''}`
  const w = f.way ?? {}
  return `way|${JSON.stringify(w.hops ?? [])}|${w.relay ?? ''}|${w.place ?? ''}|${f.serverId ?? ''}`
}

/**
 * The list with `fav` in it, newest first. The same exit starred again keeps its id and a name
 * the user gave it, and takes the new readings.
 */
export function addFavorite(list: Favorite[], fav: Favorite): Favorite[] {
  const key = favoriteKey(fav)
  const old = list.find((f) => favoriteKey(f) === key)
  const merged = old ? { ...fav, id: old.id, name: old.name || fav.name } : fav
  return [merged, ...list.filter((f) => favoriteKey(f) !== key)].slice(0, FAVORITES_MAX)
}

export const renameFavorite = (list: Favorite[], id: string, name: string): Favorite[] =>
  list.map((f) => (f.id === id ? { ...f, name: name.trim().slice(0, 80) } : f))

export const removeFavorite = (list: Favorite[], id: string): Favorite[] => list.filter((f) => f.id !== id)

/** The favorite for this exact config link, when one is starred (a pinned public exit). */
export const favoriteForLink = (list: Favorite[] | undefined, link: string): Favorite | undefined =>
  list?.find((f) => f.kind !== 'way' && f.link === link)
