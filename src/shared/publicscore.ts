// How good a config from a public list is for everyday use, from what Bulldozer measured when it found it and
// from its last ping. The Servers page sorts by it and Auto picks by it, so both agree.

/** What was measured through a public config when Bulldozer found it. */
export interface PublicMeasured {
  /**
   * Where it came from: 'pool' is the Public exits pool, only ever the Android list
   * (mixed_iran.txt); 'free' is a Free config from the other public lists. Missing is
   * from before the two were separated, and counts as a Free config.
   */
  origin?: 'pool' | 'free'
  downMbps?: number
  /** 0 when a small upload didn't get through in time. */
  upMbps?: number
  /** The country it leaves from. */
  exit?: string
  /** The address it leaves from, when the exit itself reported one. */
  exitIp?: string
  /**
   * Its IP quality score (0–100), from the quick check through the exit itself. The exit can
   * lie about who it is (the answer comes through it, over plain HTTP), so this is self-reported:
   * the screen labels it so, and ranking only ever uses its broad band (see bandedRank).
   */
  ipScore?: number
  /** A source flagged the exit as a proxy/VPN/Tor (self-reported like ipScore). */ 
  ipProxy?: boolean
  /** How much one request's time differs from the next one's. */
  jitterMs?: number
  /** Requests sent over a while, and how many got no answer. */
  probes?: number
  lost?: number
  /** Of the blocked sites people connect for, how many opened. */
  sites?: { ok: number; of: number }
}

/** More speed than this hardly shows. */
const ENOUGH_MBPS = 50
/** An upload slower than this holds back calls, sending files and even opening pages. */
const ENOUGH_UP_MBPS = 4
/** A ping worse than this makes pages crawl whatever the speed. */
const SLOW_PING_MS = 1500

/**
 * Its speed, less the longer and the less evenly requests take, less for every one that got lost, every
 * site that didn't open and an upload that is held back. 0 when it doesn't answer.
 */
/** A Public exits pool exit: only the Android list ever feeds the pool. */
export const isPoolExit = (s: { publicConfig?: PublicMeasured }): boolean => s.publicConfig?.origin === 'pool'
/** A Free config: from the other public lists, or kept from before the separation. */
export const isFreeConfig = (s: { publicConfig?: PublicMeasured }): boolean => !!s.publicConfig && s.publicConfig.origin !== 'pool'

export function publicScore(s: { latency?: number; publicConfig?: PublicMeasured }): number {
  if (s.latency === undefined || s.latency < 0) return 0
  const m = s.publicConfig ?? {}
  // Without a reading it still ranks by its ping, under the ones that were measured.
  const speed = Math.min(m.downMbps ?? 0.2, ENOUGH_MBPS)
  const kept = m.probes ? 1 - (m.lost ?? 0) / m.probes : 1
  const open = m.sites?.of ? Math.max(m.sites.ok / m.sites.of, 0.05) : 1
  const up = m.upMbps === undefined ? 1 : Math.max(Math.min(m.upMbps / ENOUGH_UP_MBPS, 1), 0.15)
  return up * (speed / (1 + (s.latency + (m.jitterMs ?? 0)) / 400)) * kept ** 3 * open * ipFactor(m) * (s.latency > SLOW_PING_MS ? 0.1 : 1)
}

/**
 * How much the exit's IP quality counts in the measured score. The score is self-reported
 * (see ipScore), so only its broad band counts and the factor is bounded: a faked perfect
 * score gains at most about twice a poor one, and measured speed/steadiness still decide
 * between exits in the same band. A proxy/VPN/Tor flag takes more off, on top of the
 * deduction already inside ipScore, because flagged exits are what sites block first.
 * Unknown (no check answered) sits between clean and middling: not rewarded, not buried.
 */
export function ipFactor(m: PublicMeasured): number {
  const band = scoreBand(m.ipScore)
  const base = band === 2 ? 1 : band === 1 ? 0.7 : band === 0 ? 0.45 : 0.85
  return m.ipProxy ? base * 0.6 : base
}

/** Best first; the ones that don't answer go last, otherwise as they came. */
export function byPublicScore<T extends { latency?: number; publicConfig?: PublicMeasured }>(list: T[]): T[] {
  const rank = (s: T) => (s.latency !== undefined && s.latency < 0 ? -1 : publicScore(s))
  return list.map((s, i) => ({ s, i })).sort((a, b) => rank(b.s) - rank(a.s) || a.i - b.i).map((e) => e.s)
}

/** A self-reported IP score's broad band: clean (80+), middling (50+), poor, unknown last. */
export function scoreBand(score: number | undefined): number {
  if (score === undefined) return -1
  if (score >= 80) return 2
  if (score >= 50) return 1
  return 0
}

/**
 * Among exits that answered, the ones to use first, as on Android: the cleanest band first,
 * fastest measured ping first inside it, and the ones with no ping measured last in their band,
 * shuffled among themselves so they still get tried. The IP score is self-reported by the exit
 * (see PublicMeasured.ipScore), so an exact score ranking would let an operator who fakes a
 * perfect score always be picked; a band keeps the signal, not the crown, and the ping inside
 * it is measured here, not reported by the exit. Bulldozer's own performance score above is
 * measured locally, so which configs are kept at all ranks by that, weighted by ipFactor's bounded band factor.
 */
export function bandedRank<T>(found: T[], score: (t: T) => number | undefined, ping: (t: T) => number | undefined, random: () => number = Math.random): T[] {
  const bands = new Map<number, T[]>()
  for (const t of found) {
    const band = scoreBand(score(t))
    bands.set(band, [...(bands.get(band) ?? []), t])
  }
  const shuffled = (items: T[]): T[] => {
    const a = [...items]
    for (let i = a.length - 1; i > 0; i--) {
      const j = Math.floor(random() * (i + 1))
      ;[a[i], a[j]] = [a[j], a[i]]
    }
    return a
  }
  return [...bands.entries()]
    .sort((a, b) => b[0] - a[0])
    .flatMap(([, band]) => {
      const measured = band.filter((t) => (ping(t) ?? -1) >= 0).sort((a, b) => ping(a)! - ping(b)!)
      const unmeasured = shuffled(band.filter((t) => (ping(t) ?? -1) < 0))
      return [...measured, ...unmeasured]
    })
}

/**
 * The public exits to use first, as on Android and on the Public exits card: a starred
 * (pinned) exit wins, then the cleanest IP-score band, fastest measured ping inside it,
 * Bulldozer's own measured score as the tie-break. Exits that answered their last ping
 * come first; when none answered, all of them are still ranked. `country` keeps only
 * exits leaving from there ('' or missing is any country).
 */
export function rankedPublicExits<T extends { link?: string; latency?: number; publicConfig?: PublicMeasured }>(
  candidates: T[],
  pinnedLinks: Set<string> = new Set(),
  country = ''
): T[] {
  const inCountry = country ? candidates.filter((s) => s.publicConfig?.exit === country) : candidates
  const answering = inCountry.filter((s) => s.latency === undefined || s.latency >= 0)
  const pool = answering.length ? answering : inCountry
  return [...pool].sort((a, b) => {
    const pin = Number(!!b.link && pinnedLinks.has(b.link)) - Number(!!a.link && pinnedLinks.has(a.link))
    if (pin) return pin
    const band = scoreBand(b.publicConfig?.ipScore) - scoreBand(a.publicConfig?.ipScore)
    if (band) return band
    const pingA = a.latency !== undefined && a.latency >= 0 ? a.latency : Number.POSITIVE_INFINITY
    const pingB = b.latency !== undefined && b.latency >= 0 ? b.latency : Number.POSITIVE_INFINITY
    if (pingA !== pingB) return pingA - pingB
    return publicScore(b) - publicScore(a)
  })
}

/**
 * Countries the Public exits picker always offers, kept exits or not: picking one with
 * too few kept exits starts a targeted search of the Android list for it. Countries with
 * kept exits are offered beside these.
 */
export const PUBLIC_EXIT_COUNTRIES = ['US', 'DE', 'NL', 'GB', 'FR', 'CA', 'CH', 'SE', 'FI', 'AT', 'PL', 'ES', 'IT', 'TR', 'AE', 'SG', 'JP', 'AU', 'BR', 'IN']
