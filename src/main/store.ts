// Persists app state (servers, subscriptions, app rules, settings) as JSON in the user data folder.
// The sensitive parts — servers, subscriptions, favorites and the passwords in settings — are encrypted at
// rest when a SecretBox is given (DPAPI on Windows, see secrets.ts); everything else stays readable.
import { randomUUID } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'
import type { AppState, Settings } from '../shared/types'
import { decodeField, encodeField, isEncryptedField, unavailableBox, type SecretBox } from './secrets'
import { isWarp, isWarpConfig } from './warp'
import { newWayServer } from './ways'

/** Settings that hold a secret and are encrypted inside the otherwise readable settings. */
const SECRET_SETTINGS = ['lanPassword', 'localProxyPassword', 'ipKeys'] as const

export const DEFAULT_SETTINGS: Settings = {
  mode: 'per-app',
  bypassIran: true,
  bypassRussia: false,
  bypassChina: false,
  mixedPort: 2080,
  lanShare: false,
  lanPassword: '',
  localProxyAuth: true,
  localProxyPassword: '',
  testUrl: 'https://www.gstatic.com/generate_204',
  strictRoute: true,
  dnsMode: 'fakeip',
  tunStack: 'mixed',
  tunMtu: 0,
  logLevel: 'info',
  autoPing: true,
  cutoffWays: false,
  autoServer: false,
  showInDiscord: false,
  discordClientId: '',
  language: 'en',
  buttonStyle: 'dashboard',
  warpPsiphon: '',
  through: '',
  amneziaInstallationId: '',
  ipKeys: { ipapiIs: '', ipqs: '', scamalytics: '', ip2location: '' },
  killSwitch: false,
  killOffered: false,
  autoStart: false,
  connectionSounds: true,
  publicExitCountry: '',
  publicExitMode: false,
  professionalPath: true,
  settingsVersion: 6
}

export class Store {
  state: AppState
  /** Whether sensitive fields are being encrypted (DPAPI on Windows); false leaves plaintext.
   * Asked live: the box may only start working once Electron is ready (see safestorage.ts). */
  get encryptionAvailable(): boolean {
    return this.box.available
  }
  /** Encrypted values that couldn't be read, kept verbatim until the user replaces that part. */
  private unreadable = new Map<string, unknown>()
  /** Plaintext sensitive fields were found while encryption works: rewrite the file once. */
  private migrate = false

  constructor(
    private file: string,
    private box: SecretBox = unavailableBox
  ) {
    this.state = this.load()
    if (this.migrate) {
      try {
        this.save()
      } catch {
        // The plaintext file is untouched; the next start tries again.
      }
    }
  }

  /** One sensitive field from the file; an unreadable encrypted value is kept, never dropped. */
  private decodeSecret(key: string, raw: unknown): unknown {
    const decoded = decodeField(raw, this.box)
    if (!decoded.ok) {
      this.unreadable.set(key, raw)
      return undefined
    }
    if (this.box.available && raw !== undefined && raw !== '' && !isEncryptedField(raw)) this.migrate = true
    return decoded.value
  }

  private load(): AppState {
    const empty: AppState = { servers: [], subscriptions: [], favorites: [], appRules: [], settings: { ...DEFAULT_SETTINGS } }
    if (!existsSync(this.file)) return empty
    try {
      const saved = JSON.parse(readFileSync(this.file, 'utf8')) as Record<string, unknown>
      const savedServers = this.decodeSecret('servers', saved.servers ?? [])
      const savedSubscriptions = this.decodeSecret('subscriptions', saved.subscriptions ?? [])
      const savedFavorites = this.decodeSecret('favorites', saved.favorites ?? [])
      const savedSettings = (saved.settings ?? {}) as Record<string, unknown>
      // Only keep known settings, so options removed in newer versions disappear.
      const settings = { ...DEFAULT_SETTINGS }
      for (const key of Object.keys(DEFAULT_SETTINGS) as (keyof Settings)[]) {
        if (savedSettings[key] !== undefined) Object.assign(settings, { [key]: savedSettings[key] })
      }
      for (const key of SECRET_SETTINGS) {
        const value = this.decodeSecret(`settings.${key}`, savedSettings[key] ?? (key === 'ipKeys' ? { ...DEFAULT_SETTINGS.ipKeys } : ''))
        if (key === 'ipKeys') {
          const keys = (value ?? {}) as Record<string, unknown>
          settings.ipKeys = {
            ipapiIs: typeof keys.ipapiIs === 'string' ? keys.ipapiIs : '',
            ipqs: typeof keys.ipqs === 'string' ? keys.ipqs : '',
            scamalytics: typeof keys.scamalytics === 'string' ? keys.scamalytics : '',
            ip2location: typeof keys.ip2location === 'string' ? keys.ip2location : ''
          }
        } else {
          settings[key] = typeof value === 'string' ? value : ''
        }
      }
      // Until 0.4.14 the defaults suited a PC with another VPN or game tool open. Settings saved
      // then mostly hold those old defaults, so they move once to the new ones. Home offers the
      // way back when such a tool is active.
      const version = typeof savedSettings.settingsVersion === 'number' ? savedSettings.settingsVersion : 1
      if (version < 2) {
        settings.dnsMode = DEFAULT_SETTINGS.dnsMode
        settings.strictRoute = DEFAULT_SETTINGS.strictRoute
      }
      // 0.7.6 turned the Discord activity on once for everyone. Bulldozer no longer ships an
      // upstream Discord application id (it showed "Bridge"), so it goes off once, for everyone,
      // until the user puts in their own id and turns it on.
      if (version < 5) settings.showInDiscord = false
      // Professional mode in the Connection path used to be a switch that forgot itself on
      // every start, off each time. It is a setting now, on by default; whoever never had
      // the setting gets it on, and an explicit choice saved later is kept as saved.
      if (version < 6 && savedSettings.professionalPath === undefined) settings.professionalPath = true
      settings.settingsVersion = DEFAULT_SETTINGS.settingsVersion
      // The "Via EZConnect" server of the 0.4.7 test builds was removed again.
      const servers = (Array.isArray(savedServers) ? (savedServers as AppState['servers']) : []).filter((s) => !(s as { otherVpn?: boolean }).otherVpn)
      const subscriptions = Array.isArray(savedSubscriptions) ? (savedSubscriptions as AppState['subscriptions']) : []
      let selectedServerId = servers.some((s) => s.id === saved.selectedServerId) ? (saved.selectedServerId as string) : undefined
      if (version < 4) {
        // Until 0.9.0 Psiphon was a location of Free WARP; now it is a network of its own, carried by
        // WARP or whatever else gets it there. Whoever used it keeps it, with the same country.
        const choice = settings.warpPsiphon
        if (choice === 'auto' || (choice && choice !== 'IR' && /^[A-Z]{2}$/.test(choice))) {
          const psiphon = servers.find((s) => s.protocol === 'psiphon') ?? newWayServer(randomUUID(), [{ kind: 'psiphon', location: choice === 'auto' ? undefined : choice }], 'auto')
          if (!servers.includes(psiphon)) servers.unshift(psiphon)
          if (servers.some((s) => s.id === selectedServerId && isWarp(s) && !isWarpConfig(s))) selectedServerId = psiphon.id
          settings.warpPsiphon = ''
        }
        for (const s of servers) if (s.protocol === 'chain') s.name = s.server = 'Advanced connection'
      }
      // "Free, auto" was renamed "Auto connection" after 0.9.16.
      for (const s of servers) if (s.protocol === 'autofree' && s.name === 'Free, auto') s.name = s.server = 'Auto connection'
      const favorites = Array.isArray(savedFavorites) ? (savedFavorites as AppState['favorites']) : []
      const { servers: _servers, subscriptions: _subscriptions, favorites: _favorites, settings: _settings, ...rest } = saved
      return { ...empty, ...(rest as Partial<AppState>), servers, subscriptions, favorites, selectedServerId, settings }
    } catch {
      // Keep the broken file for inspection and start fresh.
      renameSync(this.file, this.file + '.broken')
      return empty
    }
  }

  /** One sensitive field for the file; a kept unreadable value survives until it is replaced. */
  private encodeSecret(key: string, value: unknown): unknown {
    if (this.unreadable.has(key)) {
      const empty = value === '' || (Array.isArray(value) && value.length === 0) || (value !== null && typeof value === 'object' && Object.values(value).every((v) => v === ''))
      if (empty) return this.unreadable.get(key)
      // The user put something new where the unreadable value was; theirs wins from now on.
      this.unreadable.delete(key)
    }
    return encodeField(value, this.box)
  }

  save(): void {
    mkdirSync(dirname(this.file), { recursive: true })
    const settings: Record<string, unknown> = { ...this.state.settings }
    for (const key of SECRET_SETTINGS) settings[key] = this.encodeSecret(`settings.${key}`, this.state.settings[key])
    const out = {
      ...this.state,
      servers: this.encodeSecret('servers', this.state.servers),
      subscriptions: this.encodeSecret('subscriptions', this.state.subscriptions),
      favorites: this.encodeSecret('favorites', this.state.favorites ?? []),
      settings
    }
    const tmp = this.file + '.tmp'
    writeFileSync(tmp, JSON.stringify(out, null, 2))
    renameSync(tmp, this.file)
  }

  /**
   * Called once Electron is ready, when DPAPI starts answering: re-reads the file so encrypted
   * fields that couldn't be read at construction come back, and plaintext secrets found in the
   * file are rewritten encrypted. A no-op when encryption is still unavailable.
   *
   * The behaviour is deliberate and pinned by scripts/securitytest.ts; do not "fix" it
   * piecemeal:
   * - Still unavailable: nothing is read, written or forgotten — the state loaded at
   *   construction stands and the file is byte-for-byte untouched, so the next start
   *   tries again.
   * - Available: the in-memory state is replaced wholesale by what the file holds. That
   *   is why this is called once, at ready, before the user can change anything: a change
   *   made in memory but not yet saved would be discarded in the file's favour. (Changes
   *   go through update(), which saves, so in practice there is nothing unsaved to lose.)
   * - Values that still can't be read (another account's DPAPI, a copied file) are kept
   *   verbatim through the reload and the save that follows, exactly as at construction:
   *   clearing `unreadable` first only means they are judged again with the now-working
   *   box, not that they are dropped.
   * - The save at the end is what rewrites plaintext secrets encrypted; if it fails, the
   *   file is untouched and the next save (or start) tries again.
   * - Calling it again once encryption works is harmless: it reloads and re-saves the
   *   same state.
   */
  refreshEncryption(): void {
    if (!this.box.available) return
    this.unreadable.clear()
    this.migrate = false
    this.state = this.load()
    try {
      this.save()
    } catch {
      // The file is untouched; the next save tries again.
    }
  }

  update(fn: (s: AppState) => void): void {
    fn(this.state)
    this.save()
  }
}
