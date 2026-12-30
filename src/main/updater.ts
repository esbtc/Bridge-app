// Checks GitHub Releases for a newer Bulldozer and installs it when the user asks.
import { spawn } from 'node:child_process'
import { app } from 'electron'
import type { UpdateStatus } from '../shared/types'
import { isNewer } from '../shared/version'
import type { Fetcher } from './download'
import { readTextCapped } from './safefetch'

const REPO = 'esbtc/Bridge-app'

interface GithubRelease {
  tag_name: string
  name?: string
  body?: string
  html_url: string
  draft?: boolean
  prerelease?: boolean
  assets: { name: string; browser_download_url: string; size: number; digest?: string | null }[]
}

export interface Release {
  version: string
  title: string
  notes: string
  pageUrl: string
  installerUrl?: string
  size?: number
  /** What GitHub worked out itself when the file was uploaded. */
  sha256?: string
}

/** The latest release, asked over `get`. */
export async function latestRelease(get: Fetcher): Promise<Release> {
  const res = await get(`https://api.github.com/repos/${REPO}/releases/latest`, {
    headers: { Accept: 'application/vnd.github+json', 'User-Agent': `Bulldozer/${app.getVersion()}` }
  })
  if (!res.ok) throw new Error(`GitHub answered HTTP ${res.status}`)
  const r = JSON.parse(await readTextCapped(res, 1024 * 1024)) as GithubRelease
  const version = r.tag_name.replace(/^v/, '')
  // Bulldozer Setup installs silently too (/S); releases before 0.6.11 also had Bulldozer-Update-<version>.exe.
  const asset = r.assets.find((a) => /^Bulldozer[ .]Setup.*\.exe$/i.test(a.name)) ?? r.assets.find((a) => /\.exe$/i.test(a.name))
  return {
    version,
    title: r.name || `Bulldozer ${version}`,
    notes: r.body || '',
    pageUrl: r.html_url,
    installerUrl: asset?.browser_download_url,
    size: asset?.size,
    sha256: asset?.digest?.match(/^sha256:([0-9a-f]{64})$/i)?.[1]
  }
}

/** Asks GitHub for the latest release. Returns the update when it is newer than this build. */
export async function checkForUpdate(get: Fetcher, current = app.getVersion()): Promise<UpdateStatus> {
  const update = await latestRelease(get)
  return { state: isNewer(update.version, current) ? 'available' : 'latest', current, checkedAt: Date.now(), ...(isNewer(update.version, current) ? { update } : {}) }
}

/**
 * Runs the installer silently over the current install and starts Bulldozer again afterwards
 * (electron-builder's NSIS supports /S and --force-run). The caller quits the app right after.
 */
export function runInstaller(file: string): void {
  spawn(file, ['/S', '--force-run'], { detached: true, stdio: 'ignore' }).unref()
}
