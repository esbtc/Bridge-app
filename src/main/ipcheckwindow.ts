// ipcheck.ing itself, in a Bulldozer window, through the active tunnel only — as on Android
// (ui/IpCheckingScreen). The window has a session of its own whose proxy is the connection's
// own password-protected local port (see BuildOptions.ipcheck in config.ts), so the site
// checks the exit's address. There is no direct fallback: with the tunnel down the session
// proxy points at a dead port and the page simply doesn't load. Cookies and storage are kept
// in that session for the user's own sign-in (their free quota), and "Sign out & clear data"
// wipes them. Nothing is fetched until the user opens the window.
//
// Hardening, mirroring Android's WebView: WebRTC is removed before page scripts (session
// preload) and Chromium is told never to send WebRTC UDP outside the proxy; navigation is
// limited to ipcheck.ing and its sign-in (Firebase popup in a second window, same session,
// opener kept); requests to loopback/private addresses are refused; the proxy password is
// given only to the exact local proxy, and only so often; the user agent doesn't call the
// window Electron. Where Electron differs from Android's WebView, docs/SECURITY.md says so.
import { BrowserWindow, session, type Session, type WebContents } from 'electron'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  chromeUserAgent,
  IPCHECK_HOME,
  isAllowedIpcheckPage,
  isBlockedIpcheckTarget,
  isGoogleSignIn,
  isOwnIpcheckProxy,
  isSignInHost,
  NO_WEBRTC_JS,
  parseIpcheckScore,
  ProxyAsks,
  READ_TEXT_JS
} from '../shared/ipchecking'

export interface IpcheckProxy {
  port: number
  user: string
  password: string
}

export interface IpcheckWindowDeps {
  /** Folder for the generated preload script (the app's data folder). */
  dataDir: string
  parent: () => BrowserWindow | undefined
  fa: () => boolean
  /** The connection's own local proxy, while connected. */
  proxy: () => IpcheckProxy | undefined
  /** The current exit's address, for the score readback to follow. */
  exitIp: () => string | undefined
  /** ipcheck.ing's own score for this exit address, read off its page. */
  onScore: (ip: string, score: number) => void
  log: (text: string, level?: 'info' | 'warn') => void
}

const PARTITION = 'persist:bulldozer-ipcheck'
const PRELOAD_ID = 'bulldozer-ipcheck-no-webrtc'
/** Where the session proxy points while the tunnel is down: the discard port, so nothing loads direct. */
const DEAD_PROXY = 'http://127.0.0.1:9'

export class IpcheckWindow {
  private win?: BrowserWindow
  private ses?: Session
  private sessionReady = false
  private asks = new ProxyAsks()
  private poll?: NodeJS.Timeout
  private lastScore?: { ip: string; score: number }
  private lastExitIp?: string
  private lastProxyPort?: number
  private notedFailures = new Set<string>()
  private googleHinted = false

  constructor(private deps: IpcheckWindowDeps) {}

  isOpen(): boolean {
    return !!this.win && !this.win.isDestroyed()
  }

  private texts() {
    return this.deps.fa()
      ? {
          title: 'بررسی خروجی در ipcheck.ing',
          signIn: 'ورود به ipcheck.ing',
          googleHint: 'گوگل گاهی ورود در پنجره‌ی داخل برنامه را رد می‌کند؛ ورود با GitHub معمولاً کار می‌کند.',
          failed: (host: string) => `درخواست ورود به ${host} نرسید`
        }
      : {
          title: 'Check this exit on ipcheck.ing',
          signIn: 'Sign in to ipcheck.ing',
          googleHint: "Google sometimes refuses sign-in inside an app's window; GitHub sign-in usually works.",
          failed: (host: string) => `A sign-in request to ${host} didn't get through`
        }
  }

  /** The window's session, set up once: proxy, WebRTC removal, request rules, permissions. */
  private async ensureSession(): Promise<Session> {
    const ses = session.fromPartition(PARTITION)
    this.ses = ses
    if (this.sessionReady) return ses
    this.sessionReady = true
    ses.setUserAgent(chromeUserAgent(ses.getUserAgent()))
    // No permission is ever granted in this window: no camera, microphone, location, notifications.
    ses.setPermissionRequestHandler((_wc, _permission, callback) => callback(false))
    ses.setPermissionCheckHandler(() => false)
    // WebRTC removed before page scripts, in every frame including the sign-in popup. The
    // preload runs in its own world; webFrame runs the removal in the page's world.
    try {
      const preloadPath = join(this.deps.dataDir, 'ipcheck-preload.js')
      writeFileSync(
        preloadPath,
        `const { webFrame } = require('electron')\nwebFrame.executeJavaScript(${JSON.stringify(NO_WEBRTC_JS)}).catch(() => undefined)\n`
      )
      if (!ses.getPreloadScripts().some((s) => s.id === PRELOAD_ID)) ses.registerPreloadScript({ type: 'frame', id: PRELOAD_ID, filePath: preloadPath })
    } catch (e) {
      this.deps.log(`ipcheck.ing: could not set up the WebRTC removal (${e instanceof Error ? e.message : e}); the no-direct-UDP policy still applies`, 'warn')
    }
    ses.webRequest.onBeforeRequest((details, callback) => {
      // The page must not reach this PC or the local network, whatever it asks for.
      callback({ cancel: isBlockedIpcheckTarget(details.url) })
    })
    ses.webRequest.onErrorOccurred((details) => {
      if (!isSignInHost(details.url)) return
      let host = '?'
      try {
        host = new URL(details.url).hostname
      } catch {
        // Keep '?'.
      }
      const line = `${host} (${details.error})`
      if (this.notedFailures.has(line)) return
      this.notedFailures.add(line)
      this.deps.log(`ipcheck.ing sign-in: a request to ${line} didn't get through`, 'warn')
      this.banner(this.texts().failed(host))
    })
    return ses
  }

  /** Points the session at the connection's proxy, or at a dead port when there is none. */
  private async applyProxy(): Promise<void> {
    const ses = await this.ensureSession()
    const proxy = this.deps.proxy()
    await ses.setProxy({
      proxyRules: proxy ? `http://127.0.0.1:${proxy.port}` : DEAD_PROXY,
      // Chromium would otherwise bypass the proxy for loopback; the page gets no such shortcut.
      proxyBypassRules: '<-loopback>'
    })
    await ses.closeAllConnections().catch(() => undefined)
    this.lastProxyPort = proxy?.port
  }

  /** Opens the window (or brings it forward), through the tunnel in use. Throws when not connected. */
  async open(): Promise<void> {
    if (!this.deps.proxy()) throw new Error('Connect first: ipcheck.ing is checked through the tunnel, so it shows the exit in use')
    await this.applyProxy()
    this.lastExitIp = this.deps.exitIp()
    if (this.isOpen()) {
      this.win!.show()
      this.win!.focus()
      this.win!.webContents.reload()
      return
    }
    const parent = this.deps.parent()
    const win = new BrowserWindow({
      width: 980,
      height: 760,
      minWidth: 640,
      minHeight: 520,
      parent: parent && !parent.isDestroyed() ? parent : undefined,
      title: this.texts().title,
      autoHideMenuBar: true,
      backgroundColor: '#17171a',
      webPreferences: { session: this.ses, sandbox: true, contextIsolation: true, nodeIntegration: false, devTools: false }
    })
    this.win = win
    win.on('page-title-updated', (e) => e.preventDefault())
    this.attach(win)
    win.on('closed', () => {
      if (this.win === win) this.win = undefined
      this.stopPolling()
    })
    this.startPolling()
    await win.loadURL(IPCHECK_HOME).catch(() => undefined)
  }

  /** Sign out & clear data: the window closes and its cookies, storage and cache are wiped. */
  async clearData(): Promise<void> {
    const ses = await this.ensureSession()
    if (this.isOpen()) this.win!.close()
    this.stopPolling()
    await ses.clearStorageData().catch(() => undefined)
    await ses.clearCache().catch(() => undefined)
    await ses.clearAuthCache().catch(() => undefined)
    this.lastScore = undefined
    this.notedFailures.clear()
    this.deps.log('ipcheck.ing: signed out and its data cleared')
  }

  /**
   * The connection changed under the open window: a new proxy (reconnect, another server)
   * is applied and the page loaded again so the score follows the current exit; no proxy
   * means the dead port, so the page can't fall back to the PC's own line.
   */
  async tunnelChanged(): Promise<void> {
    if (!this.isOpen()) return
    const proxy = this.deps.proxy()
    if (proxy?.port === this.lastProxyPort && this.deps.exitIp() === this.lastExitIp) return
    await this.applyProxy()
    this.lastExitIp = this.deps.exitIp()
    if (!this.isOpen()) return
    if (proxy) this.win!.webContents.reload()
    else this.win!.webContents.stop()
  }

  /** Navigation, popups and the proxy password, for the main window and its sign-in popup alike. */
  private attach(win: BrowserWindow): void {
    const wc: WebContents = win.webContents
    const guard = (e: Electron.Event, url: string) => {
      if (isAllowedIpcheckPage(url)) {
        if (isGoogleSignIn(url) && !this.googleHinted) {
          this.googleHinted = true
          this.banner(this.texts().googleHint)
        }
        return
      }
      e.preventDefault()
      this.deps.log(`ipcheck.ing: a page outside ipcheck.ing and its sign-in was refused (${safeHost(url)})`, 'warn')
    }
    wc.on('will-navigate', guard)
    wc.on('will-redirect', guard)
    wc.setWindowOpenHandler(({ url }) => {
      if (!isAllowedIpcheckPage(url)) {
        this.deps.log(`ipcheck.ing: a window outside ipcheck.ing and its sign-in was refused (${safeHost(url)})`, 'warn')
        return { action: 'deny' }
      }
      // The Firebase sign-in popup: a second window on the same session (same tunnel, same
      // cookies), opener kept so it can hand the sign-in back to the page.
      return {
        action: 'allow',
        overrideBrowserWindowOptions: {
          width: 520,
          height: 720,
          title: this.texts().signIn,
          autoHideMenuBar: true,
          webPreferences: { session: this.ses, sandbox: true, contextIsolation: true, nodeIntegration: false, devTools: false }
        }
      }
    })
    wc.on('did-create-window', (popup) => {
      popup.on('page-title-updated', (e) => e.preventDefault())
      this.attach(popup)
    })
    // The proxy password, only to the exact local proxy of this connection, and not endlessly.
    wc.on('login', (e, _request, authInfo, callback) => {
      const proxy = this.deps.proxy()
      if (authInfo.isProxy && proxy && isOwnIpcheckProxy(authInfo.host, authInfo.port, proxy.port) && this.asks.allow(Date.now())) {
        e.preventDefault()
        callback(proxy.user, proxy.password)
      } else {
        callback()
      }
    })
    wc.on('frame-created', (_e, { frame }) => {
      if (frame) void frame.executeJavaScript(NO_WEBRTC_JS).catch(() => undefined)
    })
  }

  /** A note at the top of the page, in Bulldozer's words, for a failed sign-in request or the Google hint. */
  private banner(text: string): void {
    if (!this.isOpen()) return
    const js = `(function(){try{var id='bulldozer-ipcheck-note';var el=document.getElementById(id);if(!el){el=document.createElement('div');el.id=id;el.style.cssText='position:fixed;top:0;left:0;right:0;z-index:2147483647;background:#7c2d12;color:#fff;padding:8px 12px;font:13px sans-serif;text-align:center';document.body.appendChild(el);}el.textContent=${JSON.stringify(text)};}catch(e){}})()`
    void this.win!.webContents.executeJavaScript(js).catch(() => undefined)
  }

  /** Reads the page's score every couple of seconds; it follows the current exit's address. */
  private startPolling(): void {
    this.stopPolling()
    this.poll = setInterval(() => {
      if (!this.isOpen()) return this.stopPolling()
      void this.tunnelChanged()
      const ip = this.deps.exitIp()
      if (!ip) return
      void this.win!.webContents
        .executeJavaScript(READ_TEXT_JS)
        .then((text: unknown) => {
          if (typeof text !== 'string' || !text) return
          const score = parseIpcheckScore(text, ip)
          if (score === undefined) return
          if (this.lastScore?.ip === ip && this.lastScore.score === score) return
          this.lastScore = { ip, score }
          this.deps.log(`ipcheck.ing: its own IP Quality for ${ip} is ${score}/100`)
          this.deps.onScore(ip, score)
        })
        .catch(() => undefined)
    }, 2000)
  }

  private stopPolling(): void {
    if (this.poll) clearInterval(this.poll)
    this.poll = undefined
  }
}

function safeHost(url: string): string {
  try {
    return new URL(url).hostname
  } catch {
    return 'an unreadable address'
  }
}
