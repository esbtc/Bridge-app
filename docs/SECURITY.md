# Bulldozer: security notes and residual risks

Bulldozer for Windows is a changed version of Bridge
(Based on Bridge by m4hdisa: https://github.com/m4hdisa/Bridge-app).
This file records what the fork has hardened so far and, honestly, what it
has not yet. It grows phase by phase; nothing here should be read as a claim
about parts that are not listed.

## What the identity phase changed

- The app no longer updates itself from upstream Bridge releases; the update
  check points at this fork's own releases (esbtc/Bridge-app), so a Bulldozer
  install cannot silently turn back into Bridge.
- Data migration from Bridge's folder (%APPDATA%\Bridge) is copy-only and
  first-run-only: the old folder is never modified or deleted.
- Leftovers from Bridge are cleaned up where Bulldozer would otherwise trip
  over them: its DNS (NRPT) rule, its Per-App and LAN firewall rules, and its
  RunOnce proxy-cleanup entry are removed alongside Bulldozer's own. The old
  TUN adapter name is still recognised as "ours", never as another VPN.
- Old share links and kits keep working: `bridge://warp`, `bridge://dns/`
  and `.bridgekit` files are still read; new ones are written as
  `bulldozer://…` and `.bulldozerkit`.

## What the security phase changed

- **Servers, subscriptions and passwords are encrypted at rest.** In
  state.json, the server list, the subscription list (their URLs carry
  tokens), the LAN password and the local proxy password are encrypted with
  Windows DPAPI through Electron's safeStorage, bound to the signed-in
  Windows account: the file copied to another PC or read under another
  account gives nothing away. Ordinary settings, app rules and VPN sites
  stay readable on purpose, so a broken file can still be inspected by hand.
  The migration follows the same rule as Android's Keystore one: plaintext
  is replaced only when the encrypted form decrypts back to exactly the
  same text; if DPAPI is unavailable the file is left untouched and the
  next start tries again; an encrypted value that can't be read (the file
  came from another PC or account) is kept verbatim, never deleted by the
  app, until the user themselves replaces that part.
- **The local proxy asks for a password by default.** The mixed SOCKS5/HTTP
  proxy on 127.0.0.1:2080 requires a generated password (user `bulldozer`)
  in Per-App, Full VPN and Proxy only modes, so other programs on the PC
  can't quietly use the VPN. The password is generated once and kept
  (encrypted, above), shown on the Dashboard and in Settings so it can be
  copied into apps pointed at the port by hand, and can be turned off or
  replaced in Settings. The Per-App driver's internal inbounds already had
  random per-run passwords.
- **Downloads follow redirect rules and size caps.** Subscriptions, the
  public config lists, the SNI list, WARP starter accounts, Tor bridge
  suggestions, the exit-location lookup and updates are fetched with at
  most five redirects, never from https down to http, with
  Authorization/Cookie/Range headers not carried to a different host, and
  with body size caps (subscriptions 8 MB, lists 16 MB). The installer
  download stops if it grows past its published size, on top of the
  existing SHA-256 check against GitHub's digest. A subscription panel on
  plain http may still redirect within http; only the downgrade is refused.


## What the Amnezia phase added

- **AmneziaWG / WireGuard configs and AmneziaVPN `vpn://` keys** (self-hosted
  offline; Free/Premium through Amnezia's API, captcha included) run in a new
  helper, `bulldozer-awg.exe` (amneziawg-go v3, the same source as the Android
  app's `libamnezia.so`), behind a local SOCKS5 port. Unlike Xray's and
  Aether's helper ports, this one asks for a user name and password made
  fresh for each launch, and the helper refuses to offer the port without
  them; the config and the `vpn://` key reach it over stdin, never argv and
  never a plaintext file in %APPDATA%.
- **Configs are checked strictly, twice.** The app (TypeScript) and the
  helper (Go) both refuse a second `[Peer]`, duplicate settings, unknown
  sections, out-of-bounds AmneziaWG settings (AWG 3's included), bad keys
  and control characters; every field built from a `vpn://` key is checked
  before it is written into a `.conf`, so a hostile key cannot inject lines
  of its own. wg-quick script keys (`PostUp`, `Table`, ...) are inert data:
  nothing executes them. The endpoint host itself is not restricted (a home
  server on the LAN is legitimate); it is resolved before TUN starts and
  pinned, or looked up by the helper with DNS-over-HTTPS first, and inside
  the relay when the tunnel runs through one.
- **Amnezia's API is asked the way the AmneziaVPN app asks it**, including
  presenting as AmneziaVPN on Android (`os_version: "android"`), for behaviour
  parity with the Android app. The legacy (config_version 1) endpoint from
  the key is treated as hostile: https only, no userinfo, and only public
  addresses are dialled, so a key cannot make Bulldozer call something on
  the LAN. Gateway proxy-list URLs are tightened beyond Android: https only,
  no userinfo, no localhost or private hosts. The original `vpn://` key is
  not stored; a generated private key exists in memory during a captcha and
  then only inside the stored server. A persistent `installation_uuid` is
  sent to Amnezia, as its app sends its own; it is kept in plain settings.
- **The `awg://` link is a bearer secret.** A config is stored as
  `awg://<base64url of the .conf>#<name>` among the servers, so it is
  DPAPI-encrypted at rest with them — and copying the link, or exporting a
  kit for yourself, shares the private key. The add dialog and the server
  row say so. The friends kit never contains your own servers.
- **Leftovers and loops.** `bulldozer-awg.exe` is in the startup
  leftover-engine cleanup (the fox and Proton helpers, missing before, were
  added too), in sing-box's process-bypass list and in the Per-App driver's
  exclusions, so its UDP never enters its own TUN. Through a relay, the
  tunnel needs UDP; a relay that cannot carry it is refused with the reason
  instead of looking dead. There is no fake TCP ping for these UDP servers:
  latency is measured through a real tunnel or not at all.

## What the public-exit and IP-quality phase added

- **Public exits are relayed by default.** With no relay choice made, a
  public exit connects inside free WARP, as on Android, so its unknown
  operator sees Cloudflare's address instead of this computer's. Going
  straight is possible only as an explicit choice: "Straight" for that
  config, or for all configs under "Your configs go through" (stored as
  `none`, distinct from "no choice"). Any other relay the user picks is
  used as picked.

- **The public pool has anti-flood caps and a list guard.** From the public
  lists, at most 4 configs from one host and 8 from one subnet (/24, or IPv6
  /64) are ever taken, at most 2 kept exits leave from one subnet, and a
  fresh download replaces the kept configs only when it still holds at
  least 50 usable configs and at least a quarter of the last good
  download's usable count. A truncated or replaced answer therefore can't
  wipe out the configs already kept. Private, loopback, link-local,
  multicast and IPv4-mapped forms of them, and localhost/.lan/.local/
  .internal names, are refused as before, mapped forms included.
- **Pool IP scores are self-reported, and labelled so.** A public config's
  quick IP score comes from ip-api.com asked through the exit itself over
  plain HTTP (its free plan has no https), so the exit can lie about who
  it is. The screen says "self-reported by the exit", and ranking uses
  only broad bands (80+, 50+, under 50, unknown last) with the locally
  measured ping inside the band, so faking a perfect score wins no fixed
  place. Which configs are kept at all is still decided by Bulldozer's own
  measured speed, steadiness and sites opened, which the exit cannot fake.
- **Favorite exits are pinned exactly.** Starring a public config or one of
  your own keeps the whole config (encrypted in state.json with the
  servers); connecting uses exactly it, a public-list refresh never drops
  it, and slowness alone never moves off it. A free way's settings are
  kept instead and its exit address may differ; the screen says so. One
  starred over 14 days ago shows a hint that its address and score may
  have changed.
- **IP quality is checked through the exit itself.** For every way's exit,
  Bulldozer asks keyless public sources (ip-api.com, proxycheck.io,
  ip2location.io, StopForumSpam, DNS blocklists over DNS-over-HTTPS,
  RIPEstat, PeeringDB) from the exit's address, so the exit address is
  what those services learn — the same disclosure any site you open makes,
  and the reason the check runs only while connected. The score follows
  ipcheck.ing's published method (network type, anonymity, abuse, ASN
  neighbourhood, ASN-geo match); it is Bulldozer's own reimplementation,
  not ipcheck.ing's server score. A source that doesn't answer is left
  out and shown as unavailable, never guessed. Optional free keys the
  user brings (ipapi.is, IPQualityScore, Scamalytics, IP2Location.io) are
  kept encrypted in state.json and sent only to their own service, in a
  header over https — except Scamalytics, which takes its key in the
  address, also over https. Reports are cached per exit address for six
  hours in state.json (plain, like other settings: an exit address and
  what sources said about it).
- **ipcheck.ing opens in Bulldozer's own window, through the tunnel only.**
  The window has a session of its own whose proxy is the connection's own
  password-protected local port (a fresh password per connection, loopback
  only, always routed to the VPN). There is no direct fallback: with the
  tunnel down the session proxy points at a dead port and the page does
  not load. Navigation is limited to ipcheck.ing and its sign-in (the
  Firebase popup opens in a second window on the same session, opener
  kept); requests to loopback, private or link-local addresses and
  non-web schemes are refused; the proxy password is given only to that
  exact local proxy and only so often; no permission (camera, microphone,
  location, notifications) is granted; the user agent doesn't call the
  window Electron. Cookies and storage are kept in that session for the
  user's own sign-in, and "Sign out of ipcheck.ing and clear its data" on
  the Dashboard wipes them. The score read off the page follows the
  current exit's address, and the public exit in use is held while the
  window is open. Nothing is fetched until the user opens the window, and
  each check spends the user's own free ipcheck.ing quota.
- **WebRTC in that window.** Chromium is told never to send WebRTC UDP
  outside the proxy (`disable_non_proxied_udp`, for the whole app), and
  the RTC constructors are removed before page scripts through the
  session's preload script. That is the honest Electron equivalent of
  Android's document-start injection, not the identical guarantee: a page
  script that somehow ran before the preload still could not send UDP
  direct, because of the policy, but Bulldozer does not claim the
  constructors are unreachable in every frame in every Chromium version.
  Client-hint brands (Sec-CH-UA) are Chromium's own and are not rewritten;
  Android rewrites "Android WebView" to "Google Chrome", and Google may
  still refuse sign-in in this window — GitHub sign-in is the fallback,
  and the window says so when Google's page opens.


## What the kill-switch, boot and sounds phase added

- **Kill switch (off by default, offered once after the first connection
  that works).** While connecting, switching, or bringing a dropped tunnel
  back, Windows Firewall holds traffic back so it cannot fall back to the
  PC's own network, and Bulldozer reconnects by itself with a growing
  pause until it works. Only the user's own Disconnect, or turning the
  kill switch off, lets go; a first connect that fails before it was ever
  up lets go too, so the error is seen instead of a mysteriously offline
  PC. A block rule beats an allow rule in Windows Firewall, so the block
  is the profiles' default outbound action set to Block, with allow rules
  for Bulldozer's own engines and for DHCP. The profiles' original actions
  are saved in the data folder before anything changes and restored
  exactly on release; a watchdog process restores them if Bulldozer dies
  while blocking, and a later start removes a leftover block. Coverage is
  stated in Settings: Full VPN, Per-App through the adapter, System Proxy
  and Proxy only hold every program except Bulldozer itself (in the proxy
  modes that includes apps that ignore the proxy, which are direct by
  design while connected); Per-App through its driver holds only the VPN
  apps by program, and sites-on-VPN are not covered there. It needs
  administrator rights; without them, or with another VPN tool active
  (which Bulldozer does not fight), it does not block and says so on the
  Dashboard, in a notification and in the log — it never claims traffic
  is held when it is not. Honest limits: while the tunnel is up the block
  is down and the tunnel itself carries traffic, so a core crash leaves a
  short window (the cleanup) before the block is back; Bulldozer's own
  program is allowed out while blocking, because subscriptions and APIs
  are fetched by it; and a user who had already set a profile to Block
  keeps Block after release, by design.
- **Boot behaviour.** Connect records the intention (`wantConnected`,
  kept plain in state.json), Disconnect clears it. Turning the kill switch
  on also turns on Start with Windows (the current user's Run key, with
  `--boot`, hidden in the tray); it can be turned off again on its own.
  At a start where the kill switch is on and the intention stands —
  after a restart, or after Bulldozer was quit while connected (quitting
  is not Disconnect) — the block goes up first and Bulldozer reconnects.
  Without administrator rights it cannot do either: it notifies, lets go
  and clears the intention, so it does not block the PC and fail again at
  every boot. Honest limit: the Run key runs at sign-in, so between
  Windows starting and the user signing in nothing of Bulldozer's runs;
  if the PC shut down while the block was up, the firewall policy itself
  persists across the reboot and covers that gap, but if it shut down
  while connected (block down, tunnel carrying), that pre-sign-in gap is
  open. There is no service and no pre-login component.
- **Connection sounds (on by default).** Two short soft tones, rising for
  connected and falling for disconnected, synthesized in code (no audio
  files shipped), played at the Windows volume, with a Settings switch.

## Residual risks (not yet hardened)

- **The cores' working files are still plaintext.** While connected,
  sing-box's generated config (which contains the server credentials and
  the local proxy password), the WARP identity and similar files under the
  data folder are unencrypted, as on Android. DPAPI protects state.json at
  rest; it does not protect against a program already running as the same
  Windows user, which could also ask DPAPI to decrypt.
- **System Proxy mode has no proxy password.** Windows' proxy settings
  cannot carry a username and password, so in that mode the loopback proxy
  stays open to programs on this PC. Settings and the connect log say so.
  Every other mode asks for the password unless the user turned it off.
- **Some network calls are not under the download rules.** API calls to a
  known service (Cloudflare, Firefox, Proton, DNS-over-HTTPS) and loopback
  calls to Bulldozer's own cores use the platform fetch directly; the
  redirect and size rules above cover subscriptions, lists and updates.
- **The kill switch is off until asked for.** It is offered once after the
  first connection that works and can be turned on in Settings; until
  then, if the tunnel drops, traffic can leave directly (strict_route
  still blocks DNS leaks). Its firewall rules, boot reconnect and sounds
  have not been tested on real Windows yet.
- **External lists still come from upstream.** The SNI list, the public
  config lists and the WARP starter accounts are fetched from m4hdisa's
  Bridge-sni and Bridge-configs repositories. They are treated as hostile
  input and filtered and tested on the user's network, but their source is
  not yet this fork's own.
- **Discord Rich Presence still uses upstream's Discord application**, so
  Discord shows the name "Bridge". It never shows the server name or IP.
  A Bulldozer Discord application (or removing the feature) is pending the
  owner's decision.
- **Nothing in this fork has been tested on real Windows yet.** The build,
  typecheck and offline tests pass on Linux; DPAPI behaviour, the
  installer, TUN, Per-App driver, firewall and DNS rules can only be
  verified on a Windows machine. The AmneziaWG helper cross-compiles for
  Windows and its offline tests pass, but no real Amnezia server or
  Free/Premium key has been tried yet, and its loopback tunnel test does
  not pass on the Linux build VM (it fails the same way for the Android
  source there). The ipcheck.ing window, its sign-in popup and the IP
  quality sources, the kill-switch firewall block, the boot reconnect and the connection sounds have likewise not been tried live: the rules, parsing
  and scoring are covered by offline tests with scripted answers, and no
  one's account was used to test sign-in.
