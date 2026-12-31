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
- **No kill switch yet.** strict_route blocks DNS leaks, but if the tunnel
  drops, traffic can leave directly. A firewall-based kill switch with
  boot behaviour is planned (phase 6) and needs testing on real Windows.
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
  source there).
