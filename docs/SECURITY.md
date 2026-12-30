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

## Residual risks (not yet hardened)

- **Storage is plaintext.** state.json holds servers, subscriptions, app
  rules and the LAN password unencrypted, and the cores' working files
  (WARP identity, generated configs) are plaintext too. Encrypting the
  sensitive fields with Windows DPAPI is planned (phase 2), with the same
  safe-migration rule as Android: replace only when the round-trip is exact,
  never delete.
- **The local proxy has no password.** The mixed SOCKS5/HTTP proxy on
  127.0.0.1:2080 accepts any local program. A per-run password is planned;
  whether it is on by default is still the owner's decision, because it
  changes behaviour for programs pointed at the port by hand.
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
- **Nothing in this fork has been tested on real Windows yet.** The build
  and typecheck pass on Linux; the installer, TUN, Per-App driver, firewall
  and DNS rules can only be verified on a Windows machine.
