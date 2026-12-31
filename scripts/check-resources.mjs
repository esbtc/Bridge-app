// Run before every installer build (npm run dist): refuses to build when a file Bulldozer needs at
// run time is missing from resources/. scripts/fetch-core.mjs puts them there, and if a run of it
// stops halfway (bulldozer-perapp.exe needs Go, for one), the build would otherwise ship without them.
// That happened with 0.7.7 to 0.7.9: no bulldozer-perapp.exe, so Per-App said "The driver is not
// installed" even after installing it.
import { existsSync, readdirSync, statSync } from 'node:fs'
import { join } from 'node:path'

const root = join(import.meta.dirname, '..')
const needed = [
  'core/sing-box.exe',
  'xray/xray.exe',
  'aether/aether.exe',
  'aether/pt/psiphon-tunnel-core.exe',
  'tor/tor.exe',
  'tor/lyrebird.exe',
  'tor/pt_config.json',
  'tor/geoip',
  'fox/bulldozer-fox.exe',
  'fox/LICENSE',
  'perapp/bulldozer-perapp.exe',
  'perapp/install-driver.ps1',
  'perapp/WindowsPacketFilter-3.6.2.1-x64.msi.bin',
  'perapp/WindowsPacketFilter-EULA.rtf',
  'hello/bulldozer-hello.exe',
  'free/bulldozer-free.exe',
  'lantern/bulldozer-lantern.exe',
  'proton/bulldozer-proton.exe',
  'awg/bulldozer-awg.exe',
  'awg/LICENSE-MIT-amneziawg-go.txt',
  'awg/LICENSE-Apache-2.0.txt',
  'awg/SOURCE.txt',
  'ownways/masterdnsvpn.exe',
  'ownways/masterdnsvpn.toml',
  'ownways/mhrv-rs.exe',
  'ownways/Code.gs',
  'rules/geoip-ir.srs',
  'rules/geosite-ir.srs',
  'rules/geoip-ru.srs',
  'rules/geosite-category-ru.srs',
  'rules/geoip-cn.srs',
  'rules/geosite-cn.srs',
  'icon.png',
  'sni.txt'
]
const missing = needed.filter((f) => {
  const p = join(root, 'resources', f)
  return !existsSync(p) || statSync(p).size === 0
})
if (missing.length) {
  console.error(`Missing from resources/: ${missing.join(', ')}. Run: GO=<path to go.exe> npm run fetch-core`)
  process.exit(1)
}
// Everything in these folders is shipped. Go leaves the old program behind as "<name>~" when it builds over one in
// use, which made 0.9.9 about 3 MB bigger.
const stray = readdirSync(join(root, 'resources'), { recursive: true }).filter((f) => /(~|\.(bak|old|tmp|orig))$/i.test(f))
if (stray.length) {
  console.error(`Left over in resources/, delete before building: ${stray.join(', ')}`)
  process.exit(1)
}
console.log(`resources/: all ${needed.length} files Bulldozer needs are there`)
