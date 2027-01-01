// The SecretBox the app actually uses: Electron's safeStorage. On Windows that is DPAPI, bound
// to the signed-in user's account. Kept apart from secrets.ts so the codec and the store stay
// testable without Electron.
import { safeStorage } from 'electron'
import type { SecretBox } from './secrets'

/**
 * safeStorage when it really encrypts; unavailable (available: false) when it doesn't. On Linux the 'basic_text'
 * backend is a hardcoded password, i.e. obfuscation, so it counts as unavailable: dev runs there
 * keep plaintext instead of pretending. A real Linux keyring (gnome_libsecret, kwallet) and
 * macOS Keychain are used when present.
 */
export function electronSafeStorageBox(): SecretBox {
  // Asked every time until it says yes: the store is made before Electron's ready event, and
  // safeStorage answers "not available" until then even on Windows, where DPAPI works fine
  // once the app is ready. Caching that first no left every state.json in plaintext.
  let yes = false
  const available = (): boolean => {
    if (yes) return true
    try {
      if (!safeStorage.isEncryptionAvailable()) return false
      if (process.platform === 'linux' && safeStorage.getSelectedStorageBackend() === 'basic_text') return false
    } catch {
      return false
    }
    yes = true
    return true
  }
  return {
    get available() {
      return available()
    },
    encrypt: (plain) => safeStorage.encryptString(plain).toString('base64'),
    decrypt: (cipher) => safeStorage.decryptString(Buffer.from(cipher, 'base64'))
  }
}
