// The SecretBox the app actually uses: Electron's safeStorage. On Windows that is DPAPI, bound
// to the signed-in user's account. Kept apart from secrets.ts so the codec and the store stay
// testable without Electron.
import { safeStorage } from 'electron'
import { unavailableBox, type SecretBox } from './secrets'

/**
 * safeStorage when it really encrypts, unavailableBox when it doesn't. On Linux the 'basic_text'
 * backend is a hardcoded password, i.e. obfuscation, so it counts as unavailable: dev runs there
 * keep plaintext instead of pretending. A real Linux keyring (gnome_libsecret, kwallet) and
 * macOS Keychain are used when present.
 */
export function electronSafeStorageBox(): SecretBox {
  try {
    if (!safeStorage.isEncryptionAvailable()) return unavailableBox
    if (process.platform === 'linux' && safeStorage.getSelectedStorageBackend() === 'basic_text') return unavailableBox
  } catch {
    return unavailableBox
  }
  return {
    available: true,
    encrypt: (plain) => safeStorage.encryptString(plain).toString('base64'),
    decrypt: (cipher) => safeStorage.decryptString(Buffer.from(cipher, 'base64'))
  }
}
