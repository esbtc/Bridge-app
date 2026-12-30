// Encrypting the sensitive parts of state.json at rest: server configs, subscription URLs and
// passwords. On Windows the box is DPAPI through Electron's safeStorage (see safestorage.ts),
// tied to the user's Windows account: the file alone, copied elsewhere, gives nothing away. The
// rest of state.json (settings, app rules, sites) stays readable on purpose, so a broken file
// can still be inspected and repaired by hand.
//
// The migration rule, same as Android's Keystore one: plaintext is replaced only when the
// encrypted form decrypts back to exactly the same text. If encryption is unavailable or fails,
// the file is left exactly as it was and the next run tries again. An encrypted value that can't
// be read (the file came from another PC or another Windows account) is kept as it is, never
// deleted by the app; it is only replaced when the user themselves puts something new in its place.

export interface SecretBox {
  available: boolean
  /** Plain text in, opaque text out. Throws when it can't. */
  encrypt(plain: string): string
  decrypt(cipher: string): string
}

/** No encryption: everything stays plaintext, exactly as before this existed. */
export const unavailableBox: SecretBox = {
  available: false,
  encrypt: () => {
    throw new Error('encryption is not available')
  },
  decrypt: () => {
    throw new Error('encryption is not available')
  }
}

const PREFIX = 'enc:v1:'

export const isEncryptedField = (raw: unknown): raw is string => typeof raw === 'string' && raw.startsWith(PREFIX)

/**
 * One sensitive field as it goes into the file: an encrypted string when the box works and the
 * round-trip is exact, otherwise the value itself, untouched, so nothing is ever lost to a
 * half-working encryption. An empty string holds no secret and stays empty.
 */
export function encodeField(value: unknown, box: SecretBox): unknown {
  if (!box.available || value === '' || value === undefined) return value
  const plain = JSON.stringify(value)
  if (plain === undefined) return value
  try {
    const cipher = box.encrypt(plain)
    if (box.decrypt(cipher) !== plain) return value
    return PREFIX + cipher
  } catch {
    return value
  }
}

export type DecodedField = { ok: true; value: unknown } | { ok: false }

/** The reverse. `ok: false` means an encrypted value this box can't read: keep it, don't drop it. */
export function decodeField(raw: unknown, box: SecretBox): DecodedField {
  if (!isEncryptedField(raw)) return { ok: true, value: raw }
  if (!box.available) return { ok: false }
  try {
    return { ok: true, value: JSON.parse(box.decrypt(raw.slice(PREFIX.length))) }
  } catch {
    return { ok: false }
  }
}
