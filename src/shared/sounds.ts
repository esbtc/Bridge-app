// Bulldozer's own connect/disconnect sounds, made here instead of shipped as files: two
// short soft tones, rising for connected and falling for disconnected, like Android's.
// Pure PCM synthesis, so an offline test can check the WAV that comes out.

export const SAMPLE_RATE = 22050

/** One tone: a sine with a soft attack and decay, so it never clicks. */
function tone(freq: number, seconds: number, out: number[], gain = 0.32): void {
  const n = Math.round(seconds * SAMPLE_RATE)
  for (let i = 0; i < n; i++) {
    const t = i / SAMPLE_RATE
    const attack = Math.min(1, i / (0.012 * SAMPLE_RATE))
    const decay = Math.exp(-3.2 * (i / n))
    out.push(Math.sin(2 * Math.PI * freq * t) * gain * attack * decay)
  }
}

/** The samples of one sound: 'connect' rises, 'disconnect' falls. */
export function soundSamples(kind: 'connect' | 'disconnect'): Float32Array {
  const out: number[] = []
  if (kind === 'connect') {
    tone(659.25, 0.16, out) // E5
    tone(987.77, 0.26, out) // B5
  } else {
    tone(587.33, 0.16, out) // D5
    tone(392.0, 0.26, out) // G4
  }
  return Float32Array.from(out)
}
