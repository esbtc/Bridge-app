// Plays the connect/disconnect sounds (shared/sounds.ts) on Windows. The WAVs are written
// once into the data folder and played with the built-in SoundPlayer at the system volume:
// muted or quiet Windows means a muted or quiet Bulldozer, as on Android. A sound that
// cannot play is logged once and otherwise ignored; it must never break connecting.
import { spawn } from 'node:child_process'
import { existsSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { SAMPLE_RATE, soundSamples } from '../shared/sounds'

/** A 16-bit mono WAV of the sound, ready to write to a file and play. */
export function soundWav(kind: 'connect' | 'disconnect'): Buffer {
  const samples = soundSamples(kind)
  const data = Buffer.alloc(samples.length * 2)
  samples.forEach((v, i) => data.writeInt16LE(Math.max(-32768, Math.min(32767, Math.round(v * 32767))), i * 2))
  const head = Buffer.alloc(44)
  head.write('RIFF', 0)
  head.writeUInt32LE(36 + data.length, 4)
  head.write('WAVE', 8)
  head.write('fmt ', 12)
  head.writeUInt32LE(16, 16)
  head.writeUInt16LE(1, 20) // PCM
  head.writeUInt16LE(1, 22) // mono
  head.writeUInt32LE(SAMPLE_RATE, 24)
  head.writeUInt32LE(SAMPLE_RATE * 2, 28)
  head.writeUInt16LE(2, 32)
  head.writeUInt16LE(16, 34)
  head.write('data', 36)
  head.writeUInt32LE(data.length, 40)
  return Buffer.concat([head, data])
}


export class ConnectionSounds {
  private warned = false

  constructor(
    private dataDir: string,
    private log: (text: string, level?: 'info' | 'warn' | 'error') => void
  ) {}

  play(kind: 'connect' | 'disconnect'): void {
    if (process.platform !== 'win32') return
    try {
      const file = join(this.dataDir, `sound-${kind}.wav`)
      if (!existsSync(file)) writeFileSync(file, soundWav(kind))
      const child = spawn(
        'powershell.exe',
        ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', `(New-Object Media.SoundPlayer '${file.replace(/'/g, "''")}').PlaySync()`],
        { windowsHide: true, detached: true, stdio: 'ignore' }
      )
      child.unref()
      child.on('error', () => this.warnOnce())
    } catch {
      this.warnOnce()
    }
  }

  private warnOnce(): void {
    if (this.warned) return
    this.warned = true
    this.log('Connection sounds could not play on this PC; everything else is unaffected', 'warn')
  }
}
