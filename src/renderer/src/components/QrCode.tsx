import { useMemo } from 'react'
import { encode } from 'uqr'

/**
 * A QR code drawn locally as SVG: the text (a config link) never leaves this PC.
 * White quiet zone included, so a phone camera can read it off the screen.
 */
export function QrCode({ text, className }: { text: string; className?: string }) {
  const path = useMemo(() => {
    try {
      const qr = encode(text, { ecc: 'M', border: 2 })
      let d = ''
      qr.data.forEach((row, y) => row.forEach((cell, x) => cell && (d += `M${x} ${y}h1v1h-1z`)))
      return { d, size: qr.size }
    } catch {
      return undefined
    }
  }, [text])
  if (!path) return null
  return (
    <svg viewBox={`0 0 ${path.size} ${path.size}`} className={className} role="img" aria-label="QR" shapeRendering="crispEdges">
      <rect width={path.size} height={path.size} fill="#fff" />
      <path d={path.d} fill="#000" />
    </svg>
  )
}
