import type { BulldozerApi } from '../../shared/types'

declare global {
  interface Window {
    bulldozer: BulldozerApi
  }
}

export {}
