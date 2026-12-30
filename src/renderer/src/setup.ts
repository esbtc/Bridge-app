import { createMockBulldozer } from './mock'

// Outside Electron (npm run dev:ui) there is no backend, so use a fake one.
// Imported first in main.tsx so `window.bulldozer` exists before any other module reads it.
if (!window.bulldozer) window.bulldozer = createMockBulldozer()
