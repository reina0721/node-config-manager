import type { ExtensionManifest } from '~/sdk'

const manifest: ExtensionManifest = {
  id: 'domain.overview',
  version: '0.14.0',
  hosts: ['console'],
  providesCapabilities: ['overview.dashboard@1'],
  contributions: {
    nav: () => import('./contributions/index.ts').then(m => m.overviewNavContributions),
    commands: () => import('./contributions/index.ts').then(m => m.overviewCommandContributions),
  },
}

export default manifest
