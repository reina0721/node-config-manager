import type { ExtensionManifest } from '~/sdk'

const manifest: ExtensionManifest = {
  id: 'domain.system',
  version: '0.14.0',
  hosts: ['console'],
  providesCapabilities: ['system.panel@1', 'system.inspect@1'],
  contributions: {
    nav: () => import('./contributions/index.ts').then(m => m.systemNavContributions),
    commands: () => import('./contributions/index.ts').then(m => m.systemCommandContributions),
  },
}

export default manifest
