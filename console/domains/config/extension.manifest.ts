import type { ExtensionManifest } from '~/sdk'

const manifest: ExtensionManifest = {
  id: 'domain.config',
  version: '0.14.0',
  hosts: ['console'],
  providesCapabilities: ['config.editor@1', 'config.presets@1'],
  entityRoutes: [
    { kind: 'preset', resolve: ref => (ref.kind === 'preset' ? `/config/presets?id=${encodeURIComponent(ref.presetId)}` : null) },
  ],
  contributions: {
    nav: () => import('./contributions/index.ts').then(m => m.configNavContributions),
    commands: () => import('./contributions/index.ts').then(m => m.configCommandContributions),
  },
}

export default manifest
