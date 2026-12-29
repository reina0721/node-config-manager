import type { ExtensionManifest } from '~/sdk'

const manifest: ExtensionManifest = {
  id: 'domain.traffic',
  version: '0.14.0',
  hosts: ['console'],
  providesCapabilities: ['traffic.routing@1', 'traffic.egress@1'],
  contributions: {
    nav: () => import('./contributions/index.ts').then(m => m.trafficNavContributions),
    commands: () => import('./contributions/index.ts').then(m => m.trafficCommandContributions),
  },
}

export default manifest
