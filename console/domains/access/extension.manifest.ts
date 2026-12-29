import type { ExtensionManifest } from '~/sdk'

const manifest: ExtensionManifest = {
  id: 'domain.access',
  version: '0.14.0',
  hosts: ['console'],
  providesCapabilities: ['access.inbounds@1', 'access.clients@1', 'access.share@1'],
  entityRoutes: [
    { kind: 'client', resolve: ref => (ref.kind === 'client' ? `/access/clients?id=${encodeURIComponent(ref.clientId)}` : null) },
  ],
  contributions: {
    nav: () => import('./contributions/index.ts').then(m => m.accessNavContributions),
    commands: () => import('./contributions/index.ts').then(m => m.accessCommandContributions),
  },
}

export default manifest
