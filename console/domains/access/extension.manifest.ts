import type { ExtensionManifest } from '~/sdk'

const manifest: ExtensionManifest = {
  id: 'domain.access',
  version: '0.27.0',
  hosts: ['console'],
  providesCapabilities: [
    'access.hosts@1',
    'access.inbounds@1',
    'access.groups@1',
    'access.clients@1',
    'access.share@1',
  ],
  entityRoutes: [
    { kind: 'client', resolve: ref => (ref.kind === 'client' ? `/access/clients?id=${encodeURIComponent(ref.clientId)}` : null) },
    { kind: 'host', resolve: ref => (ref.kind === 'host' ? `/access/hosts?id=${encodeURIComponent(ref.hostId)}` : null) },
    { kind: 'inbound', resolve: ref => (ref.kind === 'inbound' ? `/access/inbounds?id=${encodeURIComponent(ref.inboundId)}` : null) },
  ],
  contributions: {
    nav: () => import('./contributions/index.ts').then(m => m.accessNavContributions),
    commands: () => import('./contributions/index.ts').then(m => m.accessCommandContributions),
  },
}

export default manifest
