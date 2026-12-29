import type { ExtensionManifest } from '~/sdk'

const manifest: ExtensionManifest = {
  id: 'domain.operations',
  version: '0.14.0',
  hosts: ['console'],
  providesCapabilities: ['operations.services@1', 'operations.fleet@1', 'operations.jobs@1'],
  entityRoutes: [
    { kind: 'job', resolve: ref => (ref.kind === 'job' ? `/operations/jobs?id=${encodeURIComponent(ref.jobId)}` : null) },
    { kind: 'peer', resolve: ref => (ref.kind === 'peer' ? `/operations/fleet?peer=${encodeURIComponent(ref.peerId)}` : null) },
    { kind: 'release', resolve: ref => (ref.kind === 'release' ? `/operations/versions?release=${encodeURIComponent(ref.releaseId)}` : null) },
  ],
  contributions: {
    nav: () => import('./contributions/index.ts').then(m => m.operationsNavContributions),
    commands: () => import('./contributions/index.ts').then(m => m.operationsCommandContributions),
  },
}

export default manifest
