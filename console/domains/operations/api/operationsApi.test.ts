import { describe, expect, it } from 'vitest'
import { buildDiagnosticLogStreamUrl } from './operationsApi.ts'

describe('buildDiagnosticLogStreamUrl', () => {
  it('respects /nc/ baseURL and clamps lines to backend 1..200 bounds', () => {
    expect(buildDiagnosticLogStreamUrl('/nc/', 'journal:nodectl-admin', 500)).toBe(
      '/nc/api/diagnostics/logs/stream?source=journal%3Anodectl-admin&lines=200',
    )
    expect(buildDiagnosticLogStreamUrl('/nc', 'file:nginx-error', 50)).toBe(
      '/nc/api/diagnostics/logs/stream?source=file%3Anginx-error&lines=50',
    )
  })

  it('handles root baseURL and optional remote fleet peer', () => {
    expect(buildDiagnosticLogStreamUrl('/', 'journal:xray', 100, 'local')).toBe(
      '/api/diagnostics/logs/stream?source=journal%3Axray&lines=100',
    )
    expect(buildDiagnosticLogStreamUrl('/nc/', 'journal:xray', 100, 'peer-tokyo')).toBe(
      '/nc/api/diagnostics/logs/stream?source=journal%3Axray&lines=100&peer=peer-tokyo',
    )
  })
})
