import DOMPurify from 'dompurify'

export function sanitizePreviewHtml(rawHtml: string): string {
  if (typeof window === 'undefined') return ''
  return DOMPurify.sanitize(rawHtml, {
    USE_PROFILES: { html: true },
    FORBID_TAGS: ['script', 'iframe', 'object', 'embed', 'form'],
    FORBID_ATTR: ['onerror', 'onload', 'onclick', 'onmouseover'],
  })
}
