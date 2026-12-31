<script setup lang="ts">
import { computed } from 'vue'

export interface InlineLeaf {
  kind: 'text' | 'code'
  text: string
}

export type InlineToken =
  | { kind: 'text'; text: string }
  | { kind: 'code'; text: string }
  | { kind: 'bold'; children: InlineLeaf[] }
  | { kind: 'link'; href: string; children: InlineLeaf[] }

export type MarkdownBlock =
  | { kind: 'heading'; level: 1 | 2 | 3; tokens: InlineToken[] }
  | { kind: 'list'; items: InlineToken[][] }
  | { kind: 'codeblock'; code: string }
  | { kind: 'paragraph'; tokens: InlineToken[] }

const props = defineProps<{
  source: string
}>()

function isSafeHttpUrl(url: string): boolean {
  try {
    const parsed = new URL(url)
    return parsed.protocol === 'https:' || parsed.protocol === 'http:'
  } catch {
    return false
  }
}

function parseCodeLeaves(raw: string): InlineLeaf[] {
  const leaves: InlineLeaf[] = []
  const pattern = /(``[^`]+``|`[^`]+`)/g
  let cursor = 0
  let match: RegExpExecArray | null = pattern.exec(raw)
  while (match !== null) {
    if (match.index > cursor) {
      leaves.push({ kind: 'text', text: raw.slice(cursor, match.index) })
    }
    const seg = match[0]
    const inner = seg.startsWith('``') ? seg.slice(2, -2).trim() : seg.slice(1, -1)
    leaves.push({ kind: 'code', text: inner })
    cursor = match.index + seg.length
    match = pattern.exec(raw)
  }
  if (cursor < raw.length) {
    leaves.push({ kind: 'text', text: raw.slice(cursor) })
  }
  return leaves
}

function parseInline(raw: string): InlineToken[] {
  const tokens: InlineToken[] = []
  const pattern = /(``[^`]+``|`[^`]+`|\*\*[^*]+\*\*|\[[^\]]+\]\([^)]+\))/g
  let cursor = 0
  let match: RegExpExecArray | null = pattern.exec(raw)
  while (match !== null) {
    if (match.index > cursor) {
      tokens.push({ kind: 'text', text: raw.slice(cursor, match.index) })
    }
    const seg = match[0]
    if (seg.startsWith('``') && seg.endsWith('``')) {
      tokens.push({ kind: 'code', text: seg.slice(2, -2).trim() })
    } else if (seg.startsWith('`') && seg.endsWith('`')) {
      tokens.push({ kind: 'code', text: seg.slice(1, -1) })
    } else if (seg.startsWith('**') && seg.endsWith('**')) {
      tokens.push({ kind: 'bold', children: parseCodeLeaves(seg.slice(2, -2)) })
    } else if (seg.startsWith('[')) {
      const linkMatch = /^\[([^\]]+)\]\(([^)]+)\)$/.exec(seg)
      if (linkMatch && isSafeHttpUrl(linkMatch[2]!.trim())) {
        tokens.push({
          kind: 'link',
          href: linkMatch[2]!.trim(),
          children: parseCodeLeaves(linkMatch[1]!),
        })
      } else if (linkMatch) {
        for (const leaf of parseCodeLeaves(linkMatch[1]!)) {
          tokens.push(leaf)
        }
      } else {
        tokens.push({ kind: 'text', text: seg })
      }
    } else {
      tokens.push({ kind: 'text', text: seg })
    }
    cursor = match.index + seg.length
    match = pattern.exec(raw)
  }
  if (cursor < raw.length) {
    tokens.push({ kind: 'text', text: raw.slice(cursor) })
  }
  return tokens
}

function parseMarkdown(source: string): MarkdownBlock[] {
  const blocks: MarkdownBlock[] = []
  const lines = source.replaceAll('\r\n', '\n').split('\n')
  let pendingList: InlineToken[][] = []
  let inCodeFence = false
  let codeLines: string[] = []

  const flushList = () => {
    if (pendingList.length > 0) {
      blocks.push({ kind: 'list', items: pendingList })
      pendingList = []
    }
  }

  for (const rawLine of lines) {
    const trimmed = rawLine.trim()
    if (trimmed.startsWith('```')) {
      flushList()
      if (inCodeFence) {
        blocks.push({ kind: 'codeblock', code: codeLines.join('\n') })
        codeLines = []
        inCodeFence = false
      } else {
        inCodeFence = true
        codeLines = []
      }
      continue
    }
    if (inCodeFence) {
      codeLines.push(rawLine)
      continue
    }
    if (!trimmed) {
      flushList()
      continue
    }
    const headingMatch = /^(#{1,3})\s+(.+)$/.exec(trimmed)
    if (headingMatch) {
      flushList()
      const level = Math.min(3, headingMatch[1]!.length) as 1 | 2 | 3
      blocks.push({ kind: 'heading', level, tokens: parseInline(headingMatch[2]!.trim()) })
      continue
    }
    const listMatch = /^[-*+]\s+(.+)$/.exec(trimmed)
    if (listMatch) {
      pendingList.push(parseInline(listMatch[1]!.trim()))
      continue
    }
    flushList()
    blocks.push({ kind: 'paragraph', tokens: parseInline(trimmed) })
  }

  if (inCodeFence && codeLines.length > 0) {
    blocks.push({ kind: 'codeblock', code: codeLines.join('\n') })
  }
  flushList()
  return blocks
}

const blocks = computed(() => parseMarkdown(props.source))
</script>

<template>
  <div class="nc-md-notes">
    <template v-for="(block, idx) in blocks" :key="idx">
      <h4
        v-if="block.kind === 'heading'"
        class="nc-md-notes__heading"
        :class="`nc-md-notes__heading--h${block.level}`"
      >
        <template v-for="(tok, tIdx) in block.tokens" :key="tIdx">
          <code v-if="tok.kind === 'code'" class="nc-md-notes__code">{{ tok.text }}</code>
          <strong v-else-if="tok.kind === 'bold'">
            <template v-for="(leaf, lIdx) in tok.children" :key="lIdx">
              <code v-if="leaf.kind === 'code'" class="nc-md-notes__code">{{ leaf.text }}</code>
              <template v-else>{{ leaf.text }}</template>
            </template>
          </strong>
          <a
            v-else-if="tok.kind === 'link'"
            :href="tok.href"
            target="_blank"
            rel="noopener noreferrer"
            class="nc-md-notes__link"
          >
            <template v-for="(leaf, lIdx) in tok.children" :key="lIdx">
              <code v-if="leaf.kind === 'code'" class="nc-md-notes__code">{{ leaf.text }}</code>
              <template v-else>{{ leaf.text }}</template>
            </template>
          </a>
          <template v-else>{{ tok.text }}</template>
        </template>
      </h4>

      <ul v-else-if="block.kind === 'list'" class="nc-md-notes__list">
        <li v-for="(item, iIdx) in block.items" :key="iIdx">
          <template v-for="(tok, tIdx) in item" :key="tIdx">
            <code v-if="tok.kind === 'code'" class="nc-md-notes__code">{{ tok.text }}</code>
            <strong v-else-if="tok.kind === 'bold'">
              <template v-for="(leaf, lIdx) in tok.children" :key="lIdx">
                <code v-if="leaf.kind === 'code'" class="nc-md-notes__code">{{ leaf.text }}</code>
                <template v-else>{{ leaf.text }}</template>
              </template>
            </strong>
            <a
              v-else-if="tok.kind === 'link'"
              :href="tok.href"
              target="_blank"
              rel="noopener noreferrer"
              class="nc-md-notes__link"
            >
              <template v-for="(leaf, lIdx) in tok.children" :key="lIdx">
                <code v-if="leaf.kind === 'code'" class="nc-md-notes__code">{{ leaf.text }}</code>
                <template v-else>{{ leaf.text }}</template>
              </template>
            </a>
            <template v-else>{{ tok.text }}</template>
          </template>
        </li>
      </ul>

      <pre v-else-if="block.kind === 'codeblock'" class="nc-md-notes__pre"><code>{{ block.code }}</code></pre>

      <p v-else class="nc-md-notes__para">
        <template v-for="(tok, tIdx) in block.tokens" :key="tIdx">
          <code v-if="tok.kind === 'code'" class="nc-md-notes__code">{{ tok.text }}</code>
          <strong v-else-if="tok.kind === 'bold'">
            <template v-for="(leaf, lIdx) in tok.children" :key="lIdx">
              <code v-if="leaf.kind === 'code'" class="nc-md-notes__code">{{ leaf.text }}</code>
              <template v-else>{{ leaf.text }}</template>
            </template>
          </strong>
          <a
            v-else-if="tok.kind === 'link'"
            :href="tok.href"
            target="_blank"
            rel="noopener noreferrer"
            class="nc-md-notes__link"
          >
            <template v-for="(leaf, lIdx) in tok.children" :key="lIdx">
              <code v-if="leaf.kind === 'code'" class="nc-md-notes__code">{{ leaf.text }}</code>
              <template v-else>{{ leaf.text }}</template>
            </template>
          </a>
          <template v-else>{{ tok.text }}</template>
        </template>
      </p>
    </template>
  </div>
</template>

<style scoped>
.nc-md-notes {
  display: flex;
  flex-direction: column;
  gap: 8px;
  max-height: 260px;
  overflow-y: auto;
  padding: 12px 14px;
  border-radius: var(--dk-radius-md);
  background: var(--dk-surface-subtle);
  font-size: var(--dk-text-sm);
  line-height: 1.55;
  color: var(--md-sys-color-on-surface);
}

.nc-md-notes__heading {
  margin: 4px 0 0;
  font-weight: var(--dk-weight-semibold);
  color: var(--md-sys-color-on-surface);
}

.nc-md-notes__heading--h1 {
  font-size: var(--dk-text-md);
}

.nc-md-notes__heading--h2 {
  font-size: var(--dk-text-body);
}

.nc-md-notes__heading--h3 {
  font-size: var(--dk-text-sm);
}

.nc-md-notes__list {
  margin: 0;
  padding-inline-start: 18px;
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.nc-md-notes__para {
  margin: 0;
  color: var(--md-sys-color-on-surface-variant);
}

.nc-md-notes__pre {
  margin: 0;
  padding: 8px 10px;
  border-radius: var(--dk-radius-sm);
  background: var(--md-sys-color-surface-container-high);
  font-family: var(--dk-font-mono);
  font-size: var(--dk-text-xs);
  overflow-x: auto;
}

.nc-md-notes__code {
  padding: 1px 5px;
  border-radius: var(--dk-radius-xs, 4px);
  background: var(--md-sys-color-surface-container-high);
  font-family: var(--dk-font-mono);
  font-size: 0.9em;
}

.nc-md-notes__link {
  color: var(--md-sys-color-primary);
  text-decoration: none;
}

.nc-md-notes__link:hover {
  text-decoration: underline;
}
</style>
