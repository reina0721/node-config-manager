<script setup lang="ts">
import { normalizeSupportedLocale } from '~/sdk'
import type { SupportedLocale } from '~/sdk'
import { useConsoleI18n } from '~/platform/i18n'
import { DkBadge, DkButton, DkCopyable, DkElevatedCard, DkIcon } from '~/ui'
import { computed } from 'vue'

interface ErrorPayloadShape {
  statusCode?: number
  statusMessage?: string
  message?: string
  code?: string
  requestId?: string
  data?: unknown
}

const props = defineProps<{
  error?: ErrorPayloadShape
}>()

const { t, locale } = useConsoleI18n()

interface LocalizedErrorCopy {
  unexpected: string
  unexpectedHint: string
  notFoundTitle: string
  notFoundHint: string
  forbiddenTitle: string
  forbiddenHint: string
  unauthorizedTitle: string
  unauthorizedHint: string
  returnHome: string
  requestId: string
}

const FALLBACK_COPY: Record<SupportedLocale, LocalizedErrorCopy> = {
  en: {
    unexpected: 'Unexpected console error',
    unexpectedHint: 'An unexpected error interrupted this view. Try returning to the overview or refreshing.',
    notFoundTitle: 'Page not found',
    notFoundHint: 'The requested console workspace does not exist or may have moved.',
    forbiddenTitle: 'Access restricted',
    forbiddenHint: 'Your current account does not have permission to open this resource.',
    unauthorizedTitle: 'Session verification required',
    unauthorizedHint: 'Please sign in again to continue working in the console.',
    returnHome: 'Return to Console Overview',
    requestId: 'Request ID',
  },
  'zh-Hans': {
    unexpected: '控制台发生未预期错误',
    unexpectedHint: '当前视图在加载或执行过程中遇到异常，请尝试返回控制台总览或刷新页面。',
    notFoundTitle: '未找到该工作区页面',
    notFoundHint: '您访问的控制台路径不存在或已变更。',
    forbiddenTitle: '访问受限',
    forbiddenHint: '当前登录账号暂无访问此资源的权限。',
    unauthorizedTitle: '登录状态需重新验证',
    unauthorizedHint: '当前会话已过期或需要重新登录以继续操作。',
    returnHome: '返回控制台总览',
    requestId: '请求追踪 ID',
  },
  'zh-Hant': {
    unexpected: '控制台發生未預期的錯誤',
    unexpectedHint: '目前檢視在載入或執行時發生異常，請嘗試返回控制台總覽或重新整理頁面。',
    notFoundTitle: '找不到該工作區頁面',
    notFoundHint: '您造訪的控制台路徑不存在或已變更。',
    forbiddenTitle: '存取受限',
    forbiddenHint: '目前登入的帳號暫無存取此資源的權限。',
    unauthorizedTitle: '登入狀態需重新驗證',
    unauthorizedHint: '目前工作階段已過期，請重新登入以繼續操作。',
    returnHome: '返回控制台總覽',
    requestId: '請求追蹤 ID',
  },
  ja: {
    unexpected: '予期しないコンソールエラーが発生しました',
    unexpectedHint: '画面の読み込み中に問題が発生しました。コンソール概要へ戻るか再読み込みしてください。',
    notFoundTitle: 'ページが見つかりません',
    notFoundHint: '指定されたコンソール画面は存在しないか移動されました。',
    forbiddenTitle: 'アクセスが制限されています',
    forbiddenHint: '現在のアカウントにはこのリソースを開く権限がありません。',
    unauthorizedTitle: '再認証が必要です',
    unauthorizedHint: '作業を続けるにはもう一度サインインしてください。',
    returnHome: 'コンソール概要へ戻る',
    requestId: 'リクエスト ID',
  },
  ko: {
    unexpected: '예기치 않은 콘솔 오류가 발생했습니다',
    unexpectedHint: '화면을 불러오는 중 문제가 발생했습니다. 콘솔 개요로 돌아가거나 새로고침해 주세요.',
    notFoundTitle: '페이지를 찾을 수 없습니다',
    notFoundHint: '요청하신 콘솔 경로가 존재하지 않거나 이동되었습니다.',
    forbiddenTitle: '접근이 제한되어 있습니다',
    forbiddenHint: '현재 계정에는 이 리소스를 열 수 있는 권한이 없습니다.',
    unauthorizedTitle: '세션 재인증이 필요합니다',
    unauthorizedHint: '계속 작업하려면 다시 로그인해 주세요.',
    returnHome: '콘솔 개요로 돌아가기',
    requestId: '요청 ID',
  },
}

const activeLocale = computed<SupportedLocale>(() => {
  const docLang = typeof document !== 'undefined' ? document.documentElement.lang : ''
  return normalizeSupportedLocale(locale.value || docLang || 'zh-Hans')
})

function localize(field: keyof LocalizedErrorCopy): string {
  const key = `shell.error.${field}`
  const translated = t(key)
  return translated === key ? FALLBACK_COPY[activeLocale.value][field] : translated
}

const statusCode = computed(() => {
  const code = props.error?.statusCode
  return typeof code === 'number' && Number.isFinite(code) && code > 0 ? code : 500
})

function extractNestedString(field: 'code' | 'requestId'): string | undefined {
  const direct = props.error?.[field]
  if (typeof direct === 'string' && direct.trim()) return direct.trim()
  const data = props.error?.data
  if (data && typeof data === 'object') {
    const rec = data as Record<string, unknown>
    if (typeof rec[field] === 'string' && String(rec[field]).trim()) {
      return String(rec[field]).trim()
    }
    const errObj = rec.error
    if (errObj && typeof errObj === 'object') {
      const nested = (errObj as Record<string, unknown>)[field]
      if (typeof nested === 'string' && nested.trim()) return nested.trim()
    }
  }
  return undefined
}

const errorCode = computed(() => extractNestedString('code'))
const requestId = computed(() => extractNestedString('requestId'))

const headingTitle = computed(() => {
  if (statusCode.value === 404) return localize('notFoundTitle')
  if (statusCode.value === 403) return localize('forbiddenTitle')
  if (statusCode.value === 401) return localize('unauthorizedTitle')
  return localize('unexpected')
})

const descriptionText = computed(() => {
  if (statusCode.value === 404) return localize('notFoundHint')
  if (statusCode.value === 403) return localize('forbiddenHint')
  if (statusCode.value === 401) return localize('unauthorizedHint')
  return localize('unexpectedHint')
})

const returnLabel = computed(() => localize('returnHome'))
const requestIdLabel = computed(() => localize('requestId'))

function goHome() {
  clearError({ redirect: '/' })
}
</script>

<template>
  <main class="dk-err-page">
    <DkElevatedCard padding="lg" :level="2" class="dk-err-card">
      <div class="dk-err-badges">
        <DkBadge tone="danger" icon="alert-triangle" size="sm" class="dk-tabular">
          HTTP {{ statusCode }}
        </DkBadge>
        <DkBadge v-if="errorCode" tone="neutral" size="sm">
          {{ errorCode }}
        </DkBadge>
      </div>

      <div class="dk-err-head">
        <DkIcon name="alert-triangle" :size="22" class="dk-err-head__icon" />
        <h1>{{ headingTitle }}</h1>
      </div>

      <p class="dk-err-msg">
        {{ descriptionText }}
      </p>

      <div v-if="requestId" class="dk-err-meta">
        <DkCopyable
          :value="requestId"
          :display-text="`${requestIdLabel}: ${requestId}`"
          size="xs"
        />
      </div>

      <DkButton variant="filled" icon="arrow-left" @click="goHome">
        {{ returnLabel }}
      </DkButton>
    </DkElevatedCard>
  </main>
</template>

<style scoped>
.dk-err-page {
  min-height: 100vh;
  display: grid;
  place-items: center;
  padding: 24px;
  background: var(--dk-surface-canvas);
}

.dk-err-card {
  width: min(460px, 100%);
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.dk-err-badges {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.dk-err-head {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  color: var(--md-sys-color-on-surface);
}

.dk-err-head__icon {
  margin-top: 2px;
  flex-shrink: 0;
  color: var(--md-sys-color-error);
}

.dk-err-head h1 {
  margin: 0;
  font-size: var(--dk-text-xl);
  line-height: var(--dk-leading-snug);
}

.dk-err-msg {
  margin: 0;
  font-size: var(--dk-text-base);
  line-height: var(--dk-leading-normal);
  color: var(--md-sys-color-on-surface-variant);
}

.dk-err-meta {
  display: flex;
  align-items: center;
}
</style>
