import type { SupportedLocale } from '../tokens/types.ts'
import { computed } from 'vue'
import { useLocale } from 'reka-ui'

export interface ControlLabelSet {
  clear: string
  close: string
  confirm: string
  cancel: string
  confirmReasonLabel: string
  confirmReasonPlaceholder: string
  confirmKeywordLabel: string
  copy: string
  sections: string
  apply: string
  reset: string
  refresh: string
  searchPlaceholder: string
  breadcrumb: string
  steps: string
  rangeError: string
  rangePartial: string
  notifications: string
  paletteSearch: string
  paletteExecute: string
  paletteClear: string
  paletteSyntax: string
  paletteHighSec: string
  paletteEmpty: string
  batchPause: string
  batchResume: string
  batchCancel: string
  batchRetryFailed: string
  batchFailedCount: (count: number) => string
  batchBackoffSeconds: (seconds: number) => string
}

const controlLabels: Record<SupportedLocale, ControlLabelSet> = {
  en: {
    clear: 'Clear',
    close: 'Close',
    confirm: 'Confirm',
    cancel: 'Cancel',
    confirmReasonLabel: 'Audit Reason',
    confirmReasonPlaceholder: 'Enter governance reason...',
    confirmKeywordLabel: 'Type confirmation keyword',
    copy: 'Copy',
    sections: 'Sections',
    apply: 'Apply',
    reset: 'Reset',
    refresh: 'Refresh',
    searchPlaceholder: 'Search...',
    breadcrumb: 'Breadcrumb',
    steps: 'Steps',
    rangeError: 'Check the dates and their order.',
    rangePartial: 'Choose the other date to complete the range.',
    notifications: 'Notifications',
    paletteSearch: 'Search commands',
    paletteExecute: 'Run selected result',
    paletteClear: 'Clear search',
    paletteSyntax: 'Search syntax',
    paletteHighSec: 'High-Sec',
    paletteEmpty: 'No matching commands',
    batchPause: 'Pause',
    batchResume: 'Resume',
    batchCancel: 'Cancel',
    batchRetryFailed: 'Retry Failed',
    batchFailedCount: n => `${n} failed`,
    batchBackoffSeconds: s => `429 backoff ${s}s`,
  },
  'zh-Hans': {
    clear: '清空',
    close: '关闭',
    confirm: '确认执行',
    cancel: '取消',
    confirmReasonLabel: '操作原因',
    confirmReasonPlaceholder: '请输入变更或审计原因…',
    confirmKeywordLabel: '输入确认口令',
    copy: '复制',
    sections: '分区',
    apply: '应用',
    reset: '重置',
    refresh: '刷新',
    searchPlaceholder: '搜索…',
    breadcrumb: '面包屑导航',
    steps: '步骤导航',
    rangeError: '请检查日期和起止顺序。',
    rangePartial: '请选择另一日期以补全范围。',
    notifications: '通知',
    paletteSearch: '搜索命令或快捷跳转',
    paletteExecute: '执行当前选中项',
    paletteClear: '清空搜索词',
    paletteSyntax: '检索语法',
    paletteHighSec: '高危提权',
    paletteEmpty: '没有匹配的命令',
    batchPause: '暂停',
    batchResume: '继续',
    batchCancel: '取消',
    batchRetryFailed: '重试失败项',
    batchFailedCount: n => `失败 ${n} 项`,
    batchBackoffSeconds: s => `限流退避 ${s} 秒`,
  },
  'zh-Hant': {
    clear: '清空',
    close: '關閉',
    confirm: '確認執行',
    cancel: '取消',
    confirmReasonLabel: '操作原因',
    confirmReasonPlaceholder: '請輸入變更或稽核原因…',
    confirmKeywordLabel: '輸入確認口令',
    copy: '複製',
    sections: '分區',
    apply: '套用',
    reset: '重設',
    refresh: '重新整理',
    searchPlaceholder: '搜尋…',
    breadcrumb: '麵包屑導覽',
    steps: '步驟導覽',
    rangeError: '請檢查日期與起訖順序。',
    rangePartial: '請選擇另一日期以完成範圍。',
    notifications: '通知',
    paletteSearch: '搜尋命令或快速跳轉',
    paletteExecute: '執行選取結果',
    paletteClear: '清空搜尋詞',
    paletteSyntax: '搜尋語法',
    paletteHighSec: '高危提權',
    paletteEmpty: '沒有符合的命令',
    batchPause: '暫停',
    batchResume: '繼續',
    batchCancel: '取消',
    batchRetryFailed: '重試失敗項',
    batchFailedCount: n => `失敗 ${n} 項`,
    batchBackoffSeconds: s => `限流退避 ${s} 秒`,
  },
  ja: {
    clear: 'クリア',
    close: '閉じる',
    confirm: '実行を確認',
    cancel: 'キャンセル',
    confirmReasonLabel: '操作理由',
    confirmReasonPlaceholder: '変更・監査理由を入力…',
    confirmKeywordLabel: '確認キーワードを入力',
    copy: 'コピー',
    sections: 'セクション',
    apply: '適用',
    reset: 'リセット',
    refresh: '更新',
    searchPlaceholder: '検索…',
    breadcrumb: 'パンくずリスト',
    steps: 'ステップ',
    rangeError: '日付と順序を確認してください。',
    rangePartial: 'もう一方の日付を選択してください。',
    notifications: '通知',
    paletteSearch: 'コマンドを検索',
    paletteExecute: '選択項目を実行',
    paletteClear: '検索をクリア',
    paletteSyntax: '検索構文',
    paletteHighSec: '高権限',
    paletteEmpty: '一致するコマンドがありません',
    batchPause: '一時停止',
    batchResume: '再開',
    batchCancel: 'キャンセル',
    batchRetryFailed: '失敗分を再試行',
    batchFailedCount: n => `${n} 件失敗`,
    batchBackoffSeconds: s => `待機 ${s} 秒`,
  },
  ko: {
    clear: '지우기',
    close: '닫기',
    confirm: '확인',
    cancel: '취소',
    confirmReasonLabel: '작업 사유',
    confirmReasonPlaceholder: '변경 또는 감사 사유 입력…',
    confirmKeywordLabel: '확인 키워드 입력',
    copy: '복사',
    sections: '섹션',
    apply: '적용',
    reset: '초기화',
    refresh: '새로고침',
    searchPlaceholder: '검색…',
    breadcrumb: '경로 탐색',
    steps: '단계',
    rangeError: '날짜와 순서를 확인하세요.',
    rangePartial: '기간을 완성하려면 다른 날짜를 선택하세요.',
    notifications: '알림',
    paletteSearch: '명령어 검색',
    paletteExecute: '선택 항목 실행',
    paletteClear: '검색어 지우기',
    paletteSyntax: '검색 구문',
    paletteHighSec: '고위험 권한',
    paletteEmpty: '일치하는 명령어가 없습니다',
    batchPause: '일시정지',
    batchResume: '재개',
    batchCancel: '취소',
    batchRetryFailed: '실패 항목 재시도',
    batchFailedCount: n => `${n}건 실패`,
    batchBackoffSeconds: s => `대기 ${s}초`,
  },
}

export function useControlLabels() {
  const locale = useLocale()
  return computed(() => controlLabels[locale.value as SupportedLocale] ?? controlLabels.en)
}
