import type { SupportedLocale } from '../tokens/types.ts'
import { createDateSegmentTranslations } from 'reka-ui'

interface CalendarLabels { open: string; previous: string; next: string; today: string; clear: string; empty: string }

const calendarLabels: Record<SupportedLocale, CalendarLabels> = {
  en: { open: 'Choose date', previous: 'Previous month', next: 'Next month', today: 'Today', clear: 'Clear', empty: 'Empty' },
  'zh-Hans': { open: '选择日期', previous: '上个月', next: '下个月', today: '今天', clear: '清除', empty: '未填写' },
  'zh-Hant': { open: '選擇日期', previous: '上個月', next: '下個月', today: '今天', clear: '清除', empty: '未填寫' },
  ja: { open: '日付を選択', previous: '前の月', next: '次の月', today: '今日', clear: 'クリア', empty: '未入力' },
  ko: { open: '날짜 선택', previous: '이전 달', next: '다음 달', today: '오늘', clear: '지우기', empty: '입력 안 됨' },
}

export function getCalendarLabels(locale: string): CalendarLabels {
  return calendarLabels[locale as SupportedLocale] ?? calendarLabels.en
}

export function getDateFieldTranslations(locale: string) {
  const labels = getCalendarLabels(locale)
  return {
    ...createDateSegmentTranslations(locale),
    calendarLabel: labels.open,
    calendarPrev: labels.previous,
    calendarNext: labels.next,
    dateFieldEmpty: labels.empty,
  }
}
