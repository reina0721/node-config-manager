import {
  getLocalTimeZone, parseDate, parseDateTime, toCalendarDate, toCalendarDateTime, today,
  type DateValue,
} from '@internationalized/date'

export type DateFieldType = 'date' | 'datetime-local'

export function readDateValue(raw: unknown, type: DateFieldType) {
  if (typeof raw !== 'string' || !raw || raw.startsWith('0000')) return undefined
  try {
    if (type === 'date') return parseDate(raw)
    if (!/[T ]\d{2}:\d{2}/.test(raw)) return undefined
    const parsed = parseDateTime(raw.replace(' ', 'T'))
    return parsed.day > 0 ? parsed : undefined
  } catch {
    return undefined
  }
}

export function formatDateValue(value: DateValue | undefined, type: DateFieldType) {
  if (!value) return ''
  if (type === 'date') return toCalendarDate(value).toString()
  const dateTime = toCalendarDateTime(value)
  const iso = dateTime.toString()
  return dateTime.second || dateTime.millisecond ? iso : iso.slice(0, iso.lastIndexOf(':'))
}

export function todayValue(previous: DateValue | undefined, type: DateFieldType) {
  const date = today(getLocalTimeZone())
  if (type === 'date') return date
  return toCalendarDateTime(previous ?? date).set({ year: date.year, month: date.month, day: date.day })
}
