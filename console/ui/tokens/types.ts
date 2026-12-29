export type SupportedLocale = 'en' | 'zh-Hans' | 'zh-Hant' | 'ja' | 'ko'

export const SUPPORTED_LOCALES: readonly SupportedLocale[] = [
  'en',
  'zh-Hans',
  'zh-Hant',
  'ja',
  'ko',
] as const

export interface UserVisualSettings {
  readonly locale: SupportedLocale | string
  readonly timezone: string
  readonly unitSystem: 'metric' | 'imperial'
  readonly reducedMotion: boolean
  readonly themeType: 'system' | 'light' | 'dark'
  readonly themeColor: string
  readonly themeColorCustom: string
  readonly coloredSidebar: boolean
  readonly dataSaverMode: boolean
  readonly sharpAppearanceMode: boolean
  readonly flatAppearanceMode: boolean
}

export type VisualSettingKey = keyof UserVisualSettings

export type LoadingFeedbackStyle = 'veil' | 'skeleton' | 'minimal'
export type SkeletonAnimationStyle = 'shimmer' | 'pulse' | 'static'
export type InterfaceDensity = 'compact' | 'comfortable' | 'spacious'
export type CornerRadiusPreset = 'sharp' | 'subtle' | 'default' | 'soft'
export type FontScalePreset = 0.92 | 1 | 1.08 | 1.15
export type MotionScalePreset = 0.75 | 1 | 1.3
export type PageTransitionStyle = 'slide' | 'fade' | 'scale' | 'none'
export type DefaultPageSizePreset = 10 | 20 | 50 | 100

export interface WorkbenchDevicePreferences {
  readonly sidebarCollapsed: boolean
  readonly tablePageSizes: Readonly<Record<string, number>>
  readonly loadingStyle: LoadingFeedbackStyle
  readonly skeletonAnimation: SkeletonAnimationStyle
  readonly density: InterfaceDensity
  readonly radiusPreset: CornerRadiusPreset
  readonly fontScale: FontScalePreset
  readonly motionScale: MotionScalePreset
  readonly pageTransitionStyle: PageTransitionStyle
  readonly rippleEnabled: boolean
  readonly defaultPageSize: DefaultPageSizePreset
}

export interface BootPreferenceSnapshot extends UserVisualSettings {
  readonly ownerAccountId: string | null
  readonly sidebarCollapsed: boolean
  readonly loadingStyle?: LoadingFeedbackStyle
  readonly skeletonAnimation?: SkeletonAnimationStyle
  readonly density?: InterfaceDensity
  readonly radiusPreset?: CornerRadiusPreset
  readonly fontScale?: FontScalePreset
  readonly motionScale?: MotionScalePreset
  readonly pageTransitionStyle?: PageTransitionStyle
  readonly rippleEnabled?: boolean
  readonly defaultPageSize?: DefaultPageSizePreset
  readonly seed: string
  readonly paletteVersion: 3
  readonly light: Readonly<Record<string, string>>
  readonly dark: Readonly<Record<string, string>>
}

export interface GuestPreferenceSlot {
  readonly values: Partial<UserVisualSettings>
  readonly explicitFields: readonly VisualSettingKey[]
  readonly updatedAt: number
}

export interface AccountPreferenceMirror {
  readonly values: Partial<UserVisualSettings>
  readonly updatedAt: number
}

export interface ConsolePreferenceStorageV2 {
  readonly schemaVersion: 2
  readonly active: Partial<BootPreferenceSnapshot>
  readonly guest: GuestPreferenceSlot
  readonly accounts: Readonly<Record<string, AccountPreferenceMirror>>
  readonly workbench: WorkbenchDevicePreferences
  readonly pendingSync?: {
    readonly accountId: string
    readonly patch: Partial<UserVisualSettings>
    readonly updatedAt: number
  } | null
}
