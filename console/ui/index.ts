// Layer 1: Foundation Tokens, OKLab Palette & Multi-Dimensional Preference Hydration
export * from './tokens/types.ts'
export {
  PREFERENCE_COOKIE_KEY,
  PREFERENCE_STORAGE_KEY,
  PRESET_THEME_SEEDS,
  THEME_STORAGE_KEY,
  applyVisualSettingsToDocument,
  applyWorkbenchPreferencesToDocument,
  generateMd3Tokens,
  getThemeHydrationInlineScript,
  normalizeHexColor,
  readPendingPreferenceSync,
  readPreferenceStorage,
  readVisualSettingsMirror,
  readWorkbenchPreferences,
  resetWorkbenchPreferences,
  resolveEffectiveDarkMode,
  resolveSystemReducedMotion,
  subscribeWorkbenchPreferences,
  updateWorkbenchPreferences,
  writePendingPreferenceSync,
  writePreferenceStorage,
  type ApplyVisualSettingsOptions,
} from './tokens/palette.ts'
export { default as DkLocaleProvider } from './components/DkLocaleProvider.vue'
export { provideUiPreferences, useUiPreferences, type UiPreferenceContext } from './components/preference-context.ts'

// Layer 2: Typography, Micro-Copy & Structured Data Display
export { default as DkText } from './typography/DkText.vue'
export { default as DkCellMeta } from './typography/DkCellMeta.vue'
export { default as DkKeyValue, type DkKeyValueItem } from './typography/DkKeyValue.vue'
export { default as DkCodeBlock } from './typography/DkCodeBlock.vue'
export { default as DkKbd } from './typography/DkKbd.vue'
export { default as DkCopyable } from './typography/DkCopyable.vue'

// Layer 3: Spatial Layout, Section Rhythm & Split Queue Containers
export { default as DkStack } from './layout/DkStack.vue'
export { default as DkGrid } from './layout/DkGrid.vue'
export { default as DkSection } from './layout/DkSection.vue'
export { default as DkNavItem } from './layout/DkNavItem.vue'
export { default as DkQueueItem } from './layout/DkQueueItem.vue'
export { default as DkMasterDetailLayout } from './layout/DkMasterDetailLayout.vue'
export { default as DkSettingGroup } from './layout/DkSettingGroup.vue'
export { default as DkSettingRow } from './layout/DkSettingRow.vue'
export { default as DkStickyActionBar } from './layout/DkStickyActionBar.vue'
export { default as DkWorkPage } from './components/DkWorkPage.vue'
export { default as DkElevatedCard } from './components/DkElevatedCard.vue'
export { default as DkInsetCanvas } from './components/DkInsetCanvas.vue'
export { default as DkTonalRow } from './components/DkTonalRow.vue'

// Layer 4: Bidirectional Motion, Refresh Veil & Temporal Choreography
export {
  DK_EASINGS,
  isReducedMotionActive,
  isRippleMuted,
  vRipple,
  type RippleDirectiveBindingValue,
  type RippleOptions,
} from './motion-ripple/directive.ts'
export {
  installThemeTransitionOriginTracker,
  resolveThemeTransitionOrigin,
  type EffectiveThemeScheme,
  type ThemeTransitionOrigin,
} from './motion/theme-view-transition.ts'
export {
  useAsyncVisualState,
  type AsyncVisualState,
  type AsyncVisualStateOptions,
} from './motion/useAsyncVisualState.ts'
export { default as DkStageTransition } from './motion/DkStageTransition.vue'
export { default as DkStateTransition } from './motion/DkStateTransition.vue'
export { default as DkRefreshVeil } from './motion/DkRefreshVeil.vue'
export { default as DkAnimatedList } from './motion/DkAnimatedList.vue'
export { default as DkCollapse } from './motion/DkCollapse.vue'
export { default as DkRouteProgress } from './motion/DkRouteProgress.vue'

// Layer 5: Composable DIY Skeleton Bones & Structural Blueprints
export { default as DkSkeletonGroup } from './skeleton/DkSkeletonGroup.vue'
export { default as DkSkeletonBone } from './skeleton/DkSkeletonBone.vue'
export { default as DkSkeletonAvatar } from './skeleton/DkSkeletonAvatar.vue'
export { default as DkSkeletonText } from './skeleton/DkSkeletonText.vue'
export { default as DkSkeletonControl } from './skeleton/DkSkeletonControl.vue'
export { default as DkSkeletonCell, type DkColumnSkeletonKind } from './skeleton/DkSkeletonCell.vue'
export { default as DkSkeletonStatGrid } from './skeleton/DkSkeletonStatGrid.vue'
export { default as DkSkeletonChart } from './skeleton/DkSkeletonChart.vue'
export { default as DkSkeletonTable, type DkSkeletonColumnSpec } from './skeleton/DkSkeletonTable.vue'
export { default as DkSkeletonForm } from './skeleton/DkSkeletonForm.vue'
export { default as DkSkeletonKeyValue } from './skeleton/DkSkeletonKeyValue.vue'
export { default as DkSkeletonSplitView } from './skeleton/DkSkeletonSplitView.vue'
export { default as DkSkeleton } from './feedback/DkSkeleton.vue'

// Layer 6: Single-Locus Async Boundaries, Status & Notification Feedback
export { default as DkAsyncBoundary } from './feedback/DkAsyncBoundary.vue'
export { default as DkLinearProgress } from './feedback/DkLinearProgress.vue'
export { default as DkBanner } from './feedback/DkBanner.vue'
export { default as DkSpinner } from './feedback/DkSpinner.vue'
export { default as DkEmptyState } from './components/DkEmptyState.vue'
export { default as DkQueryError } from './components/DkQueryError.vue'
export { default as DkToastHost } from './components/DkToastHost.vue'
export { dismissToast, pushToast, useToast, type DkToastItem, type ToastTone } from './components/toast.ts'
export { default as DkBatchTaskBar, type DkBatchTaskSummary } from './components/DkBatchTaskBar.vue'

// Layer 7: Atomic Form, Selection & Option Card Controls
export { default as DkButton } from './components/DkButton.vue'
export { default as DkIconButton } from './components/DkIconButton.vue'
export { default as DkIcon } from './components/DkIcon.vue'
export { default as DkField } from './components/DkField.vue'
export { default as DkSelect, type SelectOption as DkSelectOption } from './components/DkSelect.vue'
export { default as DkSegmentedControl, type DkSegmentOption } from './components/DkSegmentedControl.vue'
export { default as DkOptionCard } from './components/DkOptionCard.vue'
export { default as DkCheckbox } from './components/DkCheckbox.vue'
export { default as DkRadio } from './components/DkRadio.vue'
export { default as DkSwitch } from './components/DkSwitch.vue'
export { default as DkFilterBar } from './components/DkFilterBar.vue'
export { default as DkFilterChips } from './components/DkFilterChips.vue'
export { default as DkDateRangePicker } from './components/DkDateRangePicker.vue'

// Layer 8: Wayfinding, Wizard Steppers & Pagination
export { default as DkTabs, type DkTabItem } from './components/DkTabs.vue'
export { default as DkVerticalTabs, type DkVerticalTabItem } from './components/DkVerticalTabs.vue'
export { default as DkStepper, type DkStepItem } from './components/DkStepper.vue'
export { default as DkBreadcrumbs, type DkBreadcrumbItem } from './components/DkBreadcrumbs.vue'
export { default as DkPagination } from './components/DkPagination.vue'
export { default as DkCommandPalette, type DkPaletteCommand } from './components/DkCommandPalette.vue'
export { default as DkNavFlyout } from './components/DkNavFlyout.vue'
export { default as DkNavGroupButton } from './components/DkNavGroupButton.vue'

// Layer 9: Virtual Tables, Matrix Tables & Data Visualization Primitives
export { default as DkDataTable, type DkTableColumn, type DkTablePageMeta } from './components/DkDataTable.vue'
export { default as DkSimpleTable } from './components/DkSimpleTable.vue'
export { default as DkStatCard } from './components/DkStatCard.vue'
export { default as DkMeter } from './components/DkMeter.vue'
export { default as DkSparkline, type SparklineSize as DkSparklineSize, type SparklineTone as DkSparklineTone } from './components/DkSparkline.vue'
export { default as DkAvatar } from './components/DkAvatar.vue'
export { default as DkActorBadge } from './components/DkActorBadge.vue'
export { default as DkBadge } from './components/DkBadge.vue'
export { default as DkTrafficPill, formatBytesCompact } from './components/DkTrafficPill.vue'
export { default as DkMediaThumb } from './components/DkMediaThumb.vue'
export { default as DkQrCode } from './components/DkQrCode.vue'
export { default as QrCodeSvg } from './components/DkQrCode.vue'

// Layer 10: Managed Overlays & Preview Sanitation
export { default as DkActionMenu } from './components/DkActionMenu.vue'
export { default as DkConfirmDangerDialog } from './components/DkConfirmDangerDialog.vue'
export { default as DkDialog } from './components/DkDialog.vue'
export { default as DkDrawer } from './components/DkDrawer.vue'
export { default as DkPopover } from './components/DkPopover.vue'
export { default as DkTooltip } from './components/DkTooltip.vue'
export {
  captureActiveElement,
  markOverlayFocusRestorationWindow,
  restoreOverlayFocus,
} from './overlays-adapter/index.ts'
export { sanitizePreviewHtml } from './overlays-adapter/sanitize.ts'

/**
 * Explicitly tear down an HTMLMediaElement decoder buffer when switching or unmounting review items
 * to prevent Chromium hardware decoder OOM across long moderation queues.
 */
export function disposeMediaElement(el: HTMLMediaElement | null | undefined): void {
  if (!el) return
  try {
    el.pause()
    el.removeAttribute('src')
    while (el.firstChild) {
      el.removeChild(el.firstChild)
    }
    el.load()
  } catch {
    // Ignore detached DOM errors
  }
}
