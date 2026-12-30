export { default as HighSecSessionBanner } from './components/HighSecSessionBanner.vue'
export { default as ReauthModal } from './components/ReauthModal.vue'
export { default as StepUpModal } from './components/StepUpModal.vue'
export {
  getActiveUnlockTicket,
  getCsrfToken,
  initConsolePreferences,
  initSystemAppearance,
  isDarkMode,
  onStepUpLocked,
  promptStepUpUnlock,
  resolveStepUpPrompt,
  triggerInPlaceReauth,
  updateVisualSettings,
  useAuth,
  type AuthPolicy,
  type LoginResponse,
  type SessionResponse,
  type SudoMode,
  type UnlockResponse,
} from './composables/useAuth.ts'
