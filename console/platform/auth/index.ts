export { default as ReauthModal } from './components/ReauthModal.vue'
export { default as StepUpModal } from './components/StepUpModal.vue'
export {
  getActiveUnlockTicket,
  getCsrfToken,
  initConsolePreferences,
  initSystemAppearance,
  isDarkMode,
  promptStepUpUnlock,
  resolveStepUpPrompt,
  triggerInPlaceReauth,
  updateVisualSettings,
  useAuth,
  type LoginResponse,
  type SessionResponse,
  type UnlockResponse,
} from './composables/useAuth.ts'
