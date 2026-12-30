<script setup lang="ts">
import { reportApiErrorToast } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import { DkButton, DkCheckbox, DkElevatedCard, DkField, DkIcon, DkIconButton, DkSelect } from '~/ui'
import { ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useAuth } from '../composables/useAuth.ts'

definePageMeta({ layout: false })

const auth = useAuth()
const route = useRoute()
const router = useRouter()
const { t, locale, supportedLocales, localeLabels } = useConsoleI18n()

const localeOptions = supportedLocales.map(value => ({ value, label: localeLabels[value] }))

const username = ref('')
const password = ref('')
const rememberMe = ref(true)
const showPassword = ref(false)
const busy = ref(false)

async function onLocaleChange(next: string) {
  await auth.updateVisualSettings({ locale: next as 'zh-Hans' | 'en' })
}

async function onToggleTheme() {
  await auth.updateVisualSettings({ themeType: auth.isDark.value ? 'light' : 'dark' })
}

async function onSubmit() {
  if (!username.value.trim() || !password.value) return
  busy.value = true
  try {
    await auth.login({
      username: username.value.trim(),
      password: password.value,
      remember_me: rememberMe.value,
    })
    const target = typeof route.query.redirect === 'string' && route.query.redirect.startsWith('/')
      ? route.query.redirect
      : '/'
    await router.replace(target)
  } catch (err) {
    reportApiErrorToast(err, t('auth.loginFailed'))
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <main class="nc-login-page">
    <DkElevatedCard class="nc-login-card">
      <div class="nc-login-card__topbar">
        <div class="nc-login-card__header">
          <span class="nc-login-card__logo">
            <DkIcon name="server" :size="22" />
          </span>
          <div>
            <h1 class="nc-login-card__title">nodectl Console</h1>
            <p class="nc-login-card__sub">{{ t('auth.loginSubtitle') }}</p>
          </div>
        </div>
        <div class="nc-login-card__controls">
          <DkSelect
            appearance="compact"
            icon="globe"
            :model-value="locale"
            :options="localeOptions"
            :label="t('i18n.switchLanguage')"
            @update:model-value="onLocaleChange"
          />
          <DkIconButton
            :icon="auth.isDark.value ? 'sun' : 'moon'"
            :label="t('auth.toggleTheme')"
            @click="onToggleTheme"
          />
        </div>
      </div>

      <form class="nc-login-card__form" @submit.prevent="onSubmit">
        <DkField
          v-model="username"
          :label="t('auth.username')"
          :placeholder="t('auth.usernamePlaceholder')"
          autocomplete="username"
        />
        <DkField
          v-model="password"
          :type="showPassword ? 'text' : 'password'"
          :label="t('auth.password')"
          :supporting-text="t('auth.passwordHint')"
          :placeholder="t('auth.passwordPlaceholder')"
          autocomplete="current-password"
          @enter="onSubmit"
        >
          <template #trailing>
            <DkIconButton
              :icon="showPassword ? 'eye-off' : 'eye'"
              size="sm"
              :label="showPassword ? t('auth.hidePassword') : t('auth.showPassword')"
              @click="showPassword = !showPassword"
            />
          </template>
        </DkField>
        <DkCheckbox v-model="rememberMe" :label="t('auth.rememberDevice')" />
        <DkButton variant="filled" type="submit" :loading="busy">
          {{ t('auth.signIn') }}
        </DkButton>
      </form>
    </DkElevatedCard>
  </main>
</template>

<style scoped>
.nc-login-page {
  min-height: 100dvh;
  display: grid;
  place-items: center;
  padding: 24px;
  background: var(--dk-surface-canvas);
}
.nc-login-card {
  width: min(460px, 100%);
  display: flex;
  flex-direction: column;
  gap: 20px;
}
.nc-login-card__topbar {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}
.nc-login-card__header {
  display: flex;
  align-items: center;
  gap: 14px;
  min-width: 0;
  flex: 1 1 220px;
}
.nc-login-card__controls {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-shrink: 0;
}
.nc-login-card__logo {
  width: 44px;
  height: 44px;
  flex-shrink: 0;
  border-radius: var(--dk-radius-md);
  display: grid;
  place-items: center;
  background: var(--md-sys-color-primary);
  color: var(--md-sys-color-on-primary);
}
.nc-login-card__title {
  margin: 0;
  font-size: 1.25rem;
  font-weight: 700;
}
.nc-login-card__sub {
  margin: 2px 0 0;
  font-size: var(--dk-text-sm);
  color: var(--md-sys-color-on-surface-variant);
}
.nc-login-card__form {
  display: flex;
  flex-direction: column;
  gap: 16px;
}
</style>
