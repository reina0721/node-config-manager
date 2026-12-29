export const PREFERENCE_STORAGE_KEY = 'dokidoki:console:prefs:v2'
export const PREFERENCE_COOKIE_KEY = 'dk_console_prefs'
export const LEGACY_PREFERENCE_COOKIE_KEY = 'dk_prefs'
export const THEME_STORAGE_KEY = 'dokidoki:console:theme'
export const LEGACY_GUEST_THEME_STORAGE_KEY = `${THEME_STORAGE_KEY}:guest`
export const LEGACY_LOCALE_STORAGE_KEY = 'dokidoki:console:locale'

/** Applies the saved scheme, locale, accessibility, dynamic scale tokens and sidebar geometry before the console renders its first frame. */
export function getThemeHydrationInlineScript(): string {
  return `(function () {
  var root = document.documentElement, cfg = {}, wb = {}, sidebarCollapsed = false;
  root.dataset.booting = 'true';
  try {
    var v2 = JSON.parse(localStorage.getItem(${JSON.stringify(PREFERENCE_STORAGE_KEY)}) || 'null');
    if (v2 && v2.schemaVersion === 2 && v2.active && typeof v2.active === 'object') {
      cfg = Object.assign({}, v2.active);
      wb = (v2.workbench && typeof v2.workbench === 'object') ? v2.workbench : {};
      if (v2.pendingSync && v2.pendingSync.patch && v2.pendingSync.accountId && v2.pendingSync.accountId === cfg.ownerAccountId) {
        Object.assign(cfg, v2.pendingSync.patch);
      }
      sidebarCollapsed = !!(wb.sidebarCollapsed === true) || cfg.sidebarCollapsed === true;
    } else {
      cfg = JSON.parse(localStorage.getItem(${JSON.stringify(THEME_STORAGE_KEY)}) || 'null') || {};
      var legacyLocale = localStorage.getItem(${JSON.stringify(LEGACY_LOCALE_STORAGE_KEY)});
      if (!cfg.locale && legacyLocale) cfg.locale = legacyLocale;
    }
  } catch (_) {}
  var supported = { en: 1, 'zh-Hans': 1, 'zh-Hant': 1, ja: 1, ko: 1 };
  function pickLang(raw) {
    if (!raw) return '';
    var s = String(raw).trim().toLowerCase().replace(/_/g, '-');
    if (s.indexOf('zh-hant') === 0 || s.indexOf('zh-tw') === 0 || s.indexOf('zh-hk') === 0 || s.indexOf('zh-mo') === 0) return 'zh-Hant';
    if (s.indexOf('zh') === 0) return 'zh-Hans';
    if (s.indexOf('ja') === 0) return 'ja';
    if (s.indexOf('ko') === 0) return 'ko';
    if (s.indexOf('en') === 0) return 'en';
    return '';
  }
  var lang = supported[cfg.locale] ? cfg.locale : '';
  if (!lang && typeof navigator !== 'undefined') {
    var list = Array.isArray(navigator.languages) ? navigator.languages : (navigator.language ? [navigator.language] : []);
    for (var i = 0; i < list.length && !lang; i++) lang = pickLang(list[i]);
  }
  root.lang = lang || 'zh-Hans';
  var dark = cfg.themeType === 'dark' || (cfg.themeType !== 'light' && window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches);
  var mode = dark ? 'dark' : 'light';
  var sysReduce = !!(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
  root.style.colorScheme = root.dataset.theme = mode;
  var sharp = cfg.sharpAppearanceMode === true;
  root.dataset.sharp = String(sharp);
  root.dataset.flat = String(cfg.flatAppearanceMode === true);
  root.dataset.coloredSidebar = String(cfg.coloredSidebar === true);
  root.dataset.reducedMotion = String(cfg.reducedMotion === true || sysReduce);
  root.dataset.sidebarCollapsed = String(sidebarCollapsed === true);
  var lsRaw = wb.loadingStyle || cfg.loadingStyle;
  var saRaw = wb.skeletonAnimation || cfg.skeletonAnimation;
  var dnRaw = wb.density || cfg.density;
  var rdRaw = wb.radiusPreset || cfg.radiusPreset;
  var ptRaw = wb.pageTransitionStyle || cfg.pageTransitionStyle;
  var rpRaw = wb.rippleEnabled !== undefined ? wb.rippleEnabled : cfg.rippleEnabled;
  var fsRaw = Number(wb.fontScale || cfg.fontScale || 1);
  var msRaw = Number(wb.motionScale || cfg.motionScale || 1);
  root.dataset.loadingStyle = (lsRaw === 'skeleton' || lsRaw === 'minimal' || lsRaw === 'veil') ? lsRaw : 'veil';
  root.dataset.skeletonAnim = (saRaw === 'pulse' || saRaw === 'static' || saRaw === 'shimmer') ? saRaw : 'shimmer';
  root.dataset.density = (dnRaw === 'comfortable' || dnRaw === 'spacious' || dnRaw === 'compact') ? dnRaw : 'compact';
  root.dataset.radius = sharp ? 'sharp' : ((rdRaw === 'sharp' || rdRaw === 'subtle' || rdRaw === 'soft' || rdRaw === 'default') ? rdRaw : 'default');
  root.dataset.pageTransition = (ptRaw === 'fade' || ptRaw === 'scale' || ptRaw === 'none' || ptRaw === 'slide') ? ptRaw : 'slide';
  root.dataset.ripple = String(rpRaw !== false);
  if (fsRaw === 0.92 || fsRaw === 1 || fsRaw === 1.08 || fsRaw === 1.15) root.style.setProperty('--dk-font-scale', String(fsRaw));
  if (msRaw === 0.75 || msRaw === 1 || msRaw === 1.3) root.style.setProperty('--dk-motion-scale', String(msRaw));
  var colors = cfg.paletteVersion === 3 && cfg[mode] || {};
  Object.keys(colors).forEach(function (key) {
    if (/^--(?:md-sys-color|dk-color-primary)-[a-z-]+$/.test(key) && /^#[0-9a-f]{6}$/i.test(colors[key])) root.style.setProperty(key, colors[key]);
  });
})();`
}

const CHARSET_META_RE = /<meta\b[^>]*\bcharset\b[^>]*>/i

/**
 * Inserts the inline pre-hydration script immediately after `<meta charset=...>` so the HTML5
 * charset declaration stays inside the first 1024 bytes while the script runs before stylesheets.
 */
export function injectBootScriptIntoHead(headChunks: string[], scriptContent: string): void {
  const scriptTag = `<script>${scriptContent}</script>`
  for (let i = 0; i < headChunks.length; i++) {
    const chunk = headChunks[i]
    if (!chunk) continue
    const match = CHARSET_META_RE.exec(chunk)
    if (match) {
      const insertAt = match.index + match[0].length
      headChunks[i] = `${chunk.slice(0, insertAt)}${scriptTag}${chunk.slice(insertAt)}`
      return
    }
  }
  headChunks.unshift(scriptTag)
}
