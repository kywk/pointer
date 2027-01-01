import { createI18n } from './dogstack-i18n.js';

const LOCALE_KEY = 'pointer.site.locale';

const topologies = {
  allinone: 'compose.yaml + postgres.yaml',
  'bundled-split': 'compose.yaml + postgres.yaml + split.yaml',
  external: 'compose.yaml',
  'external-split': 'compose.yaml + split.yaml',
};

async function json(path) {
  const response = await fetch(path, { cache: 'no-cache' });
  if (!response.ok) throw new Error(`${path}: ${response.status}`);
  return response.json();
}

const manifest = await json('./locales/manifest.json');

// The website keeps its own choice, apart from the one of the product.
let chosen = manifest.default;
try {
  const saved = localStorage.getItem(LOCALE_KEY);
  if (manifest.locales.some(({ tag }) => tag === saved)) chosen = saved;
} catch { /* ignore storage errors */ }
window.dogstackLocale = {
  get value() { return chosen; },
  set(tag) {
    chosen = tag;
    try { localStorage.setItem(LOCALE_KEY, tag); } catch { /* ignore storage errors */ }
  },
};

const i18n = createI18n({ manifest, load: async (tag) => ({ site: await json(`./locales/${tag}/site.json`) }) });
const t = (key) => i18n.t('site.' + key);
const failure = document.getElementById('localeFailed');
i18n.onError = () => { failure.hidden = false; };

let currentTopo = 'allinone';

function renderTopology() {
  document.getElementById('topoSummary').textContent = topologies[currentTopo];

  document.querySelectorAll('[data-topo]').forEach((tab) => {
    tab.setAttribute('aria-selected', String(tab.dataset.topo === currentTopo));
  });
}

function applyLocale() {
  failure.hidden = true;
  document.documentElement.lang = i18n.locale;
  document.title = t('page.title');
  document.querySelector('meta[name="description"]').content = t('page.description');
  for (const key of ['title', 'description']) {
    document.querySelector(`meta[property="og:${key}"]`).content = t(`page.${key}`);
  }
  document.querySelectorAll('[data-label]').forEach((el) => el.setAttribute('aria-label', t(el.dataset.label)));
  document.querySelectorAll('[data-i18n]').forEach((el) => { el.textContent = t(el.dataset.i18n); });
  document.querySelectorAll('[data-i18n-alt]').forEach((el) => { el.alt = t(el.dataset.i18nAlt); });
  document.querySelectorAll('[data-i18n-href]').forEach((el) => { el.href = t(el.dataset.i18nHref); });

  document.querySelectorAll('.locale-btn').forEach((btn) => {
    const active = btn.dataset.locale === i18n.locale;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-pressed', String(active));
  });

  const frame = panel.querySelector('iframe');
  if (frame) syncPreview(frame);
  else showFeature(activeTab);
  renderTopology();
}

let copyTimer;
async function copyText(text, btn) {
  try {
    await navigator.clipboard.writeText(text);
    btn.dataset.i18n = 'demo.copied';
  } catch {
    btn.dataset.i18n = 'demo.copyFailed';
  }
  btn.textContent = t(btn.dataset.i18n);
  clearTimeout(copyTimer);
  copyTimer = setTimeout(() => {
    btn.dataset.i18n = 'demo.copy';
    btn.textContent = t('demo.copy');
  }, 1800);
}

function setupKeyboardTabs(selector, onSelect) {
  const tabs = Array.from(document.querySelectorAll(selector));
  tabs.forEach((tab, idx) => {
    tab.addEventListener('keydown', (e) => {
      let nextIdx = null;
      if (e.key === 'ArrowRight' || e.key === 'ArrowDown') nextIdx = (idx + 1) % tabs.length;
      if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') nextIdx = (idx - 1 + tabs.length) % tabs.length;
      if (e.key === 'Home') nextIdx = 0;
      if (e.key === 'End') nextIdx = tabs.length - 1;
      if (nextIdx !== null) {
        e.preventDefault();
        tabs[nextIdx].focus();
        onSelect(tabs[nextIdx]);
      }
    });
  });
}

// Initialize interactions
document.querySelectorAll('.locale-switch').forEach((group) => {
  group.replaceChildren(...manifest.locales.map(({ tag, name, short }) => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'locale-btn';
    btn.dataset.locale = btn.lang = tag;
    btn.title = name;
    btn.textContent = short;
    btn.addEventListener('click', () => {
      failure.hidden = true;
      i18n.set(tag).catch(() => { failure.hidden = false; });
    });
    return btn;
  }));
});

// Mobile <dialog> Drawer
const mobileDrawer = document.getElementById('mobileDrawer');
const openDrawerBtn = document.getElementById('openDrawerBtn');
const closeDrawerBtn = document.getElementById('closeDrawerBtn');

if (mobileDrawer && openDrawerBtn && closeDrawerBtn) {
  openDrawerBtn.addEventListener('click', () => {
    mobileDrawer.showModal();
    openDrawerBtn.setAttribute('aria-expanded', 'true');
  });

  const closeDrawer = () => {
    if (mobileDrawer.open) mobileDrawer.close();
  };

  window.matchMedia('(max-width: 1279px)').addEventListener('change', event => {
    if (!event.matches) closeDrawer();
  });
  closeDrawerBtn.addEventListener('click', closeDrawer);
  mobileDrawer.addEventListener('click', (e) => {
    if (e.target === mobileDrawer) closeDrawer();
  });
  mobileDrawer.querySelectorAll('a').forEach((link) => {
    link.addEventListener('click', closeDrawer);
  });
  mobileDrawer.addEventListener('close', () => {
    openDrawerBtn.setAttribute('aria-expanded', 'false');
    openDrawerBtn.focus({ preventScroll: true });
  });
}

// Launch the real demo on a fresh route without adding iframe history entries
// or letting the product router move keyboard focus away from the tabs.
const panel = document.getElementById('preview-panel');
const features = [...document.querySelectorAll('.feature-tabs [role="tab"]')];
let activeTab = features[0];

function selectFeature(tab) {
  activeTab = tab;
  for (const item of features) {
    item.setAttribute('aria-selected', String(item === tab));
    item.tabIndex = item === tab ? 0 : -1;
  }
  panel.setAttribute('aria-labelledby', tab.id);
}

function syncPreview(frame) {
  frame.title = 'Pointer · ' + activeTab.textContent;
  frame.contentWindow?.postMessage({ type: 'pointer:locale', locale: i18n.locale }, location.origin);
}

function showFeature(tab) {
  selectFeature(tab);
  const frame = document.createElement('iframe');
  frame.title = 'Pointer · ' + tab.textContent;
  // A language change can precede the demo's message listener.
  frame.addEventListener('load', () => syncPreview(frame));
  frame.src = './demo/?preview&theme=light&lang=' + i18n.locale + '#' + tab.dataset.route;
  panel.replaceChildren(frame);
}

for (const tab of features) tab.addEventListener('click', () => showFeature(tab));
setupKeyboardTabs('.feature-tabs [role="tab"]', showFeature);

// Follow drill-downs and filters inside the product, too.
window.addEventListener('message', (event) => {
  const frame = panel.firstElementChild;
  if (event.origin !== location.origin || event.source !== frame?.contentWindow ||
      event.data?.type !== 'pointer:preview') return;
  const route = event.data.path;
  if (typeof route !== 'string') return;
  const tab = features.find(item => item.dataset.route === route) ??
    (route.startsWith('/alerts/') ? document.getElementById('tab-report') : null);
  if (tab) {
    selectFeature(tab);
    frame.title = 'Pointer · ' + tab.textContent;
  }
});

// Deployment Topologies
document.querySelectorAll('[data-topo]').forEach((tab) => {
  tab.addEventListener('click', () => {
    currentTopo = tab.dataset.topo;
    renderTopology();
  });
});
setupKeyboardTabs('.topo-tab[role="tab"]', (tab) => {
  currentTopo = tab.dataset.topo;
  renderTopology();
});

document.getElementById('copyQuickStartBtn')?.addEventListener('click', (e) => {
  const qsCode = document.getElementById('qsCode');
  if (qsCode) copyText(qsCode.textContent, e.currentTarget);
});

// Initial render
i18n.subscribe(applyLocale);
await i18n.start();
