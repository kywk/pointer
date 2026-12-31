const LOCALE_KEY = 'pointer.site.locale';

const dict = {
  en: {
    'a11y.skip': 'Skip to main content',
    'nav.coreValue': 'Core Value',
    'nav.preview': 'Live UI',
    'nav.capabilities': 'Capabilities',
    'nav.quickstart': 'Deployment Check',
    'nav.demo': 'Live Demo',
    'hero.title': 'See which vulnerabilities to fix first',
    'hero.lead': 'A new CVE can flag the same package across many services. Pointer compares deployed versions against the advisory and shows which services call the affected function, helping security teams decide where to patch first.',
    'cv.title': 'A TLS vulnerability in payment-gateway',
    'preview.title': 'Open the Impact report to find the call site · Synthetic data',
    'demo.tabOverview': 'Overview',
    'demo.tabReport': 'Impact report',
    'demo.tabAlerts': 'Alerts',
    'demo.copy': 'Copy',
    'demo.copied': 'Copied',
    'cap.title': 'Capabilities',
    'wf.title': 'How Pointer checks a CVE',
    'deploy.title': 'Docker Compose files by deployment',
    'deploy.t1': 'Bundled database',
    'deploy.t2': 'Bundled + separate worker',
    'deploy.t3': 'External database',
    'deploy.t4': 'External + separate worker',
    'qs.desc': 'For bundled PostgreSQL, follow the deployment guide to export variables and prepare TLS certificates and storage before running the check.',
    'docs.d2Title': 'Deployment guide',
    'docs.d3Title': 'v2 specification',
    'docs.d4Title': 'Local development',
    'page.title': 'Pointer — Which vulnerabilities should you fix first?',
    'page.description': 'Pointer matches package versions to CVEs and checks where your code calls affected functions.',
    'cv.version': 'Affected package',
    'cv.package': 'The payment service uses tls-parser v1.4.2, an affected version. Next, check which functions the service calls.',
    'cv.call': 'Confirmed call',
    'cv.location': 'Line 142 of handshake.go calls ParseClientHello() directly, making the payment service a priority for patching.',
    'cv.fix': 'Verify the fix',
    'cv.snapshot': 'Three production instances still run build-482. After deployment, verify that each instance runs the patched build.',
    'wf.match': 'Pointer compares CycloneDX package versions with the affected range and links matches to deployed builds.',
    'wf.review': 'A code analysis agent checks call sites. Review a “no usage found” result manually. Missing source leaves usage undetermined.',
    'demo.copyFailed': 'Copy failed',
    'a11y.home': 'Pointer Home',
    'a11y.primary': 'Primary navigation',
    'a11y.language': 'Language switcher',
    'a11y.open': 'Open navigation menu',
    'a11y.mobile': 'Mobile navigation',
    'a11y.close': 'Close navigation',
    'a11y.sections': 'Mobile section navigation',
    'a11y.tabs': 'Interactive preview tabs',
    'a11y.topology': 'Choose deployment topology',
    'a11y.command': 'Deployment check command',
  },
  'zh-TW': {
    'a11y.skip': '跳到主內容',
    'nav.coreValue': '核心價值',
    'nav.preview': '介面預覽',
    'nav.capabilities': '核心能力',
    'nav.quickstart': '部署預檢',
    'nav.demo': '線上展示',
    'hero.title': '找出該先修的漏洞',
    'hero.lead': '一項套件漏洞可能同時影響多個服務。Pointer 先比對 CVE 公告與已部署的套件版本，再找出實際呼叫受影響函式的服務，讓資安團隊排定修補順序。',
    'cv.title': '付款服務 payment-gateway 的 TLS 漏洞',
    'preview.title': '切到「影響報告」查看呼叫位置・合成資料',
    'demo.tabOverview': '總覽',
    'demo.tabReport': '影響報告',
    'demo.tabAlerts': '告警',
    'demo.copy': '複製',
    'demo.copied': '已複製',
    'cap.title': '功能與部署',
    'wf.title': 'Pointer 如何判定漏洞影響',
    'deploy.title': '各部署方式需要的 Compose 檔案',
    'deploy.t1': '隨附資料庫',
    'deploy.t2': '隨附庫＋獨立 Worker',
    'deploy.t3': '外部資料庫',
    'deploy.t4': '外部庫＋獨立 Worker',
    'qs.desc': '使用隨附 PostgreSQL 時，請依部署指南匯出環境變數、備妥 TLS 憑證與儲存目錄，再執行預檢。',
    'docs.d2Title': '部署設定指南',
    'docs.d3Title': '第二版規格',
    'docs.d4Title': '本機開發',
    'page.title': 'Pointer — 哪些漏洞該先修？',
    'page.description': 'Pointer 比對套件版本與 CVE，再檢查程式碼在哪裡呼叫受影響的函式。',
    'cv.version': '受影響的套件',
    'cv.package': '付款服務使用的 tls-parser v1.4.2 落在受影響範圍內，接著要查服務呼叫了哪些函式。',
    'cv.call': '確認呼叫',
    'cv.location': 'handshake.go 第 142 行直接呼叫 ParseClientHello()，應優先修補付款服務。',
    'cv.fix': '驗證修補',
    'cv.snapshot': '正式環境有 3 個執行個體仍使用 build-482。部署後逐一核對版本，確認都已換成修補版。',
    'wf.match': 'Pointer 比對 CycloneDX 清冊與漏洞影響版本範圍，再對照已部署的建置版本。',
    'wf.review': '分析代理檢查程式碼呼叫點。「未發現使用」仍需人工確認，缺少原始碼時則標示「無法判定」。',
    'demo.copyFailed': '複製失敗',
    'a11y.home': 'Pointer 首頁',
    'a11y.primary': '主導覽',
    'a11y.language': '切換語言',
    'a11y.open': '開啟導覽',
    'a11y.mobile': '行動版導覽',
    'a11y.close': '關閉導覽',
    'a11y.sections': '頁面章節',
    'a11y.tabs': '互動預覽頁籤',
    'a11y.topology': '選擇部署方式',
    'a11y.command': '部署預檢指令',
  },
};

const topologies = {
  allinone: 'compose.yaml + postgres.yaml',
  'bundled-split': 'compose.yaml + postgres.yaml + split.yaml',
  external: 'compose.yaml',
  'external-split': 'compose.yaml + split.yaml',
};

let savedLocale = null;
try {
  savedLocale = localStorage.getItem(LOCALE_KEY);
} catch {
  savedLocale = null;
}

let currentLocale = savedLocale === 'zh-TW' ? 'zh-TW' : 'en';
let currentTopo = 'allinone';

const t = (key) => dict[currentLocale][key] ?? dict.en[key] ?? key;

function renderTopology() {
  document.getElementById('topoSummary').textContent = topologies[currentTopo];

  document.querySelectorAll('[data-topo]').forEach((tab) => {
    tab.setAttribute('aria-selected', String(tab.dataset.topo === currentTopo));
  });
}

function applyLocale(locale, persist = false) {
  if (persist && locale === currentLocale) return;
  currentLocale = locale === 'zh-TW' ? 'zh-TW' : 'en';
  document.documentElement.lang = currentLocale === 'en' ? 'en' : 'zh-Hant-TW';
  document.title = t('page.title');
  const metaDesc = document.querySelector('meta[name="description"]');
  if (metaDesc) metaDesc.setAttribute('content', t('page.description'));

  for (const key of ['title', 'description']) {
    document.querySelector(`meta[property="og:${key}"]`).content = t(`page.${key}`);
  }
  document.querySelectorAll('[data-label]').forEach((el) => {
    el.setAttribute('aria-label', t(el.dataset.label));
  });

  if (persist) {
    try {
      localStorage.setItem(LOCALE_KEY, currentLocale);
    } catch { /* ignore storage errors */ }
  }

  document.querySelectorAll('[data-i18n]').forEach((el) => {
    const key = el.dataset.i18n;
    if (dict[currentLocale][key]) {
      el.textContent = dict[currentLocale][key];
    }
  });

  document.querySelectorAll('.locale-btn').forEach((btn) => {
    const active = btn.dataset.locale === currentLocale;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-pressed', String(active));
  });

  document.querySelectorAll('[data-guide]').forEach((link) => {
    const suffix = currentLocale === 'en' ? '.en.md' : '.md';
    link.href = `https://github.com/kywk/pointer/blob/main/docs/guides/${link.dataset.guide}${suffix}`;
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
document.querySelectorAll('.locale-btn').forEach((btn) => {
  btn.addEventListener('click', () => applyLocale(btn.dataset.locale, true));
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
  frame.contentWindow?.postMessage({ type: 'pointer:locale', locale: currentLocale }, location.origin);
}

function showFeature(tab) {
  selectFeature(tab);
  const frame = document.createElement('iframe');
  frame.title = 'Pointer · ' + tab.textContent;
  // A language change can precede the demo's message listener.
  frame.addEventListener('load', () => syncPreview(frame));
  frame.src = './demo/?preview&theme=light&lang=' + currentLocale + '#' + tab.dataset.route;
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
applyLocale(currentLocale, false);
