const LOCALE_KEY = 'pointer.site.locale';

const dict = {
  'zh-TW': {
    'a11y.skip': '跳到主內容',
    'nav.preview': '介面預覽',
    'nav.capabilities': '核心能力',
    'nav.workflow': '兩階段分析',
    'nav.deploy': '部署架構',
    'nav.docs': '文件導覽',
    'nav.github': 'GitHub 原始碼',
    'hero.badge1': '企業內網自架 · On-Premises',
    'hero.badge2': 'DogStack Sidebar UI v2.0',
    'hero.badge3': '繁中 / EN 雙語介面',
    'hero.title': '從公開威脅追查到軟體資產，兩階段精準鎖定真正受影響的程式碼',
    'hero.lead': 'Pointer 是專為資安、開發與維運團隊打造的漏洞情報與威脅影響分析中樞。先以程式確定性比對 CycloneDX SBOM 確認版本命中，再由受控分析代理檢視原始碼呼叫路徑，大幅濾除雜訊告警，並驗證修補版本退場後才結案。',
    'hero.ctaDeploy': '快速部署指南',
    'hero.ctaPreview': '互動體驗真實介面',
    'hero.ctaRepo': '瀏覽原始碼',
    'metric.m1Label': '分析架構',
    'metric.m1Value': '兩階段（版本 ＋ 程式碼）',
    'metric.m2Label': '清冊與交換標準',
    'metric.m3Label': '部署拓撲',
    'metric.m3Value': '4 種 Docker 隔離組態',
    'metric.m4Label': '無障礙與設計',
    'demo.srHeading': 'Pointer 互動操作介面預覽',
    'demo.navOverview': '總覽',
    'demo.navReport': '兩段式報告',
    'demo.navAlerts': '告警與處理',
    'demo.navAssets': '軟體資產',
    'demo.navNotif': '通知中心',
    'demo.navAdmin': '系統管理',
    'demo.userRole': '資安分析師',
    'demo.tabOverview': '1. 三層聚焦總覽',
    'demo.tabReport': '2. 兩段式影響報告',
    'demo.tabAlerts': '3. 告警篩選清單',
    'demo.healthOk': '系統健康',
    'demo.healthSources': '情資來源正常（NVD / OSV / CISA KEV）',
    'demo.healthInventory': '軟體清冊完成比對（24 個服務）',
    'demo.healthAgent': '分析代理：Corgi',
    'demo.funnelTitle': '風險篩減漏斗',
    'demo.funnelHint': '點擊各層篩選下方告警',
    'demo.f1': '1. 公開重大情資',
    'demo.f1Share': '(情資基數)',
    'demo.f1Detail': 'CVSS ≥ 9.0 或列入 CISA KEV',
    'demo.f2': '2. 版本確認命中',
    'demo.f2Detail': 'CycloneDX SBOM 確定性比對未結案告警',
    'demo.f3': '3. 實際用到受影響範圍',
    'demo.f3Detail': '確認使用 3 · 疑似使用 2（優先修復對象）',
    'demo.f4': '4. 未發現使用／待分析',
    'demo.f4Detail': '未發現使用 11 · 待分析或無法判定 2',
    'demo.sevTitle': '急迫性與嚴重度分數分布',
    'demo.sevTotal': '未結案共 18 筆',
    'demo.immHint': 'CVSS ≥ 9.0 或 KEV',
    'demo.priorityTitle': '優先待處理告警',
    'demo.showAll': '顯示全部範例',
    'demo.stage1Title': '區塊一：版本與部署影響（確定性比對）',
    'demo.s1Comp': '受影響元件',
    'demo.s1Range': '受影響版本範圍',
    'demo.s1Path': '相依路徑',
    'demo.s1Deploy': '正式環境部署快照',
    'demo.stage2Title': '區塊二：受影響功能面與程式碼使用分析',
    'demo.s2Surface': 'AI 萃取受影響功能面：ParseClientHello() 處理畸形 TLS 擴充欄位時觸發記憶體越界讀取。',
    'demo.directCall': '直接呼叫',
    'demo.commitLabel': '分析 Commit：',
    'demo.copy': '複製',
    'demo.copied': '已複製',
    'demo.chain': '證據鏈：auth-sdk v2.1.0 → tls-parser v1.4.2 → handshake.go:142 (ParseClientHello)',
    'demo.alertsTitle': '告警清單（依程式碼使用與急迫性排序）',
    'badge.immediate': '立即處理',
    'badge.critBand': '嚴重 9.0–10.0',
    'badge.highBand': '重 7.0–8.9',
    'badge.medBand': '中 4.0–6.9',
    'badge.lowBand': '輕 0.1–3.9',
    'badge.used94': '確認使用 94%',
    'filter.all': '全部 (5)',
    'filter.immediate': '立即處理',
    'filter.used': '確認／疑似使用',
    'filter.notUsed': '未發現使用',
    'cap.title': '六大核心模組：對應真實導覽結構，覆蓋完整資安作業閉環',
    'cap.desc': '即使尚未導入軟體清冊，也能立即啟動情資追蹤與 KEV 監控；接入 CI/CD SBOM 後自動銜接兩階段風險分析與部署退場驗證。',
    'cap.m1Title': '威脅情報（Threat Intel）',
    'cap.m1Desc': '彙整資安新聞、每日情資摘要、CVE 漏洞庫、CISA KEV 已知遭利用清單，並支援離線情資包安全匯入。',
    'cap.m1Item1': '自訂關注清單（Watchlists）即時追蹤',
    'cap.m1Item2': '內網離線匯入（pointer-cli 打包驗證）',
    'cap.m2Title': '軟體資產（Software Assets）',
    'cap.m2Desc': '以專案與服務管理 CycloneDX 1.6 / 1.7 SBOM、直接與間接相依樹，以及各環境實際部署快照。',
    'cap.m2Item1': 'CI/CD 權杖推送與版本差異比對',
    'cap.m2Item2': '精準追蹤正式環境執行個體與建置版次',
    'cap.m3Title': '告警與處理（Alerts & Triage）',
    'cap.m3Desc': '完整呈現 CVSS 分數、急迫性與程式碼使用判定，支援接手、風險接受到期提醒與退場結案驗證。',
    'cap.m3Item1': '匯出 Markdown / PDF 影響報告',
    'cap.m3Item2': '輸出標準 OpenVEX / CycloneDX VEX',
    'cap.m4Title': '三層聚焦總覽（Overview）',
    'cap.m4Desc': '依資安與開發角色動態聚焦：系統健康燈、風險篩減漏斗、分數分布條、優先告警與團隊修復進度。',
    'cap.m4Item1': '零異常時精簡為單行健康狀態列',
    'cap.m4Item2': '比對未完成時明示不完整，絕不冒充零風險',
    'cap.m5Title': '通知中心（Notifications）',
    'cap.m5Desc': '依團隊與嚴重度規則派送即時通知與每日摘要，保留完整派送紀錄、失敗重試與暫緩清單。',
    'cap.m5Item1': '個人與團隊收件策略獨立配置',
    'cap.m5Item2': '站內未讀徽章（超過 99 顯示 99+）',
    'cap.m6Title': '系統管理與治理（Admin）',
    'cap.m6Desc': '內建 OIDC 企業單一登入、管理者 MFA、三帳號 PostgreSQL 權限隔離、資料保存與稽核軌跡。',
    'cap.m6Item1': '受控 AI 助理與程式碼分析代理設定',
    'cap.m6Item2': '原生備份、還原與全操作稽核日誌',
    'wf.title': '兩階段影響分析：區分「裝了套件」與「真的用到漏洞函式」',
    'wf.desc': '傳統掃描只看套件版本，往往產生大量誤報。Pointer 將版本比對與程式碼分析拆分為可驗證、可稽核的兩個獨立階段。',
    'wf.s1Title': '公開情資與 KEV 彙整',
    'wf.s1Desc': '定時同步或離線匯入漏洞情資，標註 CVSS 數值、四級嚴重度與 CISA KEV 急迫性標記。',
    'wf.s2Title': '階段一：確定性版本比對',
    'wf.s2Desc': '由程式直接比對 CycloneDX SBOM、相依路徑與正式環境部署快照，產出高信度版本命中結果。',
    'wf.s3Title': '階段二：受控程式碼分析',
    'wf.s3Desc': '透過 Webhook 或 Corgi 分析代理檢視受影響功能面與呼叫點，附檔案行號、Commit SHA 與證據鏈。',
    'wf.s4Title': '人工確認、VEX 與退場驗證',
    'wf.s4Desc': '未發現使用標註「AI 研判，待人工確認」；確認修復後，待受影響建置退出正式環境再正式結案。',
    'deploy.title': '部署與技術架構：四種企業內網 Docker Compose 拓撲',
    'deploy.desc': '所有容器與資料庫權限皆遵循最小權限隔離設計（Flyway 遷移帳號、應用帳號與稽核唯讀帳號分離）。',
    'deploy.t1': '1. 單機整合（快速試用）',
    'deploy.t2': '2. 獨立 PostgreSQL',
    'deploy.t3': '3. 前後端分離',
    'deploy.t4': '4. 離線內網（Air-Gapped）',
    'stack.web': 'Composition API、Pinia、原生 dialog 元件與 8 解析度自動化 UI 回歸驗證。',
    'stack.api': '單一執行檔涵蓋情資擷取、比對引擎、告警狀態機與 pointer-cli 離線打包工具。',
    'stack.db': '版本化 SQL 遷移（V1–V27）搭配三帳號角色隔離與完整稽核留存。',
    'stack.contract': 'contracts/openapi.yaml 作為前後端與 CI/CD 整合的單一 HTTP 契約來源。',
    'docs.title': '專案文件：規格、設計系統與操作手冊',
    'docs.d1': 'DogStack 左側欄、色彩語意、兩階段標籤與 WCAG 2.2 AA 驗收標準',
    'docs.d2Title': '部署設定指南',
    'docs.d2': '環境變數、四種 Docker Compose 拓撲、TLS 與資料庫分權',
    'docs.d3Title': '第二版規格（v2-spec）',
    'docs.d3': '兩階段影響分析、受控程式碼分析代理與 VEX 匯出驗收案例',
    'docs.d4Title': '本機開發與驗證指南',
    'docs.d4': '前後端測試、OpenAPI 契約檢查與多解析度 UI 回歸流程',
    'footer.copy': ' — 資安前線情報站 · DogStack UI v2.0.0',
  },
  en: {
    'a11y.skip': 'Skip to main content',
    'nav.preview': 'Live UI',
    'nav.capabilities': 'Capabilities',
    'nav.workflow': 'Two-Stage Flow',
    'nav.deploy': 'Deployment',
    'nav.docs': 'Docs',
    'nav.github': 'GitHub Repo',
    'hero.badge1': 'On-Premises Self-Hosted',
    'hero.badge2': 'DogStack Sidebar UI v2.0',
    'hero.badge3': 'Bilingual zh-TW / EN',
    'hero.title': 'Trace public threats to software assets—pinpoint vulnerable code in two stages',
    'hero.lead': 'Pointer is an on-premises vulnerability intelligence and threat-impact analysis hub for security, dev, and ops teams. Stage 1 matches CycloneDX SBOM versions deterministically; Stage 2 runs controlled code-usage analysis to cut alert noise and verify production retirement before closure.',
    'hero.ctaDeploy': 'Quick Start Deploy',
    'hero.ctaPreview': 'Explore Live UI',
    'hero.ctaRepo': 'Browse Source',
    'metric.m1Label': 'Analysis Engine',
    'metric.m1Value': '2-Stage (Version + Code)',
    'metric.m2Label': 'SBOM & Standards',
    'metric.m3Label': 'Deploy Topologies',
    'metric.m3Value': '4 Isolated Docker Modes',
    'metric.m4Label': 'Accessibility & UI',
    'demo.srHeading': 'Interactive Pointer Workspace Preview',
    'demo.navOverview': 'Overview',
    'demo.navReport': 'Impact Report',
    'demo.navAlerts': 'Alerts & Triage',
    'demo.navAssets': 'Software Assets',
    'demo.navNotif': 'Notifications',
    'demo.navAdmin': 'Administration',
    'demo.userRole': 'Security Analyst',
    'demo.tabOverview': '1. 3-Layer Overview',
    'demo.tabReport': '2. Two-Stage Report',
    'demo.tabAlerts': '3. Alert Triage List',
    'demo.healthOk': 'Healthy',
    'demo.healthSources': 'Intel feeds active (NVD / OSV / CISA KEV)',
    'demo.healthInventory': 'SBOM matched (24 services)',
    'demo.healthAgent': 'Analysis Agent: Corgi',
    'demo.funnelTitle': 'Risk Reduction Funnel',
    'demo.funnelHint': 'Click a stage to filter alerts below',
    'demo.f1': '1. Public Major Threats',
    'demo.f1Share': '(Intel base)',
    'demo.f1Detail': 'CVSS ≥ 9.0 or listed in CISA KEV',
    'demo.f2': '2. Version Confirmed',
    'demo.f2Detail': 'Active alerts from deterministic CycloneDX SBOM matching',
    'demo.f3': '3. Vulnerable Surface Reached',
    'demo.f3Detail': 'Confirmed used 3 · Possibly used 2 (Fix first)',
    'demo.f4': '4. Not Used / Pending Analysis',
    'demo.f4Detail': 'Not used 11 · Pending or undetermined 2',
    'demo.sevTitle': 'Urgency & CVSS Severity Bands',
    'demo.sevTotal': '18 open alerts',
    'demo.immHint': 'CVSS ≥ 9.0 or KEV',
    'demo.priorityTitle': 'Priority Open Alerts',
    'demo.showAll': 'Show All Samples',
    'demo.stage1Title': 'Stage 1: Version & Deployment Impact (Deterministic)',
    'demo.s1Comp': 'Affected Component',
    'demo.s1Range': 'Vulnerable Range',
    'demo.s1Path': 'Dependency Path',
    'demo.s1Deploy': 'Production Snapshot',
    'demo.stage2Title': 'Stage 2: Vulnerable Surface & Code-Usage Analysis',
    'demo.s2Surface': 'AI-extracted surface: ParseClientHello() triggers out-of-bounds read on malformed TLS extensions.',
    'demo.directCall': 'Direct Call',
    'demo.commitLabel': 'Analyzed Commit:',
    'demo.copy': 'Copy',
    'demo.copied': 'Copied',
    'demo.chain': 'Evidence chain: auth-sdk v2.1.0 → tls-parser v1.4.2 → handshake.go:142 (ParseClientHello)',
    'demo.alertsTitle': 'Alerts (sorted by code usage & urgency)',
    'badge.immediate': 'Immediate',
    'badge.critBand': 'Critical 9.0–10.0',
    'badge.highBand': 'High 7.0–8.9',
    'badge.medBand': 'Medium 4.0–6.9',
    'badge.lowBand': 'Low 0.1–3.9',
    'badge.used94': 'Confirmed Used 94%',
    'filter.all': 'All (5)',
    'filter.immediate': 'Immediate',
    'filter.used': 'Confirmed / Possible',
    'filter.notUsed': 'Not Used',
    'cap.title': 'Six Core Modules: Built around the real Pointer navigation architecture',
    'cap.desc': 'Start tracking threat feeds and CISA KEV on day one without an SBOM; connect CI/CD CycloneDX uploads to unlock two-stage impact analysis and retirement checks.',
    'cap.m1Title': 'Threat Intelligence',
    'cap.m1Desc': 'Aggregates security news, daily digests, CVE databases, CISA KEV, and signed offline air-gapped intelligence bundles.',
    'cap.m1Item1': 'Custom watchlists for zero-day monitoring',
    'cap.m1Item2': 'Offline bundle import verified via pointer-cli',
    'cap.m2Title': 'Software Assets',
    'cap.m2Desc': 'Manages CycloneDX 1.6 / 1.7 SBOMs per service, direct & transitive dependency trees, and live deployment snapshots.',
    'cap.m2Item1': 'CI/CD scoped ingest tokens & build diffs',
    'cap.m2Item2': 'Tracks exact production builds and instances',
    'cap.m3Title': 'Alerts & Triage',
    'cap.m3Desc': 'Displays CVSS scores, urgency, and code-usage verdicts with ownership, risk acceptance expiry, and retirement verification.',
    'cap.m3Item1': 'Export Markdown / PDF impact reports',
    'cap.m3Item2': 'Generate OpenVEX / CycloneDX VEX documents',
    'cap.m4Title': '3-Layer Focused Overview',
    'cap.m4Desc': 'Role-aware dashboard combining system health, risk reduction funnel, severity bands, priority alerts, and team progress.',
    'cap.m4Item1': 'Compact single-line health strip when nominal',
    'cap.m4Item2': 'Explicitly flags incomplete scans—never fakes zero risk',
    'cap.m5Title': 'Notifications',
    'cap.m5Desc': 'Routes real-time alerts and daily digests by team and severity policy, with full delivery logs and retry holds.',
    'cap.m5Item1': 'Independent personal & team routing policies',
    'cap.m5Item2': 'In-app unread inbox badge (99+ cap)',
    'cap.m6Title': 'Administration & Governance',
    'cap.m6Desc': 'Enterprise OIDC SSO, admin MFA, 3-account PostgreSQL privilege isolation, retention policies, and audit trails.',
    'cap.m6Item1': 'Controlled AI assistant & code-analysis agent config',
    'cap.m6Item2': 'Built-in backup, restore & full audit history',
    'wf.title': 'Two-Stage Analysis: Separate “installed package” from “vulnerable code”',
    'wf.desc': 'Version-only scanners flood teams with false positives. Pointer splits version matching and code reachability into two auditable stages.',
    'wf.s1Title': 'Public Intel & KEV Ingestion',
    'wf.s1Desc': 'Continuously syncs or imports offline vulnerability feeds with CVSS scores, severity tiers, and CISA KEV flags.',
    'wf.s2Title': 'Stage 1: Deterministic Matching',
    'wf.s2Desc': 'Matches CycloneDX SBOM dependency paths against production deployment snapshots with zero LLM guesswork.',
    'wf.s3Title': 'Stage 2: Controlled Code Analysis',
    'wf.s3Desc': 'Invokes Webhook or Corgi analysis agents to verify vulnerable call sites with file lines, commit SHA, and evidence chains.',
    'wf.s4Title': 'Human Review, VEX & Retirement',
    'wf.s4Desc': 'Marks not-used verdicts for one-click human confirmation, exports VEX, and closes only after affected builds leave production.',
    'deploy.title': 'Deployment & Architecture: Four on-premises Docker Compose topologies',
    'deploy.desc': 'Every deployment enforces 3-account PostgreSQL isolation (migrator, runtime app, and read-only audit roles).',
    'deploy.t1': '1. All-in-One (Quick Start)',
    'deploy.t2': '2. External PostgreSQL',
    'deploy.t3': '3. Split Web / API',
    'deploy.t4': '4. Air-Gapped Offline',
    'stack.web': 'Composition API, Pinia, native dialog controls, and 8-viewport automated UI regression testing.',
    'stack.api': 'Single Go binary covering feed sync, matching engine, alert state machine, and pointer-cli bundler.',
    'stack.db': 'Versioned Flyway SQL migrations (V1–V27) with 3-role privilege separation and audit retention.',
    'stack.contract': 'contracts/openapi.yaml as the single HTTP contract across Go, Vue, and CI/CD integrations.',
    'docs.title': 'Documentation: Specifications, Design System & Guides',
    'docs.d1': 'DogStack sidebar spec, semantic colors, two-stage badges, and WCAG 2.2 AA checklist',
    'docs.d2Title': 'Deployment Configuration Guide',
    'docs.d2': 'Environment variables, 4 Docker Compose topologies, TLS, and PostgreSQL role isolation',
    'docs.d3Title': 'v2 Specification (v2-spec)',
    'docs.d3': 'Two-stage impact analysis, controlled code-usage agent, and VEX export acceptance criteria',
    'docs.d4Title': 'Local Development & Verification',
    'docs.d4': 'Frontend/backend tests, OpenAPI contract checks, and multi-viewport UI regression',
    'footer.copy': ' — Frontline Security Intelligence Hub · DogStack UI v2.0.0',
  },
};

const demoAlerts = [
  {
    cve: 'CVE-2026-21408',
    service: 'payment-gateway',
    score: 9.8,
    tier: 'critical',
    kev: true,
    immediate: true,
    usage: 'used',
    conf: '94%',
    env: 'prod-tw-1',
    owner: 'Alice Lin',
  },
  {
    cve: 'CVE-2026-19832',
    service: 'checkout-api',
    score: 8.6,
    tier: 'high',
    kev: true,
    immediate: true,
    usage: 'possibly_used',
    conf: '76%',
    env: 'prod-tw-1',
    owner: 'Ken Wu',
  },
  {
    cve: 'CVE-2026-17504',
    service: 'ledger-worker',
    score: 9.1,
    tier: 'critical',
    kev: false,
    immediate: true,
    usage: 'not_used',
    conf: '91%',
    env: 'prod-sg-2',
    owner: 'Unassigned',
  },
  {
    cve: 'CVE-2026-14210',
    service: 'billing-portal',
    score: 7.5,
    tier: 'high',
    kev: false,
    immediate: false,
    usage: 'used',
    conf: '88%',
    env: 'prod-tw-1',
    owner: 'Mei Chen',
  },
  {
    cve: 'CVE-2026-11049',
    service: 'report-exporter',
    score: 5.3,
    tier: 'medium',
    kev: false,
    immediate: false,
    usage: 'not_used',
    conf: '89%',
    env: 'staging',
    owner: 'Unassigned',
  },
];

const topologies = {
  allinone: {
    cmdLabel: 'shell · deploy/compose.yaml',
    code: `git clone https://github.com/kywk/pointer.git
cd pointer/deploy
cp .env.example .env
docker compose -f compose.yaml -f postgres.yaml up -d`,
    'zh-TW': {
      heading: '單機整合部署（All-in-One）',
      summary: '適合 PoC 評估或中小規模內網環境，一條指令啟動 PostgreSQL 17、Flyway 遷移、Go API 與 Vue 3 前端。',
      points: [
        '內建 PostgreSQL 17 與自動角色分權初始化腳本（roles.sh）',
        '前端 Nginx 反向代理同源 API，無 CORS 設定負擔',
        '支援一鍵切換 OIDC 企業登入與管理者 TOTP MFA',
      ],
    },
    en: {
      heading: 'All-in-One Deployment',
      summary: 'Ideal for quick evaluation or compact internal setups—starts PostgreSQL 17, Flyway migrations, Go API, and Vue 3 web UI together.',
      points: [
        'Includes PostgreSQL 17 with automated 3-role initialization (roles.sh)',
        'Same-origin Nginx reverse proxy for API & static assets',
        'Ready for enterprise OIDC SSO and admin TOTP MFA',
      ],
    },
  },
  'external-db': {
    cmdLabel: 'shell · deploy/compose.yaml (External DB)',
    code: `cd pointer/deploy
# Configure POINTER_DB_HOST and 3 isolated DB accounts in .env
bash roles.sh
docker compose -f compose.yaml up -d`,
    'zh-TW': {
      heading: '獨立企業資料庫（External PostgreSQL）',
      summary: '連接企業既有的高可用 PostgreSQL 17 叢集，嚴格區分遷移、應用與稽核三個資料庫角色。',
      points: [
        'Flyway 遷移帳號僅於版本升級時使用，執行期容器無 DDL 權限',
        '稽核紀錄與備份策略直接銜接既有 DBA 維運體系',
        '支援 TLS 憑證掛載與加密連線驗證',
      ],
    },
    en: {
      heading: 'External PostgreSQL Cluster',
      summary: 'Connects to your managed HA PostgreSQL 17 cluster while enforcing 3-account privilege separation.',
      points: [
        'Migrator account runs Flyway only; runtime container holds zero DDL privileges',
        'Aligns cleanly with existing DBA backup and monitoring pipelines',
        'Supports TLS certificate mounting and verified DB connections',
      ],
    },
  },
  split: {
    cmdLabel: 'shell · deploy/split.yaml',
    code: `cd pointer/deploy
docker compose -f split.yaml up -d`,
    'zh-TW': {
      heading: '前後端分離拓撲（Split Web / API）',
      summary: '將前端靜態服務、Go API 伺服器與背景同步分離，便於掛載企業既有負載平衡器與 WAF。',
      points: [
        '前端與 API 獨立擴充並驗證版本一致性（API Ready 狀態檢查）',
        '搭配 CI/CD 專用權杖端點接收 CycloneDX SBOM 推送',
        '可獨立配置受控程式碼分析代理（Webhook / Corgi）網路邊界',
      ],
    },
    en: {
      heading: 'Split Web & API Topology',
      summary: 'Separates web frontend and Go API containers to integrate cleanly behind enterprise load balancers and WAFs.',
      points: [
        'Independent scaling with built-in frontend/backend version parity check',
        'Dedicated CI/CD ingest token endpoints for CycloneDX SBOM pushes',
        'Clean network boundary for controlled code-analysis agents (Webhook / Corgi)',
      ],
    },
  },
  airgapped: {
    cmdLabel: 'shell · pointer-cli offline bundle',
    code: `# On internet-facing staging host:
pointer-cli bundle export --out intel-bundle.tar.gz

# On air-gapped Pointer instance:
# Upload intel-bundle.tar.gz via Threat Intel -> Offline Imports`,
    'zh-TW': {
      heading: '離線隔離內網（Air-Gapped）',
      summary: '專為無對外連線的金融、政府與核心機房設計，透過 pointer-cli 打包簽章情資後安全匯入。',
      points: [
        '所有字型、圖示與品牌資產皆由同源提供，零外部 CDN 依賴',
        '離線匯入保留完整來源紀錄與簽章驗證狀態',
        '停用外部連線時，總覽健康燈自動切換顯示離線情資更新時間',
      ],
    },
    en: {
      heading: 'Air-Gapped Offline Intranet',
      summary: 'Built for zero-egress financial, government, and core datacenter networks using signed pointer-cli bundles.',
      points: [
        'Zero external CDN dependencies—all UI assets are served same-origin',
        'Offline imports preserve full source provenance and verification logs',
        'Overview health bar automatically tracks latest offline bundle timestamp',
      ],
    },
  },
};

let currentLocale = localStorage.getItem(LOCALE_KEY) === 'en' ? 'en' : 'zh-TW';
let currentDemoView = 'overview';
let currentOverviewFilter = 'used';
let currentTriageFilter = 'all';
let currentTopo = 'allinone';

const t = (key) => dict[currentLocale][key] ?? dict['zh-TW'][key] ?? key;

function usageLabel(verdict, conf) {
  if (currentLocale === 'en') {
    if (verdict === 'used') return { text: `Confirmed Used ${conf}`, cls: 'tone-danger' };
    if (verdict === 'possibly_used') return { text: `Possibly Used ${conf}`, cls: 'tone-warn' };
    return { text: `Not Used ${conf} (AI — review pending)`, cls: 'tone-safe' };
  }
  if (verdict === 'used') return { text: `確認使用 ${conf}`, cls: 'tone-danger' };
  if (verdict === 'possibly_used') return { text: `疑似使用 ${conf}`, cls: 'tone-warn' };
  return { text: `未發現使用 ${conf}（AI 研判，待人工確認）`, cls: 'tone-safe' };
}

function tierText(tier, score) {
  const names = currentLocale === 'en'
    ? { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' }
    : { critical: '嚴重', high: '重', medium: '中', low: '輕' };
  return `CVSS ${score.toFixed(1)} ${names[tier]}`;
}

function filterAlerts(mode) {
  if (mode === 'all') return demoAlerts;
  if (mode === 'immediate') return demoAlerts.filter((a) => a.immediate);
  if (mode === 'used') return demoAlerts.filter((a) => a.usage === 'used' || a.usage === 'possibly_used');
  if (mode === 'not_used') return demoAlerts.filter((a) => a.usage === 'not_used');
  return demoAlerts.filter((a) => a.tier === mode);
}

function renderAlertList(container, items) {
  if (!container) return;
  container.innerHTML = '';
  if (items.length === 0) {
    const li = document.createElement('li');
    li.className = 'alert-row muted';
    li.textContent = currentLocale === 'en' ? 'No sample alerts match this filter.' : '此篩選條件下目前無範例告警。';
    container.appendChild(li);
    return;
  }

  for (const item of items) {
    const u = usageLabel(item.usage, item.conf);
    const li = document.createElement('li');
    li.className = 'alert-row';
    li.innerHTML = `
      <div class="alert-main">
        <div class="alert-title">
          <span class="mono">${item.cve}</span>
          <span>· ${item.service}</span>
        </div>
        <div class="alert-tags">
          ${item.immediate ? `<span class="tag tag-immediate">${t('badge.immediate')}</span>` : ''}
          ${item.kev ? `<span class="tag tag-immediate">KEV</span>` : ''}
          <span class="tag score-pill tier-${item.tier}">${tierText(item.tier, item.score)}</span>
          <span class="tag ${u.cls}">${u.text}</span>
        </div>
        <div class="alert-meta mono">${item.env} · ${item.owner}</div>
      </div>
      <button type="button" class="btn btn-outline btn-sm" data-open-report>
        ${currentLocale === 'en' ? 'Inspect Report' : '檢視兩段報告'}
      </button>
    `;
    li.querySelector('[data-open-report]').addEventListener('click', () => setDemoView('report'));
    container.appendChild(li);
  }
}

function updateCrumb() {
  const el = document.getElementById('demoCrumb');
  if (!el) return;
  const labels = currentLocale === 'en'
    ? {
        overview: ['Overview', '3-Layer Focused Overview'],
        report: ['Alerts & Triage', 'CVE-2026-21408 Two-Stage Report'],
        alerts: ['Alerts & Triage', 'Open Alerts'],
      }
    : {
        overview: ['總覽', '三層聚焦總覽'],
        report: ['告警與處理', 'CVE-2026-21408 兩段式報告'],
        alerts: ['告警與處理', '告警清單'],
      };
  const [parent, child] = labels[currentDemoView];
  el.innerHTML = `${parent} <span>/ ${child}</span>`;
}

function setDemoView(view) {
  currentDemoView = view;
  const views = ['overview', 'report', 'alerts'];
  for (const v of views) {
    const panel = document.getElementById(`panel-${v}`);
    if (panel) panel.hidden = v !== view;
  }

  document.querySelectorAll('[data-demo-view]').forEach((btn) => {
    const active = btn.dataset.demoView === view;
    if (btn.getAttribute('role') === 'tab') {
      btn.setAttribute('aria-selected', String(active));
    }
    btn.classList.toggle('is-active', active && btn.classList.contains('rail-item'));
  });
  updateCrumb();
}

function renderTopology() {
  const data = topologies[currentTopo];
  const loc = data[currentLocale];
  const heading = document.getElementById('topoHeading');
  const summary = document.getElementById('topoSummary');
  const points = document.getElementById('topoPoints');
  const cmdLabel = document.getElementById('topoCmdLabel');
  const code = document.getElementById('topoCode');

  if (heading) heading.textContent = loc.heading;
  if (summary) summary.textContent = loc.summary;
  if (cmdLabel) cmdLabel.textContent = data.cmdLabel;
  if (code) code.textContent = data.code;
  if (points) {
    points.innerHTML = loc.points.map((p) => `<li>${p}</li>`).join('');
  }

  document.querySelectorAll('[data-topo]').forEach((tab) => {
    tab.setAttribute('aria-selected', String(tab.dataset.topo === currentTopo));
  });
}

function renderTriage() {
  const items = filterAlerts(currentTriageFilter);
  renderAlertList(document.getElementById('triageAlertList'), items);
  const countEl = document.getElementById('alertFilterCount');
  if (countEl) {
    countEl.textContent = currentLocale === 'en'
      ? `Showing ${items.length} of ${demoAlerts.length} alerts`
      : `顯示 ${items.length} / ${demoAlerts.length} 筆範例告警`;
  }
}

function applyLocale(locale) {
  currentLocale = locale === 'en' ? 'en' : 'zh-TW';
  document.documentElement.lang = currentLocale === 'en' ? 'en' : 'zh-Hant';
  try {
    localStorage.setItem(LOCALE_KEY, currentLocale);
  } catch { /* ignore storage errors */ }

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

  updateCrumb();
  renderAlertList(document.getElementById('overviewAlertList'), filterAlerts(currentOverviewFilter));
  renderTriage();
  renderTopology();
}

async function copyText(text, btn) {
  const prev = btn.textContent;
  try {
    await navigator.clipboard.writeText(text);
    btn.textContent = t('demo.copied');
  } catch {
    btn.textContent = t('demo.copied');
  }
  setTimeout(() => {
    btn.textContent = prev;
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
  btn.addEventListener('click', () => applyLocale(btn.dataset.locale));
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

// Collapsible Demo Sidebar
const demoShell = document.getElementById('demoShell');
const demoRailToggle = document.getElementById('demoRailToggle');
if (demoShell && demoRailToggle) {
  demoRailToggle.addEventListener('click', () => {
    const compact = demoShell.classList.toggle('compact');
    demoRailToggle.setAttribute('aria-expanded', String(!compact));
  });
}

// Demo View Switching (Rail & Subtabs)
document.querySelectorAll('[data-demo-view]').forEach((btn) => {
  btn.addEventListener('click', () => setDemoView(btn.dataset.demoView));
});
setupKeyboardTabs('.demo-subtab[role="tab"]', (tab) => setDemoView(tab.dataset.demoView));
setupKeyboardTabs('.demo-rail-nav [role="tab"]', (tab) => setDemoView(tab.dataset.demoView));

// Overview Funnel & Severity Filtering
document.querySelectorAll('[data-funnel-filter]').forEach((btn) => {
  btn.addEventListener('click', () => {
    currentOverviewFilter = btn.dataset.funnelFilter;
    document.querySelectorAll('[data-funnel-filter]').forEach((b) => b.classList.remove('selected'));
    btn.classList.add('selected');
    renderAlertList(document.getElementById('overviewAlertList'), filterAlerts(currentOverviewFilter));
  });
});

document.getElementById('resetOverviewFilter')?.addEventListener('click', () => {
  currentOverviewFilter = 'all';
  document.querySelectorAll('[data-funnel-filter]').forEach((b) => b.classList.remove('selected'));
  renderAlertList(document.getElementById('overviewAlertList'), filterAlerts('all'));
});

// Report Export & Commit Copy
const exportToast = document.getElementById('exportToast');
document.querySelectorAll('[data-export-kind]').forEach((btn) => {
  btn.addEventListener('click', () => {
    if (!exportToast) return;
    const kind = btn.dataset.exportKind;
    exportToast.textContent = currentLocale === 'en'
      ? `Prepared ${kind} impact report for CVE-2026-21408 (demo preview).`
      : `已產生 CVE-2026-21408 的 ${kind} 格式影響報告（互動範例預覽）。`;
    exportToast.hidden = false;
  });
});

const copyShaBtn = document.getElementById('copyShaBtn');
copyShaBtn?.addEventListener('click', () => {
  const label = copyShaBtn.querySelector('[data-i18n="demo.copy"]');
  copyText(copyShaBtn.dataset.sha, label ?? copyShaBtn);
});

// Triage Filter Pills
document.querySelectorAll('[data-alert-filter]').forEach((pill) => {
  pill.addEventListener('click', () => {
    currentTriageFilter = pill.dataset.alertFilter;
    document.querySelectorAll('[data-alert-filter]').forEach((p) => {
      p.setAttribute('aria-pressed', String(p === pill));
    });
    renderTriage();
  });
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

document.getElementById('copyTopoBtn')?.addEventListener('click', (e) => {
  copyText(topologies[currentTopo].code, e.currentTarget);
});

// Initial render
applyLocale(currentLocale);
