const LOCALE_KEY = 'pointer.site.locale';

const dict = {
  en: {
    'page.title': 'Pointer — Frontline Security Intelligence & Two-Stage Vulnerability Hub',
    'page.description': 'Pointer helps security, development, and operations teams trace public CVEs to software assets, verify real code reachability in two stages, and confirm production retirement before closing alerts.',
    'a11y.skip': 'Skip to main content',
    'nav.coreValue': 'Core Value',
    'nav.preview': 'Live UI',
    'nav.capabilities': 'Capabilities',
    'nav.quickstart': 'Quick Start',
    'nav.demo': 'Live Demo',
    'hero.badge1': 'On-Premises Security Hub',
    'hero.badge2': 'Two-Stage Verification',
    'hero.badge3': 'Bilingual EN / 繁中',
    'hero.title': 'Know which CVEs actually reach your production code',
    'hero.lead': 'When a high-severity CVE breaks, security and engineering teams shouldn’t spend days chasing packages your services never call. Pointer matches your SBOM versions deterministically first, verifies real source-code call sites second, and tracks live deployments until the vulnerable build leaves production.',
    'hero.ctaDemo': 'Launch Live Demo',
    'hero.ctaPreview': 'Explore UI Preview',
    'hero.ctaQuickStart': 'Quick Start',
    'hero.captionTitle': 'From Threat Feed to Verified Retirement',
    'hero.captionSub': 'Public Intel → SBOM Match → Code Reachability → Production Sign-off',
    'metric.m1Label': 'Verification',
    'metric.m1Value': '2-Stage (Version + Code)',
    'metric.m2Label': 'Standards',
    'metric.m3Label': 'Deployment',
    'metric.m3Value': '4 Air-Gapped Ready Modes',
    'metric.m4Label': 'Accessibility',
    'cv.title': 'Stop triaging package noise—focus on vulnerabilities your code actually runs',
    'cv.desc': 'Most vulnerability tools stop at dependency versions, leaving security and developers drowning in false positives without proof of what is truly reachable in production.',
    'cv.painBadge': 'Today’s Pain Points',
    'cv.painTitle': 'Why version-only alerts overwhelm engineering teams',
    'cv.p1Title': 'Noisy alerts with zero code context',
    'cv.p1Desc': 'A critical CVE in a transitive dependency lights up dozens of services—even when most teams never import or call the vulnerable function.',
    'cv.p2Title': 'Manual repo archaeology during incidents',
    'cv.p2Desc': 'Developers waste hours grepping codebases and guessing which Git commit is actually running in production pods.',
    'cv.p3Title': 'Closing tickets before fixes ship',
    'cv.p3Desc': 'Teams merge a dependency bump and mark the ticket done while older builds are still serving live customer traffic.',
    'cv.solBadge': 'The Pointer Solution',
    'cv.solTitle': 'Two-stage certainty paired with production retirement proof',
    'cv.s1Title': 'Stage 1: Deterministic SBOM matching',
    'cv.s1Desc': 'Directly compares CycloneDX dependency trees against live deployment snapshots—zero LLM guesswork, flagging incomplete inventories honestly.',
    'cv.s2Title': 'Stage 2: Controlled code-usage verification',
    'cv.s2Desc': 'Guided analysis agents inspect the vulnerable surface and pinpoint exact file:line call sites and commit SHAs, with one-click human sign-off before downgrading.',
    'cv.s3Title': 'Deployment-verified closure & VEX export',
    'cv.s3Desc': 'Alerts remain open until live snapshots confirm the affected build exited production, with instant Markdown, PDF, OpenVEX, and CycloneDX VEX reports.',
    'preview.title': 'Experience the role-aware triage workbench',
    'preview.desc': 'Built with Pointer’s actual DogStack sidebar tokens. Click funnel stages, severity bands, or alert tabs below—or open the full Live Demo to switch between all five user roles.',
    'preview.ctaDemo': 'Open Full Live Demo',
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
    'cap.title': 'Six workspaces built for the full vulnerability lifecycle',
    'cap.desc': 'Start monitoring threat feeds and CISA KEV on day one without an SBOM; connect CI/CD CycloneDX uploads to unlock two-stage impact analysis and retirement verification.',
    'cap.m1Title': 'Threat Intelligence',
    'cap.m1Desc': 'Track security news, daily briefs, CVE records, CISA KEV exploits, and air-gapped intelligence bundles in one place.',
    'cap.m1Item1': 'Custom watchlists for zero-day tracking',
    'cap.m1Item2': 'Signed offline imports via pointer-cli',
    'cap.m2Title': 'Software Assets',
    'cap.m2Desc': 'Organize CycloneDX 1.6 / 1.7 SBOMs by project and service, trace dependency trees, and inspect live deployments.',
    'cap.m2Item1': 'Scoped CI/CD tokens & build comparisons',
    'cap.m2Item2': 'Live production build & instance snapshots',
    'cap.m3Title': 'Alerts & Triage',
    'cap.m3Desc': 'Review CVSS urgency alongside code-usage verdicts, assign owners, manage risk exceptions, and verify fixes.',
    'cap.m3Item1': 'One-click Markdown & PDF impact reports',
    'cap.m3Item2': 'OpenVEX & CycloneDX VEX document export',
    'cap.m4Title': '3-Layer Overview',
    'cap.m4Desc': 'Adapts to security and developer roles with a risk reduction funnel, severity bands, priority alerts, and upgrade queues.',
    'cap.m4Item1': 'Compact single-line health indicator when nominal',
    'cap.m4Item2': 'Flags incomplete scans clearly—never hides risk',
    'cap.m5Title': 'Notifications',
    'cap.m5Desc': 'Deliver immediate alerts and daily digests by team policy, with retry logs and post-restore delivery holds.',
    'cap.m5Item1': 'Independent personal & team routing rules',
    'cap.m5Item2': 'Unread inbox counter with 99+ cap',
    'cap.m6Title': 'Governance & Admin',
    'cap.m6Desc': 'Enterprise OIDC SSO, admin MFA, 3-role PostgreSQL separation, data retention rules, and complete audit logs.',
    'cap.m6Item1': 'Controlled AI & Corgi code-analysis agent setup',
    'cap.m6Item2': 'Native backup, restore, and immutable audit trail',
    'wf.title': 'Separate “package installed” from “vulnerable code called”',
    'wf.desc': 'Four auditable steps take every CVE from public disclosure to proven production remediation.',
    'wf.s1Title': 'Public Intel & KEV Ingestion',
    'wf.s1Desc': 'Continuously syncs or imports offline feeds with CVSS scores, severity tiers, and CISA KEV flags.',
    'wf.s2Title': 'Stage 1: Deterministic Match',
    'wf.s2Desc': 'Matches CycloneDX SBOM dependency paths against production snapshots with zero LLM guesswork.',
    'wf.s3Title': 'Stage 2: Controlled Code Check',
    'wf.s3Desc': 'Invokes Webhook or Corgi agents to verify vulnerable call sites with file lines, commit SHA, and evidence chains.',
    'wf.s4Title': 'Review, VEX & Retirement',
    'wf.s4Desc': 'Marks not-used verdicts for human sign-off, exports VEX, and closes only after affected builds leave production.',
    'deploy.title': 'On-Premises Deployment Topologies',
    'deploy.desc': 'Every topology enforces least-privilege PostgreSQL separation across migrator, runtime app, and read-only audit roles.',
    'deploy.t1': '1. All-in-One',
    'deploy.t2': '2. External PostgreSQL',
    'deploy.t3': '3. Split Web / API',
    'deploy.t4': '4. Air-Gapped Offline',
    'stack.web': 'Composition API, Pinia, native dialog controls, and 8-viewport automated UI verification.',
    'stack.api': 'Single binary covering intel sync, matching engine, alert workflow, and pointer-cli offline bundler.',
    'stack.db': 'Versioned SQL migrations with 3-account role isolation and full audit retention.',
    'stack.contract': 'contracts/openapi.yaml serves as the single HTTP contract across Go, Vue, and CI/CD.',
    'qs.title': 'Try it in your browser, or run locally in three commands',
    'qs.desc': 'Explore synthetic multi-role workflows instantly in the Live Demo, or launch the All-in-One Compose stack locally. See the repository guides for production TLS, OIDC, and air-gapped setup.',
    'qs.tryDemo': 'Open Synthetic Live Demo',
    'qs.readGuide': 'Read Full Deployment Guide',
    'docs.d1': 'DogStack sidebar & homepage spec, semantic colors, and WCAG 2.2 AA checklist',
    'docs.d2Title': 'Deployment Configuration Guide',
    'docs.d2': 'Environment variables, 4 Docker Compose topologies, TLS, and PostgreSQL role isolation',
    'docs.d3Title': 'v2 Specification (v2-spec)',
    'docs.d3': 'Two-stage impact analysis, controlled code-usage agent, and VEX export acceptance criteria',
    'docs.d4Title': 'Local Development & Verification',
    'docs.d4': 'Frontend/backend tests, OpenAPI contract checks, and multi-viewport UI regression',
    'footer.copy': ' — Frontline Security Intelligence Hub · DogStack UI v2.1.1',
  },
  'zh-TW': {
    'page.title': 'Pointer — 資安前線情報站 | 兩階段漏洞影響分析中樞',
    'page.description': 'Pointer 協助資安、開發與維運團隊從公開威脅追查到軟體資產，透過版本比對與受控程式碼分析兩階段濾除誤報，並驗證正式環境退場後才結案。',
    'a11y.skip': '跳到主內容',
    'nav.coreValue': '核心價值',
    'nav.preview': '介面預覽',
    'nav.capabilities': '核心能力',
    'nav.quickstart': '快速試用',
    'nav.demo': '線上展示',
    'hero.badge1': '企業內網資安中樞',
    'hero.badge2': '兩階段影響驗證',
    'hero.badge3': 'EN / 繁中雙語',
    'hero.title': '一眼看清哪些 CVE 真正威脅你的線上程式碼',
    'hero.lead': '重大漏洞公布時，資安與工程團隊不該花整天追查根本沒呼叫的套件。Pointer 先以程式確定性比對 SBOM 版本，再確認原始碼是否實際呼叫受影響函式，並追蹤正式環境部署直到舊建置真正退場。',
    'hero.ctaDemo': '開啟線上展示',
    'hero.ctaPreview': '體驗互動介面',
    'hero.ctaQuickStart': '快速開始',
    'hero.captionTitle': '從公開情資到修補退場的完整驗證',
    'hero.captionSub': '公開威脅 → SBOM 版本比對 → 程式碼使用判定 → 正式環境退場結案',
    'metric.m1Label': '分析架構',
    'metric.m1Value': '兩階段（版本 ＋ 程式碼）',
    'metric.m2Label': '交換標準',
    'metric.m3Label': '部署模式',
    'metric.m3Value': '4 種離線內網就緒組態',
    'metric.m4Label': '無障礙設計',
    'cv.title': '不再追逐套件版本雜訊，聚焦程式碼真正跑到的風險',
    'cv.desc': '多數掃描工具只停留在套件版本比對，讓資安與開發團隊在大量誤報中反覆排查，卻缺乏正式環境是否真的觸發漏洞的證據。',
    'cv.painBadge': '目前的痛點',
    'cv.painTitle': '為什麼只看套件版本的告警讓團隊疲於奔命',
    'cv.p1Title': '海量告警卻缺少程式碼脈絡',
    'cv.p1Desc': '間接相依套件一爆出高風險 CVE，數十個服務同時亮紅燈，但多數服務根本沒匯入或呼叫受影響函式。',
    'cv.p2Title': '事件期間靠人工翻找程式庫',
    'cv.p2Desc': '開發人員得花好幾個小時翻查原始碼與部署紀錄，猜測線上 Pod 到底跑著哪一版 Commit。',
    'cv.p3Title': '版本升了、票關了，線上卻還在跑舊版',
    'cv.p3Desc': '團隊合併升級 PR 後就急著結案，但正式環境其實還沒重新部署完成，風險依然暴露在外。',
    'cv.solBadge': 'Pointer 的解法',
    'cv.solTitle': '兩階段精準判定搭配正式環境退場證明',
    'cv.s1Title': '階段一：確定性 CycloneDX SBOM 比對',
    'cv.s1Desc': '由程式直接核對相依樹與正式環境部署快照，不靠 AI 猜測，清冊有缺漏也誠實標示不完整。',
    'cv.s2Title': '階段二：受控程式碼使用驗證',
    'cv.s2Desc': '由受控分析代理檢視受影響功能面，定位精確的 file:line 呼叫點與 Commit SHA；未發現使用亦保留人工覆核再降級。',
    'cv.s3Title': '退場驗證結案與 VEX 匯出',
    'cv.s3Desc': '告警持續追蹤直到正式環境快照證明受影響建置已退出，並支援一鍵匯出 Markdown、PDF、OpenVEX 與 CycloneDX VEX。',
    'preview.title': '依角色聚焦的互動式資安工作台',
    'preview.desc': '直接採用 Pointer 正式 DogStack 側欄設計語言。點選下方漏斗、嚴重度分布或頁籤試用，或開啟完整線上展示切換五種登入身分。',
    'preview.ctaDemo': '開啟完整線上展示',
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
    'cap.title': '覆蓋完整資安作業閉環的六大工作區',
    'cap.desc': '尚未導入 SBOM 時也能先啟動公開情資與 KEV 監控；接入 CI/CD 清冊後即自動串起兩階段風險分析與退場驗證。',
    'cap.m1Title': '威脅情報（Threat Intel）',
    'cap.m1Desc': '彙整資安新聞、每日情資摘要、CVE 漏洞庫、CISA KEV 清單與離線情資包安全匯入。',
    'cap.m1Item1': '自訂關注清單即時追蹤零時差漏洞',
    'cap.m1Item2': '透過 pointer-cli 簽章打包離線匯入',
    'cap.m2Title': '軟體資產（Software Assets）',
    'cap.m2Desc': '依專案與服務管理 CycloneDX 1.6 / 1.7 SBOM、相依樹與各環境實際部署快照。',
    'cap.m2Item1': 'CI/CD 專用權杖與前後版本差異比對',
    'cap.m2Item2': '精準追蹤正式環境執行個體與建置版次',
    'cap.m3Title': '告警與處理（Alerts & Triage）',
    'cap.m3Desc': '並陳 CVSS 急迫性與程式碼使用判定，支援接手指派、風險接受期限與退場結案驗證。',
    'cap.m3Item1': '一鍵匯出 Markdown / PDF 影響報告',
    'cap.m3Item2': '輸出標準 OpenVEX / CycloneDX VEX',
    'cap.m4Title': '三層聚焦總覽（Overview）',
    'cap.m4Desc': '依資安與開發角色調整視角，結合風險篩減漏斗、分數分布條、優先告警與修復進度。',
    'cap.m4Item1': '零異常時收斂為單行健康狀態列',
    'cap.m4Item2': '清冊缺漏時明示不完整，絕不假裝零風險',
    'cap.m5Title': '通知中心（Notifications）',
    'cap.m5Desc': '依團隊與嚴重度規則派送即時通知與每日摘要，保留派送紀錄、重試與還原暫緩機制。',
    'cap.m5Item1': '個人與團隊收件策略獨立設定',
    'cap.m5Item2': '站內未讀通知計數（上限 99+）',
    'cap.m6Title': '系統治理（Governance & Admin）',
    'cap.m6Desc': '內建 OIDC 企業單一登入、管理者 MFA、三帳號資料庫權限隔離、保存策略與稽核軌跡。',
    'cap.m6Item1': '受控 AI 助理與 Corgi 程式碼分析代理設定',
    'cap.m6Item2': '原生備份、還原與完整操作稽核紀錄',
    'wf.title': '嚴格區分「裝了套件」與「真的用到漏洞函式」',
    'wf.desc': '四個可稽核步驟，讓每一個 CVE 從公開揭露一路追蹤到正式環境退場。',
    'wf.s1Title': '公開情資與 KEV 彙整',
    'wf.s1Desc': '持續同步或離線匯入漏洞情資，標註 CVSS 分數、嚴重度分級與 CISA KEV 急迫性。',
    'wf.s2Title': '階段一：確定性版本比對',
    'wf.s2Desc': '以程式核對 CycloneDX SBOM 相依路徑與正式環境快照，完全不靠 LLM 猜測。',
    'wf.s3Title': '階段二：受控程式碼分析',
    'wf.s3Desc': '透過 Webhook 或 Corgi 代理檢查受影響函式呼叫點，附上檔案行號、Commit SHA 與證據鏈。',
    'wf.s4Title': '人工覆核、VEX 與退場',
    'wf.s4Desc': '未發現使用需人工確認才降級，支援匯出 VEX，並待受影響建置退出正式環境後結案。',
    'deploy.title': '企業內網部署拓撲',
    'deploy.desc': '每種部署組態皆採 PostgreSQL 三帳號最小權限隔離（遷移帳號、應用帳號與稽核唯讀帳號分離）。',
    'deploy.t1': '1. 單機整合',
    'deploy.t2': '2. 獨立 PostgreSQL',
    'deploy.t3': '3. 前後端分離',
    'deploy.t4': '4. 離線隔離內網',
    'stack.web': 'Composition API、Pinia、原生 dialog 元件與 8 解析度自動化 UI 回歸驗證。',
    'stack.api': '單一 Go 執行檔涵蓋情資同步、比對引擎、告警狀態機與 pointer-cli 離線工具。',
    'stack.db': 'Flyway 版本化 SQL 遷移搭配三帳號權限隔離與完整稽核留存。',
    'stack.contract': '以 contracts/openapi.yaml 作為 Go、Vue 與 CI/CD 整合的單一 HTTP 契約來源。',
    'qs.title': '在瀏覽器立即試用，或三行指令啟動本機環境',
    'qs.desc': '直接打開線上展示切換五種登入角色體驗合成案例，或使用單機整合 Compose 在本機啟動。完整 TLS、OIDC 與離線部署設定請參閱專案文件。',
    'qs.tryDemo': '開啟合成資料線上展示',
    'qs.readGuide': '閱讀完整部署指南',
    'docs.d1': 'DogStack 左側欄與官網設計規範、色彩語意與 WCAG 2.2 AA 檢查清單',
    'docs.d2Title': '部署設定指南',
    'docs.d2': '環境變數、四種 Docker Compose 拓撲、TLS 與資料庫角色分權',
    'docs.d3Title': '第二版規格（v2-spec）',
    'docs.d3': '兩階段影響分析、受控程式碼分析代理與 VEX 匯出驗收案例',
    'docs.d4Title': '本機開發與驗證指南',
    'docs.d4': '前後端測試、OpenAPI 契約檢查與多解析度 UI 回歸流程',
    'footer.copy': ' — 資安前線情報站 · DogStack UI v2.1.1',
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
    en: {
      heading: 'All-in-One Deployment',
      summary: 'Ideal for quick evaluation or compact internal setups—starts PostgreSQL 17, Flyway migrations, Go API, and Vue 3 web UI together.',
      points: [
        'Includes PostgreSQL 17 with automated 3-role initialization (roles.sh)',
        'Same-origin Nginx reverse proxy for API & static assets',
        'Ready for enterprise OIDC SSO and admin TOTP MFA',
      ],
    },
    'zh-TW': {
      heading: '單機整合部署（All-in-One）',
      summary: '適合 PoC 評估或中小規模內網環境，一條指令啟動 PostgreSQL 17、Flyway 遷移、Go API 與 Vue 3 前端。',
      points: [
        '內建 PostgreSQL 17 與自動角色分權初始化腳本（roles.sh）',
        '前端 Nginx 反向代理同源 API，無 CORS 設定負擔',
        '支援一鍵切換 OIDC 企業登入與管理者 TOTP MFA',
      ],
    },
  },
  'external-db': {
    en: {
      heading: 'External PostgreSQL Cluster',
      summary: 'Connects to your managed HA PostgreSQL 17 cluster while enforcing 3-account privilege separation.',
      points: [
        'Migrator account runs Flyway only; runtime container holds zero DDL privileges',
        'Aligns cleanly with existing DBA backup and monitoring pipelines',
        'Supports TLS certificate mounting and verified DB connections',
      ],
    },
    'zh-TW': {
      heading: '獨立企業資料庫（External PostgreSQL）',
      summary: '連接企業既有的高可用 PostgreSQL 17 叢集，嚴格區分遷移、應用與稽核三個資料庫角色。',
      points: [
        'Flyway 遷移帳號僅於版本升級時使用，執行期容器無 DDL 權限',
        '稽核紀錄與備份策略直接銜接既有 DBA 維運體系',
        '支援 TLS 憑證掛載與加密連線驗證',
      ],
    },
  },
  split: {
    en: {
      heading: 'Split Web & API Topology',
      summary: 'Separates web frontend and Go API containers to integrate cleanly behind enterprise load balancers and WAFs.',
      points: [
        'Independent scaling with built-in frontend/backend version parity check',
        'Dedicated CI/CD ingest token endpoints for CycloneDX SBOM pushes',
        'Clean network boundary for controlled code-analysis agents (Webhook / Corgi)',
      ],
    },
    'zh-TW': {
      heading: '前後端分離拓撲（Split Web / API）',
      summary: '將前端靜態服務、Go API 伺服器與背景同步分離，便於掛載企業既有負載平衡器與 WAF。',
      points: [
        '前端與 API 獨立擴充並驗證版本一致性（API Ready 狀態檢查）',
        '搭配 CI/CD 專用權杖端點接收 CycloneDX SBOM 推送',
        '可獨立配置受控程式碼分析代理（Webhook / Corgi）網路邊界',
      ],
    },
  },
  airgapped: {
    en: {
      heading: 'Air-Gapped Offline Intranet',
      summary: 'Built for zero-egress financial, government, and core datacenter networks using signed pointer-cli bundles.',
      points: [
        'Zero external CDN dependencies—all UI assets are served same-origin',
        'Offline imports preserve full source provenance and verification logs',
        'Overview health bar automatically tracks latest offline bundle timestamp',
      ],
    },
    'zh-TW': {
      heading: '離線隔離內網（Air-Gapped）',
      summary: '專為無對外連線的金融、政府與核心機房設計，透過 pointer-cli 打包簽章情資後安全匯入。',
      points: [
        '所有字型、圖示與品牌資產皆由同源提供，零外部 CDN 依賴',
        '離線匯入保留完整來源紀錄與簽章驗證狀態',
        '停用外部連線時，總覽健康燈自動切換顯示離線情資更新時間',
      ],
    },
  },
};

let savedLocale = null;
try {
  savedLocale = localStorage.getItem(LOCALE_KEY);
} catch {
  savedLocale = null;
}

let currentLocale = savedLocale === 'zh-TW' ? 'zh-TW' : 'en';
let currentDemoView = 'overview';
let currentOverviewFilter = 'used';
let currentTriageFilter = 'all';
let currentTopo = 'allinone';
let lastExportKind = null;
const copyFeedback = new Map();

const t = (key) => dict[currentLocale][key] ?? dict.en[key] ?? key;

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

  if (heading) heading.textContent = loc.heading;
  if (summary) summary.textContent = loc.summary;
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

function applyLocale(locale, persist = false) {
  const nextLocale = locale === 'zh-TW' ? 'zh-TW' : 'en';
  if (persist && nextLocale === currentLocale) return;
  currentLocale = nextLocale;
  document.documentElement.lang = currentLocale === 'en' ? 'en' : 'zh-Hant-TW';
  document.title = t('page.title');
  const metaDesc = document.querySelector('meta[name="description"]');
  if (metaDesc) metaDesc.setAttribute('content', t('page.description'));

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

  updateCrumb();
  renderAlertList(document.getElementById('overviewAlertList'), filterAlerts(currentOverviewFilter));
  renderTriage();
  renderTopology();
  renderExportFeedback();
  for (const btn of copyFeedback.keys()) btn.textContent = t('demo.copied');
}

function renderExportFeedback() {
  const toast = document.getElementById('exportToast');
  if (!toast || lastExportKind === null) return;
  toast.textContent = currentLocale === 'en'
    ? `Prepared ${lastExportKind} impact report for CVE-2026-21408 (demo preview).`
    : `已產生 CVE-2026-21408 的 ${lastExportKind} 格式影響報告（互動範例預覽）。`;
}

async function copyText(text, btn) {
  try {
    await navigator.clipboard.writeText(text);
  } catch { /* Preserve the existing synthetic-preview feedback. */ }
  clearTimeout(copyFeedback.get(btn));
  btn.textContent = t('demo.copied');
  copyFeedback.set(btn, setTimeout(() => {
    copyFeedback.delete(btn);
    btn.textContent = t('demo.copy');
  }, 1800));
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
    lastExportKind = btn.dataset.exportKind;
    renderExportFeedback();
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

document.getElementById('copyQuickStartBtn')?.addEventListener('click', (e) => {
  const qsCode = document.getElementById('qsCode');
  if (qsCode) copyText(qsCode.textContent, e.currentTarget);
});

// Initial render
applyLocale(currentLocale, false);
