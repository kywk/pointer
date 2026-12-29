---
design-version: 2.1.1
navigation-pattern: sidebar
---

# Pointer 資安前線情報站

資安、開發與維運團隊從公開威脅追查到軟體資產，先由程式比對確認版本命中，再透過受控分析代理確認程式碼是否實際使用受影響功能面，接手告警並驗證修補部署。文字採台灣繁體中文，領域用語見 [GLOSSARY.md](GLOSSARY.md)，第一版規格見[第一版規格](docs/requirements/spec.md)，第二版規格見[第二版規格](docs/requirements/v2-spec.md)。

## 品牌與基礎樣式

[品牌目錄](apps/web/public/brand/)保留暫定完整圖 logo.png。左側導覽欄採英國指標犬 mark.svg 搭配 Pointer 文字，頁籤使用 favicon.svg。登入使用 login-art.png，圖中的雷達與防護盾代表威脅監測與防護。所有資產由同源提供。

[共用樣式](apps/web/src/main.css)沿用 DogStack 共用 Token 與 Pointer 品牌主色：

| 變數 | 值 |
| --- | --- |
| `--color-brand-primary` / `--color-brand-hover` / `--color-brand-subtle` | #A84246 / #8D3339 / #F8F0F0 |
| `--ink` | 34% 品牌主色與 66% #091629 混合（左側深色導覽欄） |
| `--color-surface` / `--color-background` | #FFFFFF / #F5F7FA |
| `--color-text-primary` / `--color-text-secondary` / `--color-border` | #1C293B / #58677A / #DFE5EC |
| `--header-height` / `--sidebar-width` / `--sidebar-collapsed-width` | 64 / 248 / 68 px |
| `--radius-sm` / `--radius-md` / `--radius-lg` | 8 / 12 / 16 px |
| `--spacing-unit` / `--font-size-body` | 4 / 14 px |

優先使用本機 Inter、Noto Sans TC，再退回系統無襯線字；CVE 編號、CVSS 數值、Commit SHA、檔案路徑與行號使用等寬字（`tabular-nums`）。頁名 24、區塊 18、主導覽 15、內文 14、分組約 12 px。桌面內容外距 24 px，窄版 16 px，內容最大寬度 1360 px。圖示用 20–22 px 線條（Lucide 風格），單行資料列至少 40 px，一般按鈕至少 36 px，欄位與觸控操作至少 40–44 px。

## 登入與左側導覽（對齊 Whippet／Husky 側欄家族）

- 登入維持左 55% 淡品牌底與等比插畫，右 45% 白底表單（上限 400 px，控制項 48 px）。800 px 以下改上下排列，低高度優先保留文字與表單。沿用本機登入、OIDC 與管理者 MFA 流程。
- 已登入頁框改採 **DogStack 左側導覽欄（`navigation-pattern: sidebar`）**：
  - **左側深色欄（`--ink`）**：左上角 38 × 38 犬標與 `Pointer` 文字點擊回總覽。依權限由 [navigation.ts](apps/web/src/navigation.ts) 呈現 6 大主區（總覽、威脅情報、軟體資產、告警與處理、通知中心、系統管理），帶 20/22 px 線性圖示；選中項目採實底高亮與內框線，**禁止使用彩色左側細條**。
  - **收合與斷點**：`≥1280px` 預設展開（`248px`）、`961–1279px` 預設收合（`68px`，手動切換記憶於 `localStorage` 的 `pointer.sidebar`）、`≤960px` 改為左進模態抽屜（不覆寫桌面偏好）。側欄展開／收合過渡 180 ms，尊重 `prefers-reduced-motion`。
  - **收合提示與左下選單**：收合狀態下，滑鼠移入與鍵盤聚焦均顯示完整項目名稱；點擊含子頁的主區可展開子頁清單或於該區頂部以單行頁籤切換。左下角「更多功能」向上開啟（收合時向右上開啟），提供登入安全、通知捷徑與登出。
  - **頂列（`64px` 白底）**：最左為側欄切換鈕，接著顯示目前頁名／麵包屑（於子頁或詳情頁時父區名稱可點擊返回該區首頁）；右側保留未讀通知捷徑（超過 99 顯示 `99+`）與必要操作鈕。Esc 先關彈出選單再關抽屜，關閉後焦點回到原觸發鈕。路由切換透過 `aria-live="polite"` 宣告新頁名，跳到主內容連結將焦點移至 `main#content[tabindex="-1"]`。

## 嚴重度、分數與兩階段判定語意

所有情資分析、總覽、告警清單與影響評估報告均明確呈現 **CVSS 數值**、**四級嚴重度**與**立即處理標記**，不以純色代替文字：

| 分類 | 條件與數值 | 建議視覺標籤（文字 / 底色） |
| --- | --- | --- |
| 立即處理（急迫性） | 嚴重（CVSS ≥ 9.0）或列入 KEV（含無分數） | `#8D2A1B` / `#FDE6DE`（置頂強調） |
| 嚴重（Critical） | `CVSS 9.0 – 10.0` | `#962C1D` / `#FCE8E6` |
| 重（High） | `CVSS 7.0 – 8.9` | `#965800` / `#FFF4D6` |
| 中（Medium） | `CVSS 4.0 – 6.9` | `#234A76` / `#E8EFF8` |
| 輕（Low） | `CVSS 0.1 – 3.9` | `#4A5A6D` / `#EEF2F6` |
| 未評分 | 尚無有效 CVSS 分數 | `#58677A` / `#F1F4F8`（標示「CVSS 未評分」） |

第二階段**程式碼使用判定**使用獨立標籤與階段一「版本命中」並陳：
- **確認使用**：高警示語意（`#8D2A1B` / `#FDE6DE`），優先排序。
- **疑似使用** / **分析中**：待確認語意（`#965800` / `#FFF4D6`）。
- **未發現使用**：低風險輔助語意（`#166D42` / `#E6F5EC`），附「AI 研判，待人工確認」註記與一鍵確認操作。
- **無法判定**：中性提示語意（`#58677A` / `#F1F4F8`），附原因與「重試分析」入口。

## 共用元件與業務互動

- **平面優先原則（Flat-By-Default）**：白底區塊以 `1px solid #DFE5EC` 細框置於 `#F5F7FA` 畫布；區塊內部項目以留白與水平細線分隔，不雙重巢狀外框卡片，不對列表列加彩色左側條。
- 儲存、帳號操作、清冊匯入、報告匯出成功訊息在右上顯示約 3 秒（`role="status"`）。工作進度、分析中、來源異常、派送結果與可重試錯誤（`role="alert"`）留在原處。高風險動作統一使用原生 `<dialog>` 確認對話框（`ConfirmDialog`，支援 Esc、背景點擊與焦點返回，不使用 `window.confirm`）。頁面初始載入採用平面骨架屏（`SkeletonBlock`，尊重 `prefers-reduced-motion`）取代空白或純文字載入態。
- 寬表格與趨勢圖在區塊內捲動，保留鍵盤選點與數值表格替代。

## 依畫面重建

左側導覽版型為 2.0.0。網址與角色見[第一版規格](docs/requirements/spec.md#網址與權限對照)與[第二版規格](docs/requirements/v2-spec.md)。所有尺寸以 CSS px 表示。

| 畫面 | 結構與尺寸 | 驗收時觀察 |
| --- | --- | --- |
| 登入 | 左區插畫寬至 670、高取 50svh 與 430 較小者。右區標題 28、欄位 16、間距 20，企業登入在主按鈕下 | 未啟用 OIDC 時不顯示企業入口。驗證可返回登入，逾時需再輸帳密 |
| 已登入頁框 | 左側深色欄（248／68／≤960 抽屜）＋ 右側 `64` 頂列與主內容（上下留白 24）。區內多子頁以單行頁籤或側欄子項切換 | 側欄收合記憶於 `pointer.sidebar`；收合時滑鼠與鍵盤皆顯示名稱提示；頁尾顯示同版 API 就緒或提供重新檢查 |
| 總覽（三層聚焦） | 頂部單行系統健康狀態燈（異常才展開橫幅）。**第一層**：左「風險篩減漏斗」（公開重大情資 → 版本確認命中 → 實際用到受影響範圍 → 未發現使用／待確認）、右「急迫性與嚴重度分數分布條」（點擊篩選）。**第二層**（`≥1120` 左右 2:1）：左「優先待處理告警」（優先列實際使用＋立即處理，每列含 CVSS 分數、嚴重度、版本命中與使用判定）；右依角色顯示單一核心面板（資安看團隊風險排行＋14 天到期風險接受；開發看待升級套件＋修復進度環圖）。**第三層**：精簡版每日公開情資與待確認情資 | 零異常時不顯示長篇健康清單；漏斗與分數條皆具可點擊鍵盤焦點與完整文字；比對中或分析失敗時明示結果不完整，不冒充零風險 |
| 業務清單 | 標題下方 16 放白底區塊，篩選欄靠下對齊、間距 12。狀態列左側顯示進度與筆數，右側放清除連結。結果以細線分列，上下各 12 | 標題連結 15，次行明確顯示 CVSS 分數、嚴重度標籤與狀態。載入更多附在原清單後，重試保留原查詢 |
| 告警清單 | 桌機依序為漏洞編號、狀態、時機、類型、嚴重度、程式碼使用判定、由我負責、等待核准與篩選（選單與勾選變更即時套用）。640 以下改兩欄緊湊排列 | 標題為等寬字漏洞編號與服務。依序顯示立即處理、CVSS 分數與嚴重度、程式碼使用判定、狀態、KEV、環境、版本、負責人及日期 |
| 兩段式影響報告（CVE 詳情／告警詳情） | 頁首含等寬字漏洞編號、服務、CVSS 分數與嚴重度、立即處理、匯出報告（Markdown／PDF；服務詳情頁與告警詳情頁另提供服務層級 OpenVEX／CycloneDX VEX 匯出）。下方明確拆成兩大區塊：**區塊一：版本與部署影響**（受影響元件、版本範圍、直接／間接相依路徑、正式環境部署快照與執行個體）；**區塊二：受影響功能面與程式碼使用分析**（AI 萃取之受影響功能面與觸發條件、程式碼使用判定、原始碼座標與可一鍵複製的 commit、**相依路徑 → 程式碼呼叫點**單一證據鏈、人工一鍵確認降級／排除與重試分析按鈕） | 無權限動作不出現；尚未接入原始碼或分析失敗時區塊二顯示「無法判定」與原因，絕不顯示不受影響；操作後重取最新狀態與稽核歷程 |

鍵盤焦點外框 3、偏移 2，淺底用 `#245FBA`。清單失敗時顯示原因與「重試查詢」，不可讓上一組查詢的筆數或狀態冒充新結果。

## 官網設計規範 / Website Design Specification

官網原始碼位於 [site/](site/)，由 [scripts/site/build.mjs](scripts/site/build.mjs) 與 [.github/workflows/pages.yml](.github/workflows/pages.yml) 建置並打包為靜態站台與 `./demo/` 合成資料展示版（不含外部 CDN 字型或第三方腳本）。

The official website source lives in [site/](site/), assembled by [scripts/site/build.mjs](scripts/site/build.mjs) and [.github/workflows/pages.yml](.github/workflows/pages.yml) into a self-contained static bundle with an embedded `./demo/` synthetic-data live demo (zero external CDN fonts or scripts).

### 頂部導覽列 / Top Navigation Bar

- 比照 Bloodhound 頂欄設計：固定於頂部的 `64px` 導覽列（`.site-header`），背景使用品牌主色 `--color-brand-primary`（`#A84246`），文字採高對比純白 `#FFFFFF`（含 `0 2px 12px rgb(0 0 0 / 0.14)` 陰影與白色焦點外框）。
- 左側品牌標誌 `mark.svg` 以白底圓角框（`padding: 2px; background: #FFFFFF; border-radius: 12px`）與主色頂欄區隔，確保犬標線條清晰可辨。
- 主導覽連結（`Core Value`、`Live UI`、`Capabilities`、`Quick Start`）於文字前方配置 `18–20px` 線性 SVG 圖示（`stroke="currentColor"`）。
- 右側依序配置：語言切換器（`EN` / `繁中` 分段按鈕群組，`role="group"`、`aria-pressed`）、`Live Demo`（`./demo/`，`data-nav-demo="true"`）與 `GitHub`（`https://github.com/kywk/pointer`）。
- `≤960px` 行動版收斂為漢堡按鈕開啟原生 `<dialog>` 抽屜（支援背景點擊、關閉鈕與 `Escape` 關閉並將焦點還原至原按鈕），在 `1440×900` 與 `390×844` 下皆零水平捲動或裁切。

### 頁面區塊順序與雙語範圍 / Section Order & Bilingual Scope

`<main>` 內嚴格維持五段式使用者導向結構：
1. **Hero 區**：產品價值主標、使用者情境說明、主按鈕（`Live Demo`）與次按鈕（`Explore UI Preview` / `Quick Start`）、關鍵規格摘要與等比 `login-art.png` 插畫。
2. **核心價值（Core Value，`#core-value`）**：**先陳述目前痛點**（純版本告警造成大量誤報、事件期間人工翻找程式庫、修補未實際退出正式環境便結案），**再說明 Pointer 解法**（兩階段版本＋受控程式碼驗證與退場證明）。
3. **UI / UX 預覽（`#preview`）**：獨立章節呈現真實 DogStack 深色側欄工作台（三層聚焦總覽、兩段式影響報告、告警篩選清單）與 `Open Full Live Demo` 入口。
4. **專案專屬章節（`#modules`、`#workflow`、`#topologies`）**：六大核心模組、兩階段分析流程與四種內網部署拓撲。
5. **簡易快速開始（`#quickstart`）**：精簡三步驟入門指令與文件導覽連結，完整部署參數另見指南。

- **雙語範圍（Bilingual Scope）**：官網首頁預設載入英文（`<html lang="en">`），透過頂部語言切換器即時切換為繁體中文（`zh-TW`，`<html lang="zh-Hant-TW">`）；雙語對齊與翻譯範圍涵蓋官網與本 `DESIGN.md` 之官網規範，核心產品應用程式仍維持原有語言契約。
- **互動狀態 / Interaction state**：切換語系保留預覽頁面、篩選、拓樸與報告產生／複製提示，提示文字與逾時後的按鈕文案使用當前語言；重新點選目前語系不重繪。 Locale changes preserve preview state and translate active export/copy feedback, including the copy label restored after timeout. Selecting the active locale is a no-op.
- **Live Demo 與多角色登入（Synthetic Live Demo & Role Selector）**：`./demo/` 建置自 `apps/web/demo.html`（`VITE_DEMO_MODE=1`、`createWebHashHistory()`、`/api/v1/*` 合成資料攔截與相對路徑 `./brand/` 轉換）。僅在 `VITE_DEMO_MODE === '1'` 時於 [LoginPanel.vue](apps/web/src/LoginPanel.vue) 顯示 `#demo-identity` 角色選單（`System Admin`、`Security Admin`、`Team Owner`、`Developer`、`Viewer`），不影響正式產品頁與既有單元測試。

## 驗收與聯動

以 WCAG 2.2 AA 為目標。檢查跳到主內容、焦點外框、鍵盤順序、減少動態效果、200% 放大及整頁無水平捲動。依序驗證登入失敗、MFA、側欄展開／收合／抽屜、三層總覽、分數分級與漏斗篩選、兩段式報告與人工確認、成功回饋及登出。

在 `~/workspace/` 下的隔離副本根目錄執行。使用 Node 22.24 或 24，先把 `HOME`、`TMPDIR`、`npm_config_cache` 與 `SCREENS` 設為測試目錄下的獨立絕對路徑，`CHROME` 指向 Chromium 執行檔。完整部署驗收另見[驗收手冊](deploy/README.md#重跑驗收)。

```sh
npm ci --prefix apps/web
npm ci --prefix deploy/tests
npm test --prefix apps/web
npm run build --prefix apps/web
node deploy/tests/ui-alignment.mjs
git diff --check
```

獨立回歸攔截 API 並使用合成帳號，逐一檢查 1440×900、1280×800、1024×768、960×700、640×400、390×844 與 320×568。檢視 `SCREENS` 下的登入、側欄、三層總覽、清單和兩段式詳情，另手動確認 200% 放大與螢幕閱讀器宣告。

**跨專案聯動規範（Cross-Project Synchronization）**：共用字體、間距、色彩語意、登入框架、頂欄／官網架構與共用元件如有重大設計變更，**必須同步協調並更新全部七個關聯專案**（`airedale` 含 Collie、`bloodhound`、`charlotte`、`corgi`、`husky`、`pointer`、`whippet`），並同步更新各專案的 `DESIGN.md` 與回歸測試。**左側欄斷點、收合、抽屜與焦點調整時聯動 Whippet、Husky、Corgi 側欄家族**。僅影響 Pointer 的兩階段報告、情資或資產作業在本專案驗證。產品特例須記錄原因與驗收情境。依 SemVer，本次新增雙語官網設計規範與 `./demo/` 規範屬新增規範，升次版至 `2.1.0`。
