---
design-version: 2.5.0
navigation-pattern: sidebar
---

# Pointer 資安前線情報站

> **共用設計以 [DogStack](https://github.com/kywk/DogStack) 為準。** 任何介面、版型或樣式工作開始前，必須先讀 DogStack 的 [DESIGN.md](https://github.com/kywk/DogStack/blob/main/DESIGN.md)（本機位於 `~/workspace/DogStack`）。嚴格共用層與本檔衝突時，以 DogStack 為準。本專案的 `apps/web/src/dogstack.css` 由 DogStack 同步，禁止直接修改；共用元件的異動先改 DogStack，再同步回來。主色由本專案的 `--color-brand-*` 覆寫。

資安、開發與維運團隊從公開威脅追查到軟體資產，先由程式比對確認版本命中，再透過受控分析代理確認程式碼是否實際使用受影響功能面，接手告警並驗證修補部署。介面提供台灣繁體中文與英文，預設繁體中文，領域用語與英文名稱見 [GLOSSARY.md](GLOSSARY.md)，第一版規格見[第一版規格](docs/requirements/spec.md)，第二版規格見[第二版規格](docs/requirements/v2-spec.md)。

## 品牌與基礎樣式

[品牌目錄](apps/web/public/brand/)保留暫定完整圖 logo.png。左側導覽欄採英國指標犬 mark.svg 搭配 Pointer 文字，頁籤使用 favicon.svg。登入與官網首屏使用 README 主視覺的同一張插畫，登入檔為 login-art.webp。所有資產由同源提供。

載入順序為 [main.css](apps/web/src/main.css)、[dogstack.css](apps/web/src/dogstack.css)。字級、字重、間距、圓角、控制項、頁籤、工具列、面板、狀態標記與下拉選單皆由 DogStack 決定，本檔只列產品值：

| 變數 | 值 |
| --- | --- |
| `--color-brand-primary` / `--color-brand-hover` / `--color-brand-subtle` | 淺色 #A84246 / #8D3339 / #F8F0F0。深色 #F09CA0 / 同色混白 30% / 同色 16% 混面板色 |
| `--ink`（左側導覽欄） | 淺色為 34% 品牌主色與 66% #091629 混合。深色 #211519，比面板暗 |
| `--header-height` / `--sidebar-width` / `--sidebar-collapsed-width` | 64 / 248 / 68 px |
| `--content` / `--gutter` | 1360 px / `clamp(16px, 3vw, 24px)` |

漏洞編號、CVSS 數值、Commit SHA、檔案路徑與行號使用等寬字（`tabular-nums`）。圖示一律用 [UiIcon.vue](apps/web/src/UiIcon.vue)。

### 深色主題

顏色在原處寫成 `light-dark(淺色, 深色)`，底色、文字與邊框引用 `--ds-dark-*`。[theme.js](apps/web/public/theme.js) 由 DogStack 同步，在 `index.html` 與 `demo.html` 的 `<head>` 載入，nginx 以 `no-cache` 供應。程式一律經 [theme.ts](apps/web/src/theme.ts) 讀寫。

- **危險色**：深色主色是粉紅，危險改用偏橘的 `#FF9D7C`（底 `#46271D`），並一律帶文字。
- **嚴重度**：文字依序用 danger、warning、info、muted。分布條用 `#EF7658`、`#E0A13C`、`#6EA8DC`、`#8797A8`。
- **圖表**：處理進度環圖另有一組深色色盤。建置風險圖的藍階在深色反轉，越嚴重越亮。
- **登入插畫**：與 README 的 HERO 同圖。左側在兩種主題都固定為淺底（`--ds-art-ground`），文字維持深色。
- **例外**：列印與匯出報告、官網及其內嵌預覽（`?theme=light`）維持淺色。

### 產品元件

| 元件 | 用途 |
| --- | --- |
| [SiteNavigation.vue](apps/web/src/SiteNavigation.vue) `.pages` | 主區子頁，`ds-tabs` 連結。貼在頂列下的白底列內，因此覆寫下外距與底線。進入單筆紀錄時收起 |
| [DetailTabs.vue](apps/web/src/DetailTabs.vue) | 單筆紀錄依任務分頁。畫面只留這一排，主區子頁收起，由頂列路徑返回清單。提醒、已知遭利用、查詢失敗與版本範圍不明一律放在頁籤上方。選取寫入 `?tab=`，首頁籤不帶參數。各頁籤保持掛載，未送出的輸入不遺失，列印時全部展開並顯示標題 |
| [ServiceTabs.vue](apps/web/src/ServiceTabs.vue) | 服務的概況、軟體清冊、比較清冊、部署狀態與「環境與推送權杖」（`?view=tokens`，限可部署者）。用導覽連結與 `aria-current="page"`，只有概況和設定共用同一頁 |
| [DisplayPrefs.vue](apps/web/src/DisplayPrefs.vue) | 主題與語言兩列，只放在「更多功能」與登入頁右上角的「顯示設定」 |
| [ExportMenu.vue](apps/web/src/ExportMenu.vue) | 頁首唯一的匯出入口。進度與錯誤留在選單內，Esc 關閉後焦點回到按鈕 |

- **主按鈕**：預設按鈕為白底細框，`.primary` 才是實心主色，每個畫面至多一個。搜尋、篩選、重試與匯出不用主色。
- **篩選列**：`ds-toolbar filters`，欄名在欄位上方。欄寬須容納最長選項（`.wide`、`.roomy`），640 以下兩欄，480 以下長選項獨占一列。
- **清單連結**：標題與列內連結用文字色、不加底線，移入才顯示主色與底線。內文連結保留底線。

## 登入與左側導覽（對齊 Whippet／Husky 側欄家族）

- 登入維持左 55% 淡品牌底與等比插畫，右 45% 白底表單（上限 400 px，控制項 48 px）。800 px 以下改上下排列，低高度優先保留文字與表單。沿用本機登入、OIDC 與管理者 MFA 流程。
- 已登入頁框改採 **DogStack 左側導覽欄（`navigation-pattern: sidebar`）**：
  - **左側深色欄（`--ink`）**：左上角 38 × 38 犬標與 `Pointer` 文字點擊回總覽。依權限由 [navigation.ts](apps/web/src/navigation.ts) 呈現 6 大主區（總覽、威脅情報、軟體資產、告警與處理、通知中心、系統管理），帶 20/22 px 線性圖示；選中項目採實底高亮與內框線，**禁止使用彩色左側細條**。
  - **收合與斷點**：`≥1280px` 預設展開（`248px`）、`961–1279px` 預設收合（`68px`，手動切換記憶於 `localStorage` 的 `pointer.sidebar`）、`≤960px` 改為左進模態抽屜（不覆寫桌面偏好）。側欄展開／收合過渡 180 ms，尊重 `prefers-reduced-motion`。
  - **收合提示與左下選單**：收合狀態下，滑鼠移入與鍵盤聚焦均顯示完整項目名稱；點擊含子頁的主區可展開子頁清單或於該區頂部以單行頁籤切換。左下角「更多功能」向上開啟（收合時向右上開啟），提供登入安全、通知捷徑、主題與語言、登出。
  - **頂列（`64px` 白底）**：最左為側欄切換鈕，接著顯示目前頁名／麵包屑（於子頁或詳情頁時父區名稱可點擊返回該區首頁）；右側保留未讀通知捷徑（超過 99 顯示 `99+`）與必要操作鈕。Esc 先關彈出選單再關抽屜，關閉後焦點回到原觸發鈕。路由切換透過 `aria-live="polite"` 宣告新頁名，跳到主內容連結將焦點移至 `main#content[tabindex="-1"]`。

### 產品側欄共用規則 / Product sidebar

- 桌面頂列高 64px。首位切換鈕距側欄右緣 20px、垂直置中，36×36px、1px 分隔色框、8px 圓角、表面底色。保留鍵盤焦點框。Pointer 使用原版雙態箭頭提示操作方向。展開時顯示左箭頭 `panel-close`（收合側欄），收合時顯示右箭頭 `panel-open`（展開側欄）。兩態皆使用 [UiIcon.vue](apps/web/src/UiIcon.vue) 的 22×22px SVG，`viewBox="0 0 24 24"`、無填色、`currentColor`、線寬 1.8、圓端圓角。切換時同步更新當前語系的操作名稱與 `aria-expanded`。
- 248px 展開、68px 收合及手機抽屜共用品牌、角色導覽與底部功能。犬標以品牌底色區隔，無常駐邊框、白底或外圈陰影，保留鍵盤焦點環。收合仍標示目前位置，品牌、導覽及帳號圖示皆有可讀名稱與滑鼠、鍵盤提示。
- 展開及抽屜的底部選單與觸發鈕等寬，左右各內縮 14px（248px 欄內為 220px）。收合時從欄右側 8px 處開啟 240px 選單。高度受視窗限制，長內容可捲動，支援 Escape 與外部點擊關閉。
- 原始 UI、完整 Demo 與官網 iframe 共用 [SiteNavigation.vue](apps/web/src/SiteNavigation.vue)。[UI 回歸](deploy/tests/ui-alignment.mjs)量測按鈕與選單，[Demo 回歸](scripts/site/preview.mjs)檢查五種角色與低高度捲動。官網行銷頂列沿用下方 Husky 規格。

## 中英文介面

共用規則與譯法見 DogStack 的「中英文介面」，架構見 [ADR-0012](docs/adr/0012-i18n-architecture.md)。Pointer 另守以下規則：

- 文字依功能放在 `apps/web/src/locales/<語言>/*.json`，元件只寫 `t('功能.名稱')`。由代碼對應的標籤用 `labelMap()`，語言切換後立即換字。送往 API 的值與篩選條件維持代碼。
- 句子中間有連結或程式碼時用 [RichText.ts](apps/web/src/RichText.ts)，整句翻譯後把連結放回 `{link}` 的位置。
- 數量參數一律命名為 `count`，由語言包依複數規則選字，不拼接字尾。千分位用 `{count, number}`。
- CVE 說明、新聞標題與摘要、AI 產出、使用者輸入、匯出檔案內容維持原文。後端句子依 `reason`、`code` 取譯文，沒有譯文的訊息照原文顯示。新增後端句子時同步更新 [server-codes.json](contracts/server-codes.json) 與各語言包。
- 每種語言在需要時才載入。載入完成前維持目前語言，不顯示鍵名或混合兩種語言。載入失敗時在語言切換鈕下方提示，再選一次即重試。
- 表格標題在單字之間換行，不切斷英文單字。寬度不足時由表格容器左右捲動。
- 頁籤的英文名稱取短，頁標題可用全名，例如頁籤 Retention、標題 Data retention。頁籤列過窄時由 `useTabInView` 捲到目前頁籤。

## 嚴重度、分數與兩階段判定語意

所有情資分析、總覽、告警清單與影響評估報告均明確呈現 **CVSS 數值**、**四級嚴重度**與**立即處理標記**，不以純色代替文字：

| 分類 | 條件與數值 | 呈現 |
| --- | --- | --- |
| 立即處理（急迫性） | 嚴重（CVSS ≥ 9.0）或列入 KEV（含無分數） | `ds-status` danger，為清單列主要的填色標記 |
| 嚴重（Critical） | `CVSS 9.0 – 10.0` | 文字 `#962C1D`／深色 danger |
| 重（High） | `CVSS 7.0 – 8.9` | 文字 `#8A5200`／深色 warning |
| 中（Medium） | `CVSS 4.0 – 6.9` | 文字 `#234A76`／深色 info |
| 輕（Low） | `CVSS 0.1 – 3.9` | 文字 `#4A5A6D`／深色 muted |
| 未評分 | 尚無有效 CVSS 分數 | 文字 `#58677A`／深色 muted（標示「CVSS 未評分」） |

第二階段**程式碼使用判定**與階段一「版本命中」並陳。詳情用 `ds-status`，清單用同語意的文字色：
- **確認使用**：danger，優先排序。
- **疑似使用** / **分析中**：warning。
- **未發現使用**：success，附「AI 研判，待人工確認」註記與一鍵確認操作。
- **無法判定**：中性，附原因與「重試分析」入口。

## 共用元件與業務互動

- 儲存、帳號操作、清冊匯入、報告匯出成功訊息在右上顯示約 3 秒（`role="status"`）。工作進度、分析中、來源異常、派送結果與可重試錯誤（`role="alert"`）留在原處。高風險動作統一使用原生 `<dialog>` 確認對話框（`ConfirmDialog`，支援 Esc、背景點擊與焦點返回，不使用 `window.confirm`）。頁面初始載入採用平面骨架屏（`SkeletonBlock`，尊重 `prefers-reduced-motion`）取代空白或純文字載入態。
- 寬表格、程式片段與趨勢圖在區塊內捲動。可捲動區帶 `tabindex="0"`、`role="region"` 與名稱，趨勢圖另保留鍵盤選點與數值表格替代。
- 與其他內容並列的連結高度至少 24 px。長網址、Commit SHA 與檔案路徑可在任意處換行，窄版不得裁切操作按鈕。
- 頁面固定保留捲軸位置（`scrollbar-gutter: stable`），內容長短改變時不左右位移。

### 載入、清單與錯誤

- **一次顯示**：身分與頁面程式都就緒後才顯示頁框，頁籤與頁尾不得在之後推移內容。各頁累計版面位移（CLS）以 0.1 以下為目標。
- **骨架**：首次載入用 `SkeletonBlock`，清單與詳情 6–8 列，設定與小型清單 2–6 列。有舊資料時保留舊資料並在狀態列顯示更新中，不換回骨架。
- **狀態列**：`ListStatus` 依序處理載入、筆數、失敗與「重試查詢」。空清單須說明原因與下一步，並區分「查無結果」和「尚無資料」。
- **登入表單**：立即顯示並停用送出，登入選項到齊後才啟用。
- **匯出**：選項顯示「匯出中…」，一次只進行一項。成功訊息附檔名，錯誤顯示在選單內。
- 行為細節見[前端行為契約](docs/requirements/spec.md#前端行為契約)。

## 依畫面重建

網址與角色見[第一版規格](docs/requirements/spec.md#網址與權限對照)與[第二版規格](docs/requirements/v2-spec.md)。所有尺寸以 CSS px 表示。

| 畫面 | 結構與尺寸 | 驗收時觀察 |
| --- | --- | --- |
| 登入 | 左區插畫寬至 670、高取 50svh 與 430 較小者。右區標題 28、欄位 16、間距 20，企業登入在主按鈕下 | 未啟用 OIDC 時不顯示企業入口。驗證可返回登入，逾時需再輸帳密 |
| 已登入頁框 | 左側深色欄（248／68／≤960 抽屜）＋ 右側 `64` 頂列與主內容（上下留白 24）。區內多子頁以單行頁籤或側欄子項切換 | 側欄收合記憶於 `pointer.sidebar`；收合時滑鼠與鍵盤皆顯示名稱提示；頁尾顯示同版 API 就緒或提供重新檢查 |
| 總覽（三層聚焦） | 頂部單行系統健康狀態（異常才展開橫幅）。**第一層**：同一面板內 3:2 分欄，左「風險篩減漏斗」（公開重大情資 → 版本確認命中 → 實際用到受影響範圍 → 未發現使用／待確認）、右「急迫性與嚴重度分數分布條」（點擊篩選）。**第二層**（`≥1120` 左右 2:1）：左「優先待處理告警」（優先列實際使用＋立即處理，每列含 CVSS 分數、嚴重度、版本命中與使用判定）；右依角色顯示單一核心面板（資安看團隊風險排行＋14 天到期風險接受；開發看待升級套件＋修復進度環圖）。**第三層**：精簡版每日公開情資與待確認情資 | 零異常時不顯示長篇健康清單；漏斗與分數條皆具可點擊鍵盤焦點與完整文字；比對中或分析失敗時明示結果不完整，不冒充零風險 |
| 業務清單 | 頁首下依序為篩選列與白底面板。狀態列左側顯示進度與筆數，右側放清除連結。結果以細線分列，上下各 12 | 標題連結 15，次行明確顯示 CVSS 分數、嚴重度與狀態。載入更多附在原清單後，重試保留原查詢 |
| 告警清單 | 桌機依序為漏洞編號、狀態、時機、類型、嚴重度、程式碼使用判定、由我負責、等待核准與篩選（選單與勾選變更即時套用）。640 以下改兩欄 | 標題為等寬字漏洞編號與服務。依序顯示立即處理、CVSS 分數與嚴重度、程式碼使用判定、狀態、KEV、環境、版本、負責人及日期 |
| 兩段式影響報告（CVE 詳情／告警詳情） | 頁首含等寬字漏洞編號、服務、CVSS 分數與嚴重度、立即處理與「匯出」選單（Markdown／PDF；服務詳情頁與告警詳情頁另提供服務層級 OpenVEX／CycloneDX VEX）。下方依任務分頁。告警：版本與部署、程式碼使用、處理與歷程。CVE：已知遭利用置於頁籤上方，其下為說明與修補、公司影響、程式碼使用、來源與修訂。匯出報告仍依序列出區塊一與區塊二。**版本與部署影響**（受影響元件、版本範圍、直接／間接相依路徑、正式環境部署快照與執行個體）；**受影響功能面與程式碼使用分析**（AI 萃取之受影響功能面與觸發條件、程式碼使用判定、原始碼座標與可一鍵複製的 commit、**相依路徑 → 程式碼呼叫點**單一證據鏈、人工一鍵確認降級／排除與重試分析按鈕） | 無權限動作不出現；尚未接入原始碼或分析失敗時程式碼使用頁籤顯示「無法判定」與原因，絕不顯示不受影響；操作後重取最新狀態與稽核歷程 |
| 服務詳情 | 以 `ServiceTabs` 顯示四個入口，可部署者另有設定入口。概況保留未結告警、部署、清冊完整度與風險趨勢同頁，供一眼判斷現況 | 概況與環境設定互切保留草稿。跨網址導覽不保證保留 |

清單失敗時顯示原因與「重試查詢」，不可讓上一組查詢的筆數或狀態冒充新結果。

### 深連結與鍵盤驗收

| 詳情 | 預設頁與後續頁（依畫面順序） | 行為 |
| --- | --- | --- |
| `/alerts/:id` | `versions`、`code`、`work` | 開啟 `?tab=work` 可直接處理告警。切到程式碼再返回，草稿仍在 |
| `/vulnerabilities/:key` | `about`、`impact`、`code`、`sources` | 切頁不隱藏已知遭利用警示。列印含所有區塊 |
| `/services/:id` | 概況、`/sboms`、`/comparison`、`/deployments`、`?view=tokens` | 最後一項沿用概況路徑。無部署權限時即使帶參數也不掛載設定表單 |

前兩列用原地分頁。左右鍵循環，Home／End 到首尾，焦點跟著選取。以 replace 更新 `tab`，保留其他查詢條件與片段。首項省略參數，未知值顯示首項。

### 服務概況與趨勢圖

依序排列未結告警（前五筆與完整清單連結）、各環境部署、清冊涵蓋、風險趨勢。趨勢面板上方說明舊建置使用目前情資。先放建置嚴重度堆疊圖，再放八週未結折線圖，計數邊界見[服務風險趨勢](docs/requirements/spec.md#服務風險趨勢)。

- 每圖依序放標題、必要圖例、選取值與期間、圖形、橫軸標籤及「以表格查看」。繪圖區高 11rem，縱軸從零起、整數刻度。週圖橫軸可用寬度 ≤336px 時隔週顯示日期，保留最後一週及全部資料點。
- 預設選取最新一欄。移動指標、點擊或聚焦可選取，按鈕用 `aria-pressed` 表示選取。左右鍵循環，Home／End 跳到首尾。鍵盤捲動頁面時，靜止指標不可改掉選取值。
- 查詢失敗在原處顯示原因與「重試查詢」。驗收時模擬一次 503，重試後選第二週，讀值與表格一致，按 End 回到最後一週。窄螢幕只有表格容器可橫捲。

## 與 DogStack 的保留差異

- 登入欄位與按鈕 48 px、字 16 px：手機輸入不觸發縮放，並配合插畫版面。
- 完整程式碼判定、相依路徑與依據在詳情逐項列出，不收合：這些是人工確認的證據。
- 總覽環圖與趨勢圖保留多色：顏色對應處理狀態，圖旁有文字與數值。
- 官網使用 `site/frame.css` 的七站共用規格，不載入 `dogstack.css`。

## 官網設計規範 / Website Design Specification

官網原始碼位於 [site/](site/)，由 [scripts/site/build.mjs](scripts/site/build.mjs) 與 [.github/workflows/pages.yml](.github/workflows/pages.yml) 建置並打包為靜態站台與 `./demo/` 合成資料展示版（不含外部 CDN 字型或第三方腳本）。

The official website source lives in [site/](site/), assembled by [scripts/site/build.mjs](scripts/site/build.mjs) and [.github/workflows/pages.yml](.github/workflows/pages.yml) into a self-contained static bundle with an embedded `./demo/` synthetic-data live demo (zero external CDN fonts or scripts).

### 官網排版與預覽 / Website typography and preview

官網共用規格（產品工作台及其預覽內容沿用產品規格）。Shared website rules. Product screens retain their own typography.

- 頂列 / Header: 64px. Mark 34×34px, radius 10px, shadow `0 0 0 1.5px rgb(255 255 255 / 0.70)`, no padding, background or version badge. Brand 20px/700, gap 10px.
- 內文 / Main content: centered, max-width 1280px, 24px minimum gutter per side.
- 字型 / Fonts: `"Inter", "Noto Sans TC", "PingFang TC", "Microsoft JhengHei", system-ui, sans-serif`. Code: `ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace`. Local fonts only. Root 100% (16px default).
- 正文 / Body: 14px/1.6, weight 400. H1: `clamp(1.75rem, 1.2rem + 2vw, 2.65rem)`/1.24, 700, tracking -0.025em. Lead: 0.98rem/1.75, 400. H2: `clamp(1.3rem, 1.05rem + 0.9vw, 1.7rem)`/1.32, 700, tracking -0.02em. H3: 16px/1.4, 700.
- 導覽與按鈕 / Nav and actions: 14px/600. Language switch: 12px/600. Caption 12px/400. Code 13px/1.6.
- 功能分頁 / Feature tabs: horizontal scrolling, 0.35rem gap, 44px minimum height, 0.55rem 0.95rem padding, 0.9rem/600, 3px brand underline on selection. Arrow keys, Home/End and visible focus. Synthetic data only.

### 官網共用版心 / Shared website frame v1

- 七站共用同一份 `frame.css`，最後載入。頂列、首屏、各節（含預覽）及頁尾各使用一層 `.site-frame`，背景可滿版。以可用頁寬減 48px，上限 1280px，水平置中，不再加左右內距。1440px 時左右界為 80 / 1360，1280px 時為 24 / 1256。
- 頂列高 64px，34px 品牌圖靠左，導覽與品牌間隔 24px，操作列靠右。低於 1280px 改為右側選單。首屏欄寬 11:9，間隔 48px，900px 以下含 900px 改單欄。產品預覽內部保留原生版型。
- Load the identical frame.css last across all seven sites. Use one centered frame per header, hero, section, preview and footer. Cap content at 1280px with 24px minimum gutters. Align the brand left and controls right in a 64px bar. Collapse navigation below 1280px and stack the 11:9 hero at 900px or narrower. Keep product layouts inside previews.

### 頂部導覽列 / Top navigation

- 沿用 Bloodhound 的 64px 品牌頂列（`#A84246`、白字、白色焦點框與陰影）。四個站內連結搭配 18–20px 線性圖示，右側依序放語系、線上展示與 GitHub。
- Keep the 64px brand bar with white text, white focus rings and a shadow. Use 18–20px line icons for Core Value, Live UI, Capabilities and Deployment Check, followed by the language switch, Live Demo and GitHub.
- 低於 1280px 以右側原生 `<dialog>` 顯示導覽。點背景、關閉鈕或按 Escape 關閉並還原焦點。檢查 1440×900 與 390×844 無整頁水平捲動或裁切。
- Below 1280px, use a native navigation dialog on the right. Restore focus after backdrop, close button or Escape dismissal. Check for clipping and page overflow at 1440×900 and 390×844.

### 官網文字渲染 / Website text rendering

七站沿用 Husky 的原生文字渲染。共用 frame.css 管理字型、合成字重、平滑方式、字距與行高。品牌 20px/700、字距 -0.025em，導覽和操作連結 14px/600，語系 12px/600，行高均為 1.6。導覽圖示 18px，操作列高 36px，語系按鈕高 30px。不得在個站另設字型平滑或合成策略。驗收須比對最終渲染和相同文字的筆畫。
Use native rasterization and the shared frame.css typography across all seven sites. Check rendered glyphs and computed styles in both languages, including navigation and controls.

### 首頁順序 / Homepage order

1. **首屏 / Hero** — 用短標題說明先修哪些漏洞，一句交代版本比對與程式碼呼叫檢查。保留等比插畫、線上展示主按鈕與部署預檢次按鈕。Lead with patch priority and one sentence on version and call-site checks. Keep the proportional illustration, Live Demo as primary and Deployment Check as secondary. Omit badges and metrics.
2. **核心價值 / Core Value** (`#core-value`) — 以付款服務為例，列出套件、呼叫點和修補驗證。Use one payment service example with three facts covering the package, call site and deployment check.
3. **互動預覽 / Live UI** (`#preview`) — 保留深色側欄、總覽、影響報告、告警篩選及完整展示入口。Keep the dark sidebar, overview, impact report, alert filters and full demo link.
4. **進階資訊 / Capabilities** (`#modules`) — 兩階段判定與四種部署組合各用預設收合的原生 `<details>`。Use separate closed disclosures for two-stage analysis (`#workflow`) and Compose files by database and worker configuration (`#topologies`).
5. **部署預檢 / Deployment Check** (`#quickstart`) — 列出隨附資料庫預檢的先決條件、可複製指令及文件連結。Show prerequisites, copyable preflight commands for bundled PostgreSQL and documentation links.

### 語系與展示 / Language and demo

初始英文 HTML 與 `site/locales/en/site.json` 一致。語系按鈕依 `site/locales/manifest.json` 產生，以 `aria-pressed` 表示選取狀態，文件語言使用 `en` 與 `zh-TW`。官網與內嵌預覽同步切換語系，完整展示保留獨立偏好。展示入口 `./demo/` 使用合成資料，僅展示版登入頁開放五種角色。

Match initial English HTML to `site/locales/en/site.json`. The language buttons come from the manifest, use `aria-pressed` and set the document language to `en` or `zh-TW`. The horizontal tabs above a single live iframe open the Vue demo at `#/`, `#/alerts/1` and `#/alerts`. The preview uses an in-memory synthetic security account and follows the website locale without changing the full demo preferences. Navigation links use `data-nav-demo="true"`. The `./demo/` build uses `apps/web/demo.html`, hash routing, relative brand assets and synthetic API responses. Only `VITE_DEMO_MODE=1` enables the five-role selector `#demo-identity` in [LoginPanel.vue](apps/web/src/LoginPanel.vue).

**互動狀態 / Interaction state**：切換語系時沿用同一個 Demo iframe，保留報告路徑、告警篩選、未送出的輸入與部署拓樸。重按目前語系不重繪。複製提示與逾時還原文案採目前語系，連續複製重新計時。Keep the live preview, filters, draft input and topology intact across language changes. Repeated language selection does nothing. Translate active copy feedback and restart its timeout on each copy.

官網回歸在隔離副本執行 `node --test scripts/site/home.test.mjs` 與 `node scripts/site/build.mjs`。再執行 `node scripts/site/preview.mjs`，檢查實際排版、鍵盤操作與展示帳號隔離。Run these three commands in order in the isolated copy to check bilingual content, the build and browser interactions.

在已安裝 Python Playwright 且設定好 `CHROME` 的環境執行 `python3 -B scripts/site/test-locale.py`。預設暫時供應組裝好的 `_site/`，也可傳入含 `demo/` 的 Pages 網址。Run the locale regression against the assembled site, including the live demo.

## 驗收與聯動

以 WCAG 2.2 AA 為目標。檢查跳到主內容、焦點外框、鍵盤順序、減少動態效果、200% 放大及整頁無水平捲動。依序驗證登入失敗、MFA、側欄展開／收合／抽屜、三層總覽、分數分級與漏斗篩選、兩段式報告與人工確認、成功回饋及登出。

在 `~/workspace/` 下的隔離副本根目錄執行。使用 Node 22.24 或 24，先把 `HOME`、`TMPDIR`、`npm_config_cache` 與 `SCREENS` 設為測試目錄下的獨立絕對路徑，`CHROME` 指向 Chromium 執行檔。完整部署驗收另見[驗收手冊](deploy/README.zh-TW.md#重跑驗收)。

```sh
npm ci --prefix apps/web
npm ci --prefix deploy/tests
npm test --prefix apps/web
npm run build --prefix apps/web
node deploy/tests/ui-alignment.mjs
git diff --check
```

獨立回歸攔截 API 並使用合成帳號，逐一檢查 1920×1080、1440×900、1280×800、1024×768、960×700、640×400、390×844 與 320×568。檢視 `SCREENS` 下的登入、側欄、三層總覽、清單和兩段式詳情，另手動確認 200% 放大與螢幕閱讀器宣告。

**跨專案聯動規範（Cross-Project Synchronization）**：共用字體、間距、色彩語意、登入框架、頂欄／官網架構與共用元件如有重大設計變更，**必須同步協調並更新全部七個關聯專案**（`airedale` 含 Collie、`bloodhound`、`charlotte`、`corgi`、`husky`、`pointer`、`whippet`），並同步更新各專案的 `DESIGN.md` 與回歸測試。**左側欄斷點、收合、抽屜與焦點調整時聯動 Whippet、Husky、Corgi 側欄家族**。僅影響 Pointer 的兩階段報告、情資或資產作業在本專案驗證。產品特例須記錄原因與驗收情境。產品側欄規格修訂版為 `2.5.0`。
