---
design-version: 1.0.0
navigation-pattern: topbar
---

# Pointer 資安前線情報站

資安、開發與維運團隊從公開威脅追查到軟體資產，接手告警並確認修補是否已部署。文字採台灣繁體中文，領域用語見 [GLOSSARY.md](GLOSSARY.md)，操作與資料可見範圍見[第一版規格](docs/requirements/spec.md)。

## 品牌與基礎樣式

[品牌目錄](apps/web/public/brand/)保留暫定完整圖 logo.png。頂欄空間有限，採英國指標犬 mark.svg 搭配 Pointer 文字，頁籤使用 favicon.svg。登入使用 login-art.png，圖中的雷達與防護盾代表威脅監測與防護。所有資產由同源提供。

[共用樣式](apps/web/src/main.css)定義以下 CSS 變數。

| 變數 | 值 |
| --- | --- |
| `--color-brand-primary` / `--color-brand-hover` / `--color-brand-subtle` | #A84246 / #8D3339 / #F8F0F0 |
| `--ink` | 34% 品牌主色與 66% #091629 混合 |
| `--color-surface` / `--color-background` | #FFFFFF / #F5F7FA |
| `--color-text-primary` / `--color-text-secondary` / `--color-border` | #1C293B / #58677A / #DFE5EC |
| `--header-height` / `--sidebar-width` / `--sidebar-collapsed-width` | 64 / 248 / 68 px，後兩者只保留共用定義 |
| `--radius-sm` / `--radius-md` / `--radius-lg` | 8 / 12 / 16 px |
| `--spacing-unit` / `--font-size-body` | 4 / 14 px |

優先使用本機 Inter、Noto Sans TC，再退回系統無襯線字。頁名 24、區塊 18、主導覽 15、分組約 12 px。內容最大寬度 1360 px，左右留白 16–24 px。圖示用 20–22 px 線條，單行資料列約 40 px，多行內容自然增高。一般按鈕至少 36 px，欄位至少 40 px。

## 登入與導覽

- 桌機左側 55% 淡品牌底，插畫等比完整呈現，搭配產品名與「資安情報與軟體資產」。右側白底，表單上限 400 px，控制項至少 48 px。800 px 以下改上下排列。窄版高度 720 px 以下或視窗高度 480 px 以下收起插畫，保留文字與表單。
- 沿用本機登入、企業帳號選項、MFA 驗證與連線重試。驗證步驟聚焦六位數代碼。錯誤與重新登入原因留在表單，頁尾保留 API 版次與狀態。
- 深色頂欄中品牌回總覽，主要導覽由 [navigation.ts](apps/web/src/navigation.ts) 與現有帳號權限產生。系統管理保留主入口，因兩類管理者可用頁面不同，連到各自第一個可用頁面。右上「更多功能」提供登入安全、通知捷徑與登出。
- 為容納六個區域、未讀數及使用者名稱，寬度不足 1120 px 時收起主要導覽。次導覽可換行，保留詳情所屬清單的標記。選單可用 Tab 操作，Esc 關閉並回到按鈕，點外關閉，移到其他控制項時保留新焦點。換頁仍聚焦主內容並宣告標題。

## 共用元件與業務互動

- 白底區塊用細框分隔，篩選條件可換行。寬表格與趨勢圖在區塊內捲動，保留鍵盤選點和表格替代。高風險動作沿用瀏覽器原生確認對話框，保留取消及確認流程。
- 儲存、帳號操作、清冊匯入等成功訊息在右上顯示約 3 秒。工作進度、尚待比對、來源異常、派送結果及可重試錯誤留在原處。通知中心與瀏覽器通知維持既有收件規則。
- 總覽使用既有五項指標。開發與維運團隊在寬版可並排查看告警和修復進度，窄版依既有閱讀順序排列。環圖使用回傳狀態筆數，旁列文字及數量。沒有清冊、比對中或失敗時保留警示。資安團隊保留公司層級告警與團隊統計。
- 告警篩選留在網址，詳情保留版本、結案條件、操作權限與活動歷程。使用文字搭配顏色呈現狀態，保留 CVSS、已遭利用及風險接受期限。

## 驗收與聯動

以 WCAG 2.2 AA 為目標。檢查跳到主內容、焦點外框、鍵盤順序、減少動態效果、200% 放大及整頁無水平捲動。依序驗證登入失敗、MFA、總覽、兩種選單、角色差異、告警篩選與接手、成功回饋及登出。

在隔離工作樹以 npm ci 安裝 apps/web 和 deploy/tests 的鎖定依賴。在 apps/web 執行 npm run build，於根目錄執行下列獨立合成資料回歸。CHROME 指向本機 Chromium 執行檔，SCREENS 為截圖目錄，HOME、TMPDIR 與 npm 快取均指向專案測試目錄。完整部署驗收另見[驗收手冊](deploy/README.md#重跑驗收)。

```sh
node deploy/tests/ui-alignment.mjs
git diff --check
```

共用色彩語意、密度或無障礙規則異動時檢查全產品。頂欄、次導覽及窄版互動異動時聯動 Pointer、Airedale、Bloodhound。僅影響 Pointer 的告警、情資或資產作業在本專案驗證。產品特例須記錄原因與驗收情境。依 SemVer，破壞性規則變動升主版，相容新增升次版，修正升修訂版，並同步設計文件、實作與回歸。
