# ADR-0012：多語系（i18n）架構與英／繁中雙語支援

- **狀態**：已採用（2026-12-29。2026-12-31 修訂：全部頁面補齊英文，語言狀態改用共用層。2027-01-01 修訂：改用 DogStack 1.8.0 的語言包核心，英文文件移到 `docs/en/`）
- **影響範圍**：`apps/web/src/i18n/`、`apps/web/src/locales/`、`apps/web/vite.locales.ts`、`apps/web/src/serverText.ts`、`contracts/server-codes.json`、`site/locales/`、各目錄 `README.md` 與 `docs/en/`

## 背景

Pointer 最初以台灣繁體中文（`zh-TW`）為單一介面與文件語言。為支援跨國團隊與英文開發者採用，系統須建立可擴充的多語系機制，首波支援**英文（`en`）**與**繁體中文（`zh-TW`）**。原本的 TypeScript 對照表每加一種語言都要改程式，也無法與 DogStack 其他產品共用檢查。

## 決策

1. **語言包是資料，核心來自上游**：
   - 文字放在 `apps/web/src/locales/<語言>/<功能>.json`，`manifest.json` 列出語言與名稱。查字、複數、千分位與切換由 DogStack 同步來的 `dogstack-i18n.js` 處理，不引入第三方套件，也不在本專案修改核心。
   - 參數寫成 `{name}`，數量寫成 `{count, number}`。複數依語言規則選字，只認名為 `count` 的參數。句子中的連結由 `RichText.ts` 放回指定位置。
   - 由代碼對應的標籤用 `labelMap()` 宣告，讀取時才取字，切換語言後立即更新。
   - `npm run check:locales` 檢查各語言的鍵、參數與複數是否一致，以及後端代碼是否都有句子。建置前會先執行，缺漏即失敗。
2. **語系偏好與載入**：
   - 語言狀態只取自 DogStack 的 `window.dogstackLocale` 與 `dogstack:locale` 事件，儲存、`<html lang>` 與 `?lang=` 都由 `theme.js` 處理。支援的語言寫在 HTML 的 `data-locales`。
   - 預設 `zh-TW`。登入頁的「顯示設定」與側欄「更多功能」選單共用 `DisplayPrefs`。切換後不重新載入，未送出的輸入保留。
   - 每種語言各自成為一個檔案，需要時才下載，完成後才掛載或換字。連續切換以最後一次為準。下載失敗維持目前語言並顯示提示，再選一次即重試。
   - 官網使用同一核心，文字在 `site/locales/`。內嵌展示以 `?lang=` 帶入語言，之後以 `pointer:locale` 訊息同步，不寫入偏好。
3. **後端訊息與日期**：
   - 後端維持回傳繁體中文 `message`，另附 `code`、`reason` 與 `params`。`serverText.ts` 依序以 `reason`、`code` 取譯文，沒有譯文時顯示原文。總覽的健康提醒同樣附代碼與參數。全部代碼列在 `contracts/server-codes.json`，Go 測試與語言包檢查共同核對。
   - `labels.ts` 依作用中語系以 `Intl.DateTimeFormat` 格式化日期。`session.ts` 附帶 `Accept-Language`。報告、VEX、郵件與 Slack 的內容維持後端現況。
4. **文件雙語策略**：
   - 遵循 DogStack ARCHITECTURE.md。所有 `README.md` 用英文，旁邊放 `README.zh-TW.md`。重要文件的英文版放在 `docs/en/` 的對應路徑，檔名相同。兩版開頭互連，標題結構一致，同一次變更一起更新。
   - AGENTS.md、ADR、追蹤、交接、驗收紀錄與內部機制細節只有中文。
   - `node scripts/ci/docs.mjs` 檢查相對連結、錨點、成對文件與標題結構，並納入 Pull Request 檢查。

## 擴充新語系步驟

1. 複製 `apps/web/src/locales/en/` 為新語言目錄並翻譯，在 `manifest.json` 加上代碼與名稱。執行 `npm run check:locales --prefix apps/web` 核對缺漏。
2. 在 `apps/web/index.html` 與 `apps/web/demo.html` 的 `data-locales` 加上代碼。官網另翻譯 `site/locales/`，更新其 `manifest.json` 與 `site/index.html` 的 `data-locales`。不需修改程式。
3. 執行前端測試、建置、官網測試與 `deploy/tests/ui-alignment.mjs`，查看各頁寬度與殘留文字。
