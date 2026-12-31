# ADR-0012：多語系（i18n）架構與英／繁中雙語支援

- **狀態**：已採用（2026-12-29，2026-12-31 修訂：全部頁面補齊英文，語言狀態改用共用層）
- **影響範圍**：`apps/web/src/i18n.ts`、`apps/web/src/locales/`、`apps/web/src/serverText.ts`、`apps/web/src/DisplayPrefs.vue`、`apps/web/src/session.ts`、`README.md` 與 `docs/guides/`

## 背景

Pointer 最初以台灣繁體中文（`zh-TW`）為單一介面與文件語言。為支援跨國團隊與英文開發者採用，系統須建立可擴充的多語系機制，首波支援**英文（`en`）**與**繁體中文（`zh-TW`）**，且不可引入沉重相依或破壞既有 API／UI 回歸契約。

## 決策

1. **零相依型別安全語系引擎（前端）**：
   - `apps/web/src/i18n.ts` 提供 `t(key, params?)`。文字依功能拆在 `apps/web/src/locales/{zh-TW,en}/<功能>.ts`，由 `locales/zh-TW.ts` 與 `locales/en.ts` 合併。英文檔的型別取自中文檔的鍵，缺鍵時建置失敗，不引入第三方 i18n 套件。
   - 參數寫成 `{name}`。英文的單複數寫成 `{count|alert|alerts}`，依該數字選字並加千分位。句子中的連結由 `RichText.ts` 放回指定位置。
   - 由代碼對應的標籤用 `labelMap()` 宣告，讀取時才取字，切換語言後立即更新。
2. **語系偏好與預設值**：
   - 語言狀態只取自 DogStack 的 `window.dogstackLocale` 與 `dogstack:locale` 事件，儲存、`<html lang>` 與 `?lang=` 都由 `theme.js` 處理。原本的 `pointer.locale` 停用，舊值不讀取也不轉移。
   - 預設 `zh-TW`。登入頁的「顯示設定」與側欄「更多功能」選單共用 `DisplayPrefs`，與主題放在一起。切換後不重新載入，未送出的輸入保留。
   - 繁體中文隨主程式載入，英文對照表（含後端訊息譯文）是獨立檔案，第一次需要時才下載。已選英文時，`main.ts` 等 `localeReady` 完成才掛載。切換時下載完成才換字並寫入偏好，連續切換以最後一次為準。下載失敗維持目前語言，「顯示設定」顯示提示，再選一次即重試。
   - 官網內嵌展示以 `?lang=` 帶入語言，之後以 `pointer:locale` 訊息同步，不寫入偏好。
3. **日期格式與後端協商**：
   - `labels.ts` 的 `time()` 與 `day()` 依作用中語系透過 `Intl.DateTimeFormat` 格式化日期時間。
   - `session.ts` 於所有 `/api/v1/` 請求與報告下載附帶 `Accept-Language: <locale>` 標頭；後端維持以機器可讀 `code` 與繁體中文訊息回傳錯誤。英文介面由 `serverText.ts` 依 `code` 取 `locales/en/server.ts` 的譯文，沒有對應時顯示原文。總覽的健康提醒沒有代碼，依類別與同一份回應的數字產生英文句子。報告與 VEX 等匯出檔案、郵件與 Slack 訊息的內容維持後端現況。
4. **文件雙語策略**：
   - 根目錄 `README.md` 預設為英文版並於頂部附 `README.zh-TW.md` 連結；重要操作指南（`docs/guides/`）同步維護英文版（`*.en.md`）與繁體中文版（`*.md`）並雙向互連。

## 擴充新語系步驟

1. 複製 `apps/web/src/locales/en.ts` 與 `apps/web/src/locales/en/` 為新語系的檔名與目錄，由型別檢查缺漏的鍵。
2. DogStack 的 `theme.js` 先支援新語系代碼，再於 `i18n.ts` 的 `SUPPORTED_LOCALES`、`show()` 的載入與 `labels.ts` 的日期格式註冊。
3. 於 `apps/web/tests/i18n.test.mjs` 補上完整性與切換驗證，並在 `deploy/tests/ui-alignment.mjs` 逐頁檢查殘留文字與寬度。
