# ADR-0012：多語系（i18n）架構與英／繁中雙語支援

- **狀態**：已採用（2026-12-29）
- **影響範圍**：`apps/web/src/i18n.ts`、`apps/web/src/locales/`、`apps/web/src/DisplayPrefs.vue`、`apps/web/src/session.ts`、`README.md` 與 `docs/guides/`

## 背景

Pointer 最初以台灣繁體中文（`zh-TW`）為單一介面與文件語言。為支援跨國團隊與英文開發者採用，系統須建立可擴充的多語系機制，首波支援**英文（`en`）**與**繁體中文（`zh-TW`）**，且不可引入沉重相依或破壞既有 API／UI 回歸契約。

## 決策

1. **零相依型別安全語系引擎（前端）**：
   - 建立 `apps/web/src/i18n.ts` 與 `apps/web/src/locales/{zh-TW,en}.ts`，以 TypeScript 鍵值型別（`LocaleKey = keyof typeof zhTW`）在編譯期保證所有語系檔鍵名齊全，免除額外第三方 i18n 套件對 bundle 的膨脹。
   - 提供 `t(key, params?)` 支援 `{param}` 插值與 `zh-TW` 自動回退。
2. **語系偏好與預設值**：
   - 使用者選擇持久化於 `localStorage` 的 `pointer.locale`（值域：`zh-TW`、`en`），切換時同步更新 `document.documentElement.lang`。
   - 未設定偏好時預設 `zh-TW`（確保既有企業部署與多解析度 UI 回歸零破壞性變更）；於登入頁與側欄「更多功能」選單提供無障礙語系切換器（`<DisplayPrefs>，與主題同一選單`）。
3. **日期格式與後端協商**：
   - `labels.ts` 的 `time()` 與 `day()` 依作用中語系透過 `Intl.DateTimeFormat` 格式化日期時間。
   - `session.ts` 於所有 `/api/v1/` 請求與報告下載附帶 `Accept-Language: <locale>` 標頭；後端維持以機器可讀 `code` 回傳錯誤，保留日後逐步擴充後端多語系錯誤訊息與報告範本的擴充點。
4. **文件雙語策略**：
   - 根目錄 `README.md` 預設為英文版並於頂部附 `README.zh-TW.md` 連結；重要操作指南（`docs/guides/`）同步維護英文版（`*.en.md`）與繁體中文版（`*.md`）並雙向互連。

## 擴充新語系步驟

1. 複製 `apps/web/src/locales/en.ts` 為 `apps/web/src/locales/<locale>.ts`（由 `Record<LocaleKey, string>` 強制檢查缺漏鍵）。
2. 於 `apps/web/src/i18n.ts` 的 `SUPPORTED_LOCALES` 與 `catalogs` 註冊新語系代碼與顯示名稱。
3. 於 `apps/web/tests/i18n.test.mjs` 補齊新語系的鍵值完整性與切換驗證。
