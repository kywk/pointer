# 官網語系回歸（2026-12-29）

合成首頁實測：告警篩選、總覽、報告頁與部署拓樸原已保留；報告產生提示在切換語系後保持舊語言。修正後保留上次報告格式，依目前語系重繪提示；複製回饋及逾時還原按鈕文案同樣採目前語系，連續複製重新計時。同語系按鈕不重繪。

以 localhost 直接供應 `site/`，Python Playwright 搭配隔離 Chromium，執行 `CHROME=<Chromium> python3 -B scripts/site/test-locale.py http://127.0.0.1:<port>/`；雙向切換、同語系點選、告警篩選及拓樸、模擬 Markdown 報告提示、複製提示和逾時、明確重設總覽全部通過。JavaScript 語法及 diff 檢查通過。未執行正式應用程式、真實報告、正式資料或靜態 Live Demo 建置；不列入實機發布驗收。
