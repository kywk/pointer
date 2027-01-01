# 分離壓測端

[English](README.md) | 繁體中文

依 [部署手冊](../../README.zh-TW.md#重跑驗收) 在站端隔離副本執行。預設 `LOAD=1` 同機比較，`queue` 也只在本機執行。可用 `USERS`（1～50）、`MINUTES`（大於 0、最多 30）縮短讀取階段，建站仍會載入完整測資。

分機時在站端使用 `LOAD=1 LOAD_SSH=load-reader bash deploy/check.sh M24-load`。先完成下列準備。

1. 獨立、受控的壓測機須有 Node 22、Chrome。建立僅執行帳號可讀寫的 `~/workspace/tests/pointer/load24/client/` 與其 `tmp/`。只放同版 `reader.mjs`、`deploy/tests/` 的 package.json 和 package-lock.json。在 client 內以 `TMPDIR="$PWD/tmp" npm_config_cache="$PWD/tmp/npm" npm ci --ignore-scripts` 安裝相依套件。測後清除該次專用副本。
2. 站端 SSH 別名須已核實主機金鑰、可非互動登入，禁止額外轉送與登入輸出。遠端 sshd 須允許 loopback 反向轉送並設定 `GatewayPorts no`。校時並記錄兩機硬體、版次、映像和網路條件。SSH 通道的成本包含在讀取延遲。
3. 站端保留 Docker、DB、管理者、私鑰、注入與監測。SSH 標準輸入只交接 HTTPS 回環位址、公憑證、輪次參數及當輪合成會話。部分會話有資安管理權限，僅限隔離合成站。禁止記錄輸入。每輪結束撤銷會話，中斷未撤銷時最長有效期為設定分鐘數加 5 分鐘。API 驗證站台憑證，Chrome 以公鑰指紋信任測試站。

站端收到 ready 後依序注入三組情資。V32 逐告警取第一筆重大 `notice.created_at` 到首次實際 `delivery_attempt.dispatched_at`，每組報最慢值。缺任一端或時間倒置計入 `unsent`，不以排隊、嘗試開始或回覆時間代替。

`evidence/load.json` 的 `referenceCandidate` 僅表示可送人工複核。退出碼表示量測門檻，試跑也會檢查。只有不同主機名稱的 SSH 模式、50 人滿 30 分鐘、期間開始三次注入且各項檢查通過才列候選。仍須核對實體分機、資源、閒置率、版次及收件端紀錄。離線定向測試使用 `node deploy/tests/load/acceptance.test.mjs`，不啟動站台。
