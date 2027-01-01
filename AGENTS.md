# Pointer

企業內網的漏洞情資與影響分析系統：Vue 3 前端、Go 模組化單體、PostgreSQL。本檔為主規範，與細則衝突時以本檔為準。

介面工作先讀 [DogStack DESIGN.md](https://github.com/kywk/DogStack/blob/main/DESIGN.md)（本機 `~/workspace/DogStack/DESIGN.md`），再讀 [Pointer DESIGN.md](DESIGN.md)。嚴格共用層以 DogStack 為準。`dogstack.css`、`theme.js` 只從上游同步，產品主色用 `--color-brand-*`。

## 不變量

- **未知不等於安全**：比對中、失敗、缺清冊、公告未涵蓋版本與無法判定，都要明示，不得顯示為不受影響或零風險。
- **判定權屬於確定性規則**：版本比對決定告警與通報。AI 與受控代理只補充證據，失敗時不影響通報，也不自動靜音（[ADR-0011](docs/adr/0011-two-stage-impact-and-controlled-code-analysis.md)）。
- **公司資料不進公開 AI**：公開 AI 只接收公開情資。每支 API 逐次檢查角色與服務授權，總數與通知連結也不得洩漏。
- **契約同步**：HTTP 異動同時更新 [openapi.yaml](contracts/openapi.yaml)、Go 與 Vue。已發布的欄位與網址不改名、不移除。
- **多語系**：介面文字只放語言包，後端句子附代碼並列入 [server-codes.json](contracts/server-codes.json)。核心由 DogStack 同步，不在此修改（[ADR-0012](docs/adr/0012-i18n-architecture.md)）。
- **文件雙語**：依 [DogStack ARCHITECTURE.md](https://github.com/kywk/DogStack/blob/main/ARCHITECTURE.md)。`README.md` 為英文，旁附 `README.zh-TW.md`。`docs/en/` 有對應檔的文件須中英同步更新，以 `node scripts/ci/docs.mjs` 檢查。
- **遷移只增不改**：新增 [Flyway 遷移](db/migrations/)時同步 [platform/http.go](services/server/internal/platform/http.go) 的 `schema` 常數。`V19` 為永久空號。
- **測試產物不進專案目錄**：依賴、建置、快取、截圖與資料庫檔案一律放 `~/workspace/tests/pointer/<任務>/`。複製原始碼時排除 `local/`，其中有金鑰與實機設定。

## 依工作讀取

| 工作 | 先讀 |
| --- | --- |
| 改行為或重建產品 | [第一版規格](docs/requirements/spec.md) → [第二版規格](docs/requirements/v2-spec.md)，用語見 [GLOSSARY.md](GLOSSARY.md) |
| 改畫面 | 見上方設計規則與[跨專案聯動](DESIGN.md#驗收與聯動)。共用邏輯見[模組地圖](.agent-rules/project-structure.md) |
| 改後端或資料模型 | [模組地圖](.agent-rules/project-structure.md)、[技術選型](.agent-rules/tech-stack.md)、[機制](docs/architecture/mechanisms.md)、[第二版機制](docs/architecture/v2-mechanisms.md) |
| 驗證與結案 | [verification.md](.agent-rules/verification.md)、[tracking.md](.agent-rules/tracking.md) |
| 部署、設定、復原 | [docs/guides/](docs/guides/README.zh-TW.md)、[deploy/README.md](deploy/README.zh-TW.md) |
| CI/CD 或發布安全 | [Husky 契約與驗收](docs/requirements/husky-spec.md)、[安全規格](docs/requirements/security-spec.md)、[發布條件](docs/requirements/release.md) |
| 接手未完工作 | [handoff.md](docs/tracking/handoff/handoff.md) |
