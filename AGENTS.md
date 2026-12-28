# Pointer

- **規格與用語**：行為與驗收案例查 [第一版規格](docs/requirements/spec.md)、[第二版規格](docs/requirements/v2-spec.md)與 [GLOSSARY.md](GLOSSARY.md)。第二版資料模型與狀態機查 [v2-mechanisms.md](docs/architecture/v2-mechanisms.md)。
- **前端介面**：版型、色票、無障礙與產品線側欄聯動（Whippet／Husky／Corgi）先讀 [DESIGN.md](DESIGN.md)。
- **發布續辦**：待辦與實機發布缺口見 [docs/handoff.md](docs/handoff.md)（v2 功能 `M7`–`M11` 已完成）。
- **契約與遷移不變量**：HTTP 契約異動同步更新 [contracts/openapi.yaml](contracts/openapi.yaml)、Go 與 Vue；新增 [Flyway 遷移](db/migrations/)（保留跳號 `V19`）同步更新 `schema` 常數（[platform/http.go](services/server/internal/platform/http.go)）。
- **驗證入口**：前端在 `~/workspace/` 隔離副本執行 `npm test`、`npm run build` 與 `node deploy/tests/ui-alignment.mjs`（[DESIGN.md](DESIGN.md#驗收與聯動)）；後端以 Go 1.27+ 執行 `go vet ./... && go test ./...`（未設 `TEST_TEMPLATE` 會略過資料庫案例）；完整部署與端到端驗收見 [deploy/README.md](deploy/README.md#重跑驗收) 與 [verify.py](deploy/tests/verify.py)。
