# Pointer

- 前端變更先讀 [DESIGN.md](DESIGN.md)，按聯動範圍核對設計版本，執行前端建置及獨立 UI 回歸。
- 重建或改變產品行為時，從[第一版規格](docs/requirements/spec.md)找對應案例。接續既有工作看[交接](docs/handoff.md)，歷次驗收結果見[任務紀錄](docs/tasks.md)。
- 修改 API 時同步更新 [OpenAPI](contracts/openapi.yaml)、Go 端與 Vue 呼叫端。新增 [Flyway 遷移](db/migrations/)時同步更新 [schema](services/server/internal/platform/http.go)，保留跳號 V19。
- 部署驗收依[重跑驗收](deploy/README.md#重跑驗收)執行。單跑 Go 測試未設 `TEST_TEMPLATE` 會略過資料庫案例。新增端到端情境須在 [verify.py](deploy/tests/verify.py) 登記。
