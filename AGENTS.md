# Pointer

- 從[第一版規格](docs/requirements/spec.md)找行為與驗收案例。前端先讀 [DESIGN.md](DESIGN.md)，核對產品線聯動範圍。接續發布工作見[交接](docs/handoff.md)。
- HTTP 契約異動同步 [OpenAPI](contracts/openapi.yaml)、Go 和 Vue。新增 [Flyway 遷移](db/migrations/)同步更新 [schema](services/server/internal/platform/http.go)，保留跳號 V19。
- 前端跑[單元測試、建置與獨立 UI 回歸](DESIGN.md#驗收與聯動)。後端依[驗收手冊](deploy/README.md#重跑驗收)驗證，未設 `TEST_TEMPLATE` 會略過資料庫案例。部署端到端情境登記在 [verify.py](deploy/tests/verify.py)。
