# Pointer

Pointer 資安前線情報站專案主規範、不變量與細部規範索引。

## 主規範與細部規範

動手前依任務領域讀取對應細則；連結不代表自動載入。主規範與細則衝突時以主規範為準。

| 細則 | 用途 |
| --- | --- |
| [tech-stack.md](.agent-rules/tech-stack.md) | 技術堆疊、執行期版本與核心架構選型（Vue 3/TS、Go 1.27+、PostgreSQL 17/Flyway） |
| [project-structure.md](.agent-rules/project-structure.md) | 專案目錄結構、文件配置與前後端模組職責 |
| [tracking.md](.agent-rules/tracking.md) | 工作追蹤、devlog 歷史紀錄與 handoff 交接維護規則 |
| [verification.md](.agent-rules/verification.md) | 前後端測試、隔離環境與多解析度 UI 回歸驗證原則 |

## 專案核心不變量

- **規格與用語**：行為與驗收案例查 [第一版規格](docs/requirements/spec.md)、[第二版規格](docs/requirements/v2-spec.md)與 [GLOSSARY.md](GLOSSARY.md)。第二版資料模型與狀態機查 [v2-mechanisms.md](docs/architecture/v2-mechanisms.md)。
- **前端介面**：版型、色票、無障礙與產品線側欄聯動（Whippet／Husky／Corgi）先讀 [DESIGN.md](DESIGN.md)。
- **部署與操作指南**：環境設定、本機開發、CI/CD 整合與復原見 [docs/guides/](docs/guides/README.md) 與 [deploy/README.md](deploy/README.md)。
- **發布續辦**：目前狀態與實機發布缺口見 [handoff.md](docs/tracking/handoff/handoff.md)（v2 功能 `M7`–`M11` 已完成）。
- **契約與遷移**：HTTP 契約異動同步更新 [contracts/openapi.yaml](contracts/openapi.yaml)、Go 與 Vue；新增 [Flyway 遷移](db/migrations/)（保留跳號 `V19`）同步更新 `schema` 常數（[platform/http.go](services/server/internal/platform/http.go)）。
