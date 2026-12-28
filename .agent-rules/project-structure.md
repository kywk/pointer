# 目錄結構

> 上層規範：[AGENTS.md](../AGENTS.md)

專案目錄結構、文件配置與前後端模組職責。

## 規範與文件目錄樹

```text
pointer/
├── AGENTS.md                        # 主規範與細則索引
├── DESIGN.md                        # 前端介面設計規格（v2.0.0）
├── GLOSSARY.md                      # 領域詞彙表
├── README.md                        # 專案總覽與文件入口
├── .agent-rules/                    # 細部規範
│   ├── tech-stack.md                # 技術堆疊與執行期版本
│   ├── project-structure.md         # 目錄結構與模組職責
│   ├── tracking.md                  # 工作追蹤與交接維護規則
│   └── verification.md              # 測試、隔離環境與 UI 回歸原則
└── docs/                            # 專案文件主目錄
    ├── requirements/                # 第一／二版需求規格、MVP、安全與上線驗收
    ├── research/                    # 技術研究資料與評估筆記
    ├── architecture/                # 系統架構、資料模型、v2 機制與介面契約
    ├── adr/                         # 架構決策紀錄（0001～0011）
    ├── tracking/                    # 專案追蹤主目錄
    │   ├── devlog/                  # 開發紀錄與實作計畫（tasks、implementation-plan、v2-implementation-plan）
    │   └── handoff/                 # 目前狀態與發布續辦（handoff.md）
    └── guides/                      # 部署設定、本機開發、整合與復原指南
```

## 程式碼與部署目錄

| 路徑 | 職責 |
| --- | --- |
| `apps/web/` | Vue 3／TypeScript 前端、`nginx.conf`、Dockerfile 與單元測試（`tests/*.test.mjs`） |
| `services/server/cmd/` | `pointer` 伺服器入口與 `pointer-cli` 離線情資打包工具 |
| `services/server/internal/` | 領域模組：`identity`、`intelligence`、`mirror`、`bundle`、`coordinate`、`inventory`、`deployment`、`matching`、`alerts`、`notification`、`ai`、`surface`、`reachability`、`report`、`exposure`、`overview`、`watch`、`recovery`、`retention`、`platform` |
| `contracts/` | `openapi.yaml` 單一 HTTP 契約來源 |
| `db/migrations/` | Flyway SQL 遷移（`V1`～`V27`，保留跳號 `V19`）與 `afterMigrate.sql` |
| `deploy/` | Docker Compose（`compose.yaml`、`postgres.yaml`、`split.yaml`）、`.env.example`、`backup.sh`、`roles.sh`、`release.py`、`check.sh`、合成清冊與端到端驗收腳本 |
