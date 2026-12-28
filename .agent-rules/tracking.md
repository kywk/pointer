# 工作追蹤與交接規則

> 上層規範：[AGENTS.md](../AGENTS.md)

工作追蹤、devlog 歷史紀錄與 handoff 交接維護規則。

## 文件分工

- **`docs/tracking/handoff/handoff.md`**：只保留「目前版本狀態」與「尚未結案的續辦事項」（如 M6 實機發布驗證與負載重測），避免把已完成的開工步驟留作過期沉積。
- **`docs/tracking/devlog/`**：保存歷史開發紀錄與里程碑計畫：
  - [tasks.md](../docs/tracking/devlog/tasks.md)：歷次任務測量、驗收證據與需求決策編號（Q01～Q54）。
  - [implementation-plan.md](../docs/tracking/devlog/implementation-plan.md)：第一版（M1～M6）實作計畫。
  - [v2-implementation-plan.md](../docs/tracking/devlog/v2-implementation-plan.md)：第二版（M7～M11，T16～T24）實作計畫與完成狀態。
- **`docs/requirements/release.md`**：同一候選版的 R01～R11 實機發布驗收表（單一真相來源）。

## 更新時機

1. 里程碑完成、Schema 升版或重大架構變更時，更新 `docs/tracking/handoff/handoff.md` 與對應計畫狀態。
2. 僅在實際取得實機／壓測數據時更新 `release.md` 與 `tasks.md`，不以模擬結果冒充實機證據。
