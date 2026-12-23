# 系統流程與故障處理

用[系統架構圖](pointer-system.html)辨識元件與資料去向，以下四張流程圖說明會改變業務結果的分支。詳見[核心機制與資料模型](mechanisms.md)、[介面契約](interfaces.md)。

## 1　情資與清冊雙向比對

```mermaid
flowchart TD
    A["新公告、修訂或 KEV 異動"] --> B["辨識原始出處與信任等級"]
    B --> C{"可供正式判定？"}
    C -->|否| D["情報閱讀、訂閱或待確認預警"]
    C -->|是| E["按受影響元件找清冊"]
    F["匯入 SBOM 或部署變更"] --> G["按清冊元件找有效公告"]
    E --> H{"元件身分、版本及適用範圍"}
    G --> H
    H -->|符合| I["確認命中"]
    H -->|候選不明或衝突| J["資安覆核，保留有爭議的舊告警"]
    H -->|明確排除| K["保留排除依據"]
    H -->|缺少必要資料| L["無法判定，列入品質報告"]
    I --> M{"明確補登且確認下線？"}
    M -->|是| N["只存結果，上線後重評"]
    M -->|否| O["按部署證據及嚴重度決定通報"]
```

AI 不參與上圖的判定分支。單一來源暫時失聯時保留前次有效資料，首頁提示新鮮度。查不到元件時須區分明確排除與清冊未涵蓋。

## 2　告警生命週期

```mermaid
stateDiagram-v2
    [*] --> Open
    state "新發現" as Open
    state "已確認" as Ack
    state "處理中" as Work
    state "已修復，待驗證" as Verify
    state "接受風險" as Accepted
    state "重新審查" as Review
    state "已驗證結案" as Closed
    state "確認不受影響" as Excluded
    Open --> Ack : 正式接手
    Ack --> Work : 開始處理
    Work --> Verify : 提交修復
    Verify --> Work : 仍有受影響版本
    Verify --> Closed : 完整證據排除全部受影響版本
    Work --> Accepted : 不同人核准有期限的申請
    Accepted --> Review : 新列入 KEV、升為 Critical 或超出核准範圍
    Accepted --> Work : 提前恢復處理
    Review --> Work : 重新處理
    Review --> Accepted : 重新核准
    Accepted --> Open : 到期仍命中
    Work --> Excluded : 有明確排除證據
    Closed --> [*]
    Excluded --> [*]
```

此圖以正式環境的一筆告警為單位。建置版本預警沿用相同流程，建置進入正式環境時預警結束，改由新的正式環境告警追蹤。「重新審查」代表核准需要重審，同時立即通知。已讀不移動告警狀態。原案結案後若因回滾再命中，新增指向前案的新發現紀錄，保留前案的結案時間與證據。證據互相矛盾時不得走修復結案路徑。

## 3　派送、接手與還原

```mermaid
sequenceDiagram
    participant M as Go API 與告警模組
    participant P as PostgreSQL
    participant W as 通知 Worker
    participant C as 各通知管道
    participant U as 團隊成員
    M->>P: 同筆交易保存告警異動及待送項目
    W->>P: 領取到期項目並核對有效收件範圍
    alt 備份還原前留下的項目
        W->>P: 先核對送達證據與告警現況
        Note over P,W: 已送或失效略過，結果未知交人工確認
    end
    opt 確定待送且仍有效
        W->>C: 依 CVE 與收件範圍彙整後派送
        C-->>W: 各管道分別回覆
        W->>P: 記錄結果與失敗管道的下次重試
    end
    U->>M: 標為個人已讀
    M->>P: 僅更新個人閱讀狀態
    W->>P: 判斷每筆重大告警是否仍無人接手
    opt 達到提醒門檻且尚未接手
        W->>C: 依對象逐級提醒
    end
    U->>M: 正式接手其中一案
    M->>P: 變更該案狀態並記錄操作者
    Note over P,W: 其後停止該案未接手提醒，其他案照常
```

圖中的資料寫入都經應用程式授權。已送達、已讀、已接手是三件不同的事。首次派送計時到實際送出請求，重試不重設告警的接手時鐘。

## 4　離線更新

```mermaid
flowchart TD
    A["連網主機 pointer-cli"] --> B["完整或增量包、清單、簽章"]
    B -->|人工移轉| C{"簽署者、清單、內容可信？"}
    C -->|否| D["拒收，保留現行資料並顯示原因"]
    C -->|是| E{"此包已成功匯入？"}
    E -->|是| F["回報既有結果，不再發報"]
    E -->|否| G{"未倒退且前置版本齊全？"}
    G -->|否| D
    G -->|是| H["驗證暫存資料，切換有效版本"]
    H --> I["按異動重評，更新涵蓋日期"]
```

隔離環境只使用內網可達的管道。補齊缺少的基準包或改用較新的完整包後再驗證。拒收不能前移涵蓋日期。
