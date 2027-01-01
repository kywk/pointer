# 簽署前離線核對雙站原件

發布覆核人在離線簽署端取得獨立確認的封裝 index.json SHA-256 及平台，依[正式覆核](../docs/guides/security-acceptance.md#正式覆核)凍結 production 格式的 evidence.json 和受限原件。使用 Python 3.11+、本機 POSIX 檔案系統。由覆核人指定專用、唯讀且無其他掛載點的受管目錄，禁止並行修改。不可從索引取得目錄或預期候選值。

```sh
python3 -B deploy/evidence.py evidence.json "$INDEX_SHA" linux/arm64 --originals "$REVIEW_ROOT"
```

- REVIEW_ROOT 須為絕對實體路徑。索引檔名與各列 ref 均相對於此目錄，例如 connected/R01.bin。每段以英數字、底線或連字號開頭，後續可含句點，限 ASCII。使用無敏感資訊的代號，索引會交給部署主機。禁止符號連結、硬連結、空檔及特殊檔案。索引上限 1 MiB。
- connected、isolated 各填 R01～R11，逐列綁定相同候選與平台，sha256 填原件位元組的 SHA-256 小寫十六進位值。任何非零退出都暫緩簽署。索引結構錯誤先修正再跑，缺列、無效列及原件問題按站點、案例與補證主責彙報。
- 成功時將輸出的 evidence 摘要與待簽 approval.json 的 evidence 核對。仍須人工確認原件內的候選、工具、授權及實測結論。任何變動都須重驗。省略 --originals 只檢查索引。
- 按[受管入口](trust/README.zh-TW.md)另交付已核對的 evidence.json，受限原件留在簽署端，勿封入 bundle 或複製整個目錄。risk 收據沿用受管入口複驗。

在隔離副本設定專用 TMPDIR 後，以 `python3 -B deploy/tests/evidence_originals.py` 執行合成測試。
