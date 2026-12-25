# cve-agent

每日掃描 `watchlist.yaml` 中的開源 Image，有新的 Critical CVE、修補版釋出或新列入 CISA KEV 時，以 Telegram 通知。
設計見 [docs/plan.md](docs/plan.md)，行為保證見 [docs/verification.md](docs/verification.md)。

```sh
uv sync
./scripts/install-trivy.sh                      # 安裝鎖定版本的 Trivy，並核對 hash
uv run python main.py --dry-run                 # 只顯示訊息，不推播、不寫入狀態
uv run --env-file .env python main.py           # 正式執行，.env 格式見 .env.example
```

## 管理追蹤清單

在 Telegram 對 Bot 下指令，只接受 `.env` 裡那個 Chat ID：

| 指令 | 作用 |
|---|---|
| `/add python:3.13 服務名稱` | 立刻掃描，成功才加入清單並送出現況。服務名稱可省略 |
| `/remove python:3.13` | 停止追蹤 |
| `/list` | 列出追蹤中的 Image 和 Critical CVE 數量 |

也可以直接編輯 `watchlist.yaml`，下次執行時生效。Bot 改的是同一個檔案，所以 git 會顯示它有變動。

## 排程

```sh
./scripts/install-launchd.sh                    # 安裝或重新載入，改過 .env 或程式後也要執行
```

- `com.user.cve-agent`：每天 08:30 掃描。
- `com.user.cve-agent-bot`：常駐，接收 Telegram 指令。
- 記錄在 `~/Library/Logs/cve-agent/`。工作失敗、逾時或停止時，由主機自己的監控通知。

## 開發

結束碼：0 完成，1 有項目失敗（下次自動重試），2 設定錯誤。

```sh
uv run ruff check . && uv run pytest -q         # 一般測試
uv run python -m verify                         # 完整形式化驗證
```
