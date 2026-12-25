# cve-agent

每日掃描 `watchlist.yaml` 中的開源 Image，有新的 Critical CVE、修補版釋出或新列入 CISA KEV 時，以 Telegram 通知。
設計見 [docs/plan.md](docs/plan.md)，行為保證見 [docs/verification.md](docs/verification.md)。

```sh
uv sync
./scripts/install-trivy.sh                      # 安裝鎖定版本的 Trivy，並核對 hash
uv run python main.py --dry-run                 # 只顯示訊息，不推播、不寫入狀態
uv run --env-file .env python main.py           # 正式執行，.env 格式見 .env.example
```

新增 Image：在 `watchlist.yaml` 加一筆 `name`，`service` 和 `owner` 可省略。第一次掃描會送一則現況彙總，之後只通知變化。

結束碼：0 完成，1 有項目失敗（下次自動重試），2 設定錯誤。

```sh
uv run ruff check . && uv run pytest -q         # 一般測試
uv run python -m verify                         # 完整形式化驗證
```
