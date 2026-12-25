# cve-agent

每日掃描 `watchlist.yaml` 中的開源 Image，以 Telegram 通知 Critical CVE 的變化：

- 出現新漏洞、套件修補版釋出，或新列入 CISA KEV。
- 找到可升級的 Image Tag，或同一個 Tag 重新建置後已修好。
- 同版本有 Critical 較少的精簡版（`slim`、`alpine`）。

建議的 Tag 都先經過 Trivy 實際掃描。
設計見 [docs/plan.md](docs/plan.md)，行為保證見 [docs/verification.md](docs/verification.md)。

```sh
uv sync
./scripts/install-trivy.sh                      # 安裝鎖定版本的 Trivy，並核對 hash
uv run python -m cve_agent --dry-run            # 只顯示訊息，不推播、不寫入狀態
uv run --env-file .env python -m cve_agent      # 正式執行，.env 格式見 .env.example
```

## 管理追蹤清單

在 Telegram 對 Bot 下指令，只接受 `.env` 裡那個 Chat ID：

| 指令 | 作用 |
|---|---|
| `/add python:3.13 服務名稱` | 立刻掃描，成功才加入清單並送出現況。服務名稱可省略 |
| `/remove python:3.13` | 停止追蹤 |
| `/list` | 列出追蹤中的 Image 和 Critical CVE 數量 |

`hide_packages` 列出不想看到的套件。預設隱藏 `linux-libc-dev`：它只有核心標頭檔，容器用的是主機的核心。

也可以直接編輯 `watchlist.yaml`，下次執行時生效。Bot 改的是同一個檔案，所以 git 會顯示它有變動。

## 排程

```sh
./scripts/install-launchd.sh                    # 安裝或重新載入，改過 .env 或程式後也要執行
```

- `com.user.cve-agent`：每天 08:30 掃描。
- `com.user.cve-agent-bot`：常駐，接收 Telegram 指令。
- 記錄在 `~/Library/Logs/cve-agent/`。工作失敗、逾時或停止時，需由主機自己的監控發現，可檢查這兩個 launchd 工作。

## 開發

```text
src/cve_agent/
├── __main__.py       每日掃描的進入點
├── core.py           判斷何時通知、可寫入什麼（純邏輯）
├── pipeline.py       單次執行的流程與失敗處理
├── upgrade.py        挑選可升級的 Tag 與精簡版
├── scanner.py        執行 Trivy 並解析輸出
├── lookups.py        查詢 CISA KEV 和 Registry Tag
├── store.py          清單與狀態檔
└── telegram/
    ├── bot.py        接收指令的常駐程式
    ├── commands.py   /add、/remove、/list
    ├── messages.py   訊息內容
    └── client.py     Telegram Bot API
verify/               形式化驗證
tests/                外部介面測試
scripts/              安裝 Trivy、設定排程
docs/                 設計與驗證說明
```

結束碼：0 完成，1 有項目失敗（下次自動重試），2 設定錯誤。

```sh
uv run ruff check . && uv run pytest -q         # 一般測試
uv run python -m verify                         # 完整形式化驗證
```
