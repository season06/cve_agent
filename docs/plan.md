# 專案計畫書：開源容器映像檔 Critical CVE 自動追蹤與推播 Agent（v2）

## 1. 專案概述

### 1.1 背景與痛點
專案中大量依賴開源 Container Image（如資料庫、反向代理、中介軟體等），底層常包含作業系統套件與第三方函式庫。人工追蹤資安公告面臨三個主要痛點：
* **資訊雜訊高**：每日發布的漏洞數量龐大，難以快速篩選出真正影響專案 Image 的高危（Critical）漏洞。
* **版本對應困難**：單純閱讀 NVD 公告無法直接對應到專案使用的 Image Tag，且修補套件版本（Package Version）不等於可直接升級的 Image Tag。
* **缺乏持續追蹤**：部分漏洞在發布初期尚無修補版本；套件修好後，包含修補的 Image Tag 也常晚一步才發布，容易遺漏。

### 1.2 專案目標
以 Python 建置一套輕量、無資料庫依賴的自動化 CVE 監控 Agent，達成以下目標：
1. **精準追蹤**：依據維護的開源 Image 清單，每日自動掃描 Critical 等級漏洞。
2. **去重與狀態追蹤**：以純檔案紀錄歷史狀態，只在 2.2 節列出的事件發生時推播。
3. **給出可執行的解法**：由程式找出並驗證「可解決漏洞的最小 Image Tag」，LLM 只負責白話風險摘要。
4. **即時推播**：透過 Telegram Bot 以清晰易讀的 HTML 格式推播警報。

### 1.3 範圍
* **只處理 `CRITICAL`**，與團隊的標記標準一致。High 以下不掃描、不推播，即使已列入 CISA KEV 也一樣。
* CISA KEV 只用來標示 Critical 漏洞是否已遭利用，不會擴大掃描範圍。

---

## 2. 系統架構與運作流程

本系統採用**「程式負責所有判斷、LLM 只負責摘要」**的架構，避免 LLM 比對版本號時產生幻覺。

### 2.1 核心流水線
1. **讀取（Load）**：讀取人工維護的 `watchlist.yaml` 與程式維護的 `state.json`。
2. **掃描（Scan）**：以 Trivy CLI 掃描清單內所有 Image（`--severity CRITICAL`），並記錄實際掃到的 digest。
3. **找升級 Tag（Resolve）**：處理本次新發現的漏洞，以及 `state.json` 中尚無 `recommended_tag` 的漏洞：
   * 同一個 Tag 已重新建置（digest 改變）並修好漏洞時，通知重新拉取即可。
   * 從 Registry 列出同主版本、同變體（如 `-alpine`）、版號格式相同的較新 Tag。先掃最新的，得知哪些漏洞有解，再以二分搜尋找出能解決同樣漏洞的最小 Tag。
   * 同版本有 `slim` 或 `alpine` 且 Critical 較少時，另外提示。
   * 作業系統已停止支援的 Tag 不列入，因為沒有公告不等於沒有漏洞。
4. **比對（Diff）**：依 2.2 節判斷是否需要推播。沒有事件就更新狀態並結束，不呼叫 LLM。
5. **摘要（Summarize）**：將 Trivy 提供的漏洞說明交給 LLM，產出繁體中文風險摘要。LLM 失敗時仍照常推播，只省略摘要。
6. **推播與寫入（Notify & Persist）**：每則訊息推播成功後，立即以原子寫入更新對應的狀態。

### 2.2 推播觸發條件
| 事件 | 說明 |
| :--- | :--- |
| 新的 Critical 漏洞 | 狀態中沒有這筆紀錄 |
| 套件釋出修補版 | `fixed_version` 由空值變為有值 |
| 可升級的 Image Tag 出現 | `recommended_tag` 由空值變為有值 |
| 重新建置後已修好 | digest 改變，且該 CVE 不再出現。重新拉取同一個 Tag 即可 |
| 有較精簡的版本 | 同版本的 `slim` 或 `alpine` 的 Critical 較少，每個 Image 只提示一次 |
| 開始遭野外利用 | 已追蹤的 Critical 漏洞新列入 CISA KEV |

**首次掃描某個 Image 時**（包含首次執行、清單新增或更換 Tag），只送一則彙總，列出目前所有 Critical CVE 作為基準，不逐筆推播。

---

## 3. 模組規格與資料設計

### 3.1 專案目錄結構
```text
cve-agent/
├── watchlist.yaml          # [人工或 Bot 維護] 專案追蹤的開源 Image 清單
├── state.json              # [程式維護] 漏洞狀態紀錄，不進 git
├── src/cve_agent/
│   ├── __main__.py         # 每日掃描的進入點
│   ├── core.py             # 判斷何時推播、可寫入什麼（純邏輯，無 I/O）
│   ├── pipeline.py         # 單次執行的流程與失敗處理
│   ├── upgrade.py          # 挑選可升級的 Tag 與精簡版，並以 Trivy 驗證
│   ├── scanner.py          # Trivy 掃描封裝與輸出解析
│   ├── lookups.py          # CISA KEV 與 Registry Tag 查詢
│   ├── store.py            # 清單讀寫、狀態檔原子寫入、檔案鎖
│   ├── agent.py            # LLM 風險摘要與結構化輸出（Phase 3）
│   └── telegram/
│       ├── bot.py          # 接收指令的常駐程式
│       ├── commands.py     # Telegram 指令：/add、/remove、/list
│       ├── messages.py     # Telegram HTML 訊息內容
│       └── client.py       # Telegram Bot API 傳送與接收
├── verify/                 # 形式化驗證
├── tests/                  # 外部介面測試
├── scripts/                # 安裝鎖定版本的 Trivy、設定排程
└── .env.example            # 環境變數範本（Telegram Token/Chat ID）
```

### 3.2 資料檔規格

**1. 追蹤清單（`watchlist.yaml`）**
```yaml
platform: "linux/amd64"     # 與實際部署的架構一致
hide_packages:              # 不列出這些套件的漏洞
  - linux-libc-dev          # 只有核心標頭檔，容器用的是主機的核心
images:
  - name: "python:3.12"
    service: "..."          # 可省略
    owner: "..."            # 可省略
```

**2. 狀態紀錄（`state.json`）**
漏洞的鍵為 `cve_id|pkg_name|pkg_path`。同一個 CVE 常同時影響多個套件，只用 `cve_id` 會互相覆蓋。作業系統套件沒有路徑，`pkg_path` 留空。推播時再依 CVE 合併成一則。
```json
{
  "schema_version": 1,
  "images": {
    "postgres:16.2-alpine": {
      "digest": "sha256:...",
      "lean_tag": null,
      "last_scanned_at": "2026-12-25T08:30:00+08:00",
      "findings": {
        "CVE-2026-12345|libssl3|": {
          "installed_version": "3.1.4-r1",
          "fixed_version": "3.1.4-r2",
          "recommended_tag": null,
          "in_kev": false,
          "notified_at": "2026-12-25T08:31:00+08:00"
        },
        "CVE-2026-12345|libcrypto3|": {
          "installed_version": "3.1.4-r1",
          "fixed_version": "3.1.4-r2",
          "recommended_tag": null,
          "in_kev": false,
          "notified_at": "2026-12-25T08:31:00+08:00"
        }
      }
    }
  }
}
```

**3. 狀態清理規則**
* 掃描成功且漏洞不再出現：刪除該筆紀錄。
* Image 已移出 `watchlist.yaml`：刪除該 Image 的紀錄。
* 掃描失敗：保留原狀態，不可視為零漏洞。

### 3.3 推播格式規格（Telegram HTML）
採用 `parse_mode="HTML"` 避免版號字元（`.`、`-`、`_`）在 MarkdownV2 中造成跳脫失敗。所有動態內容都必須先做 HTML escape：

> 🚨 <b>[Critical CVE 警報] postgres:16.2-alpine</b> (order-db)
> • <b>CVE 編號</b>: <code>CVE-2026-12345</code> (CVSS 9.8 / CISA KEV: 是)
> • <b>受影響套件</b>: <code>libssl3</code>、<code>libcrypto3</code> (<code>3.1.4-r1</code> → <code>3.1.4-r2</code>)
> • <b>建議升級 Image</b>: <code>postgres:16.3-alpine</code>
> • <b>風險摘要</b>: 遠端未授權攻擊者可透過特製封包觸發記憶體溢位，建議本週內排程更新。

尚無可升級 Tag 時顯示「尚未發布，持續追蹤中」；Trivy 沒有 CVSS 分數時顯示「未提供」。

---

## 4. 技術選型

| 層級 | 選用技術 | 選用理由 |
| :--- | :--- | :--- |
| **開發語言** | Python 3.11+ (`uv` 管理環境) | 生態系完整、腳本開發效率高 |
| **漏洞掃描引擎** | Trivy CLI（鎖定版本並驗證 checksum） | 單一執行檔、免自建漏洞庫、支援直接掃描 Remote Image |
| **狀態儲存** | YAML + JSON 純檔案 | 零資料庫維運成本 |
| **LLM 呼叫** | 單次 Structured Output（PydanticAI 或官方 SDK） | LLM 只產出摘要，不需要 LangGraph 的多步驟流程 |
| **HTTP 與推播** | `httpx` + Telegram Bot API | 輕量無肥大 SDK 依賴，支援同步/非同步呼叫 |
| **形式化驗證** | 自製窮舉模型檢查器（Python） | 直接驗證正式程式，沒有模型與程式不一致的問題 |
| **排程執行** | 自己的主機（macOS launchd） | 每日定時觸發（如早上 08:30），無需常駐 |

---

## 5. 實作階段與里程碑

| 階段 | 目標 | 交付產出 |
| :--- | :--- | :--- |
| **Phase 1：基礎掃描與推播（MVP）** | 打通確定性流水線，穩定掃描與發送通知 | `watchlist.yaml`、`scanner.py`、新版 `state.json` 與原子寫入、首次基準彙總、KEV 標示、`telegram/client.py`、形式化驗證 |
| **Phase 2：自動反推修補 Tag** | 解決「知道套件修補版，但不知道該升哪個 Image Tag」的痛點 | Registry Tag 查詢、Trivy 驗證、Tag 出現時的推播 |
| **Phase 3：LLM 風險摘要** | 將漏洞說明轉為繁體中文白話摘要 | `agent.py`、Structured Output 驗證、LLM 失敗時的降級處理 |
| **Phase 4：排程部署與錯誤告警** | 上線每日自動執行，並能發現掃描失敗或排程未啟動 | launchd 設定、由既有主機監控通報失敗與逾時、Telegram 管理清單 |

---

## 6. 風險評估與防呆機制

* **狀態檔損毀風險**：先寫入暫存檔 `state.json.tmp`，確認完成後再以 `os.replace()` 原子替換，避免程式異常中斷導致檔案空白。
* **推播失敗導致漏報**：收到 Telegram API `200 OK` 後，才更新該則訊息對應的狀態；失敗的部分由下次排程自動重試。
* **單一 Image 掃描失敗**：其他 Image 照常處理，最後彙整失敗清單並推播。
* **排程未啟動**：執行失敗通知無法偵測這種情況，由主機既有的監控檢查 launchd 工作是否失敗、逾時或停止。主機本身關機時，兩者都無法通報。
* **Trivy 供應鏈風險**：2026 年 3 月 Trivy 曾遭入侵，v0.69.4 為惡意版本，`trivy-action` 的多數 Tag 也遭竄改（GHSA-69fq-xp46-6x23）。binary 必須鎖定版本並驗證 checksum；若使用 GitHub Actions，必須鎖定完整 commit SHA。
* **API 速率限制（Rate Limit）**：
  * Docker Hub 匿名查詢有頻率限制，應支援 Registry 認證，並在單次執行內依 digest 快取掃描結果。
  * Telegram 單一訊息上限為 4096 字元，需依 Image 分批發送。
* **LLM 幻覺控制**：CVE ID、CVSS 分數、套件版本、KEV 狀態與建議升級 Tag 皆由程式填入模板，**LLM 只產出風險白話摘要**。

---

## 7. 形式化驗證

以窮舉模型檢查直接驗證正式程式，涵蓋任意時間點當機、推播失敗、掃描失敗與 KEV 無法取得。
每次修改推播規則或狀態格式，都必須通過 `uv run python -m verify`。規則、做法與限制見 [verification.md](verification.md)。

---

## 8. 已確認事項（2026-12-25）

1. **執行位置**：自己的主機。
2. **Critical 的判定來源**：使用 Trivy 預設值。
3. **推播管道**：可使用 Telegram，清單內都是開源 Image。
