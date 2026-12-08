# DnsSense 系統架構規格書 (Architecture Specification)

## 1. 產品定位與核心價值

Android 內建的私人 DNS 僅提供三種靜態狀態：
- `off`：關閉加密 DNS
- `opportunistic`（自動）：僅對當前路由器配發的 DNS 嘗試升級 DoT，**不會**使用使用者指定的擋廣告 DNS
- `hostname`（指定私人 DNS）：嚴格鎖定單一 DoT 主機（例如 `dns.adguard-dns.com`），一旦網路封鎖 TCP 853 或遇到 Captive Portal 便直接斷網

**DnsSense** 補齊 Android 缺失的第四種智慧模式：**Strict-with-Fallback（帶智慧降級與排除清單的私人 DNS 守護者）**。

---

## 2. 三軌網路觀察與決策引擎 (Three-Track Observer & Decision Engine)

### 2.1 三軌網路觀察機制 (`NetworkObserver`)

若僅監聽系統預設網路（`registerDefaultNetworkCallback`），新連上的 Wi-Fi 在完成 DHCP 與網路驗證前不會成為預設網路，容易讓排除清單內的公司或家用 Wi-Fi 在連線初期仍被舊私人 DNS 擋住。`NetworkObserver` 透過三軌監聽補齊這段空窗，並依 `已附著 Wi-Fi > 預連線 Wi-Fi > 預設網路 > 無網路` 的優先序解析有效狀態：

1. **預設網路軌（Active Default Track）**：透過 `registerDefaultNetworkCallback` 追蹤系統目前的預設路由網路、Captive Portal 旗標與已驗證狀態。
2. **未驗證 Wi-Fi 軌（Unvalidated Wi-Fi Track）**：透過 `NetworkRequest` 訂閱 `TRANSPORT_WIFI` 與 `NET_CAPABILITY_INTERNET`（移除 `NET_CAPABILITY_VALIDATED` 限制），在 Wi-Fi 尚未通過系統網路驗證前即取得 SSID 與目標 `Network` 句柄（`isPreConnect = false`），供指定介面探測使用。
3. **Wi-Fi 預連線廣播軌（Pre-Connect Broadcast Track）**：透過 `WifiManager.NETWORK_STATE_CHANGED_ACTION`（`RECEIVER_NOT_EXPORTED`）在 Wi-Fi 建立連線、驗證或取得 IP 階段（尚未取得 `Network` 句柄前）預先感知 SSID 並標記 `isPreConnect = true`。
4. **0 ms 快速通道（Fast Path）**：收到事件時由 `DecisionEngine.shouldBypassImmediately(...)` 判斷是否命中單次暫時排除、Wi-Fi SSID 排除清單或 Captive Portal。命中時略過 `1500 ms` 防抖延遲立即切回自動 DNS；未命中且處於 `isPreConnect` 狀態的網路，則維持現有 DNS 不變並顯示 `WIFI_CONNECTING` 等待狀態，待取得位址後再評估。

### 2.2 決策優先順序 (`DecisionEngine.evaluate`)

所有網路事件都必須經過純邏輯模組 `DecisionEngine.evaluate(...)`，決策優先順序如下：

```mermaid
flowchart TD
    A["網路狀態變更 / 手動觸發"] --> P{"符合 0ms 快速通道? (暫時排除 / Wi-Fi 排除清單 / Captive Portal)"}
    P -- 是 --> B{"是否啟用 DnsSense 且位址合法?"}
    P -- 否 --> W["進入 1500ms 防抖視窗"] --> B
    B -- 否 --> Z["維持現狀 (NO_CHANGE)"]
    B -- 是 --> C{"本次連線是否手動暫時覆寫?"}
    C -- 是 --> D["切為自動 DNS (opportunistic) — 單次連線暫時停用"]
    C -- 否 --> E{"命中手動排除清單? (Wi-Fi SSID / 行動網路 4G/5G)"}
    E -- 是 --> F["切為自動 DNS (opportunistic) — 命中排除網路"]
    E -- 否 --> G{"系統偵測到 Captive Portal?"}
    G -- 是 --> H["切為自動 DNS (opportunistic) — 需網頁認證登入"]
    G -- 否 --> Q{"是否處於 Wi-Fi 預連線 (isPreConnect)?"}
    Q -- 是 --> R["維持現狀等待取得位址 (WIFI_CONNECTING)"]
    Q -- 否 --> I{"啟用 DoT 853 主動探測?"}
    I -- 否 --> J["啟用私人 DNS (hostname)"]
    I -- 是 --> K["透過目標 Network 執行 RFC 7858 TLS 853 查詢"]
    K -- 成功 (NOERROR) --> J
    K -- 失敗 / 逾時 --> L["自動降級為自動 DNS (opportunistic) — DoT 853 不可達"]
    D & F & H & J & L --> M{"是否擁有 WRITE_SECURE_SETTINGS?"}
    M -- 有 (自動模式) --> N["自動寫入 Settings.Global"]
    M -- 無 (提醒模式) --> O["發送建議切換通知 + 一鍵跳轉系統設定頁"]
```

---

## 3. 綁定目標網路之 DoT 853 探測協定 (`DotProber`)

僅檢查 TCP 853 能否建立連線容易遭防火牆 DPI 或透明攔截誤判；且雙網切換時若未指定實體介面，探測連線可能誤走舊網路。`DotProber` 實作精簡的 **RFC 7858 (DNS-over-TLS)** 探測流程並支援指定 `Network` 綁定：

1. 若上層傳入目標 `network: Network?`，嚴格經由 `network.getAllByName(...)` 解析位址並透過 `network.socketFactory` 建立底層 Socket（不退回預設路由，避免雙網並存時誤測到另一張網卡），再交由 `SSLSocketFactory` 包裝為 TLS 連線至目標私人 DNS 主機（預設 `dns.adguard-dns.com:853`）；若未指定 `network` 則使用系統預設 `SSLSocketFactory`。連線與讀取逾時預設為 `2500 ms`。
2. 強制執行標準 TLS 握手與主機名稱驗證（SNI + `HostnameVerifier`）。
3. 送出 2-byte 長度前綴的標準 DNS A 記錄查詢封包（目標：`connectivitycheck.gstatic.com`）。
4. 讀取回應標頭，驗證 Transaction ID 相符、QR=1（回應封包）且 RCODE=0（`NOERROR`）。
5. 任一階段失敗即明確回報分類原因（`CONNECT_TIMEOUT` / `TLS_ERROR` / `DNS_ERROR` / `NETWORK_ERROR`），觸發自動降級。

---

## 4. 雙模式權限設計 (Auto Mode + Reminder Mode)

| 維度 | 自動模式（原生全自動） | 提醒模式（免授權降級） |
| :--- | :--- | :--- |
| 必要權限 | `WRITE_SECURE_SETTINGS`（一次性 ADB / Shizuku 授權） | 無特殊權限 |
| 重開機持久性 | 永久有效（免 Shizuku 常駐） | N/A |
| 決策後行為 | 直接寫入 `Settings.Global.private_dns_mode` | 狀態列通知提示建議目標模式，點擊直達系統網路設定頁 |
| 電池與 VPN 影響 | 低耗電、不佔用 VPN 槽位 | 低耗電、不佔用 VPN 槽位 |

---

## 5. 防衛性設計細節

- **0ms 快速通道與防抖動（Fast Path & Debounce）**：一般網路切換採用 `1500ms` 防抖視窗，過濾 Wi-Fi 與行動數據交替時的短暫震盪；若命中暫時排除、Wi-Fi SSID 排除清單或 Captive Portal，則透過 `shouldBypassImmediately(...)` 走 `0ms` 快速通道立即切換，避免內網解析或登入頁卡住。
- **單次覆寫自動歸零**：使用者透過下拉快速磚（Quick Settings Tile）點擊「本次暫時切回自動 DNS」時，只綁定當前網路特徵（Network Key）；僅在處於已連線且非 `isPreConnect` 的其他網路時才清除該暫時覆寫，防止預連線過渡期誤清狀態。
- **跨版本設定相容**：設定儲存於 `SharedPreferences`，所有列表與設定物件均透過 `JsonParser` 逐欄安全解析，杜絕欄位擴充造成的空指標異常。
