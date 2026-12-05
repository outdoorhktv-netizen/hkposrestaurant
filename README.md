# 港式餐廳 POS(Cloudflare Pages + D1)

網頁版 POS,專為香港中小型餐廳設計。支援員工 PIN 登入同三種角色,多部裝置(收銀、廚房、手機)即時同步。

| 角色 | 可以做 | 唔可以做 |
|---|---|---|
| **店長** | 全部功能:落單、訂單、報表(含餐點銷量)同匯出、菜單、庫存、收銀、廚房、員工管理、操作紀錄、備份還原;可直接作廢/退款 | — |
| **收銀員** | 落單、結帳、睇今日訂單、標示出餐、開鋪/收鋪對數;作廢/退款需要**店長 PIN** 批准 | 睇報表、改菜單/庫存、管理員工、匯出 |
| **廚房** | 睇待出餐嘅單(**睇唔到價錢同付款資料**)、標示出餐 | 其他全部 |

權限係喺伺服器(`functions/api/[[path]].js`)強制執行,唔係淨係隱藏畫面。

## 架構

```
public/index.html              前端(單一檔案,無需 build)
public/_headers                安全標頭(CSP、防 iframe)
functions/api/[[path]].js      後端 API(Cloudflare Pages Functions)
migrations/0001_init.sql       D1 資料庫結構
wrangler.toml                  Cloudflare 設定(D1 綁定)
```

- 同步方式:前端每 3 秒向 `/api/sync` 取更新(輕量輪詢,唔需要 WebSocket)
- 單號由伺服器原子遞增分配,多部機同時落單都唔會重複
- 單價總數、服務費(堂食 10%)由伺服器重新計算,唔信任前端
- 登入 PIN 用 PBKDF2-SHA256(10 萬次)加鹽儲存;Session 係簽名 Cookie(HttpOnly、Secure、SameSite=Strict),12 小時過期
- PIN 連續錯 5 次鎖 5 分鐘;改 PIN 或停用員工會令佢所有登入即時失效
- 作廢/退款、改菜單、改庫存、員工變更、登入都會寫入**操作紀錄**

## 部署步驟

### 1. 放上 GitHub
```bash
git init && git add . && git commit -m "init"
# 喺 GitHub 開一個 private repo,然後:
git remote add origin git@github.com:<你>/<repo>.git
git push -u origin main
```

### 2. 建立 D1 資料庫
```bash
npm install
npx wrangler login
npx wrangler d1 create hk-pos
```
將輸出入面嘅 `database_id` 貼入 `wrangler.toml` 嘅 `database_id`,再 commit。

### 3. 建立資料表
```bash
npx wrangler d1 migrations apply hk-pos --remote
```

### 4. 連接 Cloudflare Pages
1. Cloudflare Dashboard → **Workers & Pages** → **Create** → **Pages** → **Connect to Git**,揀你嘅 repo
2. Framework preset: **None**;Build command: 留空;**Build output directory: `public`**
3. 部署完成後,入 **Settings → Variables and Secrets**,新增:
   - `SESSION_SECRET` = 一串隨機長字串(**Secret** 類型),例如 `openssl rand -base64 32` 嘅結果
4. 確認 **Settings → Bindings** 有 D1:變數名 `DB`,資料庫 `hk-pos`(有 `wrangler.toml` 嘅話會自動帶入)
5. **Deployments → Retry deployment**(令新設定生效)

### 5. 第一次使用
打開網站,會見到「第一次設定」:輸入你嘅名稱同 PIN,建立**店長**帳戶。之後去「員工」頁加收銀員同廚房員工。
店長第一次登入時會自動寫入示範菜單同庫存,可以喺「菜單」「庫存」頁修改。

> 建議:員工 PIN 唔好重複,廚房平板登入後留喺「廚房」分頁(會記住)。

## 本機開發
```bash
npm install
cp .dev.vars.example .dev.vars        # 改 SESSION_SECRET
npx wrangler d1 migrations apply hk-pos --local
npx wrangler pages dev public         # http://localhost:8788
```

## 注意事項
- **私隱**:訂單只記錄枱號同餐點,唔收集客人個人資料
- **備份**:系統每日首次使用時自動備份菜單/庫存/收銀設定(保留 30 日);訂單永久存喺 D1。仍然建議店長每週喺「設定」下載完整 JSON 備份。D1 亦有 Time Travel,可還原最近 30 日嘅資料庫狀態(Cloudflare 設定)
- **離線**:目前需要網絡先可以落單。斷網時畫面會顯示「⚠」,恢復後自動同步
- **畫面載入範圍**:店長載入最近 62 日訂單;匯出報表時按所選日期範圍向伺服器取資料,唔受限制
- **限制**:收銀「開鋪/收鋪」同菜單/庫存設定係整份覆蓋,兩個人同時改,後儲存嘅會贏;未有部分退款、未接駁真實支付(八達通/FPS 只作記錄)、未有打印機支援
- **費用**:Cloudflare Pages、Functions、D1 免費額度對一間餐廳通常足夠(請按 Cloudflare 最新收費確認)
