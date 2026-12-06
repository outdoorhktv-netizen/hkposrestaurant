# State machines in HK POS

An "implicit state machine" is behaviour that depends on a mix of booleans, strings and timers instead of one named state.
This file lists every one found, what was wrong, and what was decided. Code comments point back here.

## Changed (explicit now, with tests)

| # | Machine | Was | Defect found | Now |
|---|---|---|---|---|
| 1 | **Order lifecycle** | 4 fields: `pending`, `done`, `void`, `pay` | A voided/rejected order could still be marked **paid** or **done** through the API (the UI only hid the buttons) | `orderState()` + `ORDER_CAN` table on the server; every action checked against it. Client uses the same `ostate()`. Orders page shows a state chip (⏳待確認 / 🍳製作中 / ✅已出餐 / 已作廢) and a payment chip (待收款 / 已收), pending orders pinned on top. A 20-combination test (state × action) keeps endpoints and table in sync. |
| 2 | **Table session** (free → open → pending/unpaid/paid → free) | derived from orders + `clearedAt` | 收枱 on a table with pending QR orders left those orders orphaned: kitchen could later cook for a table shown as free | 收枱 now asks, and on confirmation rejects the pending orders (stock returned). Floor view and POS table buttons share one `tstat()`. |
| 3 | **Connection** | `NET.up`, `NET.fails`, `navigator.onLine`, `offlineSyncBusy` and string checks like `S.sy.startsWith('⚠')` | "✓ synced" message never went away; no visible "syncing" state | One `conn()` = online / unstable / offline / syncing, shown as a header chip + banner. ✓ messages disappear after 6 s. |
| 4 | **Kitchen print station** | `kitchenPrintEnabled` + `kitchenPrintWindow` + status string | Closing the print window silently turned printing off **and dropped the order that revealed it** | `kpState()` = off / ready / lost. "Lost" is detected at once, shows a red banner on every kitchen tab, and reconnecting prints only orders that arrived since the station was last alive (first-ever enable prints nothing old). |
| 5 | **Two-tap confirm** (`S.sd`) | armed forever | Arm "收鋪" or "刪除", walk away, tap again hours later = accidental destructive action | `arm()` disarms after 5 s and on tab change. (Not auto-disarmed inside the menu editor, to avoid wiping typed text.) |
| 6 | **Modals** (`ed`, `pick`, `vo`, `settle`, `pay`, `rcpt`) | six fields + an if-chain | No Esc; cancel could be pressed while the request was in flight; the 30 s redraw guard forgot `settle` | Esc closes the top modal (not the menu editor, to avoid losing edits); cancel ignored while a request is running; guard fixed. |
| 7 | **App version** (service worker) | silent | After a deploy, open tablets kept running old code until someone reloaded | Banner "🆕 系統有新版本 · 立即更新" (asks first if a cart is open). |
| 8 | **Customer ordering page** (loading → shopping → sending → sent / error) | `sending`, `success`, `error`, `pendingRequestId` | (a) After a failed send the old request id was reused even if the cart changed, so the server returned the **old order** and the change was silently lost. (b) Raw "Failed to fetch". (c) Cart lost on reload. (d) Menu load failure was a dead end | Request id is tied to the exact cart. Friendly network message. Cart kept in `sessionStorage` (2 h, revalidated against the live menu). Retry button for menu load. |

## Already explicit (earlier work) and kept

- **Offline queue item**: queued → failed (with reason) → retry / discard; synced items leave the queue. A rejected order no longer blocks the rest.
- **Offline session**: logged in → (network lost) restored from device for 12 h → server says 401 → login screen.
- **QR order guard**: pending → confirmed / rejected; per-table and global pending caps.

## Reviewed and deliberately left alone

| Machine | Why |
|---|---|
| Checkout (cart → pay modal → submitting → receipt / queued / error) | Already guarded by `S.busy` and idempotent `clientRef`. Only the cancel-while-busy hole was closed (see 6). |
| Cash shift (no shift → open → counting → closed) | Works. POS does **not** require an open shift before taking cash. That is a business decision, not a bug. |
| Login (setup → pick staff → PIN → in) and supervisor-PIN lockout on void | Server enforces 5 wrong PINs / 10 min on void approval. Tested earlier. |
| QR switches (`paused`, `confirm`, `requireOpen`) | Independent policies, each explained in the UI. |
| Redraw deferral while typing (`S.late`) | Prevents losing typed text. Changing it risks regressions for no visible gain. |
| `S.sure` / `clr` handler | Dead code (no button uses it). Left in place; removing it is safe but unnecessary. |

## Behaviour changes you will notice

1. 收枱 on a table with pending QR orders asks, then rejects them.
2. Orders page: pending orders on top, colour chips instead of plain text.
3. Header shows 🟢/🟡/🔴/🔄. Kitchen sees a red banner if the print window is closed.
4. API: paying or kitchen-marking a voided order now returns 409 / 404.
