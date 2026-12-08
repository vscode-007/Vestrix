# Vestrix

A Node.js participation and wallet platform. Requires Node.js 20 or newer.

## Local development

```sh
npm install
npm test
npm start
```

The app listens on `0.0.0.0:3000`. Set `PUBLIC_BASE_URL` to the canonical public origin when using payment callbacks or hosted checkouts. For an HTTPS reverse proxy or embedded preview, set `TRUST_PROXY=1` only when the app is behind a trusted proxy and set `PUBLIC_BASE_URL` to the canonical HTTPS origin. The app uses that origin to recognize HTTPS even if the proxy omits forwarding headers; the session cookie uses `Secure`, `SameSite=None` and `Partitioned` so the browser can send it in the preview iframe. Plain HTTP localhost without the trusted HTTPS-proxy configuration keeps a non-secure `SameSite=Lax` cookie. Sign-in does not require a pre-authentication CSRF token; browser Fetch Metadata or the `Origin` header is checked instead. All other browser writes still require the session-bound CSRF token. Do not commit `.env` or merchant credentials.

## Deposits and withdrawals

Manual USD bank-transfer deposit requests have a configurable platform-wide minimum, defaulting to **$5.00 USD**. The application enforces it server-side and displays it in the wallet form. These requests remain pending until an administrator independently confirms receipt; submitting a request does not credit the ledger. NGN manual deposits have no global floor by default. OPay checkouts use the gateway's own currency-specific minimum and are not governed by the manual USD floor.

Deposits and withdrawals are enabled by default, but withdrawal requests still require the configured minimum (default **$5.00 USD**), three subscribed referrals, verified payout details, a clear risk status, and the eligible schedule. The ledger starts at zero; no demo funds are inserted automatically.

## OPay Checkout

The server-side OPay Cashier adapter supports Nigeria (`NG`) with either `NGN` (kobo) or `USD` (cents); configure one checkout currency at a time. The selected payment method is validated against OPay's regional list (USD currently supports `BankCard`). Sandbox and production use OPay's documented `testapi.opaycheckout.com` and `liveapi.opaycheckout.com` endpoints and require separate merchant credentials.

In the administrator's **Payment gateways** page:

1. Configure environment, merchant ID, public key and private/secret key. Secrets are encrypted at rest; they are not returned to the browser after saving.
2. Set `PUBLIC_BASE_URL` and use the generated webhook callback URL in the OPay merchant dashboard. Per-order return and cancel URL templates are also generated and displayed by the app.
3. Run the authenticated status-API connection check, then activate the gateway. Saving credentials alone never marks it tested or active. The connection check does not replace an end-to-end sandbox cashier payment before live use.

Wallet credit is never based on a browser redirect. The app verifies OPay's HMAC-SHA3-512 notification, then queries OPay's authenticated status API (HMAC-SHA512) and matches the merchant reference, amount, currency and available transaction ID before posting one idempotent ledger credit. Refund notifications are recorded as critical review events; a refund reported after wallet credit is **not automatically reversed** and must be reviewed by an operator.

Official references: [Cashier Create](https://documentation.opaycheckout.com/cashier-create.html), [Regional Payment Methods](https://documentation.opaycheckout.com/regional-payment-methods.html), [Query Payment Status](https://documentation.opaycheckout.com/query-payment-status.html), [API Signature](https://documentation.opaycheckout.com/api-signature.html), [Payment Notifications](https://documentation.opaycheckout.com/payment-notifications-callbacks.html), and [Callback Signature](https://documentation.opaycheckout.com/callback-signature.html).

## Storage and production readiness

This project **does include an implemented SQL.js-backed SQLite adapter**. In the local/sandbox preview it persists a SQLite file (default `data/vestrix.sqlite`; override with `DB_PATH`). That is useful for a single-process preview and automated tests, but it is **not a durable production payment deployment**: the preview may be reset, the current file-export adapter is not a shared multi-instance database, and production backup, availability, locking and operational recovery are not provided by the preview. Do not collect real payments there. Before production, deploy on durable infrastructure with a database and backup/restore strategy suitable for financial records, configure a stable public HTTPS origin, use production-only secrets, and obtain OPay production enablement.

Production startup also requires a strong `SESSION_SECRET` (at least 32 characters) and a 32-byte `APP_ENCRYPTION_KEY` (hex or base64). `PUBLIC_BASE_URL` must be an HTTPS origin with no path, query or fragment for production checkouts. Create and validate the production admin through the documented `BOOTSTRAP_ADMIN_*` environment variables; never ship default credentials.
