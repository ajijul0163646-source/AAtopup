# Free Fire Top-Up Super Admin (Starter)

Node.js + Express + PostgreSQL starter with:
- Super admin login (seeded from `ADMIN_EMAIL` / `ADMIN_PASSWORD`)
- Optional Google OAuth login
- Diamond package CRUD
- Customer listing and block/balance controls
- Orders, payment verification by admin, manual completion and automatic provider adapter
- Site, delivery and payment display settings
- Admin activity log
- Render deployment blueprint

## Important limitations before going live
This is a complete starter project, not a ready-made merchant account:
1. **bKash/Nagad/Rocket live payment is not activated.** Add the current official merchant checkout API and verify callbacks/signatures server-side. Never mark an order paid based only on a customer screenshot or browser request.
2. **Automatic top-up provider API is generic.** Adapt `deliverAutomatic()` in `server.js` to the exact API documentation and response/signature rules of your authorized provider. Keep automatic delivery disabled until tested.
3. Google login needs OAuth credentials and the exact callback URL registered in Google Cloud.
4. This starter uses PostgreSQL. Do not use ephemeral local SQLite storage on Render for production orders.

## Local setup
1. Install Node.js 20+ and PostgreSQL.
2. Copy `.env.example` to `.env`.
3. Set `DATABASE_URL`, `SESSION_SECRET`, `ADMIN_EMAIL`, `ADMIN_PASSWORD`, and `BASE_URL`.
4. Run:
   ```bash
   npm install
   npm start
   ```
5. Open `http://localhost:3000`, log in with the admin credentials, then open `/admin.html`.

## Google OAuth
In Google Cloud Console create an OAuth Web application. Add:
- Authorized JavaScript origin: your `BASE_URL`
- Authorized redirect URI: `${BASE_URL}/auth/google/callback`

Set `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and `GOOGLE_CALLBACK_URL`.

## Render deployment
- Create a PostgreSQL database and a Node web service.
- Use `npm install` as build command and `npm start` as start command.
- Add all required environment variables from `.env.example`.
- Set `BASE_URL` and Google callback URL to your real Render service URL.
- Keep `SESSION_SECRET` and admin password private.

## Security notes
- Change all secrets before deployment.
- Use HTTPS.
- Restrict admin access and rotate credentials if exposed.
- Add CSRF protection, email verification, password reset, provider-specific payment callback verification, backups and monitoring before handling real customer funds.
- Never put API secrets in frontend JavaScript or public repository files.
