# AAtopup Super Admin Database Extension

## Apply
1. Deploy/run the existing AAtopup server once so its base tables exist:
   `admins`, `products`, `orders`, `customers`, `settings`, `activity_logs`.
2. Open the Render PostgreSQL database's SQL editor (or connect with a trusted PostgreSQL client).
3. Run `aatopup-admin-database.sql`.
4. Keep a database backup before applying any schema migration.

## What this adds
- Role-based access control tables and default roles: Super Admin, Admin, Manager, Support Staff.
- Permission catalogue and default role-permission mappings.
- Wallet ledger, payment methods and payment transaction records.
- Top-up provider metadata and delivery attempt history.
- Order status history, refunds, security events and backup register.
- Additional admin account security fields and indexes.

## Important limitations
This is an additive PostgreSQL schema migration, not a complete admin application.
The existing `server.js` must be updated to enforce permissions and implement API endpoints
for staff management, wallet changes, payment verification, refunds, provider delivery,
security events and backup operations. The SQL does not create a real backup or send top-ups.
Do not store API keys or passwords in database public configuration or frontend files.
