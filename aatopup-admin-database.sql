-- AAtopup Super Admin Database Extension
-- PostgreSQL migration. Run AFTER the existing server.js has created its base tables.
-- This migration is additive and preserves existing admins, products, orders and customers.

BEGIN;

-- 1) Extend existing admin account records safely.
ALTER TABLE admins
  ADD COLUMN IF NOT EXISTS is_active BOOLEAN NOT NULL DEFAULT TRUE,
  ADD COLUMN IF NOT EXISTS last_login_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS failed_login_attempts INTEGER NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS locked_until TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW();

-- 2) Roles and permissions (RBAC).
CREATE TABLE IF NOT EXISTS admin_roles (
  id BIGSERIAL PRIMARY KEY,
  role_key TEXT NOT NULL UNIQUE,
  role_name TEXT NOT NULL,
  description TEXT,
  is_system BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS admin_permissions (
  id BIGSERIAL PRIMARY KEY,
  permission_key TEXT NOT NULL UNIQUE,
  permission_name TEXT NOT NULL,
  permission_group TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS admin_role_permissions (
  role_id BIGINT NOT NULL REFERENCES admin_roles(id) ON DELETE CASCADE,
  permission_id BIGINT NOT NULL REFERENCES admin_permissions(id) ON DELETE CASCADE,
  PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE IF NOT EXISTS admin_role_assignments (
  admin_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  role_id BIGINT NOT NULL REFERENCES admin_roles(id) ON DELETE RESTRICT,
  assigned_by INTEGER REFERENCES admins(id) ON DELETE SET NULL,
  assigned_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (admin_id, role_id)
);

INSERT INTO admin_roles(role_key, role_name, description, is_system) VALUES
 ('superadmin', 'Super Admin', 'Full system access', TRUE),
 ('admin', 'Admin', 'Operational administration', TRUE),
 ('manager', 'Manager', 'Orders, customers and reports', TRUE),
 ('support', 'Support Staff', 'Limited customer and order support', TRUE)
ON CONFLICT (role_key) DO NOTHING;

INSERT INTO admin_permissions(permission_key, permission_name, permission_group) VALUES
 ('dashboard.view','View dashboard','dashboard'),
 ('reports.view','View reports','reports'),
 ('reports.export','Export reports','reports'),
 ('orders.view','View orders','orders'),
 ('orders.create','Create orders','orders'),
 ('orders.update','Update order status','orders'),
 ('orders.refund','Manage refunds','orders'),
 ('products.view','View packages','products'),
 ('products.manage','Manage packages','products'),
 ('customers.view','View customers','customers'),
 ('customers.manage','Manage customers','customers'),
 ('wallet.view','View wallet ledger','wallet'),
 ('wallet.adjust','Adjust customer balance','wallet'),
 ('payments.view','View payments','payments'),
 ('payments.manage','Manage payment methods','payments'),
 ('settings.view','View settings','settings'),
 ('settings.manage','Manage website settings','settings'),
 ('providers.manage','Manage top-up providers','providers'),
 ('admins.view','View admin accounts','admins'),
 ('admins.manage','Manage admin accounts','admins'),
 ('roles.manage','Manage roles and permissions','security'),
 ('logs.view','View activity logs','security'),
 ('security.manage','Manage security settings','security'),
 ('database.backup','Manage backup records','database')
ON CONFLICT (permission_key) DO NOTHING;

-- Super Admin gets every permission. Other roles receive least-privilege defaults.
INSERT INTO admin_role_permissions(role_id, permission_id)
SELECT r.id, p.id FROM admin_roles r CROSS JOIN admin_permissions p
WHERE r.role_key = 'superadmin'
ON CONFLICT DO NOTHING;

INSERT INTO admin_role_permissions(role_id, permission_id)
SELECT r.id, p.id
FROM admin_roles r
JOIN admin_permissions p ON p.permission_key IN (
 'dashboard.view','reports.view','orders.view','orders.update',
 'products.view','customers.view','customers.manage',
 'payments.view','settings.view','logs.view'
)
WHERE r.role_key = 'admin'
ON CONFLICT DO NOTHING;

INSERT INTO admin_role_permissions(role_id, permission_id)
SELECT r.id, p.id
FROM admin_roles r
JOIN admin_permissions p ON p.permission_key IN (
 'dashboard.view','reports.view','orders.view','orders.update',
 'products.view','customers.view','customers.manage','payments.view'
)
WHERE r.role_key = 'manager'
ON CONFLICT DO NOTHING;

INSERT INTO admin_role_permissions(role_id, permission_id)
SELECT r.id, p.id
FROM admin_roles r
JOIN admin_permissions p ON p.permission_key IN (
 'dashboard.view','orders.view','customers.view'
)
WHERE r.role_key = 'support'
ON CONFLICT DO NOTHING;

-- Assign existing superadmin accounts. Existing role column is retained for compatibility.
INSERT INTO admin_role_assignments(admin_id, role_id)
SELECT a.id, r.id
FROM admins a JOIN admin_roles r ON r.role_key = 'superadmin'
WHERE LOWER(a.role) = 'superadmin'
ON CONFLICT DO NOTHING;

-- 3) Customer wallet ledger. Keep customers.balance as the current balance field.
CREATE TABLE IF NOT EXISTS wallet_transactions (
  id BIGSERIAL PRIMARY KEY,
  customer_id INTEGER NOT NULL REFERENCES customers(id) ON DELETE RESTRICT,
  amount NUMERIC(12,2) NOT NULL CHECK (amount <> 0),
  balance_before NUMERIC(12,2) NOT NULL CHECK (balance_before >= 0),
  balance_after NUMERIC(12,2) NOT NULL CHECK (balance_after >= 0),
  transaction_type TEXT NOT NULL CHECK (transaction_type IN
    ('topup','purchase','refund','admin_credit','admin_debit','adjustment')),
  reference_type TEXT,
  reference_id TEXT,
  note TEXT,
  created_by INTEGER REFERENCES admins(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 4) Payment method configuration and payment records.
CREATE TABLE IF NOT EXISTS payment_methods (
  id BIGSERIAL PRIMARY KEY,
  method_key TEXT NOT NULL UNIQUE,
  display_name TEXT NOT NULL,
  account_number TEXT,
  instructions TEXT,
  is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
  sort_order INTEGER NOT NULL DEFAULT 0,
  updated_by INTEGER REFERENCES admins(id) ON DELETE SET NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO payment_methods(method_key, display_name)
VALUES ('bkash','bKash'), ('nagad','Nagad'), ('rocket','Rocket')
ON CONFLICT (method_key) DO NOTHING;

CREATE TABLE IF NOT EXISTS payment_transactions (
  id BIGSERIAL PRIMARY KEY,
  order_id INTEGER REFERENCES orders(id) ON DELETE SET NULL,
  customer_id INTEGER REFERENCES customers(id) ON DELETE SET NULL,
  method_key TEXT NOT NULL,
  transaction_id TEXT,
  amount NUMERIC(12,2) NOT NULL CHECK (amount >= 0),
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending','verified','rejected','refunded')),
  verified_by INTEGER REFERENCES admins(id) ON DELETE SET NULL,
  verified_at TIMESTAMPTZ,
  note TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 5) Provider configuration metadata. Never store provider secrets in these tables.
CREATE TABLE IF NOT EXISTS topup_providers (
  id BIGSERIAL PRIMARY KEY,
  provider_key TEXT NOT NULL UNIQUE,
  provider_name TEXT NOT NULL,
  api_base_url TEXT,
  is_enabled BOOLEAN NOT NULL DEFAULT FALSE,
  delivery_mode TEXT NOT NULL DEFAULT 'manual'
    CHECK (delivery_mode IN ('manual','automatic','both')),
  public_config JSONB NOT NULL DEFAULT '{}'::jsonb,
  updated_by INTEGER REFERENCES admins(id) ON DELETE SET NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS topup_delivery_attempts (
  id BIGSERIAL PRIMARY KEY,
  order_id INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
  provider_id BIGINT REFERENCES topup_providers(id) ON DELETE SET NULL,
  attempt_number INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'queued'
    CHECK (status IN ('queued','processing','success','failed','cancelled')),
  provider_reference TEXT,
  response_summary TEXT,
  attempted_by INTEGER REFERENCES admins(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  finished_at TIMESTAMPTZ
);

-- 6) Order history / audit trail.
CREATE TABLE IF NOT EXISTS order_status_history (
  id BIGSERIAL PRIMARY KEY,
  order_id INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
  old_status TEXT,
  new_status TEXT NOT NULL,
  note TEXT,
  changed_by INTEGER REFERENCES admins(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 7) Refund records.
CREATE TABLE IF NOT EXISTS refunds (
  id BIGSERIAL PRIMARY KEY,
  order_id INTEGER NOT NULL REFERENCES orders(id) ON DELETE RESTRICT,
  amount NUMERIC(12,2) NOT NULL CHECK (amount > 0),
  reason TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending','approved','rejected','completed')),
  requested_by INTEGER REFERENCES admins(id) ON DELETE SET NULL,
  processed_by INTEGER REFERENCES admins(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  processed_at TIMESTAMPTZ
);

-- 8) Security events and backup register.
CREATE TABLE IF NOT EXISTS security_events (
  id BIGSERIAL PRIMARY KEY,
  admin_id INTEGER REFERENCES admins(id) ON DELETE SET NULL,
  event_type TEXT NOT NULL,
  ip_address INET,
  user_agent TEXT,
  details JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS backup_records (
  id BIGSERIAL PRIMARY KEY,
  backup_name TEXT NOT NULL,
  storage_reference TEXT,
  status TEXT NOT NULL DEFAULT 'requested'
    CHECK (status IN ('requested','completed','failed')),
  created_by INTEGER REFERENCES admins(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  completed_at TIMESTAMPTZ,
  notes TEXT
);

-- 9) Useful indexes.
CREATE INDEX IF NOT EXISTS idx_admin_role_assignments_role ON admin_role_assignments(role_id);
CREATE INDEX IF NOT EXISTS idx_wallet_customer_created ON wallet_transactions(customer_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_payment_transactions_order ON payment_transactions(order_id);
CREATE INDEX IF NOT EXISTS idx_payment_transactions_status ON payment_transactions(status);
CREATE INDEX IF NOT EXISTS idx_delivery_attempts_order ON topup_delivery_attempts(order_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_order_status_history_order ON order_status_history(order_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_refunds_status ON refunds(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_events_created ON security_events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_activity_logs_created ON activity_logs(created_at DESC);

COMMIT;

-- IMPORTANT:
-- This SQL creates the database structures only. Your Express server must implement
-- API routes and permission checks before these controls become operational.
-- Keep ADMIN_PASSWORD, SESSION_SECRET, DATABASE_URL and TOPUP_API_KEY in Render
-- Environment Variables. Never save API secrets in public_config or the browser.
