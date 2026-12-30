require("dotenv").config();
const express = require("express");
const session = require("express-session");
const PgSession = require("connect-pg-simple")(session);
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const passport = require("passport");
const GoogleStrategy = require("passport-google-oauth20").Strategy;
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const axios = require("axios");
const path = require("path");

const app = express();
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === "production" ? { rejectUnauthorized: false } : false
});

app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: false }));
app.use(rateLimit({ windowMs: 15 * 60 * 1000, limit: 250 }));
app.use(session({
  store: new PgSession({ pool, tableName: "user_sessions", createTableIfMissing: true }),
  secret: process.env.SESSION_SECRET || "development-only-change-me",
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    maxAge: 1000 * 60 * 60 * 24
  }
}));
app.use(passport.initialize());
app.use(passport.session());
app.use(express.static(path.join(__dirname, "public")));

passport.serializeUser((user, done) => done(null, user.id));
passport.deserializeUser(async (id, done) => {
  try {
    const r = await pool.query("SELECT id,email,name,role,blocked FROM users WHERE id=$1", [id]);
    done(null, r.rows[0] || false);
  } catch (e) { done(e); }
});

if (process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET) {
  passport.use(new GoogleStrategy({
    clientID: process.env.GOOGLE_CLIENT_ID,
    clientSecret: process.env.GOOGLE_CLIENT_SECRET,
    callbackURL: process.env.GOOGLE_CALLBACK_URL
  }, async (_at, _rt, profile, done) => {
    try {
      const email = (profile.emails?.[0]?.value || "").toLowerCase();
      if (!email) return done(new Error("Google account did not provide an email"));
      let r = await pool.query("SELECT * FROM users WHERE email=$1", [email]);
      let user = r.rows[0];
      if (!user) {
        r = await pool.query(
          "INSERT INTO users(email,name,google_id,role) VALUES($1,$2,$3,'customer') RETURNING *",
          [email, profile.displayName || email, profile.id]
        );
        user = r.rows[0];
      } else if (!user.google_id) {
        await pool.query("UPDATE users SET google_id=$1 WHERE id=$2", [profile.id, user.id]);
      }
      if (user.blocked) return done(null, false, { message: "Account is blocked" });
      done(null, user);
    } catch (e) { done(e); }
  }));
}

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT NOT NULL DEFAULT '',
      password_hash TEXT, google_id TEXT, role TEXT NOT NULL DEFAULT 'customer',
      blocked BOOLEAN NOT NULL DEFAULT FALSE, balance NUMERIC(12,2) NOT NULL DEFAULT 0,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS products (
      id BIGSERIAL PRIMARY KEY, title TEXT NOT NULL, diamonds INTEGER NOT NULL,
      price NUMERIC(12,2) NOT NULL, active BOOLEAN NOT NULL DEFAULT TRUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS orders (
      id BIGSERIAL PRIMARY KEY, user_id BIGINT REFERENCES users(id),
      player_uid TEXT NOT NULL, player_name TEXT, product_id BIGINT REFERENCES products(id),
      product_title TEXT NOT NULL, amount NUMERIC(12,2) NOT NULL,
      delivery_method TEXT NOT NULL DEFAULT 'manual',
      payment_method TEXT NOT NULL DEFAULT 'manual',
      payment_status TEXT NOT NULL DEFAULT 'pending',
      status TEXT NOT NULL DEFAULT 'pending',
      provider_ref TEXT, admin_note TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY, value JSONB NOT NULL DEFAULT '{}'::jsonb,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS audit_logs (
      id BIGSERIAL PRIMARY KEY, admin_email TEXT, action TEXT NOT NULL,
      details JSONB NOT NULL DEFAULT '{}'::jsonb, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  const email = (process.env.ADMIN_EMAIL || "").toLowerCase().trim();
  const password = process.env.ADMIN_PASSWORD || "";
  if (email && password) {
    const hash = await bcrypt.hash(password, 12);
    await pool.query(
      `INSERT INTO users(email,name,password_hash,role) VALUES($1,'Super Admin',$2,'admin')
       ON CONFLICT(email) DO UPDATE SET role='admin', password_hash=EXCLUDED.password_hash`,
      [email, hash]
    );
  }
  const count = await pool.query("SELECT COUNT(*)::int AS n FROM products");
  if (count.rows[0].n === 0) {
    await pool.query(
      `INSERT INTO products(title,diamonds,price) VALUES
       ('25 Diamonds',25,25),('50 Diamonds',50,45),('115 Diamonds',115,95),
       ('240 Diamonds',240,190),('610 Diamonds',610,475),('1240 Diamonds',1240,950)`
    );
  }
  await pool.query(
    `INSERT INTO settings(key,value) VALUES
     ('site', '{"siteName":"Free Fire Top-Up","announcement":"Fast and secure top-up"}'),
     ('delivery', '{"automaticEnabled":false,"manualEnabled":true}'),
     ('payment', '{"bkashEnabled":false,"nagadEnabled":false,"rocketEnabled":false}')
     ON CONFLICT(key) DO NOTHING`
  );
}

function ensureAuth(req, res, next) {
  if (!req.user || req.user.blocked) return res.status(401).json({ error: "Login required" });
  next();
}
function ensureAdmin(req, res, next) {
  if (!req.user || req.user.role !== "admin" || req.user.blocked)
    return res.status(403).json({ error: "Super admin access required" });
  next();
}
async function audit(req, action, details = {}) {
  await pool.query("INSERT INTO audit_logs(admin_email,action,details) VALUES($1,$2,$3)",
    [req.user?.email || "system", action, JSON.stringify(details)]);
}

app.get("/health", (_req, res) => res.json({ ok: true }));
app.get("/api/me", (req, res) => res.json({ user: req.user ? {
  id: req.user.id, email: req.user.email, name: req.user.name, role: req.user.role
} : null }));

app.post("/api/login", rateLimit({ windowMs: 15 * 60 * 1000, limit: 10 }), async (req, res) => {
  try {
    const email = String(req.body.email || "").toLowerCase().trim();
    const password = String(req.body.password || "");
    const r = await pool.query("SELECT * FROM users WHERE email=$1", [email]);
    const u = r.rows[0];
    if (!u || !u.password_hash || u.blocked || !(await bcrypt.compare(password, u.password_hash)))
      return res.status(401).json({ error: "Email or password is incorrect" });
    req.login(u, err => err ? res.status(500).json({ error: "Login failed" }) : res.json({ ok: true, role: u.role }));
  } catch (e) { res.status(500).json({ error: "Login error" }); }
});
app.post("/api/logout", (req, res) => req.logout(() => req.session.destroy(() => res.json({ ok: true }))));
app.get("/auth/google", (req, res, next) => {
  if (!process.env.GOOGLE_CLIENT_ID) return res.status(503).send("Google login is not configured.");
  passport.authenticate("google", { scope: ["profile", "email"] })(req, res, next);
});
app.get("/auth/google/callback", passport.authenticate("google", { failureRedirect: "/?login=failed" }), (_req, res) => res.redirect("/"));

app.get("/api/products", async (_req, res) => {
  const r = await pool.query("SELECT id,title,diamonds,price FROM products WHERE active=true ORDER BY diamonds");
  res.json(r.rows);
});
app.get("/api/admin/summary", ensureAdmin, async (_req, res) => {
  const [u,o,p] = await Promise.all([
    pool.query("SELECT COUNT(*)::int n FROM users WHERE role='customer'"),
    pool.query("SELECT COUNT(*)::int n, COALESCE(SUM(amount),0) revenue FROM orders"),
    pool.query("SELECT COUNT(*)::int n FROM orders WHERE status='pending'")
  ]);
  res.json({ users:u.rows[0].n, orders:o.rows[0].n, revenue:o.rows[0].revenue, pending:p.rows[0].n });
});
app.get("/api/admin/products", ensureAdmin, async (_req,res) => {
  const r=await pool.query("SELECT * FROM products ORDER BY id DESC"); res.json(r.rows);
});
app.post("/api/admin/products", ensureAdmin, async (req,res) => {
  const {title,diamonds,price}=req.body;
  if (!title || !Number.isInteger(Number(diamonds)) || Number(diamonds)<=0 || !Number.isFinite(Number(price)) || Number(price)<0)
    return res.status(400).json({error:"Valid title, diamond quantity and price are required"});
  const r=await pool.query("INSERT INTO products(title,diamonds,price) VALUES($1,$2,$3) RETURNING *",[title,diamonds,price]);
  await audit(req,"product_created",{id:r.rows[0].id}); res.json(r.rows[0]);
});
app.put("/api/admin/products/:id", ensureAdmin, async (req,res) => {
  const {title,diamonds,price,active}=req.body;
  const r=await pool.query("UPDATE products SET title=$1,diamonds=$2,price=$3,active=$4 WHERE id=$5 RETURNING *",
    [title,diamonds,price,!!active,req.params.id]);
  if(!r.rowCount) return res.status(404).json({error:"Product not found"});
  await audit(req,"product_updated",{id:req.params.id}); res.json(r.rows[0]);
});
app.delete("/api/admin/products/:id", ensureAdmin, async (req,res) => {
  await pool.query("UPDATE products SET active=false WHERE id=$1",[req.params.id]);
  await audit(req,"product_archived",{id:req.params.id}); res.json({ok:true});
});
app.get("/api/admin/orders", ensureAdmin, async (_req,res) => {
  const r=await pool.query(`SELECT o.*,u.email FROM orders o LEFT JOIN users u ON u.id=o.user_id ORDER BY o.created_at DESC LIMIT 300`);
  res.json(r.rows);
});
app.put("/api/admin/orders/:id/status", ensureAdmin, async (req,res) => {
  const allowed=["pending","processing","completed","failed","refunded"];
  if(!allowed.includes(req.body.status)) return res.status(400).json({error:"Invalid status"});
  const r=await pool.query("UPDATE orders SET status=$1,admin_note=$2,updated_at=NOW() WHERE id=$3 RETURNING *",
    [req.body.status,String(req.body.note||""),req.params.id]);
  if(!r.rowCount) return res.status(404).json({error:"Order not found"});
  await audit(req,"order_status_changed",{id:req.params.id,status:req.body.status}); res.json(r.rows[0]);
});
app.get("/api/admin/users", ensureAdmin, async (_req,res) => {
  const r=await pool.query("SELECT id,email,name,role,blocked,balance,created_at FROM users ORDER BY id DESC LIMIT 500");
  res.json(r.rows);
});
app.put("/api/admin/users/:id", ensureAdmin, async (req,res) => {
  const r=await pool.query("UPDATE users SET blocked=$1,balance=$2 WHERE id=$3 AND role<>'admin' RETURNING id,email,blocked,balance",
    [!!req.body.blocked,Number(req.body.balance||0),req.params.id]);
  if(!r.rowCount) return res.status(404).json({error:"Customer not found"});
  await audit(req,"user_updated",{id:req.params.id}); res.json(r.rows[0]);
});
app.get("/api/admin/settings", ensureAdmin, async (_req,res) => {
  const r=await pool.query("SELECT key,value FROM settings"); res.json(Object.fromEntries(r.rows.map(x=>[x.key,x.value])));
});
app.put("/api/admin/settings/:key", ensureAdmin, async (req,res) => {
  const allowed=["site","delivery","payment"];
  if(!allowed.includes(req.params.key)) return res.status(400).json({error:"Unknown settings section"});
  const r=await pool.query(`INSERT INTO settings(key,value,updated_at) VALUES($1,$2,NOW())
    ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=NOW() RETURNING *`,
    [req.params.key,JSON.stringify(req.body)]);
  await audit(req,"settings_updated",{key:req.params.key}); res.json(r.rows[0]);
});
app.get("/api/admin/audit", ensureAdmin, async (_req,res) => {
  const r=await pool.query("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 200"); res.json(r.rows);
});

// Customer order creation. Payment is recorded as pending; do not fulfill until payment is verified.
app.post("/api/orders", ensureAuth, async (req,res) => {
  const {productId,playerUid,playerName,deliveryMethod,paymentMethod}=req.body;
  if(!/^[0-9]{5,20}$/.test(String(playerUid||""))) return res.status(400).json({error:"Enter a valid Player UID"});
  if(!["manual","automatic"].includes(deliveryMethod)) return res.status(400).json({error:"Invalid delivery method"});
  const settings=await pool.query("SELECT value FROM settings WHERE key='delivery'");
  const d=settings.rows[0]?.value||{};
  if(deliveryMethod==="automatic" && !d.automaticEnabled) return res.status(400).json({error:"Automatic delivery is currently disabled"});
  if(deliveryMethod==="manual" && !d.manualEnabled) return res.status(400).json({error:"Manual delivery is currently disabled"});
  const p=await pool.query("SELECT * FROM products WHERE id=$1 AND active=true",[productId]);
  if(!p.rowCount) return res.status(404).json({error:"Package not found"});
  const product=p.rows[0];
  const r=await pool.query(`INSERT INTO orders(user_id,player_uid,player_name,product_id,product_title,amount,delivery_method,payment_method)
    VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *`,
    [req.user.id,playerUid,String(playerName||""),product.id,product.title,product.price,deliveryMethod,String(paymentMethod||"manual")]);
  res.status(201).json({order:r.rows[0],message:"Order created. Payment verification is required before delivery."});
});

// Provider adapter: only call after payment has been verified by a trusted payment callback/admin.
// Configure provider API to accept JSON {uid, diamonds, orderId}; adapt this function to your provider's official docs.
async function deliverAutomatic(order) {
  if(!process.env.TOPUP_API_URL || !process.env.TOPUP_API_KEY) throw new Error("Top-up API is not configured");
  const headers={ "Content-Type":"application/json" };
  const h=process.env.TOPUP_API_TOKEN_HEADER||"Authorization";
  headers[h]=`${process.env.TOPUP_API_TOKEN_PREFIX||"Bearer"} ${process.env.TOPUP_API_KEY}`;
  const response=await axios.post(process.env.TOPUP_API_URL,{
    uid:order.player_uid, diamonds:order.diamonds, orderId:String(order.id)
  },{headers,timeout:Number(process.env.TOPUP_API_TIMEOUT_MS||15000)});
  return response.data;
}
app.post("/api/admin/orders/:id/deliver", ensureAdmin, async (req,res) => {
  const r=await pool.query(`SELECT o.*,p.diamonds FROM orders o LEFT JOIN products p ON p.id=o.product_id WHERE o.id=$1`,[req.params.id]);
  if(!r.rowCount) return res.status(404).json({error:"Order not found"});
  const order=r.rows[0];
  if(order.payment_status!=="paid") return res.status(400).json({error:"Payment must be verified before delivery"});
  if(order.delivery_method==="manual") return res.status(400).json({error:"Use Complete action after manual delivery"});
  try {
    const result=await deliverAutomatic(order);
    await pool.query("UPDATE orders SET status='completed',provider_ref=$1,updated_at=NOW() WHERE id=$2",
      [JSON.stringify(result).slice(0,2000),order.id]);
    await audit(req,"automatic_delivery_completed",{id:order.id});
    res.json({ok:true,result});
  } catch(e) {
    await pool.query("UPDATE orders SET status='failed',admin_note=$1,updated_at=NOW() WHERE id=$2",
      [String(e.message).slice(0,500),order.id]);
    res.status(502).json({error:"Provider delivery failed",detail:e.message});
  }
});
app.post("/api/admin/orders/:id/verify-payment", ensureAdmin, async (req,res) => {
  const r=await pool.query("UPDATE orders SET payment_status='paid',status='processing',updated_at=NOW() WHERE id=$1 RETURNING *",[req.params.id]);
  if(!r.rowCount) return res.status(404).json({error:"Order not found"});
  await audit(req,"payment_manually_verified",{id:req.params.id});
  res.json({ok:true,order:r.rows[0]});
});

app.get("*", (_req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));
const port=Number(process.env.PORT||3000);
initDb().then(()=>app.listen(port,()=>console.log(`Top-up app listening on ${port}`)))
  .catch(err=>{console.error("Database initialization failed",err);process.exit(1);});
