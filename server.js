const express = require("express");
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const session = require("express-session");
const PgSession = require("connect-pg-simple")(session);
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const crypto = require("crypto");

const app = express();
app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: false }));
app.use(express.static("public"));

const required = ["DATABASE_URL", "SESSION_SECRET", "ADMIN_EMAIL", "ADMIN_PASSWORD"];
for (const key of required) {
  if (!process.env[key]) {
    console.error(`Missing environment variable: ${key}`);
    process.exit(1);
  }
}
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_SSL === "false" ? false : { rejectUnauthorized: false }
});

app.use(session({
  store: new PgSession({ pool, tableName: "user_sessions", createTableIfMissing: true }),
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, secure: process.env.NODE_ENV === "production", sameSite: "lax", maxAge: 8 * 60 * 60 * 1000 }
}));

const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: true, legacyHeaders: false });
const adminOnly = (req, res, next) => req.session.admin ? next() : res.status(401).json({ error: "লগইন প্রয়োজন" });
const clean = v => String(v ?? "").trim();
const asNum = v => Number.isFinite(Number(v)) ? Number(v) : 0;

async function init() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS admins (
      id SERIAL PRIMARY KEY, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'superadmin', created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS products (
      id SERIAL PRIMARY KEY, name TEXT NOT NULL, diamonds INTEGER NOT NULL CHECK(diamonds > 0),
      price NUMERIC(12,2) NOT NULL CHECK(price >= 0), active BOOLEAN NOT NULL DEFAULT TRUE,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS orders (
      id SERIAL PRIMARY KEY, customer_name TEXT, phone TEXT, player_uid TEXT NOT NULL,
      server_id TEXT, product_id INTEGER REFERENCES products(id) ON DELETE SET NULL,
      product_name TEXT NOT NULL, amount NUMERIC(12,2) NOT NULL DEFAULT 0,
      payment_method TEXT, transaction_id TEXT, status TEXT NOT NULL DEFAULT 'pending',
      delivery_method TEXT NOT NULL DEFAULT 'manual', admin_note TEXT,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS customers (
      id SERIAL PRIMARY KEY, name TEXT, phone TEXT UNIQUE, balance NUMERIC(12,2) NOT NULL DEFAULT 0,
      blocked BOOLEAN NOT NULL DEFAULT FALSE, created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY, value TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS activity_logs (
      id BIGSERIAL PRIMARY KEY, admin_email TEXT, action TEXT NOT NULL, details TEXT,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);
  const email = process.env.ADMIN_EMAIL.toLowerCase();
  const hash = await bcrypt.hash(process.env.ADMIN_PASSWORD, 12);
  await pool.query(
    `INSERT INTO admins(email,password_hash,role) VALUES($1,$2,'superadmin')
     ON CONFLICT(email) DO NOTHING`, [email, hash]
  );
}
async function log(req, action, details = "") {
  await pool.query("INSERT INTO activity_logs(admin_email,action,details) VALUES($1,$2,$3)",
    [req.session.admin.email, action, details]);
}
app.get("/api/health", (_, res) => res.json({ ok: true, service: "AAtopup Admin API" }));
app.post("/api/login", loginLimiter, async (req, res) => {
  try {
    const email = clean(req.body.email).toLowerCase();
    const password = String(req.body.password || "");
    const r = await pool.query("SELECT * FROM admins WHERE email=$1", [email]);
    if (!r.rowCount || !(await bcrypt.compare(password, r.rows[0].password_hash))) {
      return res.status(401).json({ error: "ইমেইল অথবা পাসওয়ার্ড সঠিক নয়" });
    }
    req.session.regenerate(err => {
      if (err) return res.status(500).json({ error: "Session error" });
      req.session.admin = { email: r.rows[0].email, role: r.rows[0].role };
      res.json({ ok: true, admin: req.session.admin });
    });
  } catch (e) { console.error(e); res.status(500).json({ error: "সার্ভার সমস্যা" }); }
});
app.post("/api/logout", adminOnly, (req, res) => req.session.destroy(() => res.json({ ok: true })));
app.get("/api/me", adminOnly, (req, res) => res.json(req.session.admin));

app.get("/api/dashboard", adminOnly, async (_, res) => {
  const [o,p,c,s] = await Promise.all([
    pool.query(`SELECT COUNT(*)::int total, COUNT(*) FILTER(WHERE status='pending')::int pending,
      COUNT(*) FILTER(WHERE status='success')::int success, COUNT(*) FILTER(WHERE status='failed')::int failed,
      COALESCE(SUM(amount) FILTER(WHERE status='success'),0)::numeric(12,2) sales FROM orders`),
    pool.query("SELECT COUNT(*)::int total FROM products WHERE active=true"),
    pool.query("SELECT COUNT(*)::int total FROM customers"),
    pool.query("SELECT COUNT(*)::int total FROM orders WHERE created_at >= NOW()-INTERVAL '7 days'")
  ]);
  res.json({ orders:o.rows[0], products:p.rows[0].total, customers:c.rows[0].total, last7days:s.rows[0].total });
});

app.get("/api/products", adminOnly, async (_,res) => {
  const r = await pool.query("SELECT * FROM products ORDER BY id DESC"); res.json(r.rows);
});
app.post("/api/products", adminOnly, async (req,res) => {
  const name=clean(req.body.name), diamonds=Math.floor(asNum(req.body.diamonds)), price=asNum(req.body.price);
  if (!name || diamonds<1 || price<0) return res.status(400).json({error:"সঠিক নাম, ডায়মন্ড ও মূল্য দিন"});
  const r=await pool.query("INSERT INTO products(name,diamonds,price) VALUES($1,$2,$3) RETURNING *",[name,diamonds,price]);
  await log(req,"product.create",name); res.status(201).json(r.rows[0]);
});
app.put("/api/products/:id", adminOnly, async (req,res) => {
  const {name,diamonds,price,active}=req.body;
  const r=await pool.query("UPDATE products SET name=$1,diamonds=$2,price=$3,active=$4 WHERE id=$5 RETURNING *",
    [clean(name),Math.floor(asNum(diamonds)),asNum(price),!!active,req.params.id]);
  if(!r.rowCount) return res.status(404).json({error:"প্যাকেজ পাওয়া যায়নি"});
  await log(req,"product.update",String(req.params.id)); res.json(r.rows[0]);
});
app.delete("/api/products/:id", adminOnly, async(req,res)=>{
  await pool.query("UPDATE products SET active=false WHERE id=$1",[req.params.id]);
  await log(req,"product.disable",String(req.params.id)); res.json({ok:true});
});

app.get("/api/orders", adminOnly, async(req,res)=>{
  const status=clean(req.query.status);
  const r=status ? await pool.query("SELECT * FROM orders WHERE status=$1 ORDER BY id DESC LIMIT 300",[status])
    : await pool.query("SELECT * FROM orders ORDER BY id DESC LIMIT 300");
  res.json(r.rows);
});
app.post("/api/orders", adminOnly, async(req,res)=>{
  const b=req.body;
  if(!clean(b.player_uid)||!clean(b.product_name)) return res.status(400).json({error:"UID ও প্যাকেজের নাম প্রয়োজন"});
  const r=await pool.query(`INSERT INTO orders(customer_name,phone,player_uid,server_id,product_name,amount,payment_method,transaction_id,delivery_method)
    VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING *`,
    [clean(b.customer_name),clean(b.phone),clean(b.player_uid),clean(b.server_id),clean(b.product_name),asNum(b.amount),clean(b.payment_method),clean(b.transaction_id),b.delivery_method==="automatic"?"automatic":"manual"]);
  await log(req,"order.create",String(r.rows[0].id)); res.status(201).json(r.rows[0]);
});
app.patch("/api/orders/:id", adminOnly, async(req,res)=>{
  const allowed=["pending","processing","success","failed","refunded"];
  const status=clean(req.body.status);
  if(!allowed.includes(status)) return res.status(400).json({error:"অবৈধ স্ট্যাটাস"});
  const r=await pool.query("UPDATE orders SET status=$1,admin_note=$2 WHERE id=$3 RETURNING *",[status,clean(req.body.admin_note),req.params.id]);
  if(!r.rowCount) return res.status(404).json({error:"অর্ডার পাওয়া যায়নি"});
  await log(req,"order.status",`${req.params.id}:${status}`); res.json(r.rows[0]);
});

app.get("/api/customers",adminOnly,async(_,res)=>{
  const r=await pool.query("SELECT * FROM customers ORDER BY id DESC LIMIT 500");res.json(r.rows);
});
app.post("/api/customers",adminOnly,async(req,res)=>{
  const phone=clean(req.body.phone);
  if(!phone) return res.status(400).json({error:"ফোন নম্বর প্রয়োজন"});
  const r=await pool.query(`INSERT INTO customers(name,phone) VALUES($1,$2)
    ON CONFLICT(phone) DO UPDATE SET name=EXCLUDED.name RETURNING *`,[clean(req.body.name),phone]);
  await log(req,"customer.upsert",phone);res.status(201).json(r.rows[0]);
});
app.patch("/api/customers/:id",adminOnly,async(req,res)=>{
  const r=await pool.query("UPDATE customers SET blocked=$1,balance=GREATEST(0,balance+$2) WHERE id=$3 RETURNING *",
    [!!req.body.blocked,asNum(req.body.balance_change),req.params.id]);
  if(!r.rowCount)return res.status(404).json({error:"ইউজার পাওয়া যায়নি"});
  await log(req,"customer.update",String(req.params.id));res.json(r.rows[0]);
});

app.get("/api/settings",adminOnly,async(_,res)=>{
  const r=await pool.query("SELECT key,value FROM settings ORDER BY key");res.json(r.rows);
});
app.put("/api/settings",adminOnly,async(req,res)=>{
  const allowed=["site_name","support_phone","bkash_number","nagad_number","rocket_number","delivery_mode","topup_api_url"];
  const entries=Object.entries(req.body||{}).filter(([k])=>allowed.includes(k));
  for(const [k,v] of entries) await pool.query("INSERT INTO settings(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value",[k,clean(v)]);
  await log(req,"settings.update",entries.map(x=>x[0]).join(","));
  res.json({ok:true});
});
app.get("/api/logs",adminOnly,async(_,res)=>{
  const r=await pool.query("SELECT * FROM activity_logs ORDER BY id DESC LIMIT 200");res.json(r.rows);
});

// Safe placeholder: provider-specific top-up API details must be configured before automatic delivery.
app.post("/api/orders/:id/deliver",adminOnly,async(req,res)=>{
  const r=await pool.query("SELECT * FROM orders WHERE id=$1",[req.params.id]);
  if(!r.rowCount)return res.status(404).json({error:"অর্ডার পাওয়া যায়নি"});
  const apiUrl=process.env.TOPUP_API_URL, apiKey=process.env.TOPUP_API_KEY;
  if(!apiUrl||!apiKey) return res.status(409).json({error:"Automatic delivery চালু করতে আপনার Top-Up provider-এর API URL ও API Key .env-এ সেট করতে হবে।"});
  // Provider API payload/auth format is vendor-specific; do not send an invented request.
  return res.status(501).json({error:"আপনার API provider-এর documentation অনুযায়ী delivery adapter যোগ করতে হবে।"});
});

app.get("*",(req,res)=>res.sendFile(require("path").join(__dirname,"public","admin.html")));
const port=process.env.PORT||3000;
init().then(()=>app.listen(port,()=>console.log(`AAtopup admin running on ${port}`)))
.catch(e=>{console.error("Database initialization failed",e);process.exit(1);});
