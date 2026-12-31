import "dotenv/config";
import express from "express";
import cors from "cors";
import Stripe from "stripe";
import { MongoClient, ObjectId } from "mongodb";
import { createRemoteJWKSet, jwtVerify, errors } from "jose";

const E = process.env;
const requiredEnv = ["MONGODB_URI","MONGODB_DATABASE","FRONTEND_URL","AUTH_ISSUER","AUTH_AUDIENCE","AUTH_JWKS_URL"];
const missingEnv = requiredEnv.filter(k => !E[k]?.trim());
if (missingEnv.length)
  throw new Error(`Missing required environment variables: ${missingEnv.join(", ")}. Create .env from .env.example and set real values.`);

const stripe = E.STRIPE_SECRET_KEY?.trim() ? new Stripe(E.STRIPE_SECRET_KEY) : null;
const client = new MongoClient(E.MONGODB_URI);
const db = client.db(E.MONGODB_DATABASE);
const [users, services, bookings, payments] = ["user","services","bookings","payments"].map(n => db.collection(n));

let ready;
const connect = () => (ready ??= (async () => {
  await client.connect();
  await Promise.all([
    services.createIndex({ approvalStatus: 1, isAvailable: 1, createdAt: -1 }),
    services.createIndex({ technicianEmail: 1 }),
    bookings.createIndex({ customerEmail: 1 }),
    bookings.createIndex({ technicianEmail: 1 }),
    bookings.createIndex({ customerEmail: 1, serviceId: 1 }, { unique: true,
      partialFilterExpression: { status: { $in: ["requested","accepted","in-progress"] } } }),
    ...["bookingId","stripeSessionId","transactionId"].map(k => payments.createIndex({ [k]: 1 }, { unique: true })),
  ]);
})().catch(e => { ready = undefined; throw e; }));

const fail = (status, message) => Object.assign(new Error(message), { status });
const requireStripe = () => {
  if (!stripe) throw fail(503, "Payments are unavailable: STRIPE_SECRET_KEY is not configured");
  return stripe;
};
const oid = v => { if (!ObjectId.isValid(v)) throw fail(400, "Invalid id"); return new ObjectId(v); };
const text = (v, name, min = 1, max = 2000) => {
  if (typeof v !== "string" || v.trim().length < min || v.length > max) throw fail(400, `Invalid ${name}`);
  return v.trim();
};
const money = v => {
  if (typeof v !== "number" || !(v >= 0.5 && v <= 100000) || Math.abs(v * 100 - Math.round(v * 100)) > 1e-6) throw fail(400, "Invalid amount");
  return v;
};
const ok = (res, data, status = 200) => res.status(status).json({ success: true, data });

const JWKS = createRemoteJWKSet(new URL(E.AUTH_JWKS_URL));
const auth = (...roles) => async (req, res, next) => {
  const token = req.headers.authorization?.match(/^Bearer (.+)$/)?.[1];
  if (!token) throw fail(401, "Authentication required");
  let payload;
  try {
    ({ payload } = await jwtVerify(token, JWKS, { issuer: E.AUTH_ISSUER, audience: E.AUTH_AUDIENCE,
      algorithms: [E.AUTH_JWT_ALGORITHM || "EdDSA"], requiredClaims: ["sub","exp"] }));
  } catch (e) {
    if (e instanceof errors.JWKSTimeout || !(e instanceof errors.JOSEError)) throw fail(503, "Auth service unavailable");
    throw fail(401, "Invalid or expired token");
  }
  const user = await users.findOne({ _id: ObjectId.isValid(payload.sub) ? new ObjectId(payload.sub) : payload.sub });
  if (!user) throw fail(401, "User not found");
  if (roles.length && !roles.includes(user.role)) throw fail(403, "Forbidden");
  req.user = user;
  next();
};

async function finalize(sessionId) {
  const s = await requireStripe().checkout.sessions.retrieve(sessionId);
  if (s.mode !== "payment" || s.payment_status !== "paid") throw fail(409, "Payment not completed");
  const _id = oid(s.metadata?.bookingId);
  const tx = client.startSession();
  try {
    return await tx.withTransaction(async () => {
      const b = await bookings.findOne({ _id }, { session: tx });
      if (!b || b.status !== "completed" || s.currency !== "usd" || s.amount_total !== Math.round(b.finalAmount * 100)
        || s.metadata.customerEmail !== b.customerEmail || !s.payment_intent) throw fail(409, "Payment mismatch");
      const prior = await payments.findOne({ bookingId: String(_id) }, { session: tx });
      if (prior) {
        if (prior.stripeSessionId !== s.id) // second real charge: keep evidence for manual reconciliation
          await bookings.updateOne({ _id }, { $addToSet: { duplicateSessions: s.id } }, { session: tx });
        return prior;
      }
      const p = { bookingId: String(_id), serviceTitle: b.serviceTitle, customerName: b.customerName,
        customerEmail: b.customerEmail, technicianName: b.technicianName, technicianEmail: b.technicianEmail,
        amount: b.finalAmount, currency: "usd", transactionId: String(s.payment_intent),
        stripeSessionId: s.id, paymentStatus: "paid", paidAt: new Date() };
      await payments.insertOne(p, { session: tx });
      await bookings.updateOne({ _id }, { $set: { paymentStatus: "paid" } }, { session: tx });
      return p;
    });
  } finally { await tx.endSession(); }
}

const app = express();
app.use(cors({ origin: E.FRONTEND_URL }));
app.use(async (req, res, next) => { await connect(); next(); });
app.post("/api/payments/webhook", express.raw({ type: "application/json" }), async (req, res) => {
  const stripeClient = requireStripe();
  if (!E.STRIPE_WEBHOOK_SECRET?.trim())
    throw fail(503, "Payments are unavailable: STRIPE_WEBHOOK_SECRET is not configured");
  let event;
  try { event = stripeClient.webhooks.constructEvent(req.body, req.headers["stripe-signature"], E.STRIPE_WEBHOOK_SECRET); }
  catch { throw fail(400, "Invalid signature"); }
  if (["checkout.session.completed","checkout.session.async_payment_succeeded"].includes(event.type)
    && event.data.object.payment_status === "paid") await finalize(event.data.object.id);
  res.json({ received: true });
});
app.use(express.json());

const visible = { approvalStatus: "approved", isAvailable: true };
const CATEGORIES = ["Smartphone","Laptop & PC","AC","Refrigerator","TV","Washing Machine","Electrical"];
const MODES = ["Home Visit","Shop Drop-off"];

app.get("/api/health", (req, res) => ok(res, "ok"));
app.get("/api/services", async (req, res) => {
  const { search, category, mode, sort } = req.query;
  const page = Math.max(1, parseInt(req.query.page) || 1), limit = Math.min(24, Math.max(1, parseInt(req.query.limit) || 12));
  const q = { ...visible };
  if (CATEGORIES.includes(category)) q.category = category;
  if (MODES.includes(mode)) q.serviceMode = mode;
  if (typeof search === "string" && search) {
    const rx = new RegExp(search.slice(0, 60).replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "i");
    q.$or = [{ title: rx }, { category: rx }];
  }
  const order = sort === "price-asc" ? { basePrice: 1 } : sort === "price-desc" ? { basePrice: -1 } : { createdAt: -1 };
  const [data, total] = await Promise.all([
    services.find(q, { projection: { technicianEmail: 0 } }).sort(order).skip((page - 1) * limit).limit(limit).toArray(),
    services.countDocuments(q)]);
  res.json({ success: true, data, pagination: { page, limit, total, totalPages: Math.ceil(total / limit) } });
});
app.get("/api/services/:id", async (req, res) => {
  const s = await services.findOne({ _id: oid(req.params.id), ...visible }, { projection: { technicianEmail: 0 } });
  if (!s) throw fail(404, "Service not found");
  ok(res, s);
});
app.post("/api/services", auth("technician"), async (req, res) => {
  const b = req.body ?? {};
  if (!CATEGORIES.includes(b.category) || !MODES.includes(b.serviceMode)) throw fail(400, "Invalid category or mode");
  const doc = { title: text(b.title, "title", 3, 120), category: b.category, serviceMode: b.serviceMode,
    description: text(b.description, "description", 20), image: text(b.image, "image"), basePrice: money(b.basePrice),
    estimatedDuration: text(b.estimatedDuration, "duration"), serviceArea: text(b.serviceArea, "area"),
    technicianName: req.user.name, technicianEmail: req.user.email,
    approvalStatus: "pending", isAvailable: true, createdAt: new Date() };
  await services.insertOne(doc);
  ok(res, doc, 201);
});
app.get("/api/admin/services", auth("admin"), async (req, res) =>
  ok(res, await services.find().sort({ approvalStatus: -1, createdAt: -1 }).limit(100).toArray()));
app.patch("/api/admin/services/:id/approval", auth("admin"), async (req, res) => {
  const status = req.body?.approvalStatus;
  if (!["approved","rejected"].includes(status)) throw fail(400, "Invalid status");
  const r = await services.updateOne({ _id: oid(req.params.id) }, { $set: { approvalStatus: status } });
  if (!r.matchedCount) throw fail(404, "Service not found");
  ok(res, { approvalStatus: status });
});

app.post("/api/bookings", auth("customer"), async (req, res) => {
  const b = req.body ?? {}, u = req.user;
  const s = await services.findOne({ _id: oid(b.serviceId), ...visible });
  if (!s || !(await users.findOne({ email: s.technicianEmail, role: "technician" }))) throw fail(404, "Service unavailable");
  const today = new Intl.DateTimeFormat("en-CA", { timeZone: "Asia/Dhaka" }).format(new Date());
  if (!/^\d{4}-\d{2}-\d{2}$/.test(b.preferredDate) || Number.isNaN(Date.parse(b.preferredDate)) || b.preferredDate < today) throw fail(400, "Invalid date");
  const now = new Date();
  const doc = { serviceId: String(s._id), serviceTitle: s.title, serviceImage: s.image, category: s.category,
    serviceMode: s.serviceMode, basePrice: s.basePrice, technicianName: s.technicianName, technicianEmail: s.technicianEmail,
    customerName: u.name, customerEmail: u.email, customerPhone: text(b.phone, "phone", 6, 20),
    address: text(b.address, "address", 5, 300), preferredDate: new Date(b.preferredDate),
    problemDescription: text(b.problemDescription, "description", 20), status: "requested",
    finalAmount: s.basePrice, paymentStatus: "unpaid", createdAt: now, statusHistory: [{ status: "requested", changedAt: now }] };
  try { await bookings.insertOne(doc); }
  catch (e) { if (e.code === 11000) throw fail(409, "You already have an active request for this service."); throw e; }
  ok(res, doc, 201);
});
for (const [path, role, field] of [["my","customer","customerEmail"],["technician","technician","technicianEmail"]])
  app.get(`/api/bookings/${path}`, auth(role), async (req, res) =>
    ok(res, await bookings.find({ [field]: req.user.email }).sort({ createdAt: -1 }).limit(100).toArray()));

async function move(req, field, from, status, extra = {}) {
  const r = await bookings.findOneAndUpdate({ _id: oid(req.params.id), [field]: req.user.email, status: from },
    { $set: { status, ...extra }, $push: { statusHistory: { status, changedAt: new Date() } } }, { returnDocument: "after" });
  if (!r) throw fail(409, "Transition not allowed");
  return r;
}
app.patch("/api/bookings/:id/cancel", auth("customer"), async (req, res) =>
  ok(res, await move(req, "customerEmail", "requested", "cancelled")));
const FROM = { accepted: "requested", rejected: "requested", "in-progress": "accepted", completed: "in-progress" };
app.patch("/api/bookings/:id/status", auth("technician"), async (req, res) => {
  const { status, finalAmount } = req.body ?? {};
  if (!Object.hasOwn(FROM, status)) throw fail(400, "Invalid status");
  const extra = status === "completed" ? { finalAmount: money(finalAmount), completedAt: new Date() } : {};
  ok(res, await move(req, "technicianEmail", FROM[status], status, extra));
});

app.post("/api/payments/create-checkout-session", auth("customer"), async (req, res) => {
  const stripeClient = requireStripe();
  const b = await bookings.findOne({ _id: oid(req.body?.bookingId), customerEmail: req.user.email });
  if (!b) throw fail(404, "Booking not found");
  if (b.status !== "completed" || b.paymentStatus !== "unpaid") throw fail(409, "Booking is not payable");
  if (b.checkoutSessionId) {
    const old = await stripeClient.checkout.sessions.retrieve(b.checkoutSessionId);
    if (old.status === "open") return ok(res, { url: old.url });
    if (old.payment_status === "paid") { await finalize(old.id); throw fail(409, "Already paid"); }
  }
  const s = await stripeClient.checkout.sessions.create({
    mode: "payment", customer_email: req.user.email,
    line_items: [{ quantity: 1, price_data: { currency: "usd", unit_amount: Math.round(b.finalAmount * 100), product_data: { name: b.serviceTitle } } }],
    metadata: { bookingId: String(b._id), customerEmail: b.customerEmail },
    success_url: `${E.FRONTEND_URL}/payment/success?session_id={CHECKOUT_SESSION_ID}`,
    cancel_url: `${E.FRONTEND_URL}/payment/cancel`,
  }, { idempotencyKey: `pay-${b._id}-${b.checkoutSessionId ?? "first"}` });
  await bookings.updateOne({ _id: b._id }, { $set: { checkoutSessionId: s.id } });
  ok(res, { url: s.url });
});
app.get("/api/payments/verify", auth("customer"), async (req, res) => {
  const s = await requireStripe().checkout.sessions.retrieve(text(req.query.session_id, "session"));
  if (s.metadata?.customerEmail !== req.user.email) throw fail(403, "Forbidden");
  ok(res, await finalize(s.id));
});

app.use((err, req, res, next) => {
  const status = err.status || err.statusCode || 500;
  if (status >= 500) console.error(err);
  res.status(status).json({ success: false, message: status >= 500 ? "Server error" : err.message });
});
if (!E.VERCEL) app.listen(E.PORT || 5000);
export default app;
