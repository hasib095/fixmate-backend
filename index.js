import "dotenv/config";
import express from "express";
import cors from "cors";
import Stripe from "stripe";
import { createInvoicePdf } from "./invoice.js";
import { MongoClient, ObjectId } from "mongodb";
import { createRemoteJWKSet, jwtVerify, errors } from "jose";

const E = process.env;
const requiredEnv = ["MONGODB_URI","MONGODB_DATABASE","FRONTEND_URL","AUTH_ISSUER","AUTH_AUDIENCE","AUTH_JWKS_URL"];
const missingEnv = requiredEnv.filter(k => !E[k]?.trim());
if (missingEnv.length)
  throw new Error(`Missing required environment variables: ${missingEnv.join(", ")}. Create .env from .env.example and set real values.`);

const stripeSecretKey = E.STRIPE_SECRET_KEY?.trim() || "";
const stripeSecretKeyIsValid = /^sk_(test|live)_/.test(stripeSecretKey);
const stripeWebhookSecret = E.STRIPE_WEBHOOK_SECRET?.trim() || "";
const stripe = stripeSecretKeyIsValid ? new Stripe(stripeSecretKey) : null;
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
  if (!stripeSecretKey) throw fail(503, "Payments are unavailable: set STRIPE_SECRET_KEY in server/.env.");
  if (!stripeSecretKeyIsValid) throw fail(503, "Invalid STRIPE_SECRET_KEY format. Use a Stripe sk_test_... or sk_live_... secret key in server/.env, then restart the backend.");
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
  if (!stripeWebhookSecret)
    throw fail(503, "Payments are unavailable: STRIPE_WEBHOOK_SECRET is not configured");
  if (!/^whsec_/.test(stripeWebhookSecret))
    throw fail(503, "Invalid STRIPE_WEBHOOK_SECRET format. Use the webhook signing secret beginning with whsec_ in server/.env.");
  let event;
  try { event = stripeClient.webhooks.constructEvent(req.body, req.headers["stripe-signature"], stripeWebhookSecret); }
  catch { throw fail(400, "Invalid signature"); }
  if (["checkout.session.completed","checkout.session.async_payment_succeeded"].includes(event.type)
    && event.data.object.payment_status === "paid") await finalize(event.data.object.id);
  res.json({ received: true });
});
app.use(express.json());

const visible = { approvalStatus: "approved", isAvailable: true };
const CATEGORIES = ["Smartphone","Laptop & PC","AC","Refrigerator","TV","Washing Machine","Electrical"];
const MODES = ["Home Visit","Shop Drop-off"];
const ACTIVE_BOOKING_STATUSES = ["requested","accepted","in-progress"];

function serviceFields(body, user) {
  if (!CATEGORIES.includes(body.category) || !MODES.includes(body.serviceMode))
    throw fail(400, "Invalid category or mode");
  return {
    title: text(body.title, "title", 3, 120),
    category: body.category,
    serviceMode: body.serviceMode,
    description: text(body.description, "description", 20),
    image: text(body.image, "image"),
    basePrice: money(body.basePrice),
    estimatedDuration: text(body.estimatedDuration, "duration"),
    serviceArea: text(body.serviceArea, "area"),
    technicianName: user.name,
    technicianEmail: user.email,
  };
}

async function addTechnicianImages(records) {
  const emails = [...new Set(records.map(record => record.technicianEmail).filter(Boolean))];
  if (!emails.length) return records.map(record => ({ ...record, technicianImage: null }));
  const technicians = await users.find(
    { role: "technician", email: { $in: emails } },
    { projection: { email: 1, image: 1 } },
  ).toArray();
  const images = new Map(technicians.map(technician => [technician.email, technician.image || null]));
  return records.map(record => ({ ...record, technicianImage: images.get(record.technicianEmail) || null }));
}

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
  const s = await services.findOne({ _id: oid(req.params.id), ...visible });
  if (!s) throw fail(404, "Service not found");
  const [serviceWithImage] = await addTechnicianImages([s]);
  const publicService = { ...serviceWithImage };
  delete publicService.technicianEmail;
  ok(res, publicService);
});
app.post("/api/services", auth("technician"), async (req, res) => {
  const doc = { ...serviceFields(req.body ?? {}, req.user),
    approvalStatus: "pending", isAvailable: true, createdAt: new Date() };
  await services.insertOne(doc);
  ok(res, doc, 201);
});
app.get("/api/technician/services", auth("technician"), async (req, res) =>
  ok(res, await services.find({ technicianEmail: req.user.email }).sort({ createdAt: -1 }).toArray()));
app.put("/api/technician/services/:id", auth("technician"), async (req, res) => {
  const _id = oid(req.params.id);
  const fields = serviceFields(req.body ?? {}, req.user);
  const r = await services.updateOne(
    { _id, technicianEmail: req.user.email },
    { $set: { ...fields, approvalStatus: "pending", updatedAt: new Date() } },
  );
  if (!r.matchedCount) throw fail(404, "Service not found");
  ok(res, { ...fields, approvalStatus: "pending" });
});
app.delete("/api/technician/services/:id", auth("technician"), async (req, res) => {
  const _id = oid(req.params.id);
  const serviceId = String(_id);
  const service = await services.findOne({ _id, technicianEmail: req.user.email }, { projection: { _id: 1 } });
  if (!service) throw fail(404, "Service not found");
  if (await bookings.findOne({ serviceId, status: { $in: ACTIVE_BOOKING_STATUSES } }, { projection: { _id: 1 } }))
    throw fail(409, "Cannot delete a service with active booking requests");
  await services.deleteOne({ _id, technicianEmail: req.user.email });
  ok(res, { deleted: true });
});
app.patch("/api/technician/services/:id/availability", auth("technician"), async (req, res) => {
  const { isAvailable } = req.body ?? {};
  if (typeof isAvailable !== "boolean") throw fail(400, "Invalid availability");
  const _id = oid(req.params.id);
  const filter = { _id, technicianEmail: req.user.email };
  if (isAvailable) filter.approvalStatus = "approved";
  const r = await services.updateOne(filter, { $set: { isAvailable } });
  if (!r.matchedCount) {
    if (!(await services.findOne({ _id, technicianEmail: req.user.email }, { projection: { _id: 1 } })))
      throw fail(404, "Service not found");
    throw fail(409, "Only approved services can be published");
  }
  ok(res, { isAvailable });
});
app.get("/api/admin/services", auth("admin"), async (req, res) =>
  ok(res, await services.find().sort({ approvalStatus: -1, createdAt: -1 }).toArray()));
app.patch("/api/admin/services/:id/approval", auth("admin"), async (req, res) => {
  const status = req.body?.approvalStatus;
  if (!["approved","rejected"].includes(status)) throw fail(400, "Invalid status");
  const r = await services.updateOne({ _id: oid(req.params.id) }, { $set: { approvalStatus: status } });
  if (!r.matchedCount) throw fail(404, "Service not found");
  ok(res, { approvalStatus: status });
});
app.patch("/api/admin/services/:id/availability", auth("admin"), async (req, res) => {
  const { isAvailable } = req.body ?? {};
  if (typeof isAvailable !== "boolean") throw fail(400, "Invalid availability");
  const _id = oid(req.params.id);
  const filter = { _id };
  if (isAvailable) filter.approvalStatus = "approved";
  const r = await services.updateOne(filter, { $set: { isAvailable } });
  if (!r.matchedCount) {
    if (!(await services.findOne({ _id }, { projection: { _id: 1 } }))) throw fail(404, "Service not found");
    throw fail(409, "Only approved services can be published");
  }
  ok(res, { isAvailable });
});
app.get("/api/admin/stats", auth("admin"), async (req, res) => {
  const [totalUsers, totalTechnicians, pendingServices] = await Promise.all([
    users.countDocuments({}),
    users.countDocuments({ role: "technician" }),
    services.countDocuments({ approvalStatus: "pending" }),
  ]);
  ok(res, { totalUsers, totalTechnicians, pendingServices });
});
app.get("/api/admin/users", auth("admin"), async (req, res) =>
  ok(res, await users.find({}, {
    projection: { name: 1, email: 1, role: 1, image: 1, createdAt: 1 },
  }).sort({ createdAt: -1 }).toArray()));
app.patch("/api/admin/users/:id/role", auth("admin"), async (req, res) => {
  const _id = oid(req.params.id);
  if (String(req.user._id) === String(_id)) throw fail(409, "You cannot change your own role");
  const { role } = req.body ?? {};
  if (!["customer","technician","admin"].includes(role)) throw fail(400, "Invalid role");
  const r = await users.updateOne({ _id }, { $set: { role } });
  if (!r.matchedCount) throw fail(404, "User not found");
  ok(res, { role });
});
app.get("/api/admin/bookings", auth("admin"), async (req, res) =>
  ok(res, await bookings.find().sort({ createdAt: -1 }).toArray()));
app.get("/api/admin/payments", auth("admin"), async (req, res) => {
  const [rows, revenue] = await Promise.all([
    payments.find().sort({ paidAt: -1 }).toArray(),
    payments.aggregate([{ $group: { _id: null, total: { $sum: "$amount" } } }]).toArray(),
  ]);
  ok(res, { payments: rows, totalRevenue: revenue[0]?.total ?? 0 });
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
app.get("/api/bookings/my", auth("customer"), async (req, res) => {
  const rows = await bookings.find({ customerEmail: req.user.email }).sort({ createdAt: -1 }).limit(100).toArray();
  ok(res, await addTechnicianImages(rows));
});
app.get("/api/bookings/technician", auth("technician"), async (req, res) =>
  ok(res, await bookings.find({ technicianEmail: req.user.email }).sort({ createdAt: -1 }).limit(100).toArray()));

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
app.get("/api/payments/my", auth("customer"), async (req, res) =>
  ok(res, await payments.find({ customerEmail: req.user.email }).sort({ paidAt: -1 }).toArray()));
app.get("/api/payments/:bookingId/invoice", auth("customer"), async (req, res) => {
  const bookingId = String(oid(req.params.bookingId));
  const payment = await payments.findOne({
    bookingId, customerEmail: req.user.email, paymentStatus: "paid",
  });
  if (!payment) throw fail(404, "Paid invoice not found");
  const invoice = await createInvoicePdf(payment);
  res.set({
    "Content-Type": "application/pdf",
    "Content-Disposition": `attachment; filename="fixmate-invoice-${bookingId}.pdf"`,
    "Cache-Control": "private, no-store",
  });
  res.send(invoice);
});

app.use((err, req, res, next) => {
  const status = err.status || err.statusCode || 500;
  if (status >= 500) console.error(err);
  res.status(status).json({ success: false, message: status >= 500 ? "Server error" : err.message });
});
if (!E.VERCEL) app.listen(E.PORT || 5000);
export default app;
