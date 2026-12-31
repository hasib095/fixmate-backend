import assert from "node:assert/strict";
import test from "node:test";
import { createInvoicePdf } from "../invoice.js";

test("generates a downloadable PDF invoice for a paid payment record", async () => {
  const pdf = await createInvoicePdf({
    bookingId: "0123456789abcdef01234567",
    customerName: "A Customer",
    customerEmail: "customer@example.com",
    technicianName: "A Technician",
    serviceTitle: "Laptop repair",
    amount: 125.5,
    currency: "usd",
    transactionId: "pi_test",
    paidAt: new Date("2026-12-31T12:00:00.000Z"),
  });

  assert.equal(pdf.subarray(0, 5).toString(), "%PDF-");
  assert.ok(pdf.includes(Buffer.from("%%EOF")));
});
