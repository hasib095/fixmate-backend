import PDFDocument from "pdfkit";

export function createInvoicePdf(payment) {
  const amount = Number(payment.amount);
  const paidAt = new Date(payment.paidAt);
  if (!Number.isFinite(amount) || amount < 0 || !Number.isFinite(paidAt.getTime()))
    throw new Error("Invalid payment record for invoice");

  const bookingId = String(payment.bookingId).toUpperCase();
  const invoiceNumber = `FM-${bookingId}`;
  const currency = String(payment.currency || "").toUpperCase();
  if (!/^[A-Z]{3}$/.test(currency)) throw new Error("Invalid invoice currency");

  const document = new PDFDocument({
    size: "A4",
    margin: 52,
    info: { Title: `FixMate invoice ${invoiceNumber}`, Author: "FixMate" },
  });
  const chunks = [];
  const result = new Promise((resolve, reject) => {
    document.on("data", chunk => chunks.push(chunk));
    document.on("end", () => resolve(Buffer.concat(chunks)));
    document.on("error", reject);
  });

  document.fillColor("#172554").fontSize(24).text("FixMate");
  document.moveDown(0.25);
  document.fillColor("#475569").fontSize(11).text("PAID REPAIR INVOICE");
  document.moveDown(1.5);

  document.fillColor("#0f172a").fontSize(10)
    .text(`Invoice number: ${invoiceNumber}`)
    .text(`Payment date: ${new Intl.DateTimeFormat("en-US", {
      dateStyle: "medium",
      timeZone: "Asia/Dhaka",
    }).format(paidAt)}`);
  document.moveDown(1.5);

  document.fillColor("#172554").fontSize(13).text("Billed to");
  document.fillColor("#0f172a").fontSize(10)
    .text(payment.customerName)
    .text(payment.customerEmail);
  document.moveDown(1.5);

  document.fillColor("#172554").fontSize(13).text("Repair service");
  document.fillColor("#0f172a").fontSize(11).text(payment.serviceTitle);
  document.fillColor("#475569").fontSize(10).text(`Technician: ${payment.technicianName}`);
  document.moveDown(1);

  document.fillColor("#0f172a").fontSize(13)
    .text(`Total paid: ${currency} ${amount.toFixed(2)}`);
  document.moveDown(0.5);
  document.fillColor("#475569").fontSize(9)
    .text("Payment status: Paid")
    .text(`Stripe transaction: ${payment.transactionId}`)
    .text("Payment received through Stripe. This document confirms payment for the repair service listed above.");

  document.end();
  return result;
}
