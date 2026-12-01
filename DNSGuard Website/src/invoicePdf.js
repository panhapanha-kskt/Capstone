function safePdfText(value) {
  return String(value ?? "")
    .normalize("NFKD")
    .replace(/[^\x20-\x7E]/g, "?")
    .replace(/([\\()])/g, "\\$1")
    .slice(0, 100);
}

export function createDemoInvoicePdf(invoice) {
  const amount = new Intl.NumberFormat("en-US", {
    style: "currency",
    currency: invoice.currency || "USD",
  }).format((Number(invoice.amountCents) || 0) / 100);
  const rows = [
    "DNSGuard Demo Invoice",
    `Invoice: ${invoice.invoiceNumber || invoice.id || "N/A"}`,
    `Date: ${invoice.createdAt?.toDate?.().toLocaleDateString?.() || "Demo date"}`,
    `Organization: ${invoice.billingDetails?.companyName || "Demo organization"}`,
    `Contact: ${invoice.billingDetails?.contactName || "Demo contact"}`,
    `Plan: ${invoice.planName || "DNSGuard demo plan"}`,
    `Billing period: ${invoice.interval || "monthly"}`,
    `Total: ${amount}`,
    "Payment status: Demo only - no real payment",
  ];

  const body = [
    "BT /F1 20 Tf 55 735 Td (DNSGuard Demo Invoice) Tj ET",
    "BT /F1 10 Tf 55 710 Td (DEMO - NOT A REAL INVOICE) Tj ET",
    ...rows.slice(1).map((row, index) =>
      `BT /F1 12 Tf 55 ${675 - index * 27} Td (${safePdfText(row)}) Tj ET`,
    ),
    "q 0.9 g BT /F1 36 Tf 0.707 0.707 -0.707 0.707 100 300 Tm (DEMO - NOT A REAL INVOICE) Tj ET Q",
  ].join("\n");

  const objects = [
    "<< /Type /Catalog /Pages 2 0 R >>",
    "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
    `<< /Length ${body.length} >>\nstream\n${body}\nendstream`,
    "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
  ];

  let document = "%PDF-1.4\n";
  const offsets = [0];
  for (let index = 0; index < objects.length; index += 1) {
    offsets.push(document.length);
    document += `${index + 1} 0 obj\n${objects[index]}\nendobj\n`;
  }
  const xrefOffset = document.length;
  document += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (const offset of offsets.slice(1)) {
    document += `${String(offset).padStart(10, "0")} 00000 n \n`;
  }
  document += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF`;
  return new Blob([document], { type: "application/pdf" });
}
