export interface InvoiceSummary {
  subtotalCents: number;
  taxCents: number;
  totalCents: number;
  effectiveTaxPercent: number;
}

export function calculateInvoiceSummary(subtotalCents: number, taxRateBps: number): InvoiceSummary {
  const safeSubtotal = Math.max(0, Math.round(subtotalCents));
  const safeBps = Math.max(0, Math.min(5000, Math.round(taxRateBps)));
  const taxCents = Math.round((safeSubtotal * safeBps) / 10000);
  const totalCents = safeSubtotal + taxCents;

  return {
    subtotalCents: safeSubtotal,
    taxCents,
    totalCents,
    effectiveTaxPercent: Number((safeBps / 100).toFixed(2)),
  };
}

export function calculateProration(
  monthlyRateCents: number,
  remainingDays: number,
  daysInMonth: number
): number {
  if (daysInMonth <= 0 || remainingDays <= 0) return 0;
  const clamped = Math.min(remainingDays, daysInMonth);
  return Math.round((monthlyRateCents * clamped) / daysInMonth);
}

export function formatCurrency(amountCents: number, currency: 'USD' | 'EUR' | 'GBP'): string {
  const value = amountCents / 100;
  return new Intl.NumberFormat('en-US', {
    style: 'currency',
    currency,
  }).format(value);
}
