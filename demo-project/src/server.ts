import express, { Request, Response } from 'express';
import { requireAuth, requireRole } from './auth';
import { calculateInvoiceSummary, formatCurrency } from './billing';
import type { InvoiceRecord } from './db/schema';

const app = express();
app.use(express.json());

const sampleInvoices: InvoiceRecord[] = [
  {
    id: 'inv_1001',
    accountId: 'acct_northwind',
    subtotalCents: 14900,
    taxRateBps: 825,
    currency: 'USD',
    status: 'paid',
    issuedAt: '2026-11-01T09:00:00Z',
  },
  {
    id: 'inv_1002',
    accountId: 'acct_harbor',
    subtotalCents: 42000,
    taxRateBps: 825,
    currency: 'USD',
    status: 'open',
    issuedAt: '2026-12-10T14:30:00Z',
  },
];

app.get('/health', (_req: Request, res: Response) => {
  res.json({ status: 'ok', service: 'ledger-api' });
});

app.get('/api/invoices', requireAuth, (_req: Request, res: Response) => {
  const enriched = sampleInvoices.map((inv) => {
    const summary = calculateInvoiceSummary(inv.subtotalCents, inv.taxRateBps);
    return {
      ...inv,
      ...summary,
      formattedTotal: formatCurrency(summary.totalCents, inv.currency),
    };
  });
  res.json({ invoices: enriched });
});

app.get('/api/invoices/:id', requireAuth, (req: Request, res: Response) => {
  const found = sampleInvoices.find((inv) => inv.id === req.params.id);
  if (!found) {
    res.status(404).json({ error: 'Invoice not found', code: 'NOT_FOUND' });
    return;
  }
  const summary = calculateInvoiceSummary(found.subtotalCents, found.taxRateBps);
  res.json({
    invoice: found,
    summary,
    formattedTotal: formatCurrency(summary.totalCents, found.currency),
  });
});

app.post('/api/invoices/preview', requireAuth, requireRole('billing'), (req: Request, res: Response) => {
  const subtotalCents = Number(req.body?.subtotalCents ?? 0);
  const taxRateBps = Number(req.body?.taxRateBps ?? 0);
  if (!Number.isInteger(subtotalCents) || subtotalCents < 0) {
    res.status(400).json({ error: 'subtotalCents must be a non-negative integer', code: 'INVALID_AMOUNT' });
    return;
  }
  const summary = calculateInvoiceSummary(subtotalCents, taxRateBps);
  res.json({ summary, formattedTotal: formatCurrency(summary.totalCents, 'USD') });
});

const port = Number(process.env.PORT ?? 4040);
app.listen(port, '127.0.0.1', () => {
  console.log(`ledger-api listening on http://127.0.0.1:${port}`);
});
