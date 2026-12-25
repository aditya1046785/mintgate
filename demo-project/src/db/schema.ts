export type InvoiceStatus = 'draft' | 'open' | 'paid' | 'void';

export interface AccountRecord {
  id: string;
  name: string;
  billingEmail: string;
  planTier: 'starter' | 'growth' | 'enterprise';
}

export interface InvoiceRecord {
  id: string;
  accountId: string;
  subtotalCents: number;
  taxRateBps: number;
  currency: 'USD' | 'EUR' | 'GBP';
  status: InvoiceStatus;
  issuedAt: string;
}
