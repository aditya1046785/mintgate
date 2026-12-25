import type { NextFunction, Request, Response } from 'express';

export type UserRole = 'viewer' | 'billing' | 'admin';

export interface AuthenticatedSession {
  userId: string;
  role: UserRole;
  accountId: string;
}

declare global {
  namespace Express {
    interface Request {
      session?: AuthenticatedSession;
    }
  }
}

export function extractBearerToken(headerValue: string | undefined): string | null {
  if (!headerValue) return null;
  const parts = headerValue.trim().split(/\s+/);
  if (parts.length !== 2 || parts[0].toLowerCase() !== 'bearer') {
    return null;
  }
  return parts[1].length > 0 ? parts[1] : null;
}

export function requireAuth(req: Request, res: Response, next: NextFunction): void {
  const token = extractBearerToken(req.headers.authorization);
  if (!token) {
    res.status(401).json({ error: 'Missing bearer token', code: 'UNAUTHORIZED' });
    return;
  }

  // Demo parser only; replace with signed JWT verification in production.
  const role: UserRole = token.startsWith('admin:') ? 'admin' : token.startsWith('billing:') ? 'billing' : 'viewer';
  req.session = {
    userId: 'usr_demo',
    role,
    accountId: 'acct_northwind',
  };
  next();
}

export function requireRole(minimumRole: UserRole) {
  const rank: Record<UserRole, number> = { viewer: 1, billing: 2, admin: 3 };
  return (req: Request, res: Response, next: NextFunction): void => {
    if (!req.session) {
      res.status(401).json({ error: 'Authentication required', code: 'UNAUTHORIZED' });
      return;
    }
    if (rank[req.session.role] < rank[minimumRole]) {
      res.status(403).json({ error: 'Insufficient role permissions', code: 'FORBIDDEN' });
      return;
    }
    next();
  };
}
