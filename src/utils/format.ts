import type { LogStatus } from '../types';

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleTimeString([], {
    hour12: false,
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function formatCompactNumber(num: number): string {
  if (num >= 1_000_000) return `${(num / 1_000_000).toFixed(1)}M`;
  if (num >= 10_000) return `${(num / 1_000).toFixed(1)}k`;
  return num.toLocaleString();
}

export function getStatusDisplay(status: LogStatus): { label: string; className: string } {
  switch (status) {
    case 'allowed':
      return {
        label: 'Allowed',
        className: 'text-emerald-700 dark:text-emerald-400',
      };
    case 'awaiting_permission':
      return {
        label: 'Awaiting approval',
        className: 'text-amber-700 dark:text-amber-400 font-semibold',
      };
    case 'approved_once':
      return {
        label: 'Approved once',
        className: 'text-emerald-700 dark:text-emerald-400',
      };
    case 'approved_redacted':
      return {
        label: 'Sent redacted',
        className: 'text-sky-700 dark:text-sky-400',
      };
    case 'approved_session':
      return {
        label: 'Session allowed',
        className: 'text-emerald-700 dark:text-emerald-400',
      };
    case 'denied':
      return {
        label: 'Denied',
        className: 'text-red-700 dark:text-red-400 font-semibold',
      };
    case 'blocked':
      return {
        label: 'Blocked',
        className: 'text-red-700 dark:text-red-400 font-semibold',
      };
    case 'error':
      return {
        label: 'Error',
        className: 'text-red-700 dark:text-red-400',
      };
  }
}

export function copyToClipboard(text: string): Promise<boolean> {
  if (navigator.clipboard?.writeText) {
    return navigator.clipboard.writeText(text).then(() => true).catch(() => false);
  }
  return Promise.resolve(false);
}
