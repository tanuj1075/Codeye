import React from 'react';
import { AlertCircle, Loader2, X } from 'lucide-react';

export const CodeEyeMark: React.FC<{ size?: number }> = ({ size = 24 }) => (
  <svg width={size} height={size} viewBox="0 0 36 36" fill="none" aria-hidden="true">
    <path
      d="M3 18C7.5 10.5 12.5 7.5 18 7.5C23.5 7.5 28.5 10.5 33 18C28.5 25.5 23.5 28.5 18 28.5C12.5 28.5 7.5 25.5 3 18Z"
      stroke="#F3F5EF"
      strokeWidth="1.5"
    />
    <path
      d="M10.5 18C10.5 13.86 13.86 10.5 18 10.5C22.14 10.5 25.5 13.86 25.5 18"
      stroke="#79C9A9"
      strokeWidth="1.4"
      strokeLinecap="round"
      strokeDasharray="6 3"
    />
    <circle cx="18" cy="18" r="2.6" fill="#C5F477" />
  </svg>
);

export const StatusBadge: React.FC<{ value: string; className?: string }> = ({ value, className = '' }) => {
  const upper = (value || 'INFO').toUpperCase();
  let tone = 'bg-surface-elevated border-outline text-text-secondary';

  if (['CRITICAL', 'FAILED', 'UNSIGNED', 'DENIED', 'ERR_SCHEMA', 'UNTRUSTED EGRESS', 'FLAGGED'].includes(upper)) {
    tone = 'bg-critical-tint border-critical/30 text-on-critical-tint';
  } else if (['HIGH', 'WARNING', 'DRIFT', 'DRIFT DETECTED', 'CHANGED', 'INVESTIGATING', 'MODIFIED', 'SELF-SIGNED', 'REVIEW REQUIRED', 'ELEVATED DRIFT', 'TRIAGED'].includes(upper)) {
    tone = 'bg-warning-tint border-warning/30 text-on-warning-tint';
  } else if (['VERIFIED', 'VALID', 'CONTAINED', 'RESOLVED', 'ALLOWLISTED', 'PARSED', 'COMPLETED', 'COMPLETE', 'SUCCESS', 'ENABLED', 'ACTIVE', 'LIVE'].includes(upper)) {
    tone = 'bg-secondary-tint border-secondary/30 text-on-secondary-tint';
  } else if (['ADDED', 'NEW INDICATOR', 'OPEN', 'RUNNING'].includes(upper)) {
    tone = 'bg-primary-tint border-primary/30 text-on-primary-tint';
  }

  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded-xs border font-mono text-mono-sm uppercase tracking-wide whitespace-nowrap ${tone} ${className}`}
    >
      {value}
    </span>
  );
};

export const CollectionModeBadge: React.FC<{ mode?: string }> = ({ mode = 'IMPORTED' }) => {
  const upper = mode.toUpperCase();
  const style =
    upper === 'DEMO'
      ? 'bg-surface border-outline text-text-secondary'
      : upper === 'LIVE'
      ? 'bg-primary-tint border-primary/30 text-primary'
      : 'bg-secondary-tint border-secondary/30 text-secondary';
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded-xs border font-mono text-mono-sm ${style}`}>
      {upper}
    </span>
  );
};

export const LoadingState: React.FC<{ label?: string }> = ({ label = 'Loading forensic records...' }) => (
  <div className="bg-surface border border-outline rounded p-8 flex items-center justify-center gap-3 text-text-secondary">
    <Loader2 className="w-4 h-4 animate-spin text-primary" />
    <span className="font-mono text-mono-sm">{label}</span>
  </div>
);

export const ErrorState: React.FC<{ message: string; onRetry?: () => void }> = ({ message, onRetry }) => (
  <div role="alert" className="bg-critical-tint border border-critical/40 rounded p-4 flex items-start justify-between gap-4">
    <div className="flex items-start gap-3">
      <AlertCircle className="w-4 h-4 text-critical mt-0.5 shrink-0" />
      <div>
        <p className="font-label text-label-lg text-on-critical-tint">Request failed</p>
        <p className="text-body-md text-text-secondary mt-0.5">{message}</p>
      </div>
    </div>
    {onRetry && (
      <button
        type="button"
        onClick={onRetry}
        className="px-3 py-1 rounded-sm bg-surface border border-outline text-label-sm font-label text-text-primary hover:border-text-secondary"
      >
        Retry
      </button>
    )}
  </div>
);

export const EmptyState: React.FC<{ title: string; description: string; action?: React.ReactNode }> = ({
  title,
  description,
  action,
}) => (
  <div className="bg-surface border border-outline rounded p-10 text-center flex flex-col items-center gap-2">
    <p className="font-headline text-headline-md text-text-primary">{title}</p>
    <p className="text-body-md text-text-secondary max-w-md">{description}</p>
    {action && <div className="mt-3">{action}</div>}
  </div>
);

export const Modal: React.FC<{
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  children: React.ReactNode;
}> = ({ open, onClose, title, subtitle, children }) => {
  if (!open) return null;
  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4"
      role="dialog"
      aria-modal="true"
    >
      <div className="bg-surface border border-outline rounded w-full max-w-lg max-h-[90vh] overflow-y-auto shadow-2xl">
        <div className="px-6 py-4 border-b border-outline flex items-start justify-between gap-4">
          <div>
            <h2 className="font-headline text-headline-md text-text-primary">{title}</h2>
            {subtitle && <p className="text-body-md text-text-secondary mt-0.5">{subtitle}</p>}
          </div>
          <button
            type="button"
            aria-label="Close modal"
            onClick={onClose}
            className="text-text-secondary hover:text-text-primary p-1"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
        <div className="p-6">{children}</div>
      </div>
    </div>
  );
};

export const BDFDisclaimerBanner: React.FC = () => (
  <div className="px-4 py-2.5 rounded-sm bg-surface-secondary border border-outline flex flex-wrap items-center justify-between gap-2">
    <span className="font-mono text-mono-sm text-text-secondary">
      ANALYTICAL NOTICE: BDF measures structural &amp; behavioural drift (0–100). It is NOT malware probability, virus percentage, or proof of malicious activity.
    </span>
    <span className="font-mono text-mono-sm text-secondary">STATIC READ-ONLY</span>
  </div>
);
