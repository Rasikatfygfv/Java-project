import { AlertTriangle, CheckCircle2, Clock, ShieldAlert, ShieldCheck, XCircle } from 'lucide-react';
import type { IndicatorSeverity, RiskLevel } from '../types';

export function RiskStatusLabel({ level }: { level: RiskLevel }) {
  if (level === 'HIGH') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-md border border-red-200 bg-red-50 px-2 py-0.5 text-xs font-semibold text-red-700 whitespace-nowrap">
        <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
        High Risk
      </span>
    );
  }
  if (level === 'MEDIUM') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-md border border-amber-200 bg-amber-50 px-2 py-0.5 text-xs font-semibold text-amber-800 whitespace-nowrap">
        <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
        Medium Risk
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 rounded-md border border-emerald-200 bg-emerald-50 px-2 py-0.5 text-xs font-semibold text-emerald-700 whitespace-nowrap">
      <ShieldCheck className="h-3.5 w-3.5 shrink-0" />
      Low Risk
    </span>
  );
}

export function SeverityLabel({ severity }: { severity: IndicatorSeverity }) {
  const styles: Record<IndicatorSeverity, string> = {
    CRITICAL: 'border-red-300 bg-red-900 text-white',
    HIGH: 'border-red-200 bg-red-600 text-white',
    MEDIUM: 'border-amber-200 bg-amber-600 text-white',
    LOW: 'border-slate-300 bg-slate-600 text-white',
  };
  return (
    <span className={`inline-flex items-center rounded px-2 py-0.5 text-xs font-semibold whitespace-nowrap ${styles[severity]}`}>
      {severity}
    </span>
  );
}

export function VerificationStatusLabel({ status }: { status: string }) {
  if (status === 'VERIFIED') {
    return (
      <span className="inline-flex items-center gap-1 rounded-md border border-emerald-200 bg-emerald-50 px-2 py-0.5 text-xs font-semibold text-emerald-700 whitespace-nowrap">
        <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
        Verified
      </span>
    );
  }
  if (status === 'CAUTION_ADVISED' || status === 'ACTION_TAKEN') {
    return (
      <span className="inline-flex items-center gap-1 rounded-md border border-red-200 bg-red-50 px-2 py-0.5 text-xs font-semibold text-red-700 whitespace-nowrap">
        <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
        {status === 'ACTION_TAKEN' ? 'Action Taken' : 'Caution Advised'}
      </span>
    );
  }
  if (status === 'FLAGGED_UNDER_REVIEW' || status === 'SUSPICIOUS_UNDER_REVIEW' || status === 'UNDER_REVIEW') {
    return (
      <span className="inline-flex items-center gap-1 rounded-md border border-amber-200 bg-amber-50 px-2 py-0.5 text-xs font-semibold text-amber-800 whitespace-nowrap">
        <Clock className="h-3.5 w-3.5 shrink-0" />
        Under Review
      </span>
    );
  }
  if (status === 'DISMISSED') {
    return (
      <span className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-slate-100 px-2 py-0.5 text-xs font-semibold text-slate-600 whitespace-nowrap">
        <XCircle className="h-3.5 w-3.5 shrink-0" />
        Dismissed
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-slate-100 px-2 py-0.5 text-xs font-semibold text-slate-700 whitespace-nowrap">
      {status === 'PENDING' ? 'Pending Review' : 'Unverified'}
    </span>
  );
}
