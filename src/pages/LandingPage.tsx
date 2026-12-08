import { useEffect, useState } from 'react';
import { ArrowRight, Building2, FileSearch, ShieldAlert, ShieldCheck, AlertTriangle } from 'lucide-react';
import { apiFetch } from '../api/client';
import type { PageRoute, UserProfile } from '../types';

interface PublicStats {
  totalAnalyses: number;
  trackedCompanies: number;
  activeDetectionRules: number;
  communityReports: number;
}

interface LandingPageProps {
  user: UserProfile | null;
  onNavigate: (page: PageRoute) => void;
}

export function LandingPage({ user, onNavigate }: LandingPageProps) {
  const [stats, setStats] = useState<PublicStats | null>(null);
  const [imgFailed, setImgFailed] = useState(false);

  useEffect(() => {
    apiFetch<PublicStats>('/api/public/stats')
      .then(setStats)
      .catch(() => setStats(null));
  }, []);

  return (
    <div>
      {/* Hero Section */}
      <section className="bg-[#0B1F3A] text-white border-b border-slate-800">
        <div className="max-w-7xl mx-auto px-6 py-16 lg:py-20 grid lg:grid-cols-12 gap-10 items-stretch">
          <div className="lg:col-span-7 flex flex-col justify-center">
            <p className="text-sm font-semibold text-blue-300 mb-3">
              Transparent 12-Rule Recruitment Risk Engine
            </p>
            <h1 className="text-4xl lg:text-5xl font-bold tracking-tight leading-tight text-white [text-wrap:balance] max-w-2xl">
              Verify Job Offers Before You Share Money or Personal Data
            </h1>
            <p className="mt-5 text-base lg:text-lg text-slate-300 leading-relaxed max-w-xl">
              Evaluate suspicious job postings, recruiter email domains, compensation claims, and application links. Receive an explainable 0 to 100 risk score, warning sign breakdown, and downloadable PDF safety reports.
            </p>
            <div className="mt-8 flex flex-wrap items-center gap-4">
              <button
                type="button"
                onClick={() => onNavigate(user ? 'analyze' : 'register')}
                className="inline-flex items-center gap-2 px-6 py-3 text-sm font-semibold bg-blue-600 hover:bg-blue-700 text-white rounded-lg transition-colors cursor-pointer"
              >
                <FileSearch className="h-4 w-4" />
                <span>{user ? 'Analyze a Job Posting' : 'Start Free Job Check'}</span>
                <ArrowRight className="h-4 w-4" />
              </button>
              <button
                type="button"
                onClick={() => onNavigate('companies')}
                className="inline-flex items-center gap-2 px-6 py-3 text-sm font-semibold bg-[#132E52] hover:bg-[#1E3A5F] text-white border border-slate-700 rounded-lg transition-colors cursor-pointer"
              >
                <Building2 className="h-4 w-4" />
                <span>Search Company Directory</span>
              </button>
            </div>
            <p className="mt-6 text-xs text-slate-400 max-w-xl">
              Notice: JobShield produces automated risk assessments for preventive awareness, not definitive legal verification.
            </p>
          </div>

          <div className="lg:col-span-5 flex">
            <div className="w-full rounded-xl overflow-hidden border border-slate-700 bg-[#061326] min-h-[300px] flex items-center justify-center">
              {!imgFailed ? (
                <img
                  src="/src/assets/images/hero_job_verification_1796635257905.jpg"
                  alt="Cybersecurity analyst inspecting recruitment verification charts and employer records"
                  referrerPolicy="no-referrer"
                  onError={() => setImgFailed(true)}
                  className="w-full h-full object-cover"
                />
              ) : (
                <div className="p-8 text-center">
                  <ShieldCheck className="h-12 w-12 text-blue-400 mx-auto mb-3" />
                  <p className="text-sm font-semibold text-white">Recruitment Verification Console</p>
                  <p className="text-xs text-slate-400 mt-1">12-Rule Fraud Scoring &amp; Domain Inspection</p>
                </div>
              )}
            </div>
          </div>
        </div>
      </section>

      {/* Full-width 4-Column KPI Strip */}
      <section className="bg-white border-b border-slate-200">
        <div className="max-w-7xl mx-auto px-6 py-8 grid grid-cols-2 lg:grid-cols-4 gap-6">
          <div className="p-4 border border-slate-200 rounded-xl">
            <p className="text-xs font-medium text-slate-500">Jobs Analyzed</p>
            <p className="mt-1 text-3xl font-bold font-mono tabular-nums text-[#0B1F3A]">
              {stats ? stats.totalAnalyses : '—'}
            </p>
          </div>
          <div className="p-4 border border-slate-200 rounded-xl">
            <p className="text-xs font-medium text-slate-500">Active Detection Rules</p>
            <p className="mt-1 text-3xl font-bold font-mono tabular-nums text-[#0B1F3A]">
              {stats ? stats.activeDetectionRules : '12'}
            </p>
          </div>
          <div className="p-4 border border-slate-200 rounded-xl">
            <p className="text-xs font-medium text-slate-500">Tracked Companies</p>
            <p className="mt-1 text-3xl font-bold font-mono tabular-nums text-[#0B1F3A]">
              {stats ? stats.trackedCompanies : '—'}
            </p>
          </div>
          <div className="p-4 border border-slate-200 rounded-xl">
            <p className="text-xs font-medium text-slate-500">Community Reports</p>
            <p className="mt-1 text-3xl font-bold font-mono tabular-nums text-[#0B1F3A]">
              {stats ? stats.communityReports : '—'}
            </p>
          </div>
        </div>
      </section>

      {/* Three-Tier Risk Classification */}
      <section className="max-w-7xl mx-auto px-6 py-16">
        <div className="max-w-2xl mb-10">
          <h2 className="text-2xl lg:text-3xl font-bold text-[#0B1F3A]">
            Explainable Three-Tier Risk Classification
          </h2>
          <p className="mt-2 text-sm lg:text-base text-slate-600">
            Every submitted posting is scored deterministically between 0 and 100. Missing optional details are logged separately and never counted as evidence of fraud.
          </p>
        </div>

        <div className="grid md:grid-cols-3 gap-6">
          <div className="bg-white border border-slate-200 rounded-xl p-6">
            <div className="flex items-center justify-between mb-4">
              <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-700">
                <ShieldCheck className="h-4 w-4" />
                Low Risk
              </span>
              <span className="font-mono tabular-nums text-xs font-semibold text-slate-500">0 – 29 pts</span>
            </div>
            <h3 className="text-lg font-bold text-slate-900">Potentially Legitimate</h3>
            <p className="mt-2 text-sm text-slate-600 leading-relaxed">
              Minimal or zero scam indicators detected across domain, compensation, and screening checks. Standard verification on official career portals still applies.
            </p>
          </div>

          <div className="bg-white border border-slate-200 rounded-xl p-6">
            <div className="flex items-center justify-between mb-4">
              <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-amber-800">
                <AlertTriangle className="h-4 w-4" />
                Medium Risk
              </span>
              <span className="font-mono tabular-nums text-xs font-semibold text-slate-500">30 – 59 pts</span>
            </div>
            <h3 className="text-lg font-bold text-slate-900">Suspicious Posting</h3>
            <p className="mt-2 text-sm text-slate-600 leading-relaxed">
              Contains warning indicators such as consumer webmail contacts, artificial urgency deadlines, or mismatched application links requiring independent verification.
            </p>
          </div>

          <div className="bg-white border border-slate-200 rounded-xl p-6">
            <div className="flex items-center justify-between mb-4">
              <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-red-700">
                <ShieldAlert className="h-4 w-4" />
                High Risk
              </span>
              <span className="font-mono tabular-nums text-xs font-semibold text-slate-500">60 – 100 pts</span>
            </div>
            <h3 className="text-lg font-bold text-slate-900">Potentially Fraudulent</h3>
            <p className="mt-2 text-sm text-slate-600 leading-relaxed">
              Strong fraud signals triggered, including upfront registration or kit fees, requests for OTPs or banking PINs, or direct offer promises with no interview.
            </p>
          </div>
        </div>
      </section>
    </div>
  );
}
