import type { ReactNode } from 'react';
import type { PageRoute, UserProfile } from '../types';

interface PublicLayoutProps {
  currentPage: PageRoute;
  user: UserProfile | null;
  onNavigate: (page: PageRoute) => void;
  children: ReactNode;
}

export function PublicLayout({ currentPage, user, onNavigate, children }: PublicLayoutProps) {
  const navBtn = (page: PageRoute, label: string) => (
    <button
      type="button"
      onClick={() => onNavigate(page)}
      className={`text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer pb-0.5 border-b-2 ${
        currentPage === page
          ? 'text-white border-blue-400'
          : 'text-slate-300 border-transparent hover:text-white hover:border-slate-400'
      }`}
    >
      {label}
    </button>
  );

  return (
    <div className="min-h-screen flex flex-col bg-slate-50 text-slate-900">
      {/* Strict 3-zone Top Bar Contract */}
      <header className="bg-[#0B1F3A] border-b border-slate-800">
        <div className="max-w-7xl mx-auto px-6 h-16 flex items-center justify-between gap-8">
          <button
            type="button"
            onClick={() => onNavigate('landing')}
            className="text-xl font-bold tracking-tight text-white whitespace-nowrap shrink-0 cursor-pointer"
          >
            JobShield
          </button>

          <nav className="hidden md:flex items-center gap-6">
            {navBtn('landing', 'Home')}
            {navBtn('about', 'Methodology')}
            {navBtn('companies', 'Verify Companies')}
            {navBtn(user ? 'analyze' : 'register', user ? 'Analyze Job' : 'Create Account')}
          </nav>

          <div className="flex items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={() => onNavigate(user ? 'dashboard' : 'login')}
              className="px-4 py-2 text-sm font-semibold text-white bg-blue-600 hover:bg-blue-700 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              {user ? 'Open Workspace' : 'Sign In'}
            </button>
          </div>
        </div>
      </header>

      <main className="flex-1">{children}</main>

      <footer className="bg-[#061326] text-slate-400 border-t border-slate-800 py-6">
        <div className="max-w-7xl mx-auto px-6 flex flex-col sm:flex-row items-center justify-between gap-4 text-xs">
          <p className="text-slate-300 font-medium">
            JobShield · Fake Job &amp; Recruitment Scam Detection Portal
          </p>
          <p>
            Automated rule-based risk assessments for safety awareness, not definitive legal verification.
          </p>
        </div>
      </footer>
    </div>
  );
}
