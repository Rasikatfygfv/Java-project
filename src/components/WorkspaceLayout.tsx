import { useState, type ReactNode } from 'react';
import {
  Bell,
  Building2,
  FileSearch,
  Flag,
  History,
  LayoutDashboard,
  LogOut,
  Menu,
  ShieldCheck,
  Sliders,
  UserCheck,
  Users,
  X,
} from 'lucide-react';
import { apiFetch, formatTimestamp } from '../api/client';
import type { NotificationItem, PageRoute, UserProfile } from '../types';

interface WorkspaceLayoutProps {
  currentPage: PageRoute;
  breadcrumb: string;
  user: UserProfile;
  unreadCount: number;
  onRefreshUnread: () => void;
  onNavigate: (page: PageRoute) => void;
  onLogout: () => void;
  children: ReactNode;
}

export function WorkspaceLayout({
  currentPage,
  breadcrumb,
  user,
  unreadCount,
  onRefreshUnread,
  onNavigate,
  onLogout,
  children,
}: WorkspaceLayoutProps) {
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const [notifications, setNotifications] = useState<NotificationItem[]>([]);
  const [loadingNotifs, setLoadingNotifs] = useState(false);

  const openNotifications = async () => {
    setNotifOpen(true);
    setLoadingNotifs(true);
    try {
      const list = await apiFetch<NotificationItem[]>('/api/notifications');
      setNotifications(list);
    } finally {
      setLoadingNotifs(false);
    }
  };

  const markAsRead = async (id: number) => {
    await apiFetch(`/api/notifications/${id}/read`, { method: 'PATCH' });
    setNotifications((prev) => prev.map((n) => (n.id === id ? { ...n, read: true } : n)));
    onRefreshUnread();
  };

  const navItem = (page: PageRoute, label: string, Icon: typeof LayoutDashboard) => {
    const active = currentPage === page;
    return (
      <button
        type="button"
        onClick={() => {
          onNavigate(page);
          setSidebarOpen(false);
        }}
        className={`w-full flex items-center gap-3 px-3 py-2 rounded-lg text-sm font-medium transition-colors whitespace-nowrap cursor-pointer ${
          active ? 'bg-blue-600 text-white' : 'text-slate-300 hover:bg-[#132E52] hover:text-white'
        }`}
      >
        <Icon className="h-4 w-4 shrink-0" />
        <span className="truncate">{label}</span>
      </button>
    );
  };

  return (
    <div className="min-h-screen flex bg-slate-50 text-slate-900">
      {/* Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 w-64 bg-[#0B1F3A] text-white flex flex-col border-r border-slate-800 transition-transform duration-200 lg:static lg:translate-x-0 ${
          sidebarOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="h-16 px-5 flex items-center justify-between border-b border-slate-800 shrink-0">
          <button
            type="button"
            onClick={() => onNavigate('landing')}
            className="flex items-center gap-2.5 text-lg font-bold tracking-tight text-white cursor-pointer"
          >
            <ShieldCheck className="h-5 w-5 text-blue-400" />
            <span>JobShield</span>
          </button>
          <button
            type="button"
            onClick={() => setSidebarOpen(false)}
            className="lg:hidden text-slate-300 hover:text-white p-1"
            aria-label="Close navigation"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-6">
          <div className="space-y-1">
            <p className="px-3 pb-1 text-xs font-semibold text-slate-400">Verification Portal</p>
            {navItem('dashboard', 'Dashboard', LayoutDashboard)}
            {navItem('analyze', 'Analyze Job', FileSearch)}
            {navItem('history', 'Detection History', History)}
            {navItem('companies', 'Verify Companies', Building2)}
            {navItem('report', 'Report Scam', Flag)}
            {navItem('profile', 'My Profile', UserCheck)}
          </div>

          {user.role === 'ROLE_ADMIN' && (
            <div className="space-y-1 pt-4 border-t border-slate-800">
              <p className="px-3 pb-1 text-xs font-semibold text-slate-400">Administration</p>
              {navItem('admin-dashboard', 'Admin Analytics', LayoutDashboard)}
              {navItem('admin-reports', 'Report Moderation', Flag)}
              {navItem('admin-rules', 'Detection Rules', Sliders)}
              {navItem('admin-users', 'Users & Companies', Users)}
            </div>
          )}
        </nav>

        <div className="p-3 border-t border-slate-800 shrink-0">
          <div className="px-3 py-2 text-xs text-slate-300">
            <p className="font-semibold text-white truncate">{user.fullName}</p>
            <p className="text-slate-400 truncate">{user.email}</p>
          </div>
          <button
            type="button"
            onClick={onLogout}
            className="mt-1 w-full flex items-center gap-2 px-3 py-2 rounded-lg text-sm font-medium text-slate-300 hover:bg-red-950/60 hover:text-red-200 transition-colors cursor-pointer"
          >
            <LogOut className="h-4 w-4" />
            <span>Sign Out</span>
          </button>
        </div>
      </aside>

      {sidebarOpen && (
        <div
          className="fixed inset-0 z-30 bg-slate-900/40 lg:hidden"
          onClick={() => setSidebarOpen(false)}
        />
      )}

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-16 bg-white border-b border-slate-200 px-6 flex items-center justify-between gap-4 shrink-0">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setSidebarOpen(true)}
              className="lg:hidden p-2 -ml-2 text-slate-600 hover:text-slate-900"
              aria-label="Open navigation"
            >
              <Menu className="h-5 w-5" />
            </button>
            <span className="text-sm font-medium text-slate-600 truncate">{breadcrumb}</span>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={openNotifications}
              className="relative inline-flex items-center gap-1.5 px-3 py-1.5 text-sm font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Bell className="h-4 w-4" />
              <span>Alerts</span>
              {unreadCount > 0 && (
                <span className="font-mono tabular-nums text-xs font-bold text-red-600">
                  ({unreadCount})
                </span>
              )}
            </button>

            <button
              type="button"
              onClick={() => onNavigate('analyze')}
              className="px-4 py-2 text-sm font-semibold text-white bg-blue-600 hover:bg-blue-700 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              Analyze Job
            </button>
          </div>
        </header>

        <main className="flex-1 p-6 max-w-7xl w-full mx-auto">{children}</main>
      </div>

      {/* Notifications Drawer */}
      {notifOpen && (
        <div className="fixed inset-0 z-50 flex justify-end bg-slate-900/40">
          <div className="w-full max-w-md bg-white h-full border-l border-slate-200 flex flex-col">
            <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between">
              <h2 className="text-base font-bold text-slate-900">Notifications &amp; Safety Alerts</h2>
              <button
                type="button"
                onClick={() => setNotifOpen(false)}
                className="p-1 text-slate-500 hover:text-slate-900 cursor-pointer"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            <div className="flex-1 overflow-y-auto p-5 space-y-3">
              {loadingNotifs ? (
                <p className="text-sm text-slate-500">Loading alerts...</p>
              ) : notifications.length === 0 ? (
                <p className="text-sm text-slate-500">No notifications right now.</p>
              ) : (
                notifications.map((n) => (
                  <div
                    key={n.id}
                    className={`p-4 rounded-lg border ${
                      n.read ? 'bg-slate-50 border-slate-200' : 'bg-white border-blue-300'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 text-xs text-slate-500 mb-1">
                      <span className="font-semibold text-slate-700">{n.type.replace('_', ' ')}</span>
                      <span className="font-mono tabular-nums">{formatTimestamp(n.createdAt)}</span>
                    </div>
                    <h3 className="text-sm font-semibold text-slate-900">{n.title}</h3>
                    <p className="text-xs text-slate-600 mt-1 leading-relaxed">{n.message}</p>
                    {!n.read && (
                      <button
                        type="button"
                        onClick={() => markAsRead(n.id)}
                        className="mt-2 text-xs font-semibold text-blue-600 hover:underline cursor-pointer"
                      >
                        Mark as read
                      </button>
                    )}
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
