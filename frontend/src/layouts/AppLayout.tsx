import React, { useState } from 'react';
import { Link, NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import {
  Activity,
  AppWindow,
  Bell,
  ChevronLeft,
  ChevronRight,
  ClipboardCheck,
  FileCheck2,
  FileSearch,
  Fingerprint,
  GitCompareArrows,
  History,
  LayoutDashboard,
  LogOut,
  Menu,
  Network,
  Radar,
  ScrollText,
  Search,
  Settings,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Users,
  X,
} from 'lucide-react';
import { useQuery } from '@tanstack/react-query';
import { api } from '../api/client';
import { useAuth } from '../hooks/useAuth';
import { CodeEyeMark } from '../components/ObsidianUI';

interface NavGroup {
  label: string;
  items: Array<{
    to: string;
    label: string;
    icon: React.FC<{ className?: string }>;
    badgeKey?: string;
    roles?: string[];
  }>;
}

const NAV_GROUPS: NavGroup[] = [
  {
    label: 'Workspace',
    items: [
      { to: '/overview', label: 'Overview', icon: LayoutDashboard },
      { to: '/applications', label: 'Application Library', icon: AppWindow },
      { to: '/inspection', label: 'Software Inspection', icon: FileSearch },
    ],
  },
  {
    label: 'Behaviour Intelligence',
    items: [
      { to: '/analysis', label: 'Analysis Workspace', icon: SlidersHorizontal },
      { to: '/bdf', label: 'BDF Explorer', icon: Fingerprint },
      { to: '/comparison', label: 'Expected vs Observed', icon: GitCompareArrows },
      { to: '/evidence', label: 'Activity Evidence', icon: Activity },
    ],
  },
  {
    label: 'Security Operations',
    items: [
      { to: '/events', label: 'Security Event Logs', icon: ScrollText },
      { to: '/alerts', label: 'Findings & Alerts', icon: Bell, badgeKey: 'alerts' },
      { to: '/incidents', label: 'Incident Management', icon: ShieldAlert },
      { to: '/network', label: 'Network Evidence', icon: Network },
      { to: '/rules', label: 'Detection Rules', icon: ShieldCheck },
    ],
  },
  {
    label: 'Management',
    items: [
      { to: '/history', label: 'Scan History', icon: History },
      { to: '/reports', label: 'Report Centre', icon: FileCheck2 },
      { to: '/users', label: 'User Management', icon: Users, roles: ['ADMIN'] },
      { to: '/audit', label: 'Audit Logs', icon: ClipboardCheck, roles: ['ADMIN', 'ANALYST'] },
      { to: '/settings', label: 'Settings', icon: Settings },
    ],
  },
];

const ROUTE_TITLES: Array<{ prefix: string; section: string; page: string }> = [
  { prefix: '/overview', section: 'Workspace', page: 'Overview' },
  { prefix: '/applications/', section: 'Application Library', page: 'Application Intelligence' },
  { prefix: '/applications', section: 'Workspace', page: 'Application Library' },
  { prefix: '/inspection', section: 'Workspace', page: 'Software Inspection' },
  { prefix: '/analysis/progress', section: 'Analysis Workspace', page: 'Analysis Execution' },
  { prefix: '/analysis/report', section: 'Analysis', page: 'Forensic Report' },
  { prefix: '/analysis', section: 'Behaviour Intelligence', page: 'Analysis Workspace' },
  { prefix: '/bdf', section: 'Behaviour Intelligence', page: 'Behavioural Drift Fingerprint (BDF)' },
  { prefix: '/comparison', section: 'Behaviour Intelligence', page: 'Expected vs Observed' },
  { prefix: '/evidence', section: 'Behaviour Intelligence', page: 'Activity Evidence Explorer' },
  { prefix: '/events', section: 'Security Operations', page: 'Security Event Logs' },
  { prefix: '/alerts', section: 'Security Operations', page: 'Findings & Alerts' },
  { prefix: '/incidents', section: 'Security Operations', page: 'Incident Management' },
  { prefix: '/network', section: 'Security Operations', page: 'Network Intelligence' },
  { prefix: '/rules', section: 'Security Operations', page: 'Detection Rules' },
  { prefix: '/history', section: 'Management', page: 'Scan History' },
  { prefix: '/reports', section: 'Management', page: 'Report Centre' },
  { prefix: '/users', section: 'Management', page: 'User Management' },
  { prefix: '/audit', section: 'Management', page: 'Audit Logs' },
  { prefix: '/settings', section: 'Management', page: 'Settings' },
];

export const AppLayout: React.FC = () => {
  const { user, logout } = useAuth();
  const location = useLocation();
  const navigate = useNavigate();
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [globalSearch, setGlobalSearch] = useState('');

  const { data: dashData } = useQuery({
    queryKey: ['dashboard-summary-nav'],
    queryFn: async () => (await api.get('/api/dashboard/summary')).data,
    refetchInterval: 30000,
    enabled: Boolean(user),
  });

  const activeAlertsCount = dashData?.kpis?.active_alerts ?? 0;

  const crumb =
    ROUTE_TITLES.find((r) => location.pathname.startsWith(r.prefix)) || {
      section: 'Workspace',
      page: 'CODEEYE',
    };

  const handleGlobalSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const term = globalSearch.trim();
    if (!term) return;
    if (term.toUpperCase().startsWith('EVD-')) {
      navigate(`/evidence?q=${encodeURIComponent(term)}`);
    } else if (term.toUpperCase().startsWith('INC-')) {
      navigate(`/incidents?q=${encodeURIComponent(term)}`);
    } else if (term.toUpperCase().startsWith('BDF-')) {
      navigate(`/bdf/${encodeURIComponent(term)}`);
    } else if (term.toUpperCase().startsWith('CE-')) {
      navigate(`/rules?q=${encodeURIComponent(term)}`);
    } else {
      navigate(`/applications?q=${encodeURIComponent(term)}`);
    }
  };

  const renderSidebarContent = (isMobile = false) => (
    <div className="flex flex-col justify-between h-full">
      <div className="flex flex-col min-h-0">
        {/* Brand Header */}
        <div className="h-14 px-gutter-md border-b border-outline flex items-center justify-between shrink-0">
          <Link to="/overview" className="flex items-center gap-gutter-sm min-w-0">
            <CodeEyeMark size={24} />
            {(!collapsed || isMobile) && (
              <span className="font-headline text-title-sm text-text-primary tracking-tight">CODEEYE</span>
            )}
          </Link>
          <div className="flex items-center gap-1">
            {(!collapsed || isMobile) && (
              <span className="font-mono text-mono-sm text-text-secondary">v2.4</span>
            )}
            {isMobile ? (
              <button
                type="button"
                aria-label="Close navigation"
                onClick={() => setMobileOpen(false)}
                className="p-1 text-text-secondary hover:text-text-primary"
              >
                <X className="w-4 h-4" />
              </button>
            ) : (
              <button
                type="button"
                aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
                onClick={() => setCollapsed((c) => !c)}
                className="p-1 text-text-secondary hover:text-text-primary"
              >
                {collapsed ? <ChevronRight className="w-4 h-4" /> : <ChevronLeft className="w-4 h-4" />}
              </button>
            )}
          </div>
        </div>

        {/* Workspace Badge */}
        {(!collapsed || isMobile) && (
          <div className="p-gutter-md border-b border-outline shrink-0">
            <div className="px-gutter-sm py-gutter-xs rounded-sm bg-surface border border-outline">
              <span className="block font-label text-label-sm text-text-secondary uppercase">Workspace</span>
              <span className="block font-mono text-mono-sm text-text-primary truncate">SOC-FORENSICS-PROD</span>
            </div>
          </div>
        )}

        {/* Grouped Navigation */}
        <nav aria-label="Primary navigation" className="p-gutter-sm flex flex-col gap-gutter-md overflow-y-auto flex-1">
          {NAV_GROUPS.map((group) => {
            const visibleItems = group.items.filter(
              (item) => !item.roles || (user && item.roles.includes(user.role.toUpperCase()))
            );
            if (!visibleItems.length) return null;
            return (
              <div key={group.label} className="flex flex-col gap-0.5">
                {(!collapsed || isMobile) && (
                  <span className="px-gutter-sm py-1 font-label text-label-sm uppercase text-text-secondary">
                    {group.label}
                  </span>
                )}
                {visibleItems.map((item) => {
                  const Icon = item.icon;
                  return (
                    <NavLink
                      key={item.to}
                      to={item.to}
                      onClick={() => setMobileOpen(false)}
                      title={collapsed && !isMobile ? item.label : undefined}
                      className={({ isActive }) =>
                        `flex items-center justify-between px-gutter-sm py-1.5 rounded-sm font-label text-label-lg transition-colors duration-state-change ${
                          isActive
                            ? 'bg-primary-tint text-on-primary-tint'
                            : 'text-text-secondary hover:text-text-primary hover:bg-surface'
                        }`
                      }
                    >
                      <span className="flex items-center gap-gutter-sm min-w-0">
                        <Icon className="w-[17px] h-[17px] shrink-0" />
                        {(!collapsed || isMobile) && <span className="truncate">{item.label}</span>}
                      </span>
                      {item.badgeKey === 'alerts' && activeAlertsCount > 0 && (!collapsed || isMobile) && (
                        <span className="font-mono text-mono-sm text-critical">{activeAlertsCount}</span>
                      )}
                    </NavLink>
                  );
                })}
              </div>
            );
          })}
        </nav>
      </div>

      {/* User Profile & Logout Footer */}
      <div className="p-gutter-md border-t border-outline flex items-center justify-between gap-2 shrink-0">
        <div className="flex items-center gap-gutter-sm min-w-0">
          <div className="w-8 h-8 rounded-sm bg-primary-tint border border-primary/30 flex items-center justify-center font-mono text-mono-sm text-primary shrink-0">
            {user?.initials || 'CE'}
          </div>
          {(!collapsed || isMobile) && (
            <div className="flex flex-col min-w-0">
              <span className="font-label text-label-lg text-text-primary truncate">{user?.full_name}</span>
              <span className="font-label text-label-sm text-text-secondary truncate">
                {user?.role} · {user?.title}
              </span>
            </div>
          )}
        </div>
        <button
          type="button"
          title="Sign out"
          aria-label="Sign out"
          onClick={async () => {
            await logout();
            navigate('/login');
          }}
          className="p-1.5 rounded-sm text-text-secondary hover:text-critical hover:bg-surface transition-colors"
        >
          <LogOut className="w-4 h-4" />
        </button>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen flex bg-background text-text-primary">
      {/* Desktop Sidebar */}
      <aside
        className={`${
          collapsed ? 'w-[68px]' : 'w-[248px]'
        } shrink-0 bg-surface-secondary border-r border-outline hidden lg:flex flex-col sticky top-0 h-screen transition-all duration-150`}
      >
        {renderSidebarContent(false)}
      </aside>

      {/* Mobile Drawer Sidebar */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="fixed inset-0 bg-black/70" onClick={() => setMobileOpen(false)} />
          <aside className="relative w-[264px] max-w-[85vw] bg-surface-secondary border-r border-outline h-full z-10">
            {renderSidebarContent(true)}
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Sticky 56px Top Header */}
        <header className="h-14 border-b border-outline bg-surface-secondary px-4 lg:px-gutter-lg flex items-center justify-between gap-gutter-md sticky top-0 z-30">
          <div className="flex items-center gap-gutter-sm min-w-0">
            <button
              type="button"
              aria-label="Toggle navigation"
              onClick={() => setMobileOpen(true)}
              className="lg:hidden p-1.5 rounded-sm border border-outline text-text-secondary hover:text-text-primary"
            >
              <Menu className="w-4 h-4" />
            </button>
            <nav aria-label="Breadcrumb" className="flex items-center gap-gutter-xs text-label-lg font-label truncate">
              <span className="text-text-secondary hidden sm:inline">{crumb.section}</span>
              <span className="text-text-secondary hidden sm:inline">/</span>
              <span className="text-text-primary truncate">{crumb.page}</span>
            </nav>
          </div>

          <div className="flex items-center gap-2 sm:gap-gutter-md">
            <form onSubmit={handleGlobalSearchSubmit} className="hidden md:flex items-center relative w-64">
              <Search className="w-3.5 h-3.5 text-text-secondary absolute left-2.5 pointer-events-none" />
              <input
                type="search"
                value={globalSearch}
                onChange={(e) => setGlobalSearch(e.target.value)}
                placeholder="Search hashes, EVD, INC, APP..."
                className="w-full rounded-sm bg-background border border-outline pl-8 pr-3 py-1 text-body-md text-text-primary placeholder:text-text-muted focus:border-primary focus:outline-none"
              />
            </form>
            <span className="font-mono text-mono-sm px-2 py-0.5 rounded-xs bg-surface border border-outline text-text-secondary hidden sm:inline-flex">
              DEMO ENV
            </span>
            <Link
              to="/alerts"
              aria-label="Findings and alerts"
              className="relative p-1.5 rounded-sm bg-surface border border-outline text-text-secondary hover:text-text-primary"
            >
              <Bell className="w-4 h-4" />
              {activeAlertsCount > 0 && (
                <span className="w-1.5 h-1.5 rounded-full bg-primary absolute top-1.5 right-1.5" />
              )}
            </Link>
            <Link
              to="/analysis"
              className="inline-flex items-center gap-gutter-xs px-3 py-1.5 rounded-sm bg-primary text-on-primary font-label text-label-lg hover:opacity-90 whitespace-nowrap"
            >
              <Radar className="w-4 h-4" />
              <span className="hidden sm:inline">New Analysis</span>
            </Link>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-gutter-lg lg:p-page-margin max-w-[1440px] w-full mx-auto flex flex-col gap-gutter-lg">
          <Outlet />
        </main>
      </div>
    </div>
  );
};
