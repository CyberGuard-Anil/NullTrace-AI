import { useEffect, useState } from "react";
import { Link, NavLink, Outlet } from "react-router-dom";
import {
  Boxes,
  Bug,
  Building2,
  Crosshair,
  FileText,
  FlaskConical,
  KeyRound,
  LayoutDashboard,
  ListChecks,
  LogOut,
  Menu,
  ScrollText,
  Settings,
  ShieldAlert,
  TriangleAlert,
  X,
  type LucideIcon,
} from "lucide-react";
import { Logo } from "../components/Logo";
import { useAuth } from "../components/AuthGate";
import { api, setSelectedWorkspace } from "../lib/api";
import { SessionProvider, useSession, type Role } from "../lib/session";

interface NavItem {
  to: string;
  label: string;
  icon: LucideIcon;
  end?: boolean;
  /** Shown only to people who hold at least this role. */
  needs?: Role;
}

// Grouped by what a person comes here to do: run a test, read what it
// found, look something up, administer.
const NAV: { title: string; items: NavItem[] }[] = [
  {
    title: "Assess",
    items: [
      { to: "/app", label: "Overview", icon: LayoutDashboard, end: true },
      { to: "/app/targets", label: "Targets", icon: Crosshair },
      { to: "/app/assessments", label: "Assessments", icon: ListChecks },
    ],
  },
  {
    title: "Results",
    items: [
      { to: "/app/findings", label: "Findings", icon: ShieldAlert },
      { to: "/app/evidence", label: "Evidence", icon: ScrollText },
      { to: "/app/reports", label: "Reports", icon: FileText },
    ],
  },
  {
    title: "Reference",
    items: [
      { to: "/app/lab", label: "Demo Lab", icon: FlaskConical },
      { to: "/app/modules", label: "Security Modules", icon: Boxes },
      { to: "/app/cves", label: "AI CVE Catalogue", icon: Bug },
    ],
  },
  {
    title: "Manage",
    items: [
      { to: "/app/team", label: "Access & Secrets", icon: KeyRound, needs: "admin" },
      { to: "/app/settings", label: "Settings", icon: Settings },
    ],
  },
];

function leaveWorkspace() {
  setSelectedWorkspace(null);
  window.location.assign("/app");
}

function SidebarNav({ onNavigate }: { onNavigate?: () => void }) {
  const { me, can } = useSession();

  return (
    <nav className="flex-1 overflow-y-auto px-3 py-4" aria-label="Main">
      <div className="mb-4 flex items-center gap-2.5 rounded-lg border border-line bg-ink-800/60 px-3 py-2.5">
        <Building2 className="h-4 w-4 shrink-0 text-violet-300" aria-hidden />
        <div className="min-w-0">
          <p className="text-[11px] uppercase tracking-wider text-tx-3">Workspace</p>
          <p className="truncate text-sm font-medium text-tx-1" title={me.workspace.name}>
            {me.workspace.name}
          </p>
        </div>
      </div>

      {NAV.map((group) => {
        const items = group.items.filter((item) => !item.needs || can(item.needs));
        if (items.length === 0) return null;

        return (
          <div key={group.title} className="mb-4">
            <p className="px-3 pb-1.5 text-[11px] font-semibold uppercase tracking-[0.14em] text-tx-3">
              {group.title}
            </p>
            <div className="space-y-0.5">
              {items.map(({ to, label, icon: Icon, end }) => (
                <NavLink
                  key={to}
                  to={to}
                  end={end}
                  onClick={onNavigate}
                  className={({ isActive }) =>
                    `flex items-center gap-3 rounded-lg px-3 py-2 text-sm transition-colors ${
                      isActive
                        ? "bg-violet-500/15 font-medium text-violet-300"
                        : "text-tx-2 hover:bg-ink-700 hover:text-tx-1"
                    }`
                  }
                >
                  <Icon className="h-4 w-4" aria-hidden />
                  {label}
                </NavLink>
              ))}
            </div>
          </div>
        );
      })}
    </nav>
  );
}

function SessionControls() {
  const { status, refresh } = useAuth();

  if (!status.authenticated || !status.user) return null;

  const logout = async () => {
    await api.logout();
    refresh();
  };

  return (
    <div className="flex items-center gap-3">
      <span className="hidden text-right sm:block">
        <span className="block text-xs font-medium text-tx-1">
          {status.user.username}
        </span>
        <span className="block text-[11px] uppercase tracking-wider text-tx-3">
          {status.user.platform_admin ? "platform admin" : status.user.role}
        </span>
      </span>
      <button
        type="button"
        onClick={() => void logout()}
        className="btn-ghost px-2.5 py-1.5 text-xs"
      >
        <LogOut className="h-3.5 w-3.5" aria-hidden />
        Sign out
      </button>
    </div>
  );
}

// Two states a person must not be able to overlook, said in words on every
// page: the dashboard is open to anyone, or what they do lands in a
// customer's workspace.
function ContextBanner() {
  const { status } = useAuth();
  const { me, visiting } = useSession();
  const setup = status.setup_mode && !status.authenticated;

  return (
    <>
      {setup ? (
        <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 border-t border-amber-400/25 bg-amber-400/10 px-4 py-2.5 sm:px-6">
          <p className="flex items-start gap-2 text-xs leading-relaxed text-amber-200">
            <TriangleAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden />
            <span>
              <strong className="font-semibold">Setup mode.</strong> No account
              exists yet, so anyone who can reach this address has full access.
            </span>
          </p>
          <Link
            to="/app/team"
            className="btn-ghost border-amber-400/40 px-3 py-1 text-xs text-amber-100"
          >
            Create the first admin
          </Link>
        </div>
      ) : null}
      {visiting ? (
        <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 border-t border-violet-400/25 bg-violet-500/10 px-4 py-2.5 sm:px-6">
          <p className="flex items-start gap-2 text-xs leading-relaxed text-violet-100">
            <Building2 className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden />
            <span>
              You are working inside{" "}
              <strong className="font-semibold">{me.workspace.name}</strong>.
              Everything you add or run here belongs to that workspace.
            </span>
          </p>
          <button
            type="button"
            onClick={leaveWorkspace}
            className="btn-ghost border-violet-400/40 px-3 py-1 text-xs text-violet-100"
          >
            Back to my workspace
          </button>
        </div>
      ) : null}
    </>
  );
}

function Shell() {
  const [mobileOpen, setMobileOpen] = useState(false);

  // The drawer is a dialog: Escape closes it and the page behind it does
  // not scroll.
  useEffect(() => {
    if (!mobileOpen) return undefined;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") setMobileOpen(false);
    };
    document.addEventListener("keydown", onKey);
    const overflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => {
      document.removeEventListener("keydown", onKey);
      document.body.style.overflow = overflow;
    };
  }, [mobileOpen]);

  const footer = (
    <div className="border-t border-line px-5 py-4">
      <p className="text-[11px] leading-relaxed text-tx-3">
        Only assess systems you are authorized to test.
      </p>
    </div>
  );

  return (
    <div className="flex min-h-full bg-ink-950">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-50 focus:rounded-md focus:bg-ink-700 focus:px-3 focus:py-2 focus:text-sm"
      >
        Skip to content
      </a>

      {/* Desktop sidebar */}
      <aside className="sticky top-0 hidden h-screen w-60 shrink-0 flex-col border-r border-line bg-ink-900/70 lg:flex">
        <div className="flex h-16 shrink-0 items-center border-b border-line px-5">
          <Logo to="/" />
        </div>
        <SidebarNav />
        {footer}
      </aside>

      {/* Mobile drawer */}
      {mobileOpen ? (
        <div
          className="fixed inset-0 z-40 lg:hidden"
          role="dialog"
          aria-modal="true"
          aria-label="Navigation"
        >
          <div
            className="absolute inset-0 bg-black/60"
            aria-hidden
            onClick={() => setMobileOpen(false)}
          />
          <aside className="absolute inset-y-0 left-0 flex w-64 max-w-[85vw] flex-col border-r border-line bg-ink-900">
            <div className="flex h-16 shrink-0 items-center justify-between border-b border-line px-5">
              <Logo to="/" />
              <button
                type="button"
                className="rounded-md p-1 text-tx-2 hover:bg-ink-700"
                onClick={() => setMobileOpen(false)}
                aria-label="Close navigation"
                autoFocus
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            <SidebarNav onNavigate={() => setMobileOpen(false)} />
            {footer}
          </aside>
        </div>
      ) : null}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 border-b border-line bg-ink-950/85 backdrop-blur">
          <div className="flex h-16 items-center justify-between px-4 sm:px-6">
            <div className="flex items-center gap-3">
              <button
                type="button"
                className="rounded-md border border-line p-2 text-tx-2 lg:hidden"
                onClick={() => setMobileOpen(true)}
                aria-label="Open navigation"
              >
                <Menu className="h-4 w-4" />
              </button>
              <span className="lg:hidden">
                <Logo to="/" />
              </span>
              <span className="hidden text-sm text-tx-2 lg:block">
                Security testing for AI assistants
              </span>
            </div>
            <SessionControls />
          </div>
          <ContextBanner />
        </header>
        <main
          id="main"
          className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6 lg:px-8"
        >
          <Outlet />
        </main>
      </div>
    </div>
  );
}

export function DashboardLayout() {
  return (
    <SessionProvider>
      <Shell />
    </SessionProvider>
  );
}
