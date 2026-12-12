import { useEffect, useRef, useState } from "react";
import { Link, NavLink, useNavigate } from "react-router-dom";
import { Lock, LogOut, Menu, ShieldCheck, X } from "lucide-react";
import { useAppLock } from "../hooks/useAppLock";
import { useAuth } from "../hooks/useAuth";

const GUEST_NAV_ITEMS = [
  { to: "/", label: "Overview", end: true },
  { to: "/login", label: "Sign In" },
  { to: "/register", label: "Create Estate", isCta: true },
];

const AUTH_NAV_ITEMS = [
  { to: "/", label: "Overview", end: true },
  { to: "/dashboard", label: "Dashboard" },
  { to: "/vault", label: "Vault" },
  { to: "/contacts", label: "Contacts" },
  { to: "/recovery", label: "Recovery" },
  { to: "/security", label: "Security", end: true },
  { to: "/security/app-lock", label: "App Lock" },
  { to: "/security/sessions", label: "Sessions" },
  { to: "/security/devices", label: "Devices" },
];

/**
 * Primary navigation bar adapting between guest and authenticated navigation
 * trees while keeping one semantic <nav> landmark.
 */
export default function Navbar() {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [signingOut, setSigningOut] = useState(false);
  const toggleButtonRef = useRef(null);
  const navigate = useNavigate();
  const { isAuthenticated, logout } = useAuth();
  const { isAppLockEnabled, isAppLocked, lockNow } = useAppLock();

  const closeMenu = () => setMobileMenuOpen(false);
  const navItems = isAuthenticated ? AUTH_NAV_ITEMS : GUEST_NAV_ITEMS;

  useEffect(() => {
    if (!mobileMenuOpen) {
      return undefined;
    }

    function handleKeyDown(event) {
      if (event.key === "Escape") {
        setMobileMenuOpen(false);
        toggleButtonRef.current?.focus();
      }
    }

    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [mobileMenuOpen]);

  async function handleLogout() {
    setSigningOut(true);
    try {
      await logout();
      closeMenu();
      navigate("/login");
    } finally {
      setSigningOut(false);
    }
  }

  return (
    <header className="sticky top-0 z-40 border-b border-[var(--border-subtle)] bg-[#070b14]/90 backdrop-blur-md">
      <a href="#main-content" className="skip-link visually-hidden">
        Skip to main content
      </a>

      <div className="mx-auto flex max-w-7xl items-center justify-between gap-4 px-4 py-3.5 sm:px-6 lg:px-8">
        <Link
          to="/"
          onClick={closeMenu}
          className="inline-flex shrink-0 whitespace-nowrap min-h-11 items-center gap-2.5 rounded-lg px-1.5 text-base font-semibold tracking-tight text-[var(--text-primary)] no-underline transition-colors hover:text-[var(--accent-emerald-bright)]"
        >
          <span className="flex size-9 shrink-0 items-center justify-center rounded-lg border border-emerald-500/40 bg-emerald-500/10 text-[var(--accent-emerald-bright)]">
            <ShieldCheck className="size-5" aria-hidden="true" />
          </span>
          <span>
            Digital Estate{" "}
            <span className="text-[var(--accent-emerald-bright)]">Planner</span>
          </span>
        </Link>

        <nav aria-label="Primary" className="flex items-center">
          <button
            ref={toggleButtonRef}
            type="button"
            className="inline-flex min-h-11 min-w-11 items-center justify-center gap-2 rounded-lg border border-[var(--border-control)] bg-[var(--bg-surface)] px-3 py-2 text-sm font-medium text-[var(--text-primary)] transition-colors hover:border-emerald-400/70 xl:hidden"
            aria-expanded={mobileMenuOpen}
            aria-controls="primary-navigation"
            onClick={() => setMobileMenuOpen((open) => !open)}
          >
            {mobileMenuOpen ? (
              <X className="size-5" aria-hidden="true" />
            ) : (
              <Menu className="size-5" aria-hidden="true" />
            )}
            <span>Menu</span>
          </button>

          <ul
            id="primary-navigation"
            className={`${
              mobileMenuOpen
                ? "absolute inset-x-4 top-[calc(100%+0.5rem)] flex flex-col gap-1.5 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-3 shadow-2xl xl:static xl:flex-row xl:border-0 xl:bg-transparent xl:p-0 xl:shadow-none"
                : "hidden xl:flex xl:flex-row xl:items-center xl:gap-1"
            } list-none m-0`}
          >
            {navItems.map((item) => (
              <li key={item.to}>
                <NavLink
                  to={item.to}
                  end={item.end}
                  onClick={closeMenu}
                  className={({ isActive }) => {
                    if (item.isCta) {
                      return `inline-flex min-h-11 w-full whitespace-nowrap items-center justify-center rounded-lg px-4 py-2 text-sm font-semibold no-underline transition-colors xl:w-auto ${
                        isActive
                          ? "border-2 border-emerald-200 bg-[#34d399] text-[var(--accent-emerald-ink)]"
                          : "border border-emerald-400/40 bg-[var(--accent-emerald)] text-[var(--accent-emerald-ink)] hover:bg-[#34d399]"
                      }`;
                    }
                    return `inline-flex min-h-11 w-full whitespace-nowrap items-center rounded-lg border px-2.5 py-2 text-sm font-medium no-underline transition-colors xl:w-auto ${
                      isActive
                        ? "border-emerald-400/70 bg-emerald-500/15 text-[var(--accent-emerald-bright)] font-semibold"
                        : "border-transparent text-[var(--text-secondary)] hover:border-[var(--border-subtle)] hover:bg-[var(--bg-surface)] hover:text-[var(--text-primary)]"
                    }`;
                  }}
                >
                  {item.label}
                </NavLink>
              </li>
            ))}

            {isAuthenticated && isAppLockEnabled && !isAppLocked ? (
              <li>
                <button
                  type="button"
                  onClick={async () => {
                    await lockNow("session");
                    closeMenu();
                  }}
                  className="inline-flex min-h-11 w-full whitespace-nowrap items-center justify-center gap-1.5 rounded-lg border border-amber-400/50 bg-amber-500/15 px-3 py-2 text-sm font-semibold text-amber-200 transition-colors hover:bg-amber-500/25 xl:w-auto"
                >
                  <Lock className="size-4 shrink-0" aria-hidden="true" />
                  <span>Lock Now</span>
                </button>
              </li>
            ) : null}

            {isAuthenticated ? (
              <li>
                <button
                  type="button"
                  disabled={signingOut}
                  onClick={handleLogout}
                  className="inline-flex min-h-11 w-full whitespace-nowrap items-center justify-center gap-1.5 rounded-lg border border-[var(--border-control)] bg-[var(--bg-surface)] px-3 py-2 text-sm font-medium text-[var(--text-primary)] transition-colors hover:border-rose-400/70 hover:text-rose-200 disabled:opacity-60 xl:w-auto"
                >
                  <LogOut className="size-4 shrink-0" aria-hidden="true" />
                  <span>{signingOut ? "Signing Out..." : "Sign Out"}</span>
                </button>
              </li>
            ) : null}
          </ul>
        </nav>
      </div>
    </header>
  );
}
