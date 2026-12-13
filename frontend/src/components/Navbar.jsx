import { useEffect, useRef, useState } from "react";
import { Link, NavLink, useLocation, useNavigate } from "react-router-dom";
import { ChevronDown, Lock, LogOut, Menu, ShieldCheck, X } from "lucide-react";
import { useAppLock } from "../hooks/useAppLock";
import { useAuth } from "../hooks/useAuth";

const GUEST_NAV_ITEMS = [
  { to: "/", label: "Overview", end: true },
  { to: "/login", label: "Sign In" },
  { to: "/register", label: "Create Estate", isCta: true },
];

const AUTH_PRIMARY_NAV_ITEMS = [
  { to: "/", label: "Overview", end: true },
  { to: "/dashboard", label: "Dashboard" },
  { to: "/vault", label: "Vault" },
  { to: "/contacts", label: "Contacts" },
  { to: "/recovery", label: "Recovery" },
  { to: "/dead-mans-switch", label: "Check-Ins" },
  { to: "/emergency-review", label: "Reviews" },
];

const AUTH_SECURITY_NAV_ITEMS = [
  { to: "/security", label: "Security Settings", end: true },
  { to: "/security/app-lock", label: "App Lock" },
  { to: "/security/sessions", label: "Active Sessions" },
  { to: "/security/devices", label: "Trusted Devices" },
  { to: "/emergency-access", label: "Emergency Access", end: true },
  { to: "/emergency-access/settings", label: "Emergency Policy" },
];

function getNavLinkClass(isActive, isCta = false) {
  if (isCta) {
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
}

/**
 * Primary navigation bar adapting between guest and authenticated navigation
 * trees while keeping one semantic <nav> landmark and compact desktop grouping.
 */
export default function Navbar() {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [securityMenuOpen, setSecurityMenuOpen] = useState(false);
  const [signingOut, setSigningOut] = useState(false);
  const toggleButtonRef = useRef(null);
  const securityMenuRef = useRef(null);
  const securityButtonRef = useRef(null);
  const location = useLocation();
  const navigate = useNavigate();
  const { isAuthenticated, logout } = useAuth();
  const { isAppLockEnabled, isAppLocked, lockNow } = useAppLock();

  const closeAllMenus = () => {
    setMobileMenuOpen(false);
    setSecurityMenuOpen(false);
  };

  const navItems = isAuthenticated ? AUTH_PRIMARY_NAV_ITEMS : GUEST_NAV_ITEMS;
  const isSecurityRoute =
    location.pathname === "/security" ||
    location.pathname.startsWith("/security/") ||
    location.pathname === "/emergency-access" ||
    location.pathname.startsWith("/emergency-access/");

  useEffect(() => {
    if (!mobileMenuOpen && !securityMenuOpen) {
      return undefined;
    }

    function handleKeyDown(event) {
      if (event.key !== "Escape") {
        return;
      }
      if (securityMenuOpen) {
        setSecurityMenuOpen(false);
        securityButtonRef.current?.focus();
        return;
      }
      if (mobileMenuOpen) {
        setMobileMenuOpen(false);
        toggleButtonRef.current?.focus();
      }
    }

    function handlePointerDown(event) {
      if (
        securityMenuOpen &&
        securityMenuRef.current &&
        !securityMenuRef.current.contains(event.target)
      ) {
        setSecurityMenuOpen(false);
      }
    }

    window.addEventListener("keydown", handleKeyDown);
    window.addEventListener("pointerdown", handlePointerDown);
    return () => {
      window.removeEventListener("keydown", handleKeyDown);
      window.removeEventListener("pointerdown", handlePointerDown);
    };
  }, [mobileMenuOpen, securityMenuOpen]);

  function handleSecurityBlur(event) {
    if (
      securityMenuOpen &&
      event.relatedTarget &&
      securityMenuRef.current &&
      !securityMenuRef.current.contains(event.relatedTarget)
    ) {
      setSecurityMenuOpen(false);
    }
  }

  async function handleLogout() {
    setSigningOut(true);
    try {
      await logout();
      closeAllMenus();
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
          onClick={closeAllMenus}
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
            onClick={() => {
              setMobileMenuOpen((open) => {
                if (open) {
                  setSecurityMenuOpen(false);
                }
                return !open;
              });
            }}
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
                ? "absolute inset-x-4 top-[calc(100%+0.5rem)] flex max-h-[calc(100dvh-5rem)] flex-col gap-1.5 overflow-y-auto rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-3 shadow-2xl xl:static xl:max-h-none xl:flex-row xl:items-center xl:gap-1 xl:overflow-visible xl:border-0 xl:bg-transparent xl:p-0 xl:shadow-none"
                : "hidden xl:flex xl:flex-row xl:items-center xl:gap-1"
            } list-none m-0`}
          >
            {navItems.map((item) => (
              <li key={item.to}>
                <NavLink
                  to={item.to}
                  end={item.end}
                  onClick={closeAllMenus}
                  className={({ isActive }) => getNavLinkClass(isActive, item.isCta)}
                >
                  {item.label}
                </NavLink>
              </li>
            ))}

            {isAuthenticated ? (
              <li
                ref={securityMenuRef}
                className="relative"
                onBlur={handleSecurityBlur}
              >
                <button
                  ref={securityButtonRef}
                  type="button"
                  aria-expanded={securityMenuOpen}
                  aria-controls="security-navigation-menu"
                  onClick={() => setSecurityMenuOpen((open) => !open)}
                  className={`inline-flex min-h-11 w-full whitespace-nowrap items-center justify-between gap-1.5 rounded-lg border px-2.5 py-2 text-sm font-medium transition-colors xl:w-auto xl:justify-center ${
                    isSecurityRoute || securityMenuOpen
                      ? "border-emerald-400/70 bg-emerald-500/15 text-[var(--accent-emerald-bright)] font-semibold"
                      : "border-transparent text-[var(--text-secondary)] hover:border-[var(--border-subtle)] hover:bg-[var(--bg-surface)] hover:text-[var(--text-primary)]"
                  }`}
                >
                  <span>Security</span>
                  <ChevronDown
                    className={`size-4 shrink-0 transition-transform duration-150 ${
                      securityMenuOpen ? "rotate-180" : ""
                    }`}
                    aria-hidden="true"
                  />
                </button>

                <ul
                  id="security-navigation-menu"
                  hidden={!securityMenuOpen}
                  className="mt-1.5 flex flex-col gap-1 border-l border-[var(--border-subtle)] pl-3 list-none m-0 xl:absolute xl:right-0 xl:top-[calc(100%+0.5rem)] xl:z-50 xl:mt-0 xl:min-w-52 xl:max-w-[calc(100vw-2rem)] xl:rounded-xl xl:border xl:border-[var(--border-subtle)] xl:bg-[var(--bg-surface)] xl:p-2 xl:shadow-2xl"
                >
                  {AUTH_SECURITY_NAV_ITEMS.map((item) => (
                    <li key={item.to}>
                      <NavLink
                        to={item.to}
                        end={item.end}
                        onClick={closeAllMenus}
                        className={({ isActive }) =>
                          `inline-flex min-h-11 w-full whitespace-nowrap items-center rounded-lg border px-3 py-2 text-sm font-medium no-underline transition-colors ${
                            isActive
                              ? "border-emerald-400/70 bg-emerald-500/15 text-[var(--accent-emerald-bright)] font-semibold"
                              : "border-transparent text-[var(--text-secondary)] hover:border-[var(--border-subtle)] hover:bg-[#070b14]/60 hover:text-[var(--text-primary)]"
                          }`
                        }
                      >
                        {item.label}
                      </NavLink>
                    </li>
                  ))}
                </ul>
              </li>
            ) : null}

            {isAuthenticated && isAppLockEnabled && !isAppLocked ? (
              <li>
                <button
                  type="button"
                  onClick={async () => {
                    await lockNow("session");
                    closeAllMenus();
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
