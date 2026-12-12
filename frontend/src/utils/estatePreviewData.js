import {
  Activity,
  FileKey2,
  KeyRound,
  Layers,
  ShieldAlert,
  Smartphone,
  TimerReset,
  Users,
} from "lucide-react";

export const CONTINUITY_SCENARIOS = [
  {
    title: "Mobile Device Loss",
    description:
      "Prevent irreversible account lockouts when your primary phone or hardware authenticator is lost or stolen.",
  },
  {
    title: "Long-Term Incapacitation",
    description:
      "Empower designated contacts to manage essential financial and utility accounts after verified medical incapacity.",
  },
  {
    title: "Unexpected Passing",
    description:
      "Deliver structured digital instructions, asset inventories, and recovery secrets through controlled estate release.",
  },
  {
    title: "Account Continuity",
    description:
      "Eliminate guesswork around critical cloud storage, subscriptions, domains, and institutional credentials.",
  },
];

export const FEATURE_PREVIEW_MODULES = [
  {
    id: "auth-sessions",
    title: "Account Auth & Device Security",
    phase: "Active · Phase 2",
    description:
      "Argon2id credentials, verified email onboarding, server-side MongoDB sessions, and email OTP protection on new devices.",
    icon: ShieldAlert,
  },
  {
    id: "app-lock",
    title: "App Lock & Biometric Passkeys",
    phase: "Active · Phase 3",
    description:
      "WebAuthn platform biometrics, 6-digit Argon2id PIN fallback, manual Lock Now, reload lock, and 5-minute inactivity protection.",
    icon: ShieldAlert,
  },
  {
    id: "vault",
    title: "Encrypted Digital Asset Vault",
    phase: "Active · Phase 4",
    description:
      "Client-side AES-256-GCM asset records & encrypted documents wrapped with an Argon2id Vault Passphrase.",
    icon: FileKey2,
  },
  {
    id: "subscriptions",
    title: "Digital Account & Subscription Registry",
    phase: "Active · Phase 4",
    description:
      "Organize banking portals, domains, cloud drives, insurance policies, and subscriptions across 12 encrypted categories.",
    icon: Layers,
  },
  {
    id: "contacts",
    title: "Trusted-Contact Quorum",
    phase: "Active · Phase 5",
    description:
      "Invite verified contacts with strict role separation across Trusted Contacts, Emergency Contacts, and Recovery Participants.",
    icon: Users,
  },
  {
    id: "dead-mans-switch",
    title: "Dead-Man's Switch",
    phase: "Active · Phase 6",
    description:
      "Scheduled liveness check-ins with configurable grace periods, missed check-in detection, and owner cancellation vetoes without automatic key release.",
    icon: TimerReset,
  },
  {
    id: "shamir",
    title: "Shamir's Secret Sharing",
    phase: "Active · Phase 5",
    description:
      "Split vault recovery keys client-side (default 3-of-5) encrypted to verified ECDH P-256 recipient public keys.",
    icon: KeyRound,
  },
  {
    id: "lost-device",
    title: "Lost-Device & Emergency Recovery",
    phase: "Planned · Future Phase",
    description:
      "Dedicated emergency verification workflows with cooling-off timers to recover access without weakening day-to-day security.",
    icon: Smartphone,
  },
  {
    id: "inheritance",
    title: "Controlled Digital Inheritance",
    phase: "Planned · Future Phase",
    description:
      "Release specific assets strictly to the intended recipient only after quorum verification and cooling-off completion.",
    icon: Activity,
  },
];

export const HOW_IT_WORKS_STEPS = [
  {
    stepNumber: "01",
    title: "Inventory & Encrypt Critical Assets",
    description:
      "Catalog essential accounts, recovery instructions, and subscriptions inside an encrypted vault with per-asset release policies.",
  },
  {
    stepNumber: "02",
    title: "Distribute Threshold Recovery Shares",
    description:
      "Assign trusted contacts and split master recovery material using Shamir's Secret Sharing so no single person or server holds the full key.",
  },
  {
    stepNumber: "03",
    title: "Maintain Automated Liveness Check-Ins",
    description:
      "Confirm routine activity on your cadence. Missed check-ins trigger escalating reminders and a grace period before any escalation begins.",
  },
  {
    stepNumber: "04",
    title: "Execute Verified Quorum Release",
    description:
      "Only after mandatory cooling-off windows and trusted-contact quorum verification are targeted digital inheritance instructions unlocked.",
  },
];
