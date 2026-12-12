export const CONTACT_ROLE_OPTIONS = [
  {
    value: "trusted_contact",
    label: "Trusted Contact",
    shortLabel: "Trusted Contact",
    description:
      "Verified estate contact without automatic access to vault assets or cryptographic shares.",
  },
  {
    value: "recovery_participant",
    label: "Recovery Participant",
    shortLabel: "Recovery Participant",
    description:
      "Holds one encrypted Shamir key share (with verified recipient public key) for future quorum recovery. Cannot reconstruct alone.",
  },
  {
    value: "emergency_contact",
    label: "Emergency Contact",
    shortLabel: "Emergency Contact",
    description:
      "Designated to receive emergency notifications without automatic access to encrypted assets or key shares.",
  },
];

export const ROLE_LABELS = Object.fromEntries(
  CONTACT_ROLE_OPTIONS.map((item) => [item.value, item.label])
);

export const INVITATION_STATUS_BADGES = {
  pending: {
    label: "Pending",
    className: "border-amber-500/45 bg-amber-500/10 text-amber-200",
  },
  accepted: {
    label: "Accepted",
    className: "border-emerald-500/45 bg-emerald-500/10 text-emerald-300",
  },
  declined: {
    label: "Declined",
    className: "border-slate-500/45 bg-slate-500/10 text-slate-300",
  },
  expired: {
    label: "Expired",
    className: "border-orange-500/45 bg-orange-500/10 text-orange-300",
  },
  revoked: {
    label: "Revoked",
    className: "border-rose-500/45 bg-rose-500/10 text-rose-300",
  },
};

export const RECOMMENDED_THRESHOLDS = {
  2: 2,
  3: 2,
  4: 3,
  5: 3,
  6: 4,
  7: 4,
};

export function getRecommendedThreshold(participantCount) {
  if (RECOMMENDED_THRESHOLDS[participantCount]) {
    return RECOMMENDED_THRESHOLDS[participantCount];
  }
  return Math.max(2, Math.ceil(participantCount / 2));
}

export function formatKeyFingerprint(hexFingerprint) {
  if (!hexFingerprint) return "None";
  const upper = String(hexFingerprint).toUpperCase().slice(0, 32);
  return upper.match(/.{1,4}/g)?.join("-") || upper;
}

export const KEY_SHARING_EXPLANATION =
  "Your Vault Master Key is divided into separate encrypted shares. The configured number of authorized recovery participants must cooperate before the original key can be reconstructed.";
