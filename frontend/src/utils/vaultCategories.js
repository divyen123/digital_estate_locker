export const DIGITAL_ASSET_CATEGORIES = [
  "Personal Documents",
  "Financial Information",
  "Insurance",
  "Bank and Financial Accounts",
  "Online Accounts",
  "Subscriptions",
  "Cloud Storage",
  "Social Media",
  "Domain and Hosting",
  "Recovery Instructions",
  "Digital Memories",
  "Other",
];

export const CATEGORY_FIELD_SCHEMAS = {
  "Personal Documents": [
    { key: "documentType", label: "Document Type", type: "text", placeholder: "e.g., Passport, Will, Property Deed" },
    { key: "referenceCode", label: "Document / Identifier Reference", type: "text", placeholder: "e.g., Reference or registry number" },
    { key: "custodyLocation", label: "Physical / Safe Location", type: "text", placeholder: "e.g., Home fireproof safe, lawyer office" },
    { key: "notes", label: "Notes & Executor Guidance", type: "textarea", placeholder: "Instructions for verifying or locating the document" },
  ],
  "Financial Information": [
    { key: "institution", label: "Institution / Entity", type: "text", placeholder: "e.g., Brokerage, Tax Preparer, CPA" },
    { key: "accountReference", label: "Reference / Last 4 Digits Only", type: "text", placeholder: "Avoid full account/PIN numbers where possible" },
    { key: "advisorContact", label: "Advisor / Contact Details", type: "text", placeholder: "Advisor name, phone, or firm" },
    { key: "notes", label: "Continuity Notes", type: "textarea", placeholder: "Periodic statements, tax filings, or instructions" },
  ],
  Insurance: [
    { key: "provider", label: "Insurance Provider", type: "text", placeholder: "e.g., Life, Health, Home, or Vehicle Insurer" },
    { key: "policyReference", label: "Policy Reference", type: "text", placeholder: "Policy number or group identifier" },
    { key: "renewalDate", label: "Renewal / Expiry Date", type: "date", placeholder: "" },
    { key: "contactInfo", label: "Claims Contact Information", type: "text", placeholder: "Agent name, email, or claims helpline" },
    { key: "notes", label: "Notes", type: "textarea", placeholder: "Beneficiary details or policy location" },
  ],
  "Bank and Financial Accounts": [
    { key: "institution", label: "Bank / Institution Name", type: "text", placeholder: "e.g., Savings, Checking, Mutual Fund Portal" },
    { key: "accountIdentifier", label: "Account Reference / Branch", type: "text", placeholder: "Use non-secret label or masked reference" },
    { key: "website", label: "Official Portal URL", type: "url", placeholder: "https://..." },
    { key: "recoveryInstructions", label: "Nominee & Recovery Steps", type: "textarea", placeholder: "Nominee details and branch documentation required" },
    { key: "notes", label: "Notes", type: "textarea", placeholder: "Additional continuity guidance" },
  ],
  "Online Accounts": [
    { key: "serviceName", label: "Service Name", type: "text", placeholder: "e.g., Primary Email, Government Tax Portal" },
    { key: "accountIdentifier", label: "Account Identifier / Username", type: "text", placeholder: "Email or username (avoid banking passwords)" },
    { key: "website", label: "Website URL", type: "url", placeholder: "https://..." },
    { key: "recoveryInstructions", label: "Recovery Instructions", type: "textarea", placeholder: "Where MFA/hardware keys or emergency codes are stored" },
    { key: "notes", label: "Notes", type: "textarea", placeholder: "Close, transfer, or archive preference" },
  ],
  Subscriptions: [
    { key: "serviceName", label: "Service Name", type: "text", placeholder: "e.g., Cloud Backup, Streaming, Productivity" },
    { key: "billingCycle", label: "Billing Cycle", type: "text", placeholder: "e.g., Monthly ($12) / Annual" },
    { key: "renewalDate", label: "Next Renewal Date", type: "date", placeholder: "" },
    { key: "notes", label: "Cancellation / Transfer Notes", type: "textarea", placeholder: "Card billed or steps to cancel" },
  ],
  "Cloud Storage": [
    { key: "provider", label: "Cloud Provider", type: "text", placeholder: "e.g., Drive, iCloud, OneDrive, Proton" },
    { key: "accountIdentifier", label: "Account Email / Identifier", type: "text", placeholder: "Registered account handle" },
    { key: "recoveryInstructions", label: "Archive & Access Instructions", type: "textarea", placeholder: "Important folders and legacy contact setup" },
    { key: "notes", label: "Notes", type: "textarea", placeholder: "Retention preferences" },
  ],
  "Social Media": [
    { key: "platform", label: "Platform Name", type: "text", placeholder: "e.g., LinkedIn, X, Instagram, GitHub" },
    { key: "accountIdentifier", label: "Handle / Profile URL", type: "text", placeholder: "@username or profile link" },
    { key: "legacyAction", label: "Memorialize or Delete Preference", type: "text", placeholder: "e.g., Memorialize, Archive & Delete" },
    { key: "notes", label: "Notes", type: "textarea", placeholder: "Pre-configured legacy contact settings" },
  ],
  "Domain and Hosting": [
    { key: "registrar", label: "Registrar / Hosting Provider", type: "text", placeholder: "e.g., Cloudflare, Namecheap, AWS" },
    { key: "domainList", label: "Domains / Services", type: "text", placeholder: "example.com, app.example.org" },
    { key: "renewalDate", label: "Renewal Date", type: "date", placeholder: "" },
    { key: "notes", label: "Transfer & DNS Notes", type: "textarea", placeholder: "Billing owner and EPP transfer guidance" },
  ],
  "Recovery Instructions": [
    { key: "targetSystem", label: "Target System or Device", type: "text", placeholder: "e.g., Password Manager Emergency Kit, YubiKey" },
    { key: "backupLocation", label: "Physical / Offline Location", type: "text", placeholder: "Where backup hardware or printed sheet resides" },
    { key: "recoveryInstructions", label: "Step-by-Step Verification", type: "textarea", placeholder: "Order of recovery steps for trusted contacts" },
    { key: "notes", label: "Notes", type: "textarea", placeholder: "Context and precautions" },
  ],
  "Digital Memories": [
    { key: "archiveName", label: "Collection / Archive Name", type: "text", placeholder: "e.g., Family Photo Archive 2015-2026" },
    { key: "storageLocation", label: "Drive / Cloud Location", type: "text", placeholder: "e.g., Encrypted NAS + Cloud backup folder" },
    { key: "recipientGuidance", label: "Recipient & Sharing Wishes", type: "text", placeholder: "Who should receive copies" },
    { key: "notes", label: "Notes", type: "textarea", placeholder: "Album context" },
  ],
  Other: [
    { key: "referenceLabel", label: "Context / Reference Label", type: "text", placeholder: "Subject or external organization" },
    { key: "website", label: "Related URL (Optional)", type: "url", placeholder: "https://..." },
    { key: "notes", label: "Notes & Continuity Instructions", type: "textarea", placeholder: "Encrypted details for future reference" },
  ],
};

export function getFieldsForCategory(category) {
  return CATEGORY_FIELD_SCHEMAS[category] || CATEGORY_FIELD_SCHEMAS.Other;
}

export const VAULT_PROVIDER_SECURITY_WARNING =
  "Estate-Management Notice: This encrypted vault preserves continuity instructions and asset references using AES-256-GCM. It does not replace the multi-factor security controls of banks, password managers, or original providers—avoid storing active PINs or unnecessary high-risk secrets.";
