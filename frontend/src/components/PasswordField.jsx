import { useId, useState } from "react";
import { Eye, EyeOff } from "lucide-react";

/**
 * Accessible password input with visibility toggle, explicit label pairing,
 * autofill hints, and validation description linking.
 */
export default function PasswordField({
  id,
  name,
  label,
  value,
  onChange,
  onBlur,
  autoComplete,
  placeholder,
  error,
  hint,
  required = true,
  enterKeyHint,
  inputRef,
}) {
  const [visible, setVisible] = useState(false);
  const hintId = useId();
  const errorId = useId();
  const warningId = useId();

  const describedBy = [
    hint ? hintId : null,
    error ? errorId : null,
  ]
    .filter(Boolean)
    .join(" ");

  return (
    <div className="space-y-1.5">
      <label
        htmlFor={id}
        className="block text-sm font-medium text-[var(--text-primary)]"
      >
        {label}{" "}
        {required ? (
          <span className="text-emerald-400" aria-hidden="true">
            *
          </span>
        ) : null}
      </label>

      {hint ? (
        <p id={hintId} className="text-xs text-[var(--text-muted)]">
          {hint}
        </p>
      ) : null}

      <div className="relative flex items-center">
        <input
          ref={inputRef}
          id={id}
          name={name}
          type={visible ? "text" : "password"}
          value={value}
          onChange={onChange}
          onBlur={onBlur}
          autoComplete={autoComplete}
          placeholder={placeholder}
          required={required}
          enterKeyHint={enterKeyHint}
          aria-invalid={error ? "true" : undefined}
          aria-describedby={describedBy || undefined}
          className="estate-input pr-12"
        />

        <button
          type="button"
          aria-pressed={visible}
          aria-label={visible ? `Hide ${label}` : `Show ${label}`}
          aria-describedby={warningId}
          onClick={() => setVisible((prev) => !prev)}
          className="absolute right-1.5 inline-flex min-h-10 min-w-10 items-center justify-center rounded-lg text-[var(--text-secondary)] transition-colors hover:bg-[var(--bg-card)] hover:text-[var(--accent-emerald-bright)]"
        >
          {visible ? (
            <EyeOff className="size-4" aria-hidden="true" />
          ) : (
            <Eye className="size-4" aria-hidden="true" />
          )}
        </button>

        <span id={warningId} className="visually-hidden">
          Warning: toggling visibility will display your password on screen.
        </span>
      </div>

      {error ? (
        <p id={errorId} className="text-xs font-medium text-rose-300">
          {error}
        </p>
      ) : null}
    </div>
  );
}
