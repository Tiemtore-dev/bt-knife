import { useId, type ComponentPropsWithRef, type ReactNode } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  HelpCircle,
  ShieldAlert,
  Skull,
  XCircle,
} from "lucide-react";

export type ButtonProps = ComponentPropsWithRef<"button"> & {
  variant?: "primary" | "secondary" | "ghost" | "danger";
  size?: "sm" | "md";
  loading?: boolean;
  loadingLabel?: string;
  icon?: ReactNode;
};

export function Button({
  variant = "primary",
  size = "md",
  loading = false,
  loadingLabel = "Chargement en cours",
  icon,
  type = "button",
  className,
  disabled,
  onClick,
  children,
  ...rest
}: ButtonProps) {
  const isBlocked = Boolean(disabled || loading);
  return (
    <>
      <button
        {...rest}
        type={type}
        disabled={disabled}
        className={className ? `btn ${className}` : "btn"}
        data-variant={variant}
        data-size={size}
        data-loading={loading || undefined}
        aria-disabled={loading || undefined}
        onClick={(e) => {
          if (isBlocked) {
            e.preventDefault();
            return;
          }
          onClick?.(e);
        }}
      >
        {icon && !loading && (
          <span aria-hidden="true" className="inline-flex items-center">
            {icon}
          </span>
        )}
        {loading && <span className="spinner" aria-hidden="true" />}
        <span className="btn-label">{children}</span>
      </button>
      <span className="visually-hidden" role="status">
        {loading ? loadingLabel : ""}
      </span>
    </>
  );
}

export function RiskBadge({ level }: { level?: string | null }) {
  const norm = (level || "UNKNOWN").toUpperCase();
  let tone: "success" | "warning" | "danger" | "info" | undefined;
  let icon: ReactNode = <HelpCircle size={13} aria-hidden="true" />;

  if (norm === "CLEAN" || norm === "BENIGN" || norm === "LOW") {
    tone = "success";
    icon = <CheckCircle2 size={13} aria-hidden="true" />;
  } else if (norm === "SUSPICIOUS" || norm === "MEDIUM") {
    tone = "warning";
    icon = <AlertTriangle size={13} aria-hidden="true" />;
  } else if (norm === "HIGH_RISK" || norm === "HIGH") {
    tone = "danger";
    icon = <ShieldAlert size={13} aria-hidden="true" />;
  } else if (norm === "MALICIOUS" || norm === "CONFIRMED_MALICIOUS" || norm === "CRITICAL") {
    tone = "danger";
    icon = <Skull size={13} aria-hidden="true" />;
  } else if (norm === "ERROR") {
    tone = "danger";
    icon = <XCircle size={13} aria-hidden="true" />;
  } else if (norm === "INFO" || norm === "INFORMATIONAL") {
    tone = "info";
  }

  return (
    <span className="badge" data-tone={tone}>
      {icon}
      <span>{norm}</span>
    </span>
  );
}

export type TextFieldProps = ComponentPropsWithRef<"input"> & {
  label: string;
  hint?: string;
  error?: string | null;
};

export function TextField({ label, hint, error, id, ...input }: TextFieldProps) {
  const autoId = useId();
  const fieldId = id ?? autoId;
  const hintId = `${fieldId}-hint`;
  const errorId = `${fieldId}-error`;
  const describedBy =
    [hint ? hintId : null, error ? errorId : null].filter(Boolean).join(" ") || undefined;

  return (
    <div className="field">
      <label className="field-label" htmlFor={fieldId}>
        {label}
        {input.required && <span className="text-[var(--color-fg-muted)]"> (requis)</span>}
      </label>
      {hint && (
        <p id={hintId} className="field-hint">
          {hint}
        </p>
      )}
      <input
        {...input}
        id={fieldId}
        className={input.className ? `input ${input.className}` : "input"}
        aria-invalid={error ? true : undefined}
        aria-describedby={describedBy}
      />
      {error && (
        <p id={errorId} className="field-error" role="alert">
          <XCircle size={15} aria-hidden="true" />
          <span>{error}</span>
        </p>
      )}
    </div>
  );
}

export function ErrorAlert({
  message,
  onRetry,
}: {
  message: string;
  onRetry?: () => void;
}) {
  return (
    <div className="alert" data-tone="danger" role="alert">
      <div className="cluster">
        <XCircle size={18} aria-hidden="true" />
        <span>{message}</span>
      </div>
      {onRetry && (
        <Button size="sm" variant="secondary" onClick={onRetry}>
          Réessayer
        </Button>
      )}
    </div>
  );
}

export function StatCard({
  label,
  value,
  hint,
  icon,
}: {
  label: string;
  value: string | number;
  hint?: string;
  icon?: ReactNode;
}) {
  return (
    <div className="card-subtle stack" style={{ gap: "0.35rem" }}>
      <div className="split">
        <span style={{ fontSize: "var(--text-xs)", color: "var(--color-fg-muted)", fontWeight: 600 }}>
          {label}
        </span>
        {icon && (
          <span aria-hidden="true" style={{ color: "var(--color-accent)" }}>
            {icon}
          </span>
        )}
      </div>
      <div className="tabular-nums" style={{ fontSize: "var(--text-xl)", fontWeight: 700 }}>
        {value}
      </div>
      {hint && (
        <div style={{ fontSize: "var(--text-xs)", color: "var(--color-fg-muted)" }}>{hint}</div>
      )}
    </div>
  );
}
