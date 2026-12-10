import { useLayoutEffect, useRef } from "react";
import type { CSSProperties, ReactNode } from "react";
import { iconPaths } from "../icon-paths";
import { useApp } from "../state";

export function Icon({ name, className = "" }: { name: string; className?: string }) {
  return (
    <svg
      viewBox="0 0 24 24"
      className={`ic${className ? ` ${className}` : ""}`}
      dangerouslySetInnerHTML={{ __html: iconPaths[name] || "" }}
      aria-hidden="true"
      focusable="false"
    />
  );
}

export function Logo() {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">
      <circle cx="12" cy="12" r="3" fill="currentColor" />
      <circle cx="12" cy="12" r="7.5" fill="none" stroke="currentColor" strokeWidth="1.6" strokeDasharray="3 3" />
    </svg>
  );
}

interface SegmentOption {
  value: string | number;
  label: ReactNode;
  className?: string;
}

export function Segmented({ action, options, value, small = false, onSelect, label, disabled = false }: {
  action: string;
  options: SegmentOption[];
  value: string | number;
  small?: boolean;
  onSelect: (value: string) => void;
  label: string;
  disabled?: boolean;
}) {
  return (
    <div className={`seg${small ? " sm" : ""}`} role="group" aria-label={label}>
      {options.map((option) => (
        <button
          type="button"
          key={option.value}
          className={`${String(option.value) === String(value) ? "on" : ""}${option.className ? ` ${option.className}` : ""}`}
          data-a={action}
          data-v={option.value}
          aria-pressed={String(option.value) === String(value)}
          disabled={disabled}
          onClick={() => onSelect(String(option.value))}
        >
          {option.label}
        </button>
      ))}
    </div>
  );
}

export function ToggleRow({ setting, label, description, value, onChange, disabled = false }: {
  setting: string;
  label: string;
  description: string;
  value: boolean;
  onChange: () => void;
  disabled?: boolean;
}) {
  return (
    <div className="row">
      <div><b>{label}</b><small>{description}</small></div>
      <button
        type="button"
        role="switch"
        className={`tg ${value ? "on" : ""}`}
        data-a="tg"
        data-v={setting}
        aria-checked={value}
        aria-label={label}
        disabled={disabled}
        onClick={onChange}
      />
    </div>
  );
}

export function SignalBars({ ping, label = "Ping" }: { ping: number | null; label?: string }) {
  const strength = ping === null ? 0 : ping < 60 ? 4 : ping < 110 ? 3 : ping < 180 ? 2 : 1;
  const accessibleLabel = ping === null ? `${label}: unknown` : `${label}: ${ping} ms`;
  return (
    <i className="bars" role="img" aria-label={accessibleLabel}>
      {[1, 2, 3, 4].map((bar) => (
        <s key={bar} className={bar <= strength ? "a" : ""} style={{ height: `${bar * 4 + 2}px` }} />
      ))}
    </i>
  );
}

export function Gate() {
  const { t, runtime, requestLogin } = useApp();
  return (
    <>
      <h1>{t(runtime.pg === "prof" ? "prof" : "usage")}</h1>
      <div className="gate">
        <span className="lk2"><Icon name="lock" /></span>
        <p>{t("gp")}</p>
        <button type="button" className="btn pri" data-a="lg" onClick={requestLogin}>{t("signin")}</button>
      </div>
    </>
  );
}

export function EmptyState({ children }: { children: ReactNode }) {
  return <div className="empty" role="status">{children}</div>;
}

export function CountUpGb({ value }: { value: number }) {
  const { n } = useApp();
  const ref = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const element = ref.current;
    if (!element) return;
    const started = performance.now();
    let frame = 0;
    const draw = (now: number) => {
      const progress = Math.min(1, (now - started) / 500);
      const current = value * (1 - Math.pow(1 - progress, 3));
      element.textContent = `${n(current.toFixed(current < 10 ? 2 : 1))} GB`;
      if (progress < 1) frame = requestAnimationFrame(draw);
    };
    draw(started);
    return () => cancelAnimationFrame(frame);
  }, [n, value]);
  return <div ref={ref} className="num big" data-cn={value}>{formatGb(value, n)}</div>;
}

export function formatGb(value: number, n: (value: string | number) => string) {
  return `${n(value.toFixed(value < 10 ? 2 : 1))} GB`;
}

export function formatData(bytes: number, n: (value: string | number) => string) {
  if (bytes < 1_000_000) return `${n(Math.round(bytes / 1000))} kB`;
  if (bytes < 1_000_000_000) return `${n((bytes / 1_000_000).toFixed(1))} MB`;
  return formatGb(bytes / 1_000_000_000, n);
}

export function formatMinutes(seconds: number | null, n: (value: string | number) => string) {
  if (seconds === null) return "—";
  return n(`${String(Math.floor(seconds / 60)).padStart(2, "0")}:${String(seconds % 60).padStart(2, "0")}`);
}

export function graphPoints(values: number[], maximum: number) {
  return values.map((value, index) => {
    const x = ((index + 40 - values.length) / 39 * 240).toFixed(1);
    const y = (62 - value / maximum * 56).toFixed(1);
    return `${x},${y}`;
  }).join(" ");
}

export function cssVariables(values: Record<string, string | number>): CSSProperties {
  return values as CSSProperties;
}
