import type { ButtonHTMLAttributes, ReactNode } from "react";
import { CLASS_WORDS, TIERS, type Mark } from "../domain";
import type { RiskTier, ThreatClass } from "../types";

function MarkShape({ mark }: { mark: Mark }) {
  if (mark === "none") return null;
  return (
    <svg viewBox="0 0 14 14" width="14" height="14" aria-hidden="true" className="shrink-0">
      {mark === "disc" && <circle cx="7" cy="7" r="6" fill="var(--color-abuse)" />}
      {mark === "ring" && (
        <circle cx="7" cy="7" r="5" fill="none" stroke="var(--color-abuse)" strokeWidth="2.5" />
      )}
      {mark === "square" && <rect x="1.5" y="1.5" width="11" height="11" fill="currentColor" />}
      {mark === "bar" && <rect x="0" y="4.5" width="14" height="5" fill="currentColor" />}
    </svg>
  );
}

export function Tier({ tier }: { tier: RiskTier }) {
  const { word, mark } = TIERS[tier];
  return (
    <span className={`inline-flex items-center gap-2 ${mark === "none" ? "dim" : "font-medium"}`} title={tier}>
      <MarkShape mark={mark} />
      {word}
    </span>
  );
}

export function ClassName({ value }: { value: ThreatClass }) {
  return (
    <span className="inline-flex items-center gap-2">
      {value !== "benign" && <MarkShape mark="disc" />}
      {CLASS_WORDS[value]}
    </span>
  );
}

/** A thin bar for a 0..1 value. Orange only when the value measures abuse. */
export function Bar({ value, abuse = false }: { value: number; abuse?: boolean }) {
  const width = `${Math.min(1, Math.max(0, value)) * 100}%`;
  return (
    <span aria-hidden="true" className="relative block h-1.5 w-full">
      <span className="absolute inset-0 bg-current opacity-15" />
      <span
        className="absolute inset-y-0 left-0"
        style={{ width, background: abuse ? "var(--color-abuse)" : "currentColor" }}
      />
    </span>
  );
}

const TONES = {
  plain: "border-current hover:invert-surface",
  abuse: "border-abuse bg-abuse text-ink hover:bg-transparent hover:text-current",
};

export function Button({
  tone = "plain",
  className = "",
  ...rest
}: ButtonHTMLAttributes<HTMLButtonElement> & { tone?: keyof typeof TONES }) {
  return (
    <button
      type="button"
      className={`border-[1.5px] px-3 py-1.5 text-sm font-medium whitespace-nowrap disabled:pointer-events-none disabled:opacity-35 ${TONES[tone]} ${className}`}
      {...rest}
    />
  );
}

export function Heading({ children, note }: { children: ReactNode; note?: ReactNode }) {
  return (
    <div className="mb-3">
      <h2 className="title">{children}</h2>
      {note && <p className="dim mt-1 text-sm">{note}</p>}
    </div>
  );
}

export function Sparkline({ data, label }: { data: number[]; label: string }) {
  if (data.length < 2) return <span className="dim">–</span>;
  const w = 84;
  const h = 24;
  const max = Math.max(...data, 1);
  const min = Math.min(...data, 0);
  const points = data
    .map((v, i) => {
      const x = (i / (data.length - 1)) * w;
      const y = h - 2 - ((v - min) / (max - min)) * (h - 4);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(" ");
  return (
    <svg viewBox={`0 0 ${w} ${h}`} width={w} height={h} role="img" aria-label={label} className="shrink-0">
      <line x1="0" x2={w} y1={h - 1} y2={h - 1} stroke="currentColor" strokeOpacity="0.2" />
      <polyline fill="none" stroke="currentColor" strokeWidth="1.75" points={points} />
    </svg>
  );
}

export function Failure({ text, onDismiss }: { text: string; onDismiss: () => void }) {
  return (
    <div role="alert" className="invert-surface flex items-center justify-between gap-6 px-5 py-3 sm:px-10">
      <p className="font-medium break-words">{text}</p>
      <button type="button" onClick={onDismiss} className="text-sm font-medium underline underline-offset-4">
        Dismiss
      </button>
    </div>
  );
}
