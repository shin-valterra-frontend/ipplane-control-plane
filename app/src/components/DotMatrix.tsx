import type { DotState } from "../api/types";

export function DotMatrix({ dots }: { dots: DotState[] }) {
  return (
    <div
      role="img"
      aria-label={`${dots.filter((d) => d === "ok").length}/${dots.length}`}
      style={{ display: "grid", gridTemplateColumns: "repeat(16, 7px)", gap: 4 }}
    >
      {dots.map((d, i) => (
        <span key={i} style={{ width: 7, height: 7, borderRadius: 2,
          background: d === "ok" ? "var(--healthy)" : d === "warn" ? "var(--warning)" : "var(--text-3)" }} />
      ))}
    </div>
  );
}
