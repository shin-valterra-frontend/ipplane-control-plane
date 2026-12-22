function Spark({ values, color, label }: { values: number[]; color: string; label: string }) {
  const w = 72, h = 20;
  if (values.length < 2) return <svg width={w} height={h} role="img" aria-label={label} />;
  const min = Math.min(...values), max = Math.max(...values), span = max - min || 1;
  const pts = values.map((v, i) =>
    `${((i / (values.length - 1)) * w).toFixed(1)},${(h - 2 - ((v - min) / span) * (h - 4)).toFixed(1)}`).join(" ");
  return (
    <svg width={w} height={h} role="img" aria-label={label}>
      <polyline points={pts} fill="none" stroke={color} strokeWidth="1.5" />
    </svg>
  );
}

export function SparklinePair({ latency, throughput }: { latency: number[]; throughput: number[] }) {
  return (
    <div style={{ display: "flex", gap: 12 }}>
      <Spark values={latency} color="var(--cyan)" label="latency" />
      <Spark values={throughput} color="var(--healthy)" label="throughput" />
    </div>
  );
}
