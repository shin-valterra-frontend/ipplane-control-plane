/** Country flags drawn as inline SVG, so they never depend on an emoji font (Windows and
 *  WebView2 draw regional-indicator emoji as two letters in a box). Callers always print the
 *  two-letter code next to the flag. */

const norm = (c: string) => (c.toUpperCase() === "GB" ? "UK" : c.toUpperCase());

function Art({ code }: { code: string }) {
  switch (code) {
    case "US":
      return (
        <>
          <rect width="20" height="14" fill="#fff" />
          {[0, 2, 4, 6, 8, 10, 12].map((y) => <rect key={y} y={y} width="20" height="1.08" fill="#B22234" />)}
          <rect width="9" height="7.6" fill="#3C3B6E" />
          {[2, 4.5, 7].flatMap((x) => [1.8, 3.8, 5.8].map((y) => <circle key={`${x}-${y}`} cx={x} cy={y} r=".55" fill="#fff" />))}
        </>
      );
    case "UK":
      return (
        <>
          <rect width="20" height="14" fill="#012169" />
          <path d="M0 0L20 14M20 0L0 14" stroke="#fff" strokeWidth="2.6" />
          <path d="M0 0L20 14M20 0L0 14" stroke="#C8102E" strokeWidth="1" />
          <path d="M10 0V14M0 7H20" stroke="#fff" strokeWidth="4.4" />
          <path d="M10 0V14M0 7H20" stroke="#C8102E" strokeWidth="2.4" />
        </>
      );
    case "CA":
      return (
        <>
          <rect width="20" height="14" fill="#fff" />
          <rect width="5" height="14" fill="#D52B1E" />
          <rect x="15" width="5" height="14" fill="#D52B1E" />
          <path d="M10 2.6l1 2 1.6-.6-.5 3 1.3-.8.4 1.2-2.4 1.8.2 1H10.9V12H9.1V9.6H8.2l.2-1-2.4-1.8.4-1.2 1.3.8-.5-3L8.8 4.6z" fill="#D52B1E" />
        </>
      );
    case "SG":
      return (
        <>
          <rect width="20" height="7" fill="#EF3340" />
          <rect y="7" width="20" height="7" fill="#fff" />
          <circle cx="5.2" cy="3.5" r="2.3" fill="#fff" />
          <circle cx="6.1" cy="3.5" r="2.3" fill="#EF3340" />
          {[[8.3, 1.6], [9.6, 2.7], [9.1, 4.4], [7.5, 4.4], [7, 2.7]].map(([x, y]) => <circle key={`${x}-${y}`} cx={x} cy={y} r=".45" fill="#fff" />)}
        </>
      );
    case "KR":
      return (
        <>
          <rect width="20" height="14" fill="#fff" />
          <path d="M6.6 7a3.4 3.4 0 0 1 6.8 0z" fill="#CD2E3A" />
          <path d="M13.4 7a3.4 3.4 0 0 1-6.8 0z" fill="#0047A0" />
          {[[2.4, 2.4], [17.6, 2.4], [2.4, 11.6], [17.6, 11.6]].map(([x, y]) => (
            <rect key={`${x}-${y}`} x={x! - 1.2} y={y! - 0.5} width="2.4" height="1" fill="#111" />
          ))}
        </>
      );
    case "JP":
      return (
        <>
          <rect width="20" height="14" fill="#fff" />
          <circle cx="10" cy="7" r="4.2" fill="#BC002D" />
        </>
      );
    default:
      return (
        <>
          <rect width="20" height="14" fill="#334155" />
          <path d="M3 11L10 3l7 8" stroke="#94A3B8" strokeWidth="1" fill="none" />
        </>
      );
  }
}

export function Flag({ code }: { code: string }) {
  const c = norm(code);
  return (
    <svg width="20" height="14" viewBox="0 0 20 14" role="img" aria-label={`Cờ ${c}`}
      style={{ borderRadius: 2, flex: "0 0 auto", boxShadow: "0 0 0 1px rgba(148,163,184,.25)" }}>
      <Art code={c} />
    </svg>
  );
}

/** Flag plus its code, the unit used everywhere a country is shown. */
export function FlagCode({ code }: { code: string }) {
  return (
    <span style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
      <Flag code={code} />
      <span className="mono" style={{ fontSize: 11 }}>{norm(code)}</span>
    </span>
  );
}
