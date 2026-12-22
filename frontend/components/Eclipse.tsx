const COVERED: Record<string, number> = { "A+": 0, A: 0.12, B: 0.3, C: 0.5, D: 0.75, F: 1 };

/**
 * The Zerra mark. With a grade, the coral disc slides out from behind the black
 * one as the grade gets worse.
 */
export function Eclipse({ grade, busy, className }: { grade?: string | null; busy?: boolean; className?: string }) {
  const shown = grade ? (COVERED[grade] ?? 0.5) : 0.6;
  const offset = 3 + shown * 11;
  return (
    <svg
      viewBox="0 0 100 100"
      className={className}
      role="img"
      aria-label={busy ? "Scanning" : grade ? `Grade ${grade}` : "Zerra"}
    >
      <circle
        cx={43 + offset}
        cy={43 + offset}
        r="40"
        className={busy ? "eclipse-busy fill-coral" : "fill-coral"}
      />
      <circle cx="43" cy="43" r="41" className="fill-ink" />
      {grade && !busy ? (
        <text
          x="43"
          y="44"
          textAnchor="middle"
          dominantBaseline="central"
          className="fill-white font-sans"
          style={{ fontSize: grade.length > 1 ? 36 : 44, fontWeight: 850, fontStretch: "115%" }}
        >
          {grade}
        </text>
      ) : (
        <circle cx="43" cy="43" r="13" className="fill-paper" />
      )}
    </svg>
  );
}

export function Logo() {
  return (
    <span className="inline-flex items-center gap-2">
      <Eclipse className="size-8" />
      <span className="display text-2xl">zerra</span>
    </span>
  );
}
