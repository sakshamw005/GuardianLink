import { PieChart, Pie, Cell } from "recharts";

export type Verdict = "safe" | "warning" | "danger";

const COLORS: Record<Verdict, string> = {
  safe: "#22c55e",
  warning: "#f59e0b",
  danger: "#ef4444"
};

export function RiskGauge({
  score,
  verdict
}: {
  score: number;
  verdict: Verdict;
}) {
  const safeScore = Math.max(0, Math.min(100, score));
  const riskPct = 100 - safeScore;
  const data = [
    { value: safeScore },
    { value: riskPct }
  ];

  return (
    <div className="glass-card p-6 flex flex-col items-center justify-center">
      {/* Title */}
      <h4 className="text-sm text-muted-foreground mb-2">
        Safety Score
      </h4>

      {/* Gauge */}
      <div className="flex items-center justify-center">
        <PieChart width={220} height={170}>
          <Pie
            data={data}
            startAngle={180}
            endAngle={0}
            innerRadius={60}
            outerRadius={82}
            cx="50%"
            cy="72%"
            dataKey="value"
            stroke="none"
          >
            <Cell fill={COLORS[verdict]} />
            <Cell fill="#1f2937" />
          </Pie>
        </PieChart>
      </div>

      {/* Score */}
      <div className="-mt-6 text-center">
        <div className="text-3xl font-bold">
          {safeScore} / 100
        </div>

        <div
          className="text-sm font-semibold"
          style={{ color: COLORS[verdict] }}
        >
          {verdict === "danger"
            ? `High Risk (${riskPct}% risk)`
            : verdict === "warning"
            ? `Moderate Risk (${riskPct}% risk)`
            : `Low Risk (${riskPct}% risk)`}
        </div>

        <div className="text-xs text-muted-foreground mt-1">
          Normalized active checks ({safeScore}% safe)
        </div>
      </div>
    </div>
  );
}
