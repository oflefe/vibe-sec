import { Scan } from "@/lib/types";

export function ScoreCard({ scan }: { scan: Scan }) {
  return (
    <section className="panel score">
      <div>
        <span>Status</span>
        <strong>{scan.status}</strong>
      </div>
      <div>
        <span>Safe-to-ship score</span>
        <strong>{scan.safe_to_ship_score ?? "-"}/100</strong>
      </div>
      <div>
        <span>Risk level</span>
        <strong>{scan.risk_level ?? "-"}</strong>
      </div>
      <p>{scan.summary}</p>
    </section>
  );
}
