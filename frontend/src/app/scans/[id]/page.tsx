import { FindingsTable } from "@/components/FindingsTable";
import { ReportActions } from "@/components/ReportActions";
import { ScoreCard } from "@/components/ScoreCard";
import { getScan } from "@/lib/api";

export default async function ScanPage({ params }: { params: { id: string } }) {
  const scan = await getScan(params.id);

  return (
    <main>
      <a href="/">New scan</a>
      <h1>Scan result</h1>
      <ScoreCard scan={scan} />
      <section className="panel">
        <h2>Finding counts</h2>
        <div className="counts">
          {Object.entries(scan.finding_counts).map(([severity, count]) => (
            <span key={severity}>{severity}: {count}</span>
          ))}
        </div>
      </section>
      <ReportActions scanId={scan.id} />
      <FindingsTable findings={scan.findings} />
    </main>
  );
}
