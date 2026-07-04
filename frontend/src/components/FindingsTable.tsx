import { Finding } from "@/lib/types";

const severityClass: Record<Finding["severity"], string> = {
  critical: "critical",
  high: "high",
  medium: "medium",
  low: "low",
  info: "info"
};

export function FindingsTable({ findings }: { findings: Finding[] }) {
  return (
    <table>
      <thead>
        <tr>
          <th>Severity</th>
          <th>Title</th>
          <th>Category</th>
          <th>File/line</th>
          <th>Exact fix</th>
        </tr>
      </thead>
      <tbody>
        {findings.map((finding) => (
          <tr key={finding.id}>
            <td><span className={`badge ${severityClass[finding.severity]}`}>{finding.severity}</span></td>
            <td>{finding.title}</td>
            <td>{finding.category}</td>
            <td>{finding.file_path}{finding.line_number ? `:${finding.line_number}` : ""}</td>
            <td>{finding.exact_fix}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
