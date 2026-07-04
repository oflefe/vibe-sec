"use client";

import { reportUrl } from "@/lib/api";

export function ReportActions({ scanId }: { scanId: string }) {
  return (
    <div className="actions">
      <a className="button" href={reportUrl(scanId)} target="_blank">Markdown export</a>
      <button type="button" disabled title="Configure GITHUB_TOKEN and call the API to create issues">Create GitHub issues</button>
    </div>
  );
}
