export type Finding = {
  id: string;
  rule_id: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  category: string;
  title: string;
  file_path: string | null;
  line_number: number | null;
  evidence: string;
  why_it_matters: string;
  exact_fix: string;
  confidence: "low" | "medium" | "high";
};

export type Scan = {
  id: string;
  status: "queued" | "running" | "completed" | "failed";
  safe_to_ship_score: number | null;
  risk_level: "low" | "medium" | "high" | "critical" | null;
  summary: string | null;
  finding_counts: Record<string, number>;
  findings: Finding[];
};
