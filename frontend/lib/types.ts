export const SEVERITIES = ["critical", "high", "medium", "low"] as const;
export type Severity = (typeof SEVERITIES)[number] | "info";
export type Counts = Record<(typeof SEVERITIES)[number], number>;

export interface Fix {
  file_path: string;
  original_code: string;
  fixed_code: string;
  explanation: string;
  auto_applicable: boolean;
  requires_import: string | null;
}

export interface Finding {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  vulnerability_type: string;
  cwe_id: string | null;
  owasp_category: string | null;
  file_path: string;
  line_start: number | null;
  line_end: number | null;
  code_snippet: string | null;
  rule_id: string | null;
  repo_url?: string;
  status?: string;
  fix_suggestion: Fix | null;
  references: string[];
  metadata: { fix_hint?: string };
}

export interface PolicyResult {
  passed: boolean;
  violations: { rule: string; message: string }[];
}

export interface DemoScan {
  repo_url: string;
  security_score: string;
  counts: Counts;
  total_findings: number;
  findings: Finding[];
  files_scanned: number;
  dependency_count: number;
  duration_seconds: number;
  warnings: string[];
  policy: PolicyResult;
}

export interface Scan {
  id: string;
  repo_url: string;
  branch: string | null;
  status: string;
  security_score: string | null;
  findings_count: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  duration_seconds: number | null;
  started_at: string;
  pull_request: number | null;
}

export interface Stats {
  total_repos: number;
  total_scans: number;
  total_findings: number;
  total_critical: number;
  total_high: number;
  total_medium: number;
  total_low: number;
  overall_grade: string | null;
  average_days_open: number | null;
}

export type Trend = Pick<
  Scan,
  "id" | "repo_url" | "started_at" | "security_score" | "critical_count" | "high_count" | "medium_count" | "low_count"
>;

export interface Repository {
  id: string;
  url: string;
  branch: string | null;
  last_scan?: {
    id: string;
    security_score: string | null;
    findings_count: number;
    completed_at: string | null;
  };
}

export interface Job {
  id: string;
  repo_id: string | null;
  repo_url: string;
  status: "queued" | "running" | "completed" | "failed";
  error: string | null;
}

export interface Identity {
  id: string;
  type: string;
  tenant_id: string;
  display_name: string | null;
  trust_score: number;
  is_revoked: boolean;
}

export interface RiskCard {
  id: string;
  identity_id: string;
  verdict: string;
  confidence: number;
  owasp_tag: string;
  evidence: string;
  timestamp: string;
}

export interface RuntimePolicy {
  id: string;
  name: string;
  description: string;
  status: string;
}

export interface AttackResult {
  total_calls: number;
  allowed: number;
  stepped_up: number;
  blocked: number;
  first_flagged_call: number | null;
}

export interface PentestJob {
  id: string;
  target_url: string;
  status: "queued" | "running" | "completed" | "failed";
  message: string;
  findings_count: number;
}

export interface PentestFinding {
  id: string;
  title: string;
  severity: Severity;
  method: string;
  endpoint: string;
  description: string;
  evidence: string;
  proof: string;
  how_to_fix: string;
  rule: { id: string; status: "suggested" | "applied" } | null;
}

export interface PentestCoverage {
  check: string;
  endpoint: string;
  outcome: "passed" | "vulnerable" | "review" | "not_tested";
  note: string;
}

export interface PentestDetails extends PentestJob {
  findings: PentestFinding[];
  coverage: PentestCoverage[];
}
