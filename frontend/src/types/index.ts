export interface User {
  id: number;
  full_name: string;
  email: string;
  role: string;
  organization: string;
  created_at: string;
}

export interface UserSettings {
  preferred_mode: 'demo' | 'live';
  default_standards: string[];
  include_ml_detection: boolean;
  updated_at?: string;
}

export interface SystemStatus {
  application: string;
  version: string;
  default_mode: 'demo' | 'live';
  openrouter_configured: boolean;
  analysis_scope: string;
}

export interface ExecutionTrace {
  id?: number;
  agent_name: string;
  task_description: string;
  status: 'completed' | 'error';
  findings_count: number;
  started_at: string;
  completed_at: string;
  duration_ms: number;
  error: string | null;
  parallel_group: string;
}

export interface ScanSummaryItem {
  id: number;
  scan_type: string;
  agent_name: string;
  mode: string;
  overall_severity: string;
  priority_score: number;
  title: string;
  summary: string;
  events_count: number;
  vulns_count: number;
  input_summary?: string;
  created_at: string;
}

export interface DashboardSummary {
  total_scans: number;
  security_events_detected: number;
  vulnerabilities_detected: number;
  critical_incident_count: number;
  vulnerability_severity_breakdown: { severity: string; count: number }[];
  recent_investigations: ScanSummaryItem[];
  agent_activity_summary: {
    agent_name: string;
    executions: number;
    total_findings: number;
    avg_duration_ms: number;
    last_run_at: string;
  }[];
}

export interface AnalyticsData {
  events_by_severity: { severity: string; count: number }[];
  vulnerabilities_by_category: { category: string; count: number }[];
  agent_execution_statistics: {
    agent_name: string;
    runs: number;
    succeeded: number;
    failed: number;
    findings_generated: number;
    avg_duration_ms: number;
  }[];
  incident_trends: {
    date: string;
    scans: number;
    events: number;
    vulnerabilities: number;
    critical_count: number;
  }[];
  investigation_history: ScanSummaryItem[];
}

export interface ReportItem {
  id: number;
  scan_id: number;
  title: string;
  file_path: string;
  overall_severity: string;
  created_at: string;
  scan_type?: string;
  agent_name?: string;
  mode?: string;
}
