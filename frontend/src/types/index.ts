export interface User {
  id: number;
  email: string;
  full_name: string;
  initials: string;
  title: string;
  role: 'ADMIN' | 'ANALYST' | 'VIEWER' | string;
  is_active: boolean;
  must_change_password?: boolean;
  onboarding_completed?: boolean;
  last_login_at?: string | null;
  created_at?: string | null;
}

export interface ApplicationItem {
  id: number;
  app_code: string;
  name: string;
  bundle_id?: string | null;
  publisher?: string | null;
  publisher_verified: boolean;
  description: string;
  category: string;
  platform: string;
  signature_status: string;
  integrity_status: string;
  latest_bdf_score?: number | null;
  collection_mode: string;
  is_archived: boolean;
  baseline_version_id?: number | null;
  observed_version_id?: number | null;
  baseline_version?: string | null;
  observed_version?: string | null;
  latest_sha256?: string | null;
  scan_count: number;
  updated_at?: string | null;
}

export interface AnalysisSessionItem {
  id: number;
  session_code: string;
  application_id: number;
  application_name: string;
  app_code: string;
  baseline_label: string;
  observed_label: string;
  status: 'QUEUED' | 'RUNNING' | 'COMPLETED' | 'FAILED' | 'CANCELLED' | string;
  progress_pct: number;
  current_stage?: string;
  bdf_score?: number | null;
  findings_count: number;
  created_by_name: string;
  collection_mode: string;
  started_at?: string | null;
  completed_at?: string | null;
  created_at: string;
}

export interface BDFData {
  session_code: string;
  application_name: string;
  app_code: string;
  baseline_ref: string;
  observed_ref: string;
  total_score: number;
  dimension_scores: Record<string, number>;
  dimension_weights: Record<string, number>;
  dimension_contributions: Record<string, number>;
  dimension_details: Record<string, {
    label: string;
    weight: number;
    drift_score: number;
    contribution_pts: number;
    changed_count: number;
    explanation: string;
  }>;
  counts: {
    added: number;
    removed: number;
    modified: number;
    unchanged: number;
    new_indicators: number;
  };
  evidence_by_dimension: Record<string, Array<{
    evidence_ref: string;
    change_type: string;
    severity: string;
    item_path: string;
    description: string;
    baseline_value?: string | null;
    observed_value?: string | null;
  }>>;
  evidence_refs: string[];
  calculation_version: string;
  calculated_at: string;
  collection_mode: string;
  disclaimer: string;
}

export interface ToastMessage {
  id: string;
  type: 'success' | 'error' | 'warning' | 'info';
  title: string;
  detail?: string;
}
