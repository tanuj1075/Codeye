import React from 'react';
import { Link, useParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { Download } from 'lucide-react';
import { api, getErrorMessage } from '../api/client';
import { useToast } from '../hooks/useToast';
import {
  BDFDisclaimerBanner,
  CollectionModeBadge,
  ErrorState,
  LoadingState,
  StatusBadge,
} from '../components/ObsidianUI';

export const AnalysisReportPage: React.FC = () => {
  const { sessionId } = useParams<{ sessionId: string }>();
  const targetRef = sessionId || 'BDF-2026-091';
  const { pushToast } = useToast();

  const { data: report, isLoading, error, refetch } = useQuery({
    queryKey: ['analysis-report', targetRef],
    queryFn: async () => (await api.get(`/api/analysis/${targetRef}/report`)).data,
  });

  const downloadFile = async (fmt: 'PDF' | 'CSV' | 'JSON') => {
    if (!report?.report_code) return;
    try {
      const res = await api.get(`/api/reports/${report.report_code}/download`, {
        params: { format: fmt },
        responseType: 'blob',
      });
      const url = URL.createObjectURL(res.data);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${report.report_code}.${fmt.toLowerCase()}`;
      a.click();
      URL.revokeObjectURL(url);
      pushToast({ type: 'success', title: `Exported ${report.report_code}.${fmt.toLowerCase()}` });
    } catch (e) {
      pushToast({ type: 'error', title: 'Export failed', detail: getErrorMessage(e) });
    }
  };

  if (isLoading) return <LoadingState label="Loading forensic report..." />;
  if (error || !report) return <ErrorState message={getErrorMessage(error)} onRetry={() => refetch()} />;

  return (
    <div className="flex flex-col gap-gutter-lg">
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4 border-b border-outline pb-gutter-md">
        <div>
          <div className="flex items-center gap-2 mb-1">
            <span className="font-mono text-mono-sm text-primary uppercase">
              FORENSIC ANALYSIS REPORT · {report.session_code}
            </span>
            <CollectionModeBadge mode={report.collection_mode} />
          </div>
          <h1 className="font-headline text-display-md text-text-primary">
            {report.application_name} {report.observed_label}
          </h1>
          <p className="text-body-md text-text-secondary mt-1">
            Baseline <span className="font-mono text-secondary">{report.baseline_label}</span> vs Observed{' '}
            <span className="font-mono text-warning">{report.observed_label}</span> · Analyst: {report.created_by_name}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="px-4 py-2.5 rounded bg-surface border border-outline flex items-center gap-4">
            <div>
              <span className="block font-mono text-mono-sm text-text-secondary uppercase">BDF Score</span>
              <span className="font-headline text-headline-lg text-warning tabular-nums">
                {report.bdf_score ?? 0} / 100
              </span>
            </div>
            <StatusBadge value={(report.bdf_score ?? 0) >= 50 ? 'ELEVATED DRIFT' : 'LOW DRIFT'} />
          </div>
          {report.report_code && (
            <button
              type="button"
              onClick={() => downloadFile('PDF')}
              className="inline-flex items-center gap-2 px-4 py-2.5 rounded-sm bg-primary text-on-primary font-label text-label-lg hover:opacity-90"
            >
              <Download className="w-4 h-4" />
              <span>Export Forensic PDF</span>
            </button>
          )}
        </div>
      </div>

      <BDFDisclaimerBanner />

      <div className="flex flex-wrap gap-2">
        <Link
          to={`/bdf/${report.session_code}`}
          className="px-3 py-1.5 rounded-sm bg-surface border border-outline hover:border-primary font-label text-label-sm text-text-primary"
        >
          Open Radial BDF Explorer →
        </Link>
        <Link
          to={`/comparison/${report.session_code}`}
          className="px-3 py-1.5 rounded-sm bg-surface border border-outline hover:border-primary font-label text-label-sm text-text-primary"
        >
          Inspect Expected vs Observed Diff →
        </Link>
        {report.report_code && (
          <>
            <button
              type="button"
              onClick={() => downloadFile('CSV')}
              className="px-3 py-1.5 rounded-sm bg-surface border border-outline hover:border-text-secondary font-mono text-mono-sm text-text-secondary"
            >
              Download CSV
            </button>
            <button
              type="button"
              onClick={() => downloadFile('JSON')}
              className="px-3 py-1.5 rounded-sm bg-surface border border-outline hover:border-text-secondary font-mono text-mono-sm text-text-secondary"
            >
              Download JSON
            </button>
          </>
        )}
      </div>

      <section className="flex flex-col gap-3">
        <h2 className="font-headline text-headline-md text-text-primary">
          Detailed Findings &amp; Evidence References ({report.findings?.length || 0})
        </h2>
        {(report.findings || []).map((f: any, idx: number) => (
          <div key={f.finding_code} className="bg-surface border border-outline rounded p-4 flex flex-col gap-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="font-headline text-title-sm text-text-primary">
                {idx + 1}. {f.title} · <span className="font-mono text-text-secondary">{f.rule_code}</span>
              </h3>
              <div className="flex items-center gap-2">
                {f.mitre_technique && (
                  <span className="font-mono text-mono-sm px-2 py-0.5 rounded-xs bg-background border border-outline text-secondary">
                    MITRE {f.mitre_technique}
                  </span>
                )}
                <StatusBadge value={f.severity} />
                {(f.evidence_refs || []).map((ref: string) => (
                  <Link key={ref} to={`/evidence?q=${ref}`} className="font-mono text-mono-sm text-primary hover:underline">
                    {ref}
                  </Link>
                ))}
              </div>
            </div>
            <p className="text-body-md text-text-secondary">{f.description}</p>
            {f.mitre_rationale && (
              <p className="font-mono text-mono-sm text-text-muted">MITRE Rationale: {f.mitre_rationale}</p>
            )}
          </div>
        ))}
      </section>

      <section className="bg-surface border border-outline rounded p-gutter-lg flex flex-col gap-2">
        <h2 className="font-headline text-headline-md text-text-primary">Recommended Preventive Review Actions</h2>
        <ul className="list-disc pl-5 text-body-md text-text-secondary flex flex-col gap-1">
          <li>Compare observed artifacts against signed release baseline <span className="font-mono text-secondary">{report.baseline_label}</span> before deployment approval.</li>
          <li>Verify persistence entries, unexpected child process invocations, and unlisted external network endpoints in Incident Management.</li>
          <li>Preserve generated forensic PDF and evidence SHA-256 digests in the Report Centre for audit compliance.</li>
        </ul>
      </section>
    </div>
  );
};
