import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Download, Plus } from 'lucide-react';
import { api, getErrorMessage } from '../api/client';
import { useAuth } from '../hooks/useAuth';
import { useToast } from '../hooks/useToast';
import { CollectionModeBadge, ErrorState, LoadingState, Modal } from '../components/ObsidianUI';

export const ReportCentrePage: React.FC = () => {
  const [selectedCode, setSelectedCode] = useState('');
  const [genOpen, setGenOpen] = useState(false);
  const [reportType, setReportType] = useState('BDF Comparison Report');
  const [customTitle, setCustomTitle] = useState('');
  const { user } = useAuth();
  const { pushToast } = useToast();
  const queryClient = useQueryClient();
  const canGenerate = user?.role === 'ADMIN' || user?.role === 'ANALYST';

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['reports-list'],
    queryFn: async () => (await api.get('/api/reports')).data,
  });

  const createMut = useMutation({
    mutationFn: async () =>
      (await api.post('/api/reports', { report_type: reportType, title: customTitle || undefined })).data,
    onSuccess: (res) => {
      setGenOpen(false);
      setCustomTitle('');
      setSelectedCode(res.report_code);
      pushToast({ type: 'success', title: `Generated ${res.report_code}` });
      queryClient.invalidateQueries({ queryKey: ['reports-list'] });
    },
    onError: (e) => pushToast({ type: 'error', title: 'Report creation failed', detail: getErrorMessage(e) }),
  });

  const downloadReport = async (reportCode: string, fmt: string) => {
    try {
      const res = await api.get(`/api/reports/${reportCode}/download`, {
        params: { format: fmt },
        responseType: 'blob',
      });
      const url = URL.createObjectURL(res.data);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${reportCode}.${fmt.toLowerCase()}`;
      a.click();
      URL.revokeObjectURL(url);
      pushToast({ type: 'success', title: `Downloaded ${reportCode}.${fmt.toLowerCase()}` });
    } catch (e) {
      pushToast({ type: 'error', title: 'Download failed', detail: getErrorMessage(e) });
    }
  };

  const reports = data?.items || [];
  const active = reports.find((r: any) => r.report_code === selectedCode) || reports[0] || null;

  if (isLoading) return <LoadingState />;
  if (error) return <ErrorState message={getErrorMessage(error)} onRetry={() => refetch()} />;

  return (
    <div className="flex flex-col gap-gutter-lg">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-outline pb-gutter-md">
        <div>
          <h1 className="font-headline text-display-md text-text-primary">Forensic Report Centre</h1>
          <p className="text-body-md text-text-secondary mt-1">
            Generate, preview, and export genuine PDF (ReportLab), CSV, and JSON forensic deliverables from persisted records.
          </p>
        </div>
        {canGenerate && (
          <button
            type="button"
            onClick={() => setGenOpen(true)}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-sm bg-primary text-on-primary font-label text-label-lg"
          >
            <Plus className="w-4 h-4" />
            <span>Generate Report</span>
          </button>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-gutter-lg items-start">
        <div className="lg:col-span-7 flex flex-col gap-3">
          {reports.map((rpt: any) => {
            const isSel = active?.report_code === rpt.report_code;
            return (
              <div
                key={rpt.report_code}
                onClick={() => setSelectedCode(rpt.report_code)}
                className={`bg-surface border rounded p-4 cursor-pointer flex flex-col sm:flex-row sm:items-center justify-between gap-4 ${
                  isSel ? 'border-primary' : 'border-outline hover:border-text-secondary'
                }`}
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2 font-mono text-mono-sm">
                    <span className="text-secondary uppercase">{rpt.report_type} · {rpt.report_code}</span>
                    <CollectionModeBadge mode={rpt.collection_mode} />
                  </div>
                  <h2 className="font-headline text-headline-md text-text-primary mt-1">{rpt.title}</h2>
                  <span className="font-mono text-mono-sm text-text-secondary">
                    {new Date(rpt.created_at).toISOString().replace('T', ' ').slice(0, 16)} UTC · {rpt.generated_by}
                  </span>
                </div>

                <div className="flex items-center gap-1.5 shrink-0" onClick={(e) => e.stopPropagation()}>
                  {(['PDF', 'CSV', 'JSON'] as const).map((fmt) => (
                    <button
                      key={fmt}
                      type="button"
                      onClick={() => downloadReport(rpt.report_code, fmt)}
                      className={`px-2.5 py-1 rounded-xs font-mono text-mono-sm border transition-colors ${
                        fmt === 'PDF'
                          ? 'bg-primary text-on-primary border-primary hover:opacity-90'
                          : 'bg-background border-outline text-text-secondary hover:text-text-primary hover:border-text-secondary'
                      }`}
                    >
                      {fmt}
                    </button>
                  ))}
                </div>
              </div>
            );
          })}
        </div>

        <div className="lg:col-span-5 bg-surface border border-outline rounded p-gutter-lg flex flex-col gap-4">
          {active && (
            <>
              <div className="flex items-center justify-between border-b border-outline pb-3">
                <span className="font-mono text-mono-sm text-primary">PREVIEW · {active.report_code}</span>
                <button
                  type="button"
                  onClick={() => downloadReport(active.report_code, 'PDF')}
                  className="inline-flex items-center gap-1 text-label-sm font-label text-secondary hover:text-primary"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Download PDF</span>
                </button>
              </div>
              <div className="p-4 rounded-sm bg-background border border-outline flex flex-col gap-3">
                <div className="flex items-center justify-between">
                  <span className="font-label text-label-sm uppercase text-text-primary">CODEEYE FORENSIC BRIEF</span>
                  <CollectionModeBadge mode={active.collection_mode} />
                </div>
                <h3 className="font-headline text-headline-md text-text-primary">{active.title}</h3>
                <p className="text-body-md text-text-secondary">{active.summary_text}</p>
                <div className="pt-2 border-t border-outline font-mono text-mono-sm text-text-secondary">
                  Evidence Refs: {(active.evidence_refs || []).join(', ') || 'Workspace Aggregate'}
                </div>
                <p className="font-mono text-mono-sm text-text-muted">
                  Analytical notice: BDF scores quantify structural drift only, never malware probability.
                </p>
              </div>
            </>
          )}
        </div>
      </div>

      <Modal open={genOpen} onClose={() => setGenOpen(false)} title="Generate New Forensic Report">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            createMut.mutate();
          }}
          className="flex flex-col gap-4"
        >
          <label className="flex flex-col gap-1">
            <span className="font-label text-label-lg text-text-primary">Report Type</span>
            <select
              value={reportType}
              onChange={(e) => setReportType(e.target.value)}
              className="rounded-sm bg-background border border-outline px-3 py-2 text-body-md text-text-primary"
            >
              <option>Software Inspection Report</option>
              <option>BDF Comparison Report</option>
              <option>Application Behaviour Report</option>
              <option>Security Event Report</option>
              <option>Findings and Alerts Report</option>
              <option>Incident Investigation Report</option>
              <option>Evidence Integrity Report</option>
            </select>
          </label>
          <label className="flex flex-col gap-1">
            <span className="font-label text-label-lg text-text-primary">Report Title (Optional)</span>
            <input
              value={customTitle}
              onChange={(e) => setCustomTitle(e.target.value)}
              placeholder="Auto-generated if left blank"
              className="rounded-sm bg-background border border-outline px-3 py-2 text-body-md text-text-primary"
            />
          </label>
          <div className="flex justify-end gap-2">
            <button type="button" onClick={() => setGenOpen(false)} className="px-4 py-2 rounded-sm bg-surface-elevated border border-outline text-text-secondary">
              Cancel
            </button>
            <button type="submit" className="px-4 py-2 rounded-sm bg-primary text-on-primary font-label text-label-lg">
              Create Report
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
};
