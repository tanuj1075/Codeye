import React from 'react';
import { Link, useParams } from 'react-router-dom';
import { useMutation, useQuery } from '@tanstack/react-query';
import { StopCircle } from 'lucide-react';
import { api, getErrorMessage } from '../api/client';
import { useToast } from '../hooks/useToast';
import { ErrorState, LoadingState, StatusBadge } from '../components/ObsidianUI';

export const AnalysisProgressPage: React.FC = () => {
  const { sessionId } = useParams<{ sessionId: string }>();
  const targetRef = sessionId || 'BDF-2026-091';
  const { pushToast } = useToast();

  const { data: session, isLoading, error, refetch } = useQuery({
    queryKey: ['analysis-session', targetRef],
    queryFn: async () => (await api.get(`/api/analysis/${targetRef}`)).data,
    refetchInterval: (query) => {
      const status = query.state.data?.status;
      return status === 'QUEUED' || status === 'RUNNING' ? 1200 : false;
    },
  });

  const cancelMut = useMutation({
    mutationFn: async () => (await api.post(`/api/analysis/${targetRef}/cancel`)).data,
    onSuccess: () => {
      pushToast({ type: 'warning', title: 'Analysis cancellation requested' });
      refetch();
    },
  });

  if (isLoading) return <LoadingState label="Loading analysis pipeline telemetry..." />;
  if (error || !session) return <ErrorState message={getErrorMessage(error)} onRetry={() => refetch()} />;

  const stages = session.stages || [];
  const logs = session.activity_log || [];
  const isRunning = session.status === 'QUEUED' || session.status === 'RUNNING';

  return (
    <div className="flex flex-col gap-gutter-lg">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-outline pb-gutter-md">
        <div>
          <span className="font-mono text-mono-sm text-secondary uppercase">
            PIPELINE {session.status} · {session.progress_pct}% COMPLETE
          </span>
          <h1 className="font-headline text-display-md text-text-primary mt-1">
            Analysis Execution · {session.session_code}
          </h1>
          <p className="text-body-md text-text-secondary mt-1">
            {session.application_name} {session.baseline_label} (Baseline) vs {session.observed_label} (Observed)
          </p>
        </div>

        <div className="flex items-center gap-2">
          {isRunning && (
            <button
              type="button"
              onClick={() => cancelMut.mutate()}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-sm bg-critical-tint border border-critical/40 text-on-critical-tint font-label text-label-lg"
            >
              <StopCircle className="w-4 h-4" />
              <span>Stop Analysis</span>
            </button>
          )}
          <Link
            to={`/analysis/report/${session.session_code}`}
            className="px-4 py-2 rounded-sm bg-primary text-on-primary font-label text-label-lg hover:opacity-90"
          >
            Open Report
          </Link>
        </div>
      </div>

      {/* Progress Bar */}
      <div className="w-full h-2 bg-surface border border-outline rounded-xs overflow-hidden">
        <div
          className="h-full bg-primary transition-all duration-300"
          style={{ width: `${session.progress_pct || 0}%` }}
        />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-gutter-lg">
        {/* Pipeline Stages */}
        <div className="lg:col-span-7 bg-surface border border-outline rounded p-gutter-lg flex flex-col gap-3">
          <h2 className="font-headline text-headline-md text-text-primary">Pipeline Stages</h2>
          <div className="flex flex-col gap-2">
            {stages.map((st: any) => (
              <div
                key={st.index}
                className="px-4 py-3 rounded-sm bg-background border border-outline flex items-center justify-between gap-4"
              >
                <span className="text-body-md text-text-primary">
                  {st.index}. {st.name}
                </span>
                <div className="flex items-center gap-3 font-mono text-mono-sm">
                  {st.summary && <span className="text-text-secondary hidden sm:inline">{st.summary}</span>}
                  <StatusBadge value={st.status} />
                  {st.duration_s > 0 && <span className="text-secondary">{st.duration_s}s</span>}
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Correlation Activity Stream */}
        <div className="lg:col-span-5 bg-surface border border-outline rounded p-gutter-lg flex flex-col gap-3">
          <h2 className="font-headline text-headline-md text-text-primary">Correlation Activity Stream</h2>
          <div className="bg-background border border-outline rounded-sm p-4 font-mono text-mono-sm flex flex-col gap-2.5 max-h-96 overflow-y-auto">
            {logs.length === 0 ? (
              <span className="text-text-secondary">Awaiting backend worker output...</span>
            ) : (
              logs.map((entry: any, i: number) => {
                const color =
                  entry.level === 'critical'
                    ? 'text-critical'
                    : entry.level === 'warning'
                    ? 'text-warning'
                    : 'text-text-secondary';
                return (
                  <div key={i} className={color}>
                    <span className="text-text-muted">{entry.time}</span> [{entry.tag}] {entry.message}
                  </div>
                );
              })
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
