import React, { useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { api, getErrorMessage } from '../api/client';
import { BDFDisclaimerBanner, CollectionModeBadge, ErrorState, LoadingState, StatusBadge } from '../components/ObsidianUI';
import { RadialBDF } from '../components/RadialBDF';
import type { BDFData } from '../types';

export const BDFExplorerPage: React.FC = () => {
  const { sessionId } = useParams<{ sessionId: string }>();
  const navigate = useNavigate();
  const [selectedDim, setSelectedDim] = useState<string>('persistence');

  const { data: sessionsList } = useQuery({
    queryKey: ['sessions-for-bdf'],
    queryFn: async () => (await api.get('/api/analysis?status=COMPLETED&page_size=20')).data,
  });

  const activeCode = sessionId || sessionsList?.items?.[0]?.session_code || 'BDF-2026-091';

  const { data: bdf, isLoading, error, refetch } = useQuery<BDFData>({
    queryKey: ['bdf-data', activeCode],
    queryFn: async () => (await api.get(`/api/analysis/${activeCode}/bdf`)).data,
    enabled: Boolean(activeCode),
  });

  if (isLoading) return <LoadingState label="Computing radial Behavioural Drift Fingerprint..." />;
  if (error || !bdf) return <ErrorState message={getErrorMessage(error)} onRetry={() => refetch()} />;

  const dimDetail = bdf.dimension_details?.[selectedDim];
  const dimEvidence = bdf.evidence_by_dimension?.[selectedDim] || [];
  const contrib = bdf.dimension_contributions?.[selectedDim] ?? 0;

  return (
    <div className="flex flex-col gap-gutter-lg">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4 border-b border-outline pb-gutter-md">
        <div>
          <div className="flex items-center gap-2 mb-1">
            <span className="font-mono text-mono-sm text-primary uppercase">
              CODEEYE Signature Engine · Session {bdf.session_code}
            </span>
            <CollectionModeBadge mode={bdf.collection_mode} />
          </div>
          <h1 className="font-headline text-display-md text-text-primary">Behavioural Drift Fingerprint</h1>
          <p className="text-body-md text-text-secondary mt-1">
            {bdf.application_name}: Baseline <span className="font-mono text-secondary">{bdf.baseline_ref}</span> vs Observed{' '}
            <span className="font-mono text-warning">{bdf.observed_ref}</span> · Composite structural delta (not malware probability).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Select analysis session"
            value={activeCode}
            onChange={(e) => navigate(`/bdf/${e.target.value}`)}
            className="rounded-sm bg-surface border border-outline px-3 py-1.5 font-mono text-mono-sm text-text-primary focus:border-primary focus:outline-none"
          >
            {(sessionsList?.items || []).map((s: any) => (
              <option key={s.session_code} value={s.session_code}>
                {s.session_code} — {s.application_name} ({s.observed_label})
              </option>
            ))}
          </select>
          <Link
            to={`/comparison/${bdf.session_code}`}
            className="px-4 py-1.5 rounded-sm bg-primary text-on-primary font-label text-label-lg hover:opacity-90"
          >
            Open Side-by-Side Diff
          </Link>
        </div>
      </div>

      {/* Counts Strip */}
      <div className="flex flex-wrap gap-2 font-mono text-mono-sm">
        <span className="px-2.5 py-1 rounded-xs bg-surface border border-outline text-primary">+{bdf.counts.added} ADDED</span>
        <span className="px-2.5 py-1 rounded-xs bg-surface border border-outline text-critical">-{bdf.counts.removed} REMOVED</span>
        <span className="px-2.5 py-1 rounded-xs bg-surface border border-outline text-warning">~{bdf.counts.modified} MODIFIED</span>
        <span className="px-2.5 py-1 rounded-xs bg-surface border border-outline text-secondary">={bdf.counts.unchanged} UNCHANGED</span>
        <span className="px-2.5 py-1 rounded-xs bg-critical-tint border border-critical/30 text-on-critical-tint">
          {bdf.counts.new_indicators} NEW INDICATORS
        </span>
      </div>

      <BDFDisclaimerBanner />

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-gutter-xl items-start">
        <div className="lg:col-span-7 bg-surface border border-outline rounded p-gutter-lg flex flex-col gap-4">
          <div className="flex items-center justify-between font-mono text-mono-sm">
            <div className="flex items-center gap-4">
              <span className="flex items-center gap-1.5 text-secondary">
                <span className="w-2.5 h-0.5 bg-secondary inline-block" /> Baseline ({bdf.baseline_ref})
              </span>
              <span className="flex items-center gap-1.5 text-primary">
                <span className="w-2.5 h-0.5 bg-primary inline-block" /> Observed ({bdf.observed_ref})
              </span>
            </div>
            <span className="text-text-secondary">Click any sector or dimension</span>
          </div>

          <RadialBDF bdf={bdf} selectedDim={selectedDim} onSelectDim={setSelectedDim} />
        </div>

        <div className="lg:col-span-5 flex flex-col gap-gutter-lg">
          <div className="bg-surface border border-outline rounded p-gutter-lg flex flex-col gap-4">
            <div className="flex items-center justify-between border-b border-outline pb-3">
              <div>
                <span className="font-mono text-mono-sm text-primary uppercase">Selected Dimension</span>
                <h2 className="font-headline text-headline-md text-text-primary">
                  {dimDetail?.label || selectedDim} ({bdf.dimension_weights[selectedDim] ?? 0}%)
                </h2>
              </div>
              <span className="font-mono text-mono-md text-critical">+{contrib} pts</span>
            </div>

            {dimDetail?.explanation && (
              <p className="text-body-md text-text-secondary">{dimDetail.explanation}</p>
            )}

            <div className="flex flex-col gap-2.5">
              {dimEvidence.length === 0 ? (
                <div className="p-4 rounded-sm bg-background border border-outline text-body-md text-text-secondary">
                  No anomalous changes recorded in this dimension for session {bdf.session_code}.
                </div>
              ) : (
                dimEvidence.map((ev, idx) => (
                  <div key={idx} className="p-gutter-md bg-background border border-outline rounded-sm flex flex-col gap-1">
                    <div className="flex items-center justify-between gap-2">
                      <Link
                        to={`/evidence?q=${encodeURIComponent(ev.evidence_ref)}`}
                        className="font-mono text-mono-sm text-primary hover:underline"
                      >
                        {ev.evidence_ref} · {ev.change_type}
                      </Link>
                      <StatusBadge value={ev.severity} />
                    </div>
                    <p className="font-mono text-mono-sm text-text-primary break-all">{ev.item_path}</p>
                    <p className="text-body-md text-text-secondary">{ev.description}</p>
                  </div>
                ))
              )}
            </div>
          </div>

          <div className="bg-surface border border-outline rounded p-gutter-lg flex flex-col gap-3">
            <h2 className="font-headline text-headline-md text-text-primary">Scoring Model &amp; Category Weights</h2>
            <p className="text-body-md text-text-secondary">
              BDF = Σ(Dimension Drift × Weight) / 100 (<span className="font-mono text-text-primary">0 = identical, 100 = high divergence</span>).
              It is an analytical drift metric, never a malware probability score.
            </p>
            <div className="flex flex-col gap-2 font-mono text-mono-sm">
              {Object.entries(bdf.dimension_weights).map(([k, w]) => (
                <div key={k} className="flex items-center justify-between">
                  <span className="text-text-secondary capitalize">{k.replace('_', ' ')}</span>
                  <span className="text-text-primary">{w}%</span>
                </div>
              ))}
            </div>
            <Link to="/settings" className="text-label-lg font-label text-secondary hover:text-primary mt-1">
              Configure BDF weights in Settings →
            </Link>
          </div>
        </div>
      </div>
    </div>
  );
};
