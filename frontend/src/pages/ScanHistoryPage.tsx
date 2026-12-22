import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { Search } from 'lucide-react';
import { api, getErrorMessage } from '../api/client';
import { CollectionModeBadge, EmptyState, ErrorState, LoadingState, StatusBadge } from '../components/ObsidianUI';

export const ScanHistoryPage: React.FC = () => {
  const [q, setQ] = useState('');
  const [status, setStatus] = useState('ALL');
  const navigate = useNavigate();

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['scan-history', q, status],
    queryFn: async () => (await api.get('/api/analysis', { params: { q, status, page_size: 50 } })).data,
  });

  const items = data?.items || [];

  return (
    <div className="flex flex-col gap-gutter-lg">
      <div className="border-b border-outline pb-gutter-md">
        <h1 className="font-headline text-display-md text-text-primary">Analysis &amp; Scan History</h1>
        <p className="text-body-md text-text-secondary mt-1">
          Chronological ledger of all baseline-to-observed comparisons and generated BDF reports.
        </p>
      </div>

      <div className="flex flex-col sm:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="w-4 h-4 text-text-secondary absolute left-3 top-2.5" />
          <input
            type="search"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Search Session ID or Application..."
            className="w-full rounded-sm bg-surface border border-outline pl-9 pr-3 py-2 text-body-md text-text-primary focus:border-primary focus:outline-none"
          />
        </div>
        <select
          aria-label="Filter status"
          value={status}
          onChange={(e) => setStatus(e.target.value)}
          className="rounded-sm bg-surface border border-outline px-3 py-2 text-body-md text-text-primary"
        >
          <option value="ALL">Status: All</option>
          <option value="COMPLETED">Completed</option>
          <option value="RUNNING">Running</option>
          <option value="QUEUED">Queued</option>
          <option value="FAILED">Failed</option>
          <option value="CANCELLED">Cancelled</option>
        </select>
      </div>

      {isLoading && <LoadingState />}
      {error && <ErrorState message={getErrorMessage(error)} onRetry={() => refetch()} />}

      {!isLoading && !error && items.length === 0 && (
        <EmptyState title="No scan sessions found" description="Launch a new behaviour analysis from the Analysis Workspace." />
      )}

      {!isLoading && !error && items.length > 0 && (
        <div className="bg-surface border border-outline rounded overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-outline bg-surface-secondary text-label-sm uppercase text-text-secondary">
                <th className="px-4 py-2.5">Session ID</th>
                <th className="px-4 py-2.5">Application</th>
                <th className="px-4 py-2.5">Version Comparison</th>
                <th className="px-4 py-2.5">Date (UTC)</th>
                <th className="px-4 py-2.5">Drift Score</th>
                <th className="px-4 py-2.5">Findings</th>
                <th className="px-4 py-2.5">Status</th>
                <th className="px-4 py-2.5">Mode</th>
                <th className="px-4 py-2.5">Report</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-outline">
              {items.map((s: any) => (
                <tr
                  key={s.session_code}
                  onClick={() => navigate(`/analysis/report/${s.session_code}`)}
                  className="hover:bg-surface-elevated cursor-pointer"
                >
                  <td className="px-4 py-3 font-mono text-mono-sm text-primary">{s.session_code}</td>
                  <td className="px-4 py-3 text-body-md text-text-primary">{s.application_name}</td>
                  <td className="px-4 py-3 font-mono text-mono-sm text-text-secondary">
                    {s.baseline_label} → {s.observed_label}
                  </td>
                  <td className="px-4 py-3 font-mono text-mono-sm text-text-secondary">
                    {new Date(s.created_at).toISOString().slice(0, 16).replace('T', ' ')}
                  </td>
                  <td className="px-4 py-3 font-mono text-mono-sm text-warning tabular-nums">
                    {s.bdf_score != null ? `${s.bdf_score} / 100` : '—'}
                  </td>
                  <td className="px-4 py-3 font-mono text-mono-sm text-text-primary">{s.findings_count}</td>
                  <td className="px-4 py-3"><StatusBadge value={s.status} /></td>
                  <td className="px-4 py-3"><CollectionModeBadge mode={s.collection_mode} /></td>
                  <td className="px-4 py-3">
                    <Link
                      to={`/analysis/report/${s.session_code}`}
                      onClick={(e) => e.stopPropagation()}
                      className="font-mono text-mono-sm text-primary hover:underline"
                    >
                      Open Report
                    </Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};
