import React, { useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { Search } from 'lucide-react';
import { api, getErrorMessage } from '../api/client';
import { CollectionModeBadge, EmptyState, ErrorState, LoadingState, Modal, StatusBadge } from '../components/ObsidianUI';

export const ExpectedVsObservedPage: React.FC = () => {
  const { sessionId } = useParams<{ sessionId: string }>();
  const targetRef = sessionId || 'BDF-2026-091';
  const [q, setQ] = useState('');
  const [changeType, setChangeType] = useState('ALL');
  const [dimension, setDimension] = useState('ALL');
  const [drawerItem, setDrawerItem] = useState<any | null>(null);

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['comparison', targetRef, q, changeType, dimension],
    queryFn: async () =>
      (
        await api.get(`/api/analysis/${targetRef}/comparison`, {
          params: { q, change_type: changeType, dimension },
        })
      ).data,
  });

  if (isLoading) return <LoadingState label="Loading expected vs observed forensic diff..." />;
  if (error || !data) return <ErrorState message={getErrorMessage(error)} onRetry={() => refetch()} />;

  const items = data.items || [];

  return (
    <div className="flex flex-col gap-gutter-lg">
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4 border-b border-outline pb-gutter-md">
        <div>
          <div className="flex items-center gap-2 mb-1">
            <span className="font-mono text-mono-sm text-primary">{data.session_code}</span>
            <CollectionModeBadge mode={data.collection_mode} />
          </div>
          <h1 className="font-headline text-display-md text-text-primary">Expected vs Observed Comparison</h1>
          <p className="text-body-md text-text-secondary mt-1">
            Forensic two-column behavioural diff for {data.application_name} ({data.baseline_label} baseline vs {data.observed_label} observed).
          </p>
        </div>

        <div className="flex flex-wrap gap-2 font-mono text-mono-sm">
          <span className="px-2.5 py-1 rounded-xs bg-surface border border-outline text-primary">ADDED: {data.counts.added}</span>
          <span className="px-2.5 py-1 rounded-xs bg-surface border border-outline text-critical">REMOVED: {data.counts.removed}</span>
          <span className="px-2.5 py-1 rounded-xs bg-surface border border-outline text-warning">MODIFIED: {data.counts.modified}</span>
          <span className="px-2.5 py-1 rounded-xs bg-surface border border-outline text-secondary">UNCHANGED: {data.counts.unchanged}</span>
        </div>
      </div>

      {/* Filters */}
      <div className="flex flex-col md:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="w-4 h-4 text-text-secondary absolute left-3 top-2.5" />
          <input
            type="search"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Search path, description, or EVD reference..."
            className="w-full rounded-sm bg-surface border border-outline pl-9 pr-3 py-2 text-body-md text-text-primary focus:border-primary focus:outline-none"
          />
        </div>
        <select
          aria-label="Filter change type"
          value={changeType}
          onChange={(e) => setChangeType(e.target.value)}
          className="rounded-sm bg-surface border border-outline px-3 py-2 text-body-md text-text-primary"
        >
          <option value="ALL">Change: All</option>
          <option value="ADDED">Added</option>
          <option value="MODIFIED">Modified</option>
          <option value="REMOVED">Removed</option>
          <option value="UNCHANGED">Unchanged</option>
        </select>
        <select
          aria-label="Filter dimension"
          value={dimension}
          onChange={(e) => setDimension(e.target.value)}
          className="rounded-sm bg-surface border border-outline px-3 py-2 text-body-md text-text-primary"
        >
          <option value="ALL">Dimension: All</option>
          <option value="persistence">Persistence</option>
          <option value="file_integrity">File Integrity</option>
          <option value="network">Network</option>
          <option value="process">Process</option>
          <option value="signature">Signature</option>
          <option value="config">Config</option>
        </select>
      </div>

      {/* Two-Column Column Headers */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="px-4 py-2.5 rounded-sm bg-surface border border-outline flex items-center justify-between">
          <span className="font-mono text-mono-sm text-secondary uppercase">
            EXPECTED BEHAVIOUR (BASELINE {data.baseline_label})
          </span>
          <span className="font-mono text-mono-sm text-text-secondary">TRUSTED REFERENCE</span>
        </div>
        <div className="px-4 py-2.5 rounded-sm bg-surface border border-outline flex items-center justify-between">
          <span className="font-mono text-mono-sm text-warning uppercase">
            OBSERVED BEHAVIOUR (CANDIDATE {data.observed_label})
          </span>
          <span className="font-mono text-mono-sm text-warning">INSPECTED STATE</span>
        </div>
      </div>

      {items.length === 0 ? (
        <EmptyState title="No comparison records match" description="Adjust your search or change-type filters." />
      ) : (
        <div className="flex flex-col gap-3">
          {items.map((item: any) => (
            <div
              key={item.id}
              onClick={() => setDrawerItem(item)}
              className="bg-surface border border-outline hover:border-text-secondary rounded p-4 grid grid-cols-1 lg:grid-cols-2 gap-4 cursor-pointer"
            >
              {/* Left Expected */}
              <div className="p-3 rounded-sm bg-background border border-outline flex flex-col gap-1">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-mono-sm text-secondary uppercase">
                    {item.change_type === 'ADDED' ? '— NOT PRESENT IN BASELINE —' : `EXPECTED · ${item.dimension}`}
                  </span>
                  {item.baseline_hash && (
                    <span className="font-mono text-mono-sm text-text-muted">{item.baseline_hash.slice(0, 12)}</span>
                  )}
                </div>
                {item.change_type !== 'ADDED' && (
                  <>
                    <p className="font-mono text-mono-sm text-text-primary break-all">{item.item_path}</p>
                    <p className="text-body-md text-text-secondary">{item.baseline_value || 'Recorded in baseline'}</p>
                  </>
                )}
              </div>

              {/* Right Observed */}
              <div
                className={`p-3 rounded-sm bg-background border flex flex-col gap-1 ${
                  item.change_type === 'ADDED'
                    ? 'border-critical/40'
                    : item.change_type === 'MODIFIED'
                    ? 'border-warning/40'
                    : 'border-outline'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <StatusBadge value={item.change_type} />
                  {item.evidence_ref && (
                    <span className="font-mono text-mono-sm text-primary">{item.evidence_ref}</span>
                  )}
                </div>
                <p className="font-mono text-mono-sm text-text-primary break-all">
                  {item.change_type === 'REMOVED' ? '— REMOVED IN OBSERVED BUILD —' : item.item_path}
                </p>
                <p className="text-body-md text-text-secondary">{item.observed_value || item.description}</p>
              </div>
            </div>
          ))}
        </div>
      )}

      <Modal
        open={Boolean(drawerItem)}
        onClose={() => setDrawerItem(null)}
        title="Artifact Comparison Detail"
        subtitle={drawerItem?.item_path}
      >
        {drawerItem && (
          <div className="flex flex-col gap-3 text-body-md">
            <div className="flex items-center justify-between">
              <StatusBadge value={drawerItem.change_type} />
              <StatusBadge value={drawerItem.severity} />
            </div>
            <p className="text-text-secondary">{drawerItem.description}</p>
            <div className="p-3 rounded-sm bg-background border border-outline font-mono text-mono-sm flex flex-col gap-1">
              <span className="text-text-secondary">Baseline SHA-256: {drawerItem.baseline_hash || 'N/A'}</span>
              <span className="text-primary">Observed SHA-256: {drawerItem.observed_hash || 'N/A'}</span>
            </div>
            {drawerItem.evidence_ref && (
              <Link
                to={`/evidence?q=${drawerItem.evidence_ref}`}
                className="text-label-lg font-label text-primary hover:underline"
              >
                Open Evidence Record {drawerItem.evidence_ref} →
              </Link>
            )}
          </div>
        )}
      </Modal>
    </div>
  );
};
