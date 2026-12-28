import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Search } from 'lucide-react';
import { api, getErrorMessage } from '../api/client';
import { useAuth } from '../hooks/useAuth';
import { useToast } from '../hooks/useToast';
import { CollectionModeBadge, ErrorState, LoadingState, Modal, StatusBadge } from '../components/ObsidianUI';

export const NetworkEvidencePage: React.FC = () => {
  const [q, setQ] = useState('');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [selected, setSelected] = useState<any | null>(null);
  const [flagValue, setFlagValue] = useState('REVIEW REQUIRED');
  const [notes, setNotes] = useState('');
  const { user } = useAuth();
  const { pushToast } = useToast();
  const queryClient = useQueryClient();
  const canEdit = user?.role === 'ADMIN' || user?.role === 'ANALYST';

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['network-indicators', q, statusFilter],
    queryFn: async () =>
      (await api.get('/api/network-indicators', { params: { q, review_status: statusFilter } })).data,
  });

  const updateMut = useMutation({
    mutationFn: async () =>
      (
        await api.put(`/api/network-indicators/${selected.indicator_code}`, {
          review_status: flagValue,
          analyst_notes: notes,
        })
      ).data,
    onSuccess: () => {
      pushToast({ type: 'success', title: `Updated ${selected.indicator_code}` });
      setSelected(null);
      queryClient.invalidateQueries({ queryKey: ['network-indicators'] });
    },
    onError: (e) => pushToast({ type: 'error', title: 'Update failed', detail: getErrorMessage(e) }),
  });

  const items = data?.items || [];
  const apps: string[] = data?.apps || [];

  return (
    <div className="flex flex-col gap-gutter-lg">
      <div className="border-b border-outline pb-gutter-md">
        <h1 className="font-headline text-display-md text-text-primary">Network Intelligence Workspace</h1>
        <p className="text-body-md text-text-secondary mt-1">
          Bipartite application-to-endpoint relationship mapping derived strictly from imported logs and authorized evidence (no active sniffing or auto-blocking).
        </p>
      </div>

      {/* Bipartite Relationship Map */}
      <div className="bg-surface border border-outline rounded p-gutter-lg flex flex-col gap-4">
        <div className="flex items-center justify-between">
          <h2 className="font-headline text-headline-md text-text-primary">
            Application ↔ External Endpoint Correlation
          </h2>
          <span className="font-mono text-mono-sm text-text-secondary">
            {apps.length} MONITORED APPS · {items.length} ENDPOINTS
          </span>
        </div>
        <div className="bg-background border border-outline rounded-sm p-5 grid grid-cols-1 md:grid-cols-2 gap-6">
          <div className="flex flex-col gap-2.5">
            <span className="font-mono text-mono-sm text-text-secondary uppercase">Applications</span>
            {apps.map((appName) => (
              <div key={appName} className="px-4 py-2.5 rounded-sm bg-surface border border-outline font-mono text-mono-sm text-text-primary">
                {appName}
              </div>
            ))}
          </div>
          <div className="flex flex-col gap-2.5">
            <span className="font-mono text-mono-sm text-text-secondary uppercase">Observed Destinations</span>
            {items.slice(0, 6).map((ind: any) => (
              <div
                key={ind.indicator_code}
                className={`px-4 py-2.5 rounded-sm bg-surface border font-mono text-mono-sm flex items-center justify-between ${
                  ind.review_status === 'UNTRUSTED EGRESS'
                    ? 'border-critical/50 text-critical'
                    : ind.review_status === 'ALLOWLISTED'
                    ? 'border-secondary/50 text-secondary'
                    : 'border-warning/50 text-warning'
                }`}
              >
                <span>{ind.value}:{ind.port}</span>
                <span className="text-text-secondary">{ind.application_name}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="flex flex-col sm:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="w-4 h-4 text-text-secondary absolute left-3 top-2.5" />
          <input
            type="search"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Search IP, domain, or application..."
            className="w-full rounded-sm bg-surface border border-outline pl-9 pr-3 py-2 text-body-md text-text-primary focus:border-primary focus:outline-none"
          />
        </div>
        <select
          aria-label="Filter review status"
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="rounded-sm bg-surface border border-outline px-3 py-2 text-body-md text-text-primary"
        >
          <option value="ALL">Status: All</option>
          <option value="UNTRUSTED EGRESS">Untrusted Egress</option>
          <option value="REVIEW REQUIRED">Review Required</option>
          <option value="ALLOWLISTED">Allowlisted</option>
        </select>
      </div>

      {isLoading && <LoadingState />}
      {error && <ErrorState message={getErrorMessage(error)} onRetry={() => refetch()} />}

      {!isLoading && !error && (
        <div className="bg-surface border border-outline rounded overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-outline bg-surface-secondary text-label-sm uppercase text-text-secondary">
                <th className="px-4 py-2.5">Indicator (IP / Domain)</th>
                <th className="px-4 py-2.5">Port / Proto</th>
                <th className="px-4 py-2.5">First Seen</th>
                <th className="px-4 py-2.5">Last Seen</th>
                <th className="px-4 py-2.5">Application</th>
                <th className="px-4 py-2.5">Events / Alerts</th>
                <th className="px-4 py-2.5">Mode</th>
                <th className="px-4 py-2.5">Analyst Flag</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-outline">
              {items.map((ind: any) => (
                <tr
                  key={ind.indicator_code}
                  onClick={() => {
                    setSelected(ind);
                    setFlagValue(ind.review_status);
                    setNotes(ind.analyst_notes || '');
                  }}
                  className="hover:bg-surface-elevated cursor-pointer"
                >
                  <td className="px-4 py-3 font-mono text-mono-sm text-primary">{ind.value}</td>
                  <td className="px-4 py-3 font-mono text-mono-sm text-text-primary">
                    {ind.port} / {ind.protocol}
                  </td>
                  <td className="px-4 py-3 font-mono text-mono-sm text-text-secondary">
                    {new Date(ind.first_seen).toISOString().slice(0, 16).replace('T', ' ')}
                  </td>
                  <td className="px-4 py-3 font-mono text-mono-sm text-text-secondary">
                    {new Date(ind.last_seen).toISOString().slice(0, 16).replace('T', ' ')}
                  </td>
                  <td className="px-4 py-3 text-body-md text-text-primary">{ind.application_name}</td>
                  <td className="px-4 py-3 font-mono text-mono-sm text-secondary">
                    {ind.event_count} / {ind.related_alert_codes?.join(', ') || '0'}
                  </td>
                  <td className="px-4 py-3"><CollectionModeBadge mode={ind.collection_mode} /></td>
                  <td className="px-4 py-3"><StatusBadge value={ind.review_status} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <Modal open={Boolean(selected)} onClose={() => setSelected(null)} title={`Network Indicator ${selected?.value || ''}`}>
        {selected && (
          <div className="flex flex-col gap-4">
            <div className="flex items-center justify-between text-mono-sm font-mono">
              <span className="text-primary">{selected.indicator_code}</span>
              {selected.source_event_code && (
                <Link to="/events" className="text-secondary hover:underline">
                  Source Event: {selected.source_event_code}
                </Link>
              )}
            </div>
            <label className="flex flex-col gap-1">
              <span className="font-label text-label-lg text-text-primary">Review Flag</span>
              <select
                disabled={!canEdit}
                value={flagValue}
                onChange={(e) => setFlagValue(e.target.value)}
                className="rounded-sm bg-background border border-outline px-3 py-2 text-body-md text-text-primary"
              >
                <option value="UNTRUSTED EGRESS">UNTRUSTED EGRESS</option>
                <option value="REVIEW REQUIRED">REVIEW REQUIRED</option>
                <option value="ALLOWLISTED">ALLOWLISTED</option>
              </select>
            </label>
            <label className="flex flex-col gap-1">
              <span className="font-label text-label-lg text-text-primary">Analyst Notes</span>
              <textarea
                rows={3}
                disabled={!canEdit}
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                className="rounded-sm bg-background border border-outline px-3 py-2 text-body-md text-text-primary"
              />
            </label>
            {canEdit && (
              <div className="flex justify-end gap-2">
                <button type="button" onClick={() => setSelected(null)} className="px-4 py-2 rounded-sm bg-surface-elevated border border-outline text-text-secondary">
                  Cancel
                </button>
                <button
                  type="button"
                  onClick={() => updateMut.mutate()}
                  className="px-4 py-2 rounded-sm bg-primary text-on-primary font-label text-label-lg"
                >
                  Save Flag
                </button>
              </div>
            )}
          </div>
        )}
      </Modal>
    </div>
  );
};
