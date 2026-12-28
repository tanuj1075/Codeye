import React, { useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Search, ShieldCheck } from 'lucide-react';
import { api, getErrorMessage } from '../api/client';
import { useAuth } from '../hooks/useAuth';
import { useToast } from '../hooks/useToast';
import { CollectionModeBadge, ErrorState, LoadingState, StatusBadge } from '../components/ObsidianUI';

export const ActivityEvidencePage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const [q, setQ] = useState(searchParams.get('q') || '');
  const [mode, setMode] = useState('ALL');
  const [selectedCode, setSelectedCode] = useState<string>('');
  const [custodyNote, setCustodyNote] = useState('');
  const { user } = useAuth();
  const { pushToast } = useToast();
  const queryClient = useQueryClient();

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['evidence-list', q, mode],
    queryFn: async () => (await api.get('/api/evidence', { params: { q, mode, page_size: 50 } })).data,
  });

  const items = data?.items || [];
  const activeCode = selectedCode || items[0]?.evidence_code || '';

  const { data: detail } = useQuery({
    queryKey: ['evidence-detail', activeCode],
    queryFn: async () => (await api.get(`/api/evidence/${activeCode}`)).data,
    enabled: Boolean(activeCode),
  });

  const custodyMut = useMutation({
    mutationFn: async () =>
      (await api.post(`/api/evidence/${activeCode}/custody`, { action: 'ANALYST_VERIFICATION', notes: custodyNote })).data,
    onSuccess: () => {
      pushToast({ type: 'success', title: 'Chain of custody updated' });
      setCustodyNote('');
      queryClient.invalidateQueries({ queryKey: ['evidence-detail', activeCode] });
    },
    onError: (e) => pushToast({ type: 'error', title: 'Custody log failed', detail: getErrorMessage(e) }),
  });

  return (
    <div className="flex flex-col gap-gutter-lg">
      <div className="border-b border-outline pb-gutter-md">
        <h1 className="font-headline text-display-md text-text-primary">Activity Evidence &amp; Chain of Custody</h1>
        <p className="text-body-md text-text-secondary mt-1">
          Forensic artifact ledger across LIVE, IMPORTED, and DEMO collection pipelines with immutable custody verification.
        </p>
      </div>

      <div className="flex flex-col md:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="w-4 h-4 text-text-secondary absolute left-3 top-2.5" />
          <input
            type="search"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Search EVD-ID, SHA-256, description, or source..."
            className="w-full rounded-sm bg-surface border border-outline pl-9 pr-3 py-2 text-body-md text-text-primary focus:border-primary focus:outline-none"
          />
        </div>
        <select
          aria-label="Filter collection mode"
          value={mode}
          onChange={(e) => setMode(e.target.value)}
          className="rounded-sm bg-surface border border-outline px-3 py-2 text-body-md text-text-primary"
        >
          <option value="ALL">Mode: All (DEMO / IMPORTED / LIVE)</option>
          <option value="DEMO">DEMO</option>
          <option value="IMPORTED">IMPORTED</option>
          <option value="LIVE">LIVE</option>
        </select>
      </div>

      {isLoading && <LoadingState />}
      {error && <ErrorState message={getErrorMessage(error)} onRetry={() => refetch()} />}

      {!isLoading && !error && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-gutter-lg items-start">
          <div className="lg:col-span-7 bg-surface border border-outline rounded overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-outline bg-surface-secondary text-label-sm uppercase text-text-secondary">
                  <th className="px-4 py-2.5">Evidence ID</th>
                  <th className="px-4 py-2.5">Timestamp (UTC)</th>
                  <th className="px-4 py-2.5">Category</th>
                  <th className="px-4 py-2.5">Application</th>
                  <th className="px-4 py-2.5">Mode</th>
                  <th className="px-4 py-2.5">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-outline">
                {items.map((ev: any) => (
                  <tr
                    key={ev.evidence_code}
                    onClick={() => setSelectedCode(ev.evidence_code)}
                    className={`cursor-pointer ${
                      activeCode === ev.evidence_code ? 'bg-surface-elevated' : 'hover:bg-surface-elevated'
                    }`}
                  >
                    <td className="px-4 py-3 font-mono text-mono-sm text-primary">{ev.evidence_code}</td>
                    <td className="px-4 py-3 font-mono text-mono-sm text-text-secondary">
                      {new Date(ev.collected_at).toISOString().slice(11, 19)}
                    </td>
                    <td className="px-4 py-3 text-body-md text-text-primary">{ev.category}</td>
                    <td className="px-4 py-3 text-body-md text-text-secondary">{ev.application_name}</td>
                    <td className="px-4 py-3"><CollectionModeBadge mode={ev.collection_mode} /></td>
                    <td className="px-4 py-3"><StatusBadge value={ev.status} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="lg:col-span-5 bg-surface border border-outline rounded p-gutter-lg flex flex-col gap-4">
            {!detail ? (
              <p className="text-body-md text-text-secondary">Select an evidence artifact to inspect chain of custody.</p>
            ) : (
              <>
                <div className="flex items-start justify-between border-b border-outline pb-3">
                  <div>
                    <span className="font-mono text-mono-sm text-primary">
                      {detail.evidence_code} · {detail.collection_mode}
                    </span>
                    <h2 className="font-headline text-headline-md text-text-primary">Evidence Detail</h2>
                  </div>
                  <StatusBadge value={detail.status} />
                </div>

                <dl className="flex flex-col gap-2 text-body-md">
                  <div className="flex justify-between gap-2">
                    <dt className="text-text-secondary">Source</dt>
                    <dd className="font-mono text-mono-sm text-text-primary text-right">{detail.source}</dd>
                  </div>
                  <div className="flex justify-between gap-2">
                    <dt className="text-text-secondary">Original SHA-256</dt>
                    <dd className="font-mono text-mono-sm text-primary truncate max-w-[230px]" title={detail.sha256}>
                      {detail.sha256}
                    </dd>
                  </div>
                  {detail.related_alert_code && (
                    <div className="flex justify-between gap-2">
                      <dt className="text-text-secondary">Related Alert</dt>
                      <dd>
                        <Link to={`/alerts?q=${detail.related_alert_code}`} className="font-mono text-mono-sm text-critical hover:underline">
                          {detail.related_alert_code}
                        </Link>
                      </dd>
                    </div>
                  )}
                  {detail.related_incident_code && (
                    <div className="flex justify-between gap-2">
                      <dt className="text-text-secondary">Linked Incident</dt>
                      <dd>
                        <Link to={`/incidents?id=${detail.related_incident_code}`} className="font-mono text-mono-sm text-primary hover:underline">
                          {detail.related_incident_code}
                        </Link>
                      </dd>
                    </div>
                  )}
                </dl>

                <div className="p-3 rounded-sm bg-background border border-outline font-mono text-mono-sm text-text-primary overflow-x-auto">
                  <pre className="whitespace-pre-wrap">{JSON.stringify(detail.metadata, null, 2)}</pre>
                </div>

                {/* Chain of Custody History */}
                <div className="flex flex-col gap-2 pt-2 border-t border-outline">
                  <div className="flex items-center gap-2 font-label text-label-sm uppercase text-secondary">
                    <ShieldCheck className="w-4 h-4" />
                    <span>Chain of Custody ({detail.custody_chain?.length || 0})</span>
                  </div>
                  <div className="flex flex-col gap-2 max-h-40 overflow-y-auto">
                    {(detail.custody_chain || []).map((c: any) => (
                      <div key={c.id} className="p-2.5 rounded-sm bg-background border border-outline text-mono-sm font-mono">
                        <div className="flex justify-between text-primary">
                          <span>{c.action}</span>
                          <span className="text-secondary">{c.integrity_status}</span>
                        </div>
                        <p className="text-text-secondary mt-0.5">{c.actor_email} · {new Date(c.created_at).toISOString().slice(0, 19)}Z</p>
                        {c.notes && <p className="text-text-primary mt-0.5 font-body">{c.notes}</p>}
                      </div>
                    ))}
                  </div>
                </div>

                {(user?.role === 'ADMIN' || user?.role === 'ANALYST') && (
                  <form
                    onSubmit={(e) => {
                      e.preventDefault();
                      if (custodyNote.trim()) custodyMut.mutate();
                    }}
                    className="flex gap-2"
                  >
                    <input
                      value={custodyNote}
                      onChange={(e) => setCustodyNote(e.target.value)}
                      placeholder="Log integrity check note..."
                      className="flex-1 rounded-sm bg-background border border-outline px-3 py-1.5 text-body-md text-text-primary focus:border-primary focus:outline-none"
                    />
                    <button
                      type="submit"
                      disabled={custodyMut.isPending}
                      className="px-3 py-1.5 rounded-sm bg-primary text-on-primary font-label text-label-sm"
                    >
                      Verify
                    </button>
                  </form>
                )}
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
