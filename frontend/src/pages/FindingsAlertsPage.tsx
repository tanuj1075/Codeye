import React, { useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Search } from 'lucide-react';
import { api, getErrorMessage } from '../api/client';
import { useAuth } from '../hooks/useAuth';
import { useToast } from '../hooks/useToast';
import { CollectionModeBadge, ErrorState, LoadingState, StatusBadge } from '../components/ObsidianUI';

export const FindingsAlertsPage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const [q, setQ] = useState(searchParams.get('q') || '');
  const [severity, setSeverity] = useState('ALL');
  const [selectedCode, setSelectedCode] = useState<string>('');
  const [status, setStatus] = useState('OPEN');
  const [assignedToId, setAssignedToId] = useState<string>('');
  const [note, setNote] = useState('');

  const { user } = useAuth();
  const { pushToast } = useToast();
  const queryClient = useQueryClient();
  const canEdit = user?.role === 'ADMIN' || user?.role === 'ANALYST';

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['alerts-list', q, severity],
    queryFn: async () => (await api.get('/api/alerts', { params: { q, severity, page_size: 50 } })).data,
  });

  const { data: usersData } = useQuery({
    queryKey: ['users-assignees'],
    queryFn: async () => (await api.get('/api/users')).data,
  });

  const alerts = data?.items || [];
  const activeAlert = alerts.find((a: any) => a.alert_code === selectedCode) || alerts[0] || null;

  useEffect(() => {
    if (activeAlert) {
      setStatus(activeAlert.status);
      setAssignedToId(activeAlert.assigned_to_id ? String(activeAlert.assigned_to_id) : '');
      setNote(activeAlert.analyst_note || '');
    }
  }, [activeAlert?.alert_code]);

  const updateMut = useMutation({
    mutationFn: async () =>
      (
        await api.put(`/api/alerts/${activeAlert.alert_code}`, {
          status,
          assigned_to_id: assignedToId ? Number(assignedToId) : null,
          analyst_note: note,
        })
      ).data,
    onSuccess: () => {
      pushToast({ type: 'success', title: `Updated ${activeAlert.alert_code}` });
      queryClient.invalidateQueries({ queryKey: ['alerts-list'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard-summary-nav'] });
    },
    onError: (e) => pushToast({ type: 'error', title: 'Update failed', detail: getErrorMessage(e) }),
  });

  const counts = data?.severity_counts || {};

  return (
    <div className="flex flex-col gap-gutter-lg">
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4 border-b border-outline pb-gutter-md">
        <div>
          <h1 className="font-headline text-display-md text-text-primary">Security Investigation Centre</h1>
          <p className="text-body-md text-text-secondary mt-1">
            Triage correlated behavioural findings, assign analysts, and link alerts to investigation incidents.
          </p>
        </div>
        <div className="flex flex-wrap gap-2 font-mono text-mono-sm">
          <span className="px-2.5 py-1 rounded-xs bg-critical-tint border border-critical/30 text-on-critical-tint">
            CRITICAL: {counts.CRITICAL || 0}
          </span>
          <span className="px-2.5 py-1 rounded-xs bg-warning-tint border border-warning/30 text-on-warning-tint">
            HIGH: {counts.HIGH || 0}
          </span>
          <span className="px-2.5 py-1 rounded-xs bg-primary-tint border border-primary/30 text-on-primary-tint">
            MEDIUM: {counts.MEDIUM || 0}
          </span>
          <span className="px-2.5 py-1 rounded-xs bg-surface border border-outline text-text-secondary">
            LOW: {counts.LOW || 0} · INFO: {counts.INFO || 0}
          </span>
        </div>
      </div>

      <div className="flex flex-col sm:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="w-4 h-4 text-text-secondary absolute left-3 top-2.5" />
          <input
            type="search"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Search alert ID, rule code, or description..."
            className="w-full rounded-sm bg-surface border border-outline pl-9 pr-3 py-2 text-body-md text-text-primary focus:border-primary focus:outline-none"
          />
        </div>
        <select
          aria-label="Filter severity"
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className="rounded-sm bg-surface border border-outline px-3 py-2 text-body-md text-text-primary"
        >
          <option value="ALL">Severity: All</option>
          <option value="CRITICAL">Critical</option>
          <option value="HIGH">High</option>
          <option value="MEDIUM">Medium</option>
          <option value="LOW">Low</option>
        </select>
      </div>

      {isLoading && <LoadingState />}
      {error && <ErrorState message={getErrorMessage(error)} onRetry={() => refetch()} />}

      {!isLoading && !error && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-gutter-lg items-start">
          <div className="lg:col-span-7 flex flex-col gap-3">
            {alerts.map((al: any) => {
              const isSelected = activeAlert?.alert_code === al.alert_code;
              return (
                <div
                  key={al.alert_code}
                  onClick={() => setSelectedCode(al.alert_code)}
                  className={`bg-surface border rounded p-4 cursor-pointer transition-colors ${
                    isSelected ? 'border-primary' : 'border-outline hover:border-text-secondary'
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2 font-mono text-mono-sm">
                      <StatusBadge value={al.severity} />
                      <span className="text-primary">{al.rule_code}</span>
                      <span className="text-text-secondary">{al.alert_code}</span>
                      <CollectionModeBadge mode={al.collection_mode} />
                    </div>
                    <span className="font-mono text-mono-sm text-warning">
                      {al.status} {al.assigned_analyst_name ? `· ${al.assigned_analyst_name}` : ''}
                    </span>
                  </div>
                  <h2 className="font-headline text-headline-md text-text-primary mt-2">{al.title}</h2>
                  <p className="text-body-md text-text-secondary mt-1">
                    <span className="text-text-primary">Detection reason:</span> {al.detection_reason}
                  </p>
                  <div className="mt-3 pt-2.5 border-t border-outline flex flex-wrap items-center justify-between gap-2 font-mono text-mono-sm">
                    <span className="text-text-secondary">
                      Evidence:{' '}
                      {(al.evidence_refs || []).map((ref: string) => (
                        <Link key={ref} to={`/evidence?q=${ref}`} className="text-primary hover:underline mr-2">
                          {ref}
                        </Link>
                      ))}
                    </span>
                    {al.incident_code && (
                      <Link to={`/incidents?id=${al.incident_code}`} className="text-primary hover:underline">
                        Linked to {al.incident_code} →
                      </Link>
                    )}
                  </div>
                </div>
              );
            })}
          </div>

          <div className="lg:col-span-5 bg-surface border border-outline rounded p-gutter-lg flex flex-col gap-4">
            {!activeAlert ? (
              <p className="text-body-md text-text-secondary">Select an alert to triage.</p>
            ) : (
              <>
                <h2 className="font-headline text-headline-md text-text-primary">
                  Investigation Notes ({activeAlert.rule_code})
                </h2>

                <label className="flex flex-col gap-1">
                  <span className="font-label text-label-sm uppercase text-text-secondary">Status</span>
                  <select
                    disabled={!canEdit}
                    value={status}
                    onChange={(e) => setStatus(e.target.value)}
                    className="rounded-sm bg-background border border-outline px-3 py-2 text-body-md text-text-primary"
                  >
                    <option value="OPEN">OPEN</option>
                    <option value="TRIAGED">TRIAGED</option>
                    <option value="INVESTIGATING">INVESTIGATING</option>
                    <option value="RESOLVED">RESOLVED</option>
                    <option value="DISMISSED">DISMISSED</option>
                  </select>
                </label>

                <label className="flex flex-col gap-1">
                  <span className="font-label text-label-sm uppercase text-text-secondary">Assigned Analyst</span>
                  <select
                    disabled={!canEdit}
                    value={assignedToId}
                    onChange={(e) => setAssignedToId(e.target.value)}
                    className="rounded-sm bg-background border border-outline px-3 py-2 text-body-md text-text-primary"
                  >
                    <option value="">Unassigned</option>
                    {(usersData?.items || []).map((u: any) => (
                      <option key={u.id} value={u.id}>
                        {u.full_name} ({u.role})
                      </option>
                    ))}
                  </select>
                </label>

                <label className="flex flex-col gap-1">
                  <span className="font-label text-label-sm uppercase text-text-secondary">Analyst Note</span>
                  <textarea
                    rows={4}
                    disabled={!canEdit}
                    value={note}
                    onChange={(e) => setNote(e.target.value)}
                    className="rounded-sm bg-background border border-outline px-3 py-2 text-body-md text-text-primary focus:border-primary focus:outline-none"
                  />
                </label>

                {canEdit && (
                  <button
                    type="button"
                    disabled={updateMut.isPending}
                    onClick={() => updateMut.mutate()}
                    className="w-full py-2.5 rounded-sm bg-primary text-on-primary font-label text-label-lg hover:opacity-90"
                  >
                    {updateMut.isPending ? 'Saving...' : 'Save Investigation Update'}
                  </button>
                )}
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
