import React, { useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { CheckSquare, Plus, Square } from 'lucide-react';
import { api, getErrorMessage } from '../api/client';
import { useAuth } from '../hooks/useAuth';
import { useToast } from '../hooks/useToast';
import { CollectionModeBadge, ErrorState, LoadingState, Modal, StatusBadge } from '../components/ObsidianUI';

const STATUS_WORKFLOW = ['NEW', 'INVESTIGATING', 'CONTAINED', 'RESOLVED', 'CLOSED'];

export const IncidentManagementPage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const initialId = searchParams.get('id') || '';
  const [selectedCode, setSelectedCode] = useState(initialId);
  const [noteText, setNoteText] = useState('');
  const [createOpen, setCreateOpen] = useState(false);
  const [newTitle, setNewTitle] = useState('');
  const [newDesc, setNewDesc] = useState('');
  const [newSeverity, setNewSeverity] = useState('HIGH');

  const { user } = useAuth();
  const { pushToast } = useToast();
  const queryClient = useQueryClient();
  const canEdit = user?.role === 'ADMIN' || user?.role === 'ANALYST';

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['incidents-list'],
    queryFn: async () => (await api.get('/api/incidents')).data,
  });

  const incidents = data?.items || [];
  const active = incidents.find((i: any) => i.incident_code === selectedCode) || incidents[0] || null;

  const updateMut = useMutation({
    mutationFn: async (body: Record<string, unknown>) =>
      (await api.put(`/api/incidents/${active.incident_code}`, body)).data,
    onSuccess: () => {
      pushToast({ type: 'success', title: `Updated ${active.incident_code}` });
      queryClient.invalidateQueries({ queryKey: ['incidents-list'] });
    },
    onError: (e) => pushToast({ type: 'error', title: 'Update failed', detail: getErrorMessage(e) }),
  });

  const noteMut = useMutation({
    mutationFn: async () =>
      (await api.post(`/api/incidents/${active.incident_code}/notes`, { content: noteText })).data,
    onSuccess: () => {
      setNoteText('');
      pushToast({ type: 'success', title: 'Investigation note recorded' });
      queryClient.invalidateQueries({ queryKey: ['incidents-list'] });
    },
    onError: (e) => pushToast({ type: 'error', title: 'Failed to add note', detail: getErrorMessage(e) }),
  });

  const createMut = useMutation({
    mutationFn: async () =>
      (await api.post('/api/incidents', { title: newTitle, description: newDesc, severity: newSeverity })).data,
    onSuccess: (created) => {
      setCreateOpen(false);
      setNewTitle('');
      setNewDesc('');
      setSelectedCode(created.incident_code);
      pushToast({ type: 'success', title: `Created ${created.incident_code}` });
      queryClient.invalidateQueries({ queryKey: ['incidents-list'] });
    },
    onError: (e) => pushToast({ type: 'error', title: 'Failed to create incident', detail: getErrorMessage(e) }),
  });

  const exportCasePdf = async () => {
    if (!active) return;
    try {
      const rpt = (
        await api.post('/api/reports', {
          report_type: 'Incident Investigation Report',
          incident_id: active.id,
          title: `${active.incident_code} Containment & Evidence Dossier`,
        })
      ).data;
      const blobRes = await api.get(`/api/reports/${rpt.report_code}/download?format=PDF`, {
        responseType: 'blob',
      });
      const url = URL.createObjectURL(blobRes.data);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${rpt.report_code}.pdf`;
      a.click();
      URL.revokeObjectURL(url);
      pushToast({ type: 'success', title: `Exported ${rpt.report_code}.pdf` });
    } catch (e) {
      pushToast({ type: 'error', title: 'Export failed', detail: getErrorMessage(e) });
    }
  };

  if (isLoading) return <LoadingState />;
  if (error) return <ErrorState message={getErrorMessage(error)} onRetry={() => refetch()} />;

  return (
    <div className="flex flex-col gap-gutter-lg">
      {/* Case Selector Strip + Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap gap-2">
          {incidents.map((inc: any) => (
            <button
              key={inc.incident_code}
              type="button"
              onClick={() => setSelectedCode(inc.incident_code)}
              className={`px-3 py-1.5 rounded-sm border font-mono text-mono-sm ${
                active?.incident_code === inc.incident_code
                  ? 'bg-surface border-primary text-primary'
                  : 'bg-surface-secondary border-outline text-text-secondary hover:text-text-primary'
              }`}
            >
              {inc.incident_code} · {inc.status}
            </button>
          ))}
        </div>
        {canEdit && (
          <button
            type="button"
            onClick={() => setCreateOpen(true)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-sm bg-surface border border-outline hover:border-primary font-label text-label-lg text-text-primary"
          >
            <Plus className="w-4 h-4" />
            <span>New Incident</span>
          </button>
        )}
      </div>

      {active && (
        <>
          <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4 border-b border-outline pb-gutter-md">
            <div>
              <div className="flex items-center gap-2 mb-1 font-mono text-mono-sm">
                <span className="text-primary">{active.incident_code}</span>
                <StatusBadge value={active.severity} />
                <CollectionModeBadge mode={active.collection_mode} />
                <span className="text-text-secondary">Assigned: {active.assigned_analyst_name || 'Unassigned'}</span>
              </div>
              <h1 className="font-headline text-display-md text-text-primary">{active.title}</h1>
            </div>
            <div className="flex items-center gap-2">
              {canEdit && active.status !== 'CONTAINED' && (
                <button
                  type="button"
                  onClick={() => updateMut.mutate({ status: 'CONTAINED' })}
                  className="px-3 py-2 rounded-sm bg-critical-tint border border-critical/40 text-on-critical-tint font-label text-label-lg"
                >
                  Mark Contained
                </button>
              )}
              <button
                type="button"
                onClick={exportCasePdf}
                className="px-4 py-2 rounded-sm bg-primary text-on-primary font-label text-label-lg hover:opacity-90"
              >
                Export Case Report
              </button>
            </div>
          </div>

          {/* Interactive Workflow Bar */}
          <div className="grid grid-cols-2 sm:grid-cols-5 gap-2">
            {STATUS_WORKFLOW.map((st, idx) => {
              const currIdx = STATUS_WORKFLOW.indexOf(active.status);
              const done = idx < currIdx;
              const current = idx === currIdx;
              return (
                <button
                  key={st}
                  type="button"
                  disabled={!canEdit}
                  onClick={() => updateMut.mutate({ status: st })}
                  className={`py-2 px-3 rounded-sm border font-label text-label-lg text-center transition-colors ${
                    current
                      ? 'bg-primary-tint border-primary text-primary'
                      : done
                      ? 'bg-secondary-tint border-secondary/40 text-secondary'
                      : 'bg-surface border-outline text-text-secondary hover:border-text-secondary'
                  }`}
                >
                  {st} {done ? '✓' : ''}
                </button>
              );
            })}
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-gutter-lg">
            {/* Left: Timeline & Checklist */}
            <div className="lg:col-span-7 flex flex-col gap-gutter-lg">
              <div className="bg-surface border border-outline rounded p-gutter-lg flex flex-col gap-4">
                <h2 className="font-headline text-headline-md text-text-primary">Incident Timeline</h2>
                <ol className="border-l border-outline ml-2 pl-4 flex flex-col gap-4">
                  {(active.timeline || []).map((t: any) => (
                    <li key={t.id} className="relative">
                      <span className="w-2 h-2 rounded-full bg-primary absolute -left-[21px] top-1.5" />
                      <span className="font-mono text-mono-sm text-text-secondary">
                        {new Date(t.timestamp).toISOString().replace('T', ' ').slice(0, 19)} UTC
                      </span>
                      <p className="text-body-md text-text-primary">{t.title}</p>
                    </li>
                  ))}
                </ol>
              </div>

              <div className="bg-surface border border-outline rounded p-gutter-lg flex flex-col gap-3">
                <h2 className="font-headline text-headline-md text-text-primary">Response Actions (Manual Review Checklist)</h2>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  {(active.response_actions || []).map((act: any) => (
                    <button
                      key={act.id}
                      type="button"
                      disabled={!canEdit}
                      onClick={() => {
                        const updated = (active.response_actions || []).map((x: any) =>
                          x.id === act.id ? { ...x, completed: !x.completed } : x
                        );
                        updateMut.mutate({ response_actions: updated });
                      }}
                      className="p-3 rounded-sm bg-background border border-outline text-left flex items-start gap-2.5"
                    >
                      {act.completed ? (
                        <CheckSquare className="w-4 h-4 text-primary shrink-0 mt-0.5" />
                      ) : (
                        <Square className="w-4 h-4 text-text-muted shrink-0 mt-0.5" />
                      )}
                      <span className="text-body-md text-text-primary">{act.label}</span>
                    </button>
                  ))}
                </div>
              </div>
            </div>

            {/* Right: Alerts, Evidence, Notes */}
            <div className="lg:col-span-5 flex flex-col gap-gutter-lg">
              <div className="bg-surface border border-outline rounded p-gutter-lg flex flex-col gap-3">
                <h2 className="font-headline text-headline-md text-text-primary">
                  Related Alerts ({active.related_alerts?.length || 0})
                </h2>
                {(active.related_alerts || []).map((al: any) => (
                  <Link
                    key={al.alert_code}
                    to={`/alerts?q=${al.alert_code}`}
                    className="p-2.5 rounded-sm bg-background border border-outline hover:border-primary flex items-center justify-between gap-2"
                  >
                    <span className="font-mono text-mono-sm text-primary">{al.rule_code}</span>
                    <span className="text-body-md text-text-primary truncate">{al.title}</span>
                  </Link>
                ))}
              </div>

              <div className="bg-surface border border-outline rounded p-gutter-lg flex flex-col gap-3">
                <h2 className="font-headline text-headline-md text-text-primary">Linked Evidence</h2>
                <div className="flex flex-wrap gap-2">
                  {(active.evidence_refs || []).map((ev: string) => (
                    <Link
                      key={ev}
                      to={`/evidence?q=${ev}`}
                      className="px-2.5 py-1 rounded-xs bg-background border border-outline font-mono text-mono-sm text-primary hover:border-primary"
                    >
                      {ev}
                    </Link>
                  ))}
                </div>
              </div>

              <div className="bg-surface border border-outline rounded p-gutter-lg flex flex-col gap-3">
                <h2 className="font-headline text-headline-md text-text-primary">Investigation Notes</h2>
                {canEdit && (
                  <form
                    onSubmit={(e) => {
                      e.preventDefault();
                      if (noteText.trim()) noteMut.mutate();
                    }}
                    className="flex flex-col gap-2"
                  >
                    <textarea
                      rows={2}
                      value={noteText}
                      onChange={(e) => setNoteText(e.target.value)}
                      placeholder="Add forensic observation or containment note..."
                      className="rounded-sm bg-background border border-outline px-3 py-2 text-body-md text-text-primary focus:border-primary focus:outline-none"
                    />
                    <button
                      type="submit"
                      disabled={noteMut.isPending}
                      className="self-end px-4 py-1.5 rounded-sm bg-primary text-on-primary font-label text-label-sm"
                    >
                      Add Note
                    </button>
                  </form>
                )}
                <div className="flex flex-col gap-2 max-h-48 overflow-y-auto">
                  {(active.notes || []).map((n: any) => (
                    <div key={n.id} className="p-3 rounded-sm bg-background border border-outline">
                      <span className="font-mono text-mono-sm text-secondary">
                        {n.author_name} · {new Date(n.created_at).toISOString().slice(0, 19)}Z
                      </span>
                      <p className="text-body-md text-text-primary mt-1">{n.content}</p>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </>
      )}

      <Modal open={createOpen} onClose={() => setCreateOpen(false)} title="Create Investigation Incident">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            createMut.mutate();
          }}
          className="flex flex-col gap-4"
        >
          <label className="flex flex-col gap-1">
            <span className="font-label text-label-lg text-text-primary">Incident Title *</span>
            <input
              required
              value={newTitle}
              onChange={(e) => setNewTitle(e.target.value)}
              className="rounded-sm bg-background border border-outline px-3 py-2 text-body-md text-text-primary"
            />
          </label>
          <label className="flex flex-col gap-1">
            <span className="font-label text-label-lg text-text-primary">Severity</span>
            <select
              value={newSeverity}
              onChange={(e) => setNewSeverity(e.target.value)}
              className="rounded-sm bg-background border border-outline px-3 py-2 text-body-md text-text-primary"
            >
              <option value="CRITICAL">CRITICAL</option>
              <option value="HIGH">HIGH</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="LOW">LOW</option>
            </select>
          </label>
          <label className="flex flex-col gap-1">
            <span className="font-label text-label-lg text-text-primary">Description</span>
            <textarea
              rows={3}
              value={newDesc}
              onChange={(e) => setNewDesc(e.target.value)}
              className="rounded-sm bg-background border border-outline px-3 py-2 text-body-md text-text-primary"
            />
          </label>
          <div className="flex justify-end gap-2">
            <button type="button" onClick={() => setCreateOpen(false)} className="px-4 py-2 rounded-sm bg-surface-elevated border border-outline text-text-secondary">
              Cancel
            </button>
            <button type="submit" className="px-4 py-2 rounded-sm bg-primary text-on-primary font-label text-label-lg">
              Create Incident
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
};
