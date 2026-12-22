import React, { useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Archive, GitCompareArrows, Plus } from 'lucide-react';
import { api, getErrorMessage } from '../api/client';
import { useAuth } from '../hooks/useAuth';
import { useToast } from '../hooks/useToast';
import { CollectionModeBadge, ErrorState, LoadingState, Modal, StatusBadge } from '../components/ObsidianUI';

export const ApplicationIntelligencePage: React.FC = () => {
  const { appId } = useParams<{ appId: string }>();
  const [tab, setTab] = useState<'overview' | 'versions' | 'files' | 'findings' | 'evidence'>('overview');
  const [verModal, setVerModal] = useState(false);
  const [newVersion, setNewVersion] = useState('');
  const [isBaseline, setIsBaseline] = useState(false);
  const { user } = useAuth();
  const { pushToast } = useToast();
  const queryClient = useQueryClient();
  const navigate = useNavigate();

  const { data: app, isLoading, error, refetch } = useQuery({
    queryKey: ['application', appId],
    queryFn: async () => (await api.get(`/api/applications/${appId}`)).data,
    enabled: Boolean(appId),
  });

  const addVersionMut = useMutation({
    mutationFn: async () =>
      (await api.post(`/api/applications/${appId}/versions`, { version: newVersion, is_baseline: isBaseline })).data,
    onSuccess: () => {
      pushToast({ type: 'success', title: 'Version added', detail: newVersion });
      queryClient.invalidateQueries({ queryKey: ['application', appId] });
      setVerModal(false);
      setNewVersion('');
    },
    onError: (e) => pushToast({ type: 'error', title: 'Version error', detail: getErrorMessage(e) }),
  });

  const archiveMut = useMutation({
    mutationFn: async () => (await api.delete(`/api/applications/${appId}`)).data,
    onSuccess: () => {
      pushToast({ type: 'info', title: 'Application archived' });
      navigate('/applications');
    },
    onError: (e) => pushToast({ type: 'error', title: 'Archive failed', detail: getErrorMessage(e) }),
  });

  if (isLoading) return <LoadingState label="Loading application intelligence..." />;
  if (error || !app) return <ErrorState message={getErrorMessage(error, 'Application not found.')} onRetry={() => refetch()} />;

  const latestSession = app.sessions?.[0];

  return (
    <div className="flex flex-col gap-gutter-lg">
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4 border-b border-outline pb-gutter-md">
        <div>
          <div className="flex items-center gap-2 mb-1">
            <span className="font-mono text-mono-sm text-primary">{app.app_code}</span>
            <StatusBadge
              value={
                app.latest_bdf_score != null
                  ? `${app.integrity_status} · ${Math.round(app.latest_bdf_score)}/100`
                  : app.integrity_status
              }
            />
            <CollectionModeBadge mode={app.collection_mode} />
          </div>
          <h1 className="font-headline text-display-md text-text-primary">{app.name}</h1>
          <p className="text-body-md text-text-secondary mt-1">
            Publisher:{' '}
            {app.publisher
              ? `${app.publisher} (${app.publisher_verified ? 'Verified' : 'Unverified'})`
              : 'Verification Unavailable'}{' '}
            · Observed: <span className="font-mono text-text-primary">{app.observed_version || 'N/A'}</span> · Trusted Baseline:{' '}
            <span className="font-mono text-secondary">{app.baseline_version || 'Unset'}</span>
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {latestSession && (
            <>
              <Link
                to={`/bdf/${latestSession.session_code}`}
                className="px-3 py-2 rounded-sm bg-surface border border-outline hover:border-text-secondary font-label text-label-lg text-text-primary"
              >
                Inspect BDF
              </Link>
              <Link
                to={`/analysis/report/${latestSession.session_code}`}
                className="px-3 py-2 rounded-sm bg-surface border border-outline hover:border-text-secondary font-label text-label-lg text-text-primary"
              >
                Latest Report
              </Link>
            </>
          )}
          <Link
            to={`/analysis?app=${app.id}`}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-sm bg-primary text-on-primary font-label text-label-lg hover:opacity-90"
          >
            <GitCompareArrows className="w-4 h-4" />
            <span>Compare Versions</span>
          </Link>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex items-center gap-6 border-b border-outline overflow-x-auto">
        {(['overview', 'versions', 'files', 'findings', 'evidence'] as const).map((t) => (
          <button
            key={t}
            type="button"
            onClick={() => setTab(t)}
            className={`pb-2.5 font-label text-label-lg capitalize border-b-2 transition-colors ${
              tab === t ? 'border-primary text-primary' : 'border-transparent text-text-secondary hover:text-text-primary'
            }`}
          >
            {t}
          </button>
        ))}
      </div>

      {tab === 'overview' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-gutter-lg">
          <div className="lg:col-span-5 bg-surface border border-outline rounded p-gutter-lg flex flex-col gap-4">
            <h2 className="font-headline text-headline-md text-text-primary">Application Metadata</h2>
            <dl className="divide-y divide-outline text-body-md">
              <div className="py-2.5 flex justify-between gap-4">
                <dt className="text-text-secondary">Bundle ID</dt>
                <dd className="font-mono text-mono-sm text-text-primary">{app.bundle_id || 'N/A'}</dd>
              </div>
              <div className="py-2.5 flex justify-between gap-4">
                <dt className="text-text-secondary">Publisher</dt>
                <dd className="text-text-primary">
                  {app.publisher || 'Verification Unavailable'}
                </dd>
              </div>
              <div className="py-2.5 flex justify-between gap-4">
                <dt className="text-text-secondary">Signing Status</dt>
                <dd><StatusBadge value={app.signature_status} /></dd>
              </div>
              <div className="py-2.5 flex justify-between gap-4">
                <dt className="text-text-secondary">Latest SHA-256</dt>
                <dd className="font-mono text-mono-sm text-text-primary truncate max-w-[210px]" title={app.latest_sha256 || ''}>
                  {app.latest_sha256 ? `${app.latest_sha256.slice(0, 12)}...${app.latest_sha256.slice(-8)}` : 'N/A'}
                </dd>
              </div>
              <div className="py-2.5 flex justify-between gap-4">
                <dt className="text-text-secondary">Integrity Status</dt>
                <dd><StatusBadge value={app.integrity_status} /></dd>
              </div>
            </dl>
            {user?.role === 'ADMIN' && (
              <button
                type="button"
                onClick={() => archiveMut.mutate()}
                className="mt-2 inline-flex items-center gap-1.5 text-label-sm font-label text-critical hover:underline self-start"
              >
                <Archive className="w-3.5 h-3.5" />
                <span>Archive Application</span>
              </button>
            )}
          </div>

          <div className="lg:col-span-7 bg-surface border border-outline rounded p-gutter-lg flex flex-col gap-5">
            <h2 className="font-headline text-headline-md text-text-primary">
              Behavioural Indicators &amp; Inspection History
            </h2>
            <div className="grid grid-cols-3 gap-3">
              <div className="p-3 rounded-sm bg-background border border-outline">
                <span className="font-mono text-mono-sm text-text-secondary uppercase">Versions</span>
                <p className="font-headline text-headline-md text-text-primary mt-1">{app.versions?.length || 0}</p>
              </div>
              <div className="p-3 rounded-sm bg-background border border-outline">
                <span className="font-mono text-mono-sm text-text-secondary uppercase">Findings</span>
                <p className="font-headline text-headline-md text-warning mt-1">{app.findings?.length || 0}</p>
              </div>
              <div className="p-3 rounded-sm bg-background border border-outline">
                <span className="font-mono text-mono-sm text-text-secondary uppercase">Evidence</span>
                <p className="font-headline text-headline-md text-secondary mt-1">{app.evidence?.length || 0}</p>
              </div>
            </div>

            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-outline text-label-sm uppercase text-text-secondary">
                  <th className="py-2">Session</th>
                  <th className="py-2">Comparison</th>
                  <th className="py-2">BDF Score</th>
                  <th className="py-2">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-outline">
                {(app.sessions || []).map((s: any) => (
                  <tr key={s.session_code} className="hover:bg-surface-elevated">
                    <td className="py-2.5 font-mono text-mono-sm text-primary">
                      <Link to={`/analysis/report/${s.session_code}`}>{s.session_code}</Link>
                    </td>
                    <td className="py-2.5 font-mono text-mono-sm text-text-primary">
                      {s.baseline_label} → {s.observed_label}
                    </td>
                    <td className="py-2.5 font-mono text-mono-sm text-warning">
                      {s.bdf_score != null ? `${s.bdf_score} / 100` : '—'}
                    </td>
                    <td className="py-2.5"><StatusBadge value={s.status} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'versions' && (
        <div className="bg-surface border border-outline rounded p-5 flex flex-col gap-4">
          <div className="flex items-center justify-between">
            <h2 className="font-headline text-headline-md text-text-primary">Version Lineage</h2>
            {(user?.role === 'ADMIN' || user?.role === 'ANALYST') && (
              <button
                type="button"
                onClick={() => setVerModal(true)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-sm bg-primary text-on-primary font-label text-label-lg"
              >
                <Plus className="w-4 h-4" />
                <span>Add Version</span>
              </button>
            )}
          </div>
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-outline text-label-sm uppercase text-text-secondary">
                <th className="py-2">Version</th>
                <th className="py-2">Role</th>
                <th className="py-2">SHA-256</th>
                <th className="py-2">Signature</th>
                <th className="py-2">Files</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-outline">
              {(app.versions || []).map((v: any) => (
                <tr key={v.id}>
                  <td className="py-2.5 font-mono text-mono-sm text-primary">{v.version}</td>
                  <td className="py-2.5"><StatusBadge value={v.is_baseline ? 'BASELINE' : v.label} /></td>
                  <td className="py-2.5 font-mono text-mono-sm text-text-secondary">{v.sha256 ? `${v.sha256.slice(0, 16)}...` : 'Pending upload'}</td>
                  <td className="py-2.5"><StatusBadge value={v.signature_status} /></td>
                  <td className="py-2.5 font-mono text-mono-sm text-text-primary">{v.file_count}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === 'files' && (
        <div className="bg-surface border border-outline rounded overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-outline bg-surface-secondary text-label-sm uppercase text-text-secondary">
                <th className="px-4 py-2.5">Path</th>
                <th className="px-4 py-2.5">Format</th>
                <th className="px-4 py-2.5">Size</th>
                <th className="px-4 py-2.5">SHA-256</th>
                <th className="px-4 py-2.5">Category</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-outline">
              {(app.files || []).map((f: any) => (
                <tr key={f.id}>
                  <td className="px-4 py-2.5 font-mono text-mono-sm text-text-primary">{f.rel_path}</td>
                  <td className="px-4 py-2.5 text-body-md text-text-secondary">{f.executable_format}</td>
                  <td className="px-4 py-2.5 font-mono text-mono-sm text-text-secondary">{f.size_bytes.toLocaleString()} B</td>
                  <td className="px-4 py-2.5 font-mono text-mono-sm text-primary">{f.sha256.slice(0, 16)}...</td>
                  <td className="px-4 py-2.5"><StatusBadge value={f.category} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === 'findings' && (
        <div className="flex flex-col gap-3">
          {(app.findings || []).map((f: any) => (
            <div key={f.finding_code} className="bg-surface border border-outline rounded p-4 flex flex-col gap-1">
              <div className="flex items-center justify-between">
                <span className="font-mono text-mono-sm text-primary">{f.finding_code} · {f.rule_code}</span>
                <StatusBadge value={f.severity} />
              </div>
              <h3 className="font-headline text-title-sm text-text-primary">{f.title}</h3>
              <p className="text-body-md text-text-secondary">{f.description}</p>
            </div>
          ))}
        </div>
      )}

      {tab === 'evidence' && (
        <div className="flex flex-col gap-3">
          {(app.evidence || []).map((e: any) => (
            <div key={e.evidence_code} className="bg-surface border border-outline rounded p-4 flex items-center justify-between gap-4">
              <div>
                <div className="flex items-center gap-2">
                  <span className="font-mono text-mono-sm text-primary">{e.evidence_code}</span>
                  <CollectionModeBadge mode={e.collection_mode} />
                </div>
                <p className="text-body-md text-text-primary mt-1">{e.description}</p>
              </div>
              <StatusBadge value={e.status} />
            </div>
          ))}
        </div>
      )}

      <Modal open={verModal} onClose={() => setVerModal(false)} title="Add Software Version">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            addVersionMut.mutate();
          }}
          className="flex flex-col gap-4"
        >
          <label className="flex flex-col gap-1">
            <span className="font-label text-label-lg text-text-primary">Version Tag *</span>
            <input
              required
              value={newVersion}
              onChange={(e) => setNewVersion(e.target.value)}
              placeholder="e.g., v4.2.2"
              className="rounded-sm bg-background border border-outline px-3 py-2 font-mono text-body-md text-text-primary focus:border-primary focus:outline-none"
            />
          </label>
          <label className="inline-flex items-center gap-2 cursor-pointer">
            <input
              type="checkbox"
              checked={isBaseline}
              onChange={(e) => setIsBaseline(e.target.checked)}
              className="rounded-xs bg-background border-outline text-primary"
            />
            <span className="text-body-md text-text-secondary">Set as Trusted Baseline version</span>
          </label>
          <div className="flex justify-end gap-2">
            <button type="button" onClick={() => setVerModal(false)} className="px-4 py-2 rounded-sm bg-surface-elevated border border-outline text-text-secondary">
              Cancel
            </button>
            <button type="submit" className="px-4 py-2 rounded-sm bg-primary text-on-primary font-label text-label-lg">
              Save Version
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
};
