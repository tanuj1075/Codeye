import React, { useEffect, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { useMutation, useQuery } from '@tanstack/react-query';
import { CheckSquare, Play, ShieldCheck, Square } from 'lucide-react';
import { api, getErrorMessage } from '../api/client';
import { useAuth } from '../hooks/useAuth';
import { useToast } from '../hooks/useToast';
import { ErrorState, LoadingState } from '../components/ObsidianUI';

const DIMENSIONS = [
  { id: 'file_integrity', label: 'File Integrity (25%)' },
  { id: 'persistence', label: 'Startup / Persistence (25%)' },
  { id: 'process', label: 'Process Behaviour (15%)' },
  { id: 'network', label: 'Network Indicators (15%)' },
  { id: 'signature', label: 'Digital Signature (10%)' },
  { id: 'config', label: 'Config Changes (10%)' },
];

export const AnalysisWorkspacePage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const initialAppId = searchParams.get('app') || '';
  const [appId, setAppId] = useState<string>(initialAppId);
  const [baselineId, setBaselineId] = useState<string>('');
  const [observedId, setObservedId] = useState<string>('');
  const [selectedDims, setSelectedDims] = useState<string[]>(DIMENSIONS.map((d) => d.id));
  const [readOnlyMode, setReadOnlyMode] = useState(true);

  const { user } = useAuth();
  const { pushToast } = useToast();
  const navigate = useNavigate();
  const canStart = user?.role === 'ADMIN' || user?.role === 'ANALYST';

  const { data: appsData, isLoading, error } = useQuery({
    queryKey: ['apps-analysis-workspace'],
    queryFn: async () => (await api.get('/api/applications?page_size=50')).data,
  });

  const apps = appsData?.items || [];

  useEffect(() => {
    if (!appId && apps.length > 0) {
      setAppId(String(apps[0].id));
    }
  }, [apps, appId]);

  const { data: appDetail } = useQuery({
    queryKey: ['app-detail-workspace', appId],
    queryFn: async () => (await api.get(`/api/applications/${appId}`)).data,
    enabled: Boolean(appId),
  });

  const versions = appDetail?.versions || [];

  useEffect(() => {
    if (appDetail) {
      setBaselineId(appDetail.baseline_version_id ? String(appDetail.baseline_version_id) : '');
      setObservedId(appDetail.observed_version_id ? String(appDetail.observed_version_id) : '');
    }
  }, [appDetail]);

  const startMut = useMutation({
    mutationFn: async () =>
      (
        await api.post('/api/analysis', {
          application_id: Number(appId),
          baseline_version_id: baselineId ? Number(baselineId) : null,
          observed_version_id: observedId ? Number(observedId) : null,
          selected_dimensions: selectedDims,
          read_only_mode: readOnlyMode,
        })
      ).data,
    onSuccess: (res) => {
      pushToast({ type: 'success', title: `Analysis ${res.session_code} queued`, detail: 'Processing backend pipeline...' });
      navigate(`/analysis/progress/${res.session_code}`);
    },
    onError: (err) => pushToast({ type: 'error', title: 'Unable to start analysis', detail: getErrorMessage(err) }),
  });

  if (isLoading) return <LoadingState />;
  if (error) return <ErrorState message={getErrorMessage(error)} />;

  const selectedApp = apps.find((a: any) => String(a.id) === appId);
  const baseVer = versions.find((v: any) => String(v.id) === baselineId);
  const obsVer = versions.find((v: any) => String(v.id) === observedId);

  const toggleDim = (id: string) => {
    setSelectedDims((prev) =>
      prev.includes(id) ? (prev.length > 1 ? prev.filter((x) => x !== id) : prev) : [...prev, id]
    );
  };

  return (
    <div className="flex flex-col gap-gutter-lg">
      <div className="border-b border-outline pb-gutter-md">
        <h1 className="font-headline text-display-md text-text-primary">Guided Behaviour Analysis</h1>
        <p className="text-body-md text-text-secondary mt-1">
          Configure baseline vs observed version comparison, inspection categories, and isolation boundaries.
        </p>
      </div>

      {/* 7-Step Ribbon */}
      <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-2 font-mono text-mono-sm">
        {[
          { step: '01 App', active: Boolean(appId) },
          { step: '02 Baseline', active: Boolean(baselineId) },
          { step: '03 Observed', active: Boolean(observedId) },
          { step: '04 Scope', active: selectedDims.length > 0 },
          { step: '05 Isolation', active: readOnlyMode },
          { step: '06 Review', active: true, focus: true },
          { step: '07 Start', active: false },
        ].map((s) => (
          <div
            key={s.step}
            className={`px-3 py-2 rounded-sm border ${
              s.focus
                ? 'bg-surface border-primary text-primary'
                : s.active
                ? 'bg-surface-secondary border-secondary/40 text-secondary'
                : 'bg-surface-secondary border-outline text-text-secondary'
            }`}
          >
            {s.step} {s.active && !s.focus ? '✓' : ''}
          </div>
        ))}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-gutter-lg">
        {/* Left: Configuration */}
        <div className="lg:col-span-8 bg-surface border border-outline rounded p-gutter-lg flex flex-col gap-5">
          <h2 className="font-headline text-headline-md text-text-primary">Comparison Configuration</h2>

          <label className="flex flex-col gap-1.5">
            <span className="font-label text-label-lg text-text-primary">1. Target Application</span>
            <select
              value={appId}
              onChange={(e) => setAppId(e.target.value)}
              className="rounded-sm bg-background border border-outline px-3 py-2 text-body-md text-text-primary focus:border-primary focus:outline-none"
            >
              {apps.map((a: any) => (
                <option key={a.id} value={a.id}>
                  {a.name} ({a.app_code})
                </option>
              ))}
            </select>
          </label>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <label className="flex flex-col gap-1.5">
              <span className="font-label text-label-lg text-text-primary">2. Baseline Version</span>
              <select
                value={baselineId}
                onChange={(e) => setBaselineId(e.target.value)}
                className="rounded-sm bg-background border border-outline px-3 py-2 font-mono text-mono-sm text-secondary focus:border-primary focus:outline-none"
              >
                <option value="">Empty Baseline</option>
                {versions.map((v: any) => (
                  <option key={v.id} value={v.id}>
                    {v.version} ({v.label} · {v.signature_status})
                  </option>
                ))}
              </select>
            </label>

            <label className="flex flex-col gap-1.5">
              <span className="font-label text-label-lg text-text-primary">3. Observed Version</span>
              <select
                value={observedId}
                onChange={(e) => setObservedId(e.target.value)}
                className="rounded-sm bg-background border border-outline px-3 py-2 font-mono text-mono-sm text-warning focus:border-primary focus:outline-none"
              >
                <option value="">Select observed version</option>
                {versions.map((v: any) => (
                  <option key={v.id} value={v.id}>
                    {v.version} ({v.label} · {v.signature_status})
                  </option>
                ))}
              </select>
            </label>
          </div>

          <div className="flex flex-col gap-2">
            <span className="font-label text-label-lg text-text-primary">
              4. Inspection Categories (All 6 BDF Dimensions)
            </span>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              {DIMENSIONS.map((d) => {
                const checked = selectedDims.includes(d.id);
                return (
                  <button
                    key={d.id}
                    type="button"
                    onClick={() => toggleDim(d.id)}
                    className={`p-3 rounded-sm bg-background border text-left flex items-center gap-3 ${
                      checked ? 'border-primary/50 text-text-primary' : 'border-outline text-text-secondary'
                    }`}
                  >
                    {checked ? (
                      <CheckSquare className="w-4 h-4 text-primary shrink-0" />
                    ) : (
                      <Square className="w-4 h-4 text-text-muted shrink-0" />
                    )}
                    <span className="text-body-md">{d.label}</span>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="flex flex-col gap-2">
            <span className="font-label text-label-lg text-text-primary">5. Isolation Options</span>
            <button
              type="button"
              onClick={() => setReadOnlyMode((v) => !v)}
              className="p-3 rounded-sm bg-background border border-outline flex items-center justify-between"
            >
              <span className="flex items-center gap-2 text-body-md text-text-primary">
                <ShieldCheck className="w-4 h-4 text-secondary" />
                Strict Read-Only Static Mode (No Execution)
              </span>
              <span className="font-mono text-mono-sm text-primary">{readOnlyMode ? 'ENFORCED' : 'STANDARD'}</span>
            </button>
          </div>
        </div>

        {/* Right: Review Summary */}
        <div className="lg:col-span-4 bg-surface border border-outline rounded p-gutter-lg flex flex-col justify-between gap-6">
          <div className="flex flex-col gap-4">
            <h2 className="font-headline text-headline-md text-text-primary">6. Review Settings</h2>
            <dl className="divide-y divide-outline text-body-md">
              <div className="py-2.5 flex justify-between">
                <dt className="text-text-secondary">Application</dt>
                <dd className="font-mono text-mono-sm text-text-primary">{selectedApp?.app_code || '—'}</dd>
              </div>
              <div className="py-2.5 flex justify-between">
                <dt className="text-text-secondary">Comparison</dt>
                <dd className="font-mono text-mono-sm text-text-primary">
                  {baseVer?.version || 'Empty'} → {obsVer?.version || 'Current'}
                </dd>
              </div>
              <div className="py-2.5 flex justify-between">
                <dt className="text-text-secondary">Dimensions</dt>
                <dd className="font-mono text-mono-sm text-primary">{selectedDims.length} / 6 Active</dd>
              </div>
              <div className="py-2.5 flex justify-between">
                <dt className="text-text-secondary">Isolation</dt>
                <dd className="font-mono text-mono-sm text-secondary">READ-ONLY</dd>
              </div>
            </dl>
          </div>

          <button
            type="button"
            disabled={!canStart || !appId || startMut.isPending}
            onClick={() => startMut.mutate()}
            className="w-full inline-flex items-center justify-center gap-2 px-4 py-3 rounded-sm bg-primary text-on-primary font-label text-label-lg hover:opacity-90 disabled:opacity-40"
          >
            <Play className="w-4 h-4" />
            <span>{startMut.isPending ? 'Starting...' : '7. Start Analysis'}</span>
          </button>
        </div>
      </div>
    </div>
  );
};
