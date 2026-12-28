import React, { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, getErrorMessage } from '../api/client';
import { useAuth } from '../hooks/useAuth';
import { useToast } from '../hooks/useToast';
import { ErrorState, LoadingState } from '../components/ObsidianUI';

export const SettingsPage: React.FC = () => {
  const { user } = useAuth();
  const { pushToast } = useToast();
  const queryClient = useQueryClient();
  const isAdmin = user?.role === 'ADMIN';

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['platform-settings'],
    queryFn: async () => (await api.get('/api/settings')).data,
  });

  const [workspaceName, setWorkspaceName] = useState('SOC-FORENSICS-PROD');
  const [enforceMfa, setEnforceMfa] = useState(true);
  const [strictReadOnly, setStrictReadOnly] = useState(true);
  const [notificationsEnabled, setNotificationsEnabled] = useState(true);
  const [retentionDays, setRetentionDays] = useState(90);
  const [weights, setWeights] = useState<Record<string, number>>({
    file_integrity: 25,
    persistence: 25,
    process: 15,
    network: 15,
    signature: 10,
    config: 10,
  });

  // Password change form
  const [curPw, setCurPw] = useState('');
  const [newPw, setNewPw] = useState('');

  useEffect(() => {
    if (data) {
      setWorkspaceName(data.workspace_name || 'SOC-FORENSICS-PROD');
      setEnforceMfa(Boolean(data.enforce_mfa_policy));
      setStrictReadOnly(Boolean(data.strict_read_only));
      setNotificationsEnabled(Boolean(data.notifications_enabled));
      setRetentionDays(Number(data.retention_days || 90));
      if (data.bdf_weights) setWeights(data.bdf_weights);
    }
  }, [data]);

  const weightSum = Object.values(weights).reduce((a, b) => a + Number(b || 0), 0);

  const saveMut = useMutation({
    mutationFn: async () =>
      (
        await api.put('/api/settings', {
          workspace_name: workspaceName,
          enforce_mfa_policy: enforceMfa,
          strict_read_only: strictReadOnly,
          notifications_enabled: notificationsEnabled,
          retention_days: retentionDays,
          bdf_weights: weights,
        })
      ).data,
    onSuccess: () => {
      pushToast({ type: 'success', title: 'Platform settings saved' });
      queryClient.invalidateQueries({ queryKey: ['platform-settings'] });
    },
    onError: (e) => pushToast({ type: 'error', title: 'Validation failed', detail: getErrorMessage(e) }),
  });

  const pwMut = useMutation({
    mutationFn: async () =>
      (await api.post('/api/auth/change-password', { current_password: curPw, new_password: newPw })).data,
    onSuccess: () => {
      setCurPw('');
      setNewPw('');
      pushToast({ type: 'success', title: 'Password updated' });
    },
    onError: (e) => pushToast({ type: 'error', title: 'Password update failed', detail: getErrorMessage(e) }),
  });

  if (isLoading) return <LoadingState />;
  if (error) return <ErrorState message={getErrorMessage(error)} onRetry={() => refetch()} />;

  return (
    <div className="flex flex-col gap-gutter-lg">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-outline pb-gutter-md">
        <div>
          <h1 className="font-headline text-display-md text-text-primary">Platform Settings</h1>
          <p className="text-body-md text-text-secondary mt-1">
            Configure General, Appearance, Security, Analysis, BDF Weights, Notifications, Retention, and Account security.
          </p>
        </div>
        {isAdmin && (
          <button
            type="button"
            disabled={Math.abs(weightSum - 100) > 0.01 || saveMut.isPending}
            onClick={() => saveMut.mutate()}
            className="px-4 py-2 rounded-sm bg-primary text-on-primary font-label text-label-lg disabled:opacity-40"
          >
            {saveMut.isPending ? 'Saving...' : 'Save Settings'}
          </button>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-gutter-lg">
        {/* 1 & 2 General & Appearance */}
        <div className="bg-surface border border-outline rounded p-gutter-lg flex flex-col gap-4">
          <h2 className="font-headline text-headline-md text-text-primary">1. General &amp; 2. Appearance</h2>
          <label className="flex flex-col gap-1">
            <span className="font-label text-label-sm text-text-secondary">Workspace Name</span>
            <input
              disabled={!isAdmin}
              value={workspaceName}
              onChange={(e) => setWorkspaceName(e.target.value)}
              className="rounded-sm bg-background border border-outline px-3 py-2 font-mono text-mono-sm text-text-primary"
            />
          </label>
          <label className="flex flex-col gap-1">
            <span className="font-label text-label-sm text-text-secondary">Theme Polarity</span>
            <input
              disabled
              value="Obsidian Forensic Dark (Locked)"
              className="rounded-sm bg-background border border-outline px-3 py-2 font-mono text-mono-sm text-text-secondary"
            />
          </label>
        </div>

        {/* 3 & 4 Security & Analysis */}
        <div className="bg-surface border border-outline rounded p-gutter-lg flex flex-col gap-3">
          <h2 className="font-headline text-headline-md text-text-primary">3. Security &amp; 4. Analysis</h2>
          <label className="p-3 rounded-sm bg-background border border-outline flex items-center justify-between cursor-pointer">
            <span className="text-body-md text-text-primary">Enforce Password Rotation &amp; MFA Policy</span>
            <input type="checkbox" disabled={!isAdmin} checked={enforceMfa} onChange={(e) => setEnforceMfa(e.target.checked)} className="rounded-xs text-primary" />
          </label>
          <label className="p-3 rounded-sm bg-background border border-outline flex items-center justify-between cursor-pointer">
            <span className="text-body-md text-text-primary">Strict Read-Only Static Extraction</span>
            <input type="checkbox" disabled={!isAdmin} checked={strictReadOnly} onChange={(e) => setStrictReadOnly(e.target.checked)} className="rounded-xs text-primary" />
          </label>
        </div>

        {/* 5 BDF Weight Configuration */}
        <div className="bg-surface border border-outline rounded p-gutter-lg flex flex-col gap-4">
          <div className="flex items-center justify-between">
            <h2 className="font-headline text-headline-md text-text-primary">
              5. BDF Weight Configuration
            </h2>
            <span className={`font-mono text-mono-sm ${Math.abs(weightSum - 100) < 0.01 ? 'text-primary' : 'text-critical'}`}>
              Total: {weightSum}%
            </span>
          </div>
          <div className="grid grid-cols-2 gap-3">
            {[
              { key: 'file_integrity', label: 'File Integrity' },
              { key: 'persistence', label: 'Persistence' },
              { key: 'process', label: 'Process' },
              { key: 'network', label: 'Network' },
              { key: 'signature', label: 'Signature' },
              { key: 'config', label: 'Config' },
            ].map((item) => (
              <label key={item.key} className="p-2.5 rounded-sm bg-background border border-outline flex items-center justify-between gap-2">
                <span className="font-mono text-mono-sm text-text-secondary">{item.label}</span>
                <input
                  type="number"
                  min={0}
                  max={100}
                  disabled={!isAdmin}
                  value={weights[item.key] ?? 0}
                  onChange={(e) =>
                    setWeights((prev) => ({ ...prev, [item.key]: Number(e.target.value) }))
                  }
                  className="w-16 text-right bg-surface border border-outline rounded-xs px-1.5 py-0.5 font-mono text-mono-sm text-primary"
                />
              </label>
            ))}
          </div>
          {Math.abs(weightSum - 100) > 0.01 && (
            <p className="font-mono text-mono-sm text-critical">
              BDF dimension weights must sum to exactly 100%.
            </p>
          )}
        </div>

        {/* 6, 7 & 8 Notifications, Retention & Account Password */}
        <div className="bg-surface border border-outline rounded p-gutter-lg flex flex-col gap-4">
          <h2 className="font-headline text-headline-md text-text-primary">
            6. Notifications · 7. Retention · 8. Account
          </h2>
          <label className="p-3 rounded-sm bg-background border border-outline flex items-center justify-between cursor-pointer">
            <span className="text-body-md text-text-primary">Alert on BDF Score ≥ 50</span>
            <input type="checkbox" disabled={!isAdmin} checked={notificationsEnabled} onChange={(e) => setNotificationsEnabled(e.target.checked)} className="rounded-xs text-primary" />
          </label>
          <label className="flex flex-col gap-1">
            <span className="font-label text-label-sm text-text-secondary">Evidence Retention Window</span>
            <select
              disabled={!isAdmin}
              value={retentionDays}
              onChange={(e) => setRetentionDays(Number(e.target.value))}
              className="rounded-sm bg-background border border-outline px-3 py-2 font-mono text-mono-sm text-text-primary"
            >
              <option value={30}>30 Days</option>
              <option value={90}>90 Days (Standard)</option>
              <option value={365}>365 Days (Academic Archive)</option>
            </select>
          </label>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              pwMut.mutate();
            }}
            className="pt-3 border-t border-outline flex flex-col gap-2"
          >
            <span className="font-label text-label-sm uppercase text-text-secondary">Rotate Account Password</span>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              <input
                type="password"
                required
                value={curPw}
                onChange={(e) => setCurPw(e.target.value)}
                placeholder="Current password"
                className="rounded-sm bg-background border border-outline px-3 py-1.5 text-body-md font-mono text-text-primary"
              />
              <input
                type="password"
                required
                value={newPw}
                onChange={(e) => setNewPw(e.target.value)}
                placeholder="New strong password"
                className="rounded-sm bg-background border border-outline px-3 py-1.5 text-body-md font-mono text-text-primary"
              />
            </div>
            <button
              type="submit"
              disabled={pwMut.isPending}
              className="self-end px-3 py-1.5 rounded-sm bg-surface-elevated border border-outline hover:border-primary font-label text-label-sm text-text-primary"
            >
              Update Password
            </button>
          </form>
        </div>
      </div>
    </div>
  );
};
