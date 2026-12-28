import React, { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Play, Plus } from 'lucide-react';
import { api, getErrorMessage } from '../api/client';
import { useAuth } from '../hooks/useAuth';
import { useToast } from '../hooks/useToast';
import { ErrorState, LoadingState, Modal, StatusBadge } from '../components/ObsidianUI';

export const DetectionRulesPage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const [q, setQ] = useState(searchParams.get('q') || '');
  const [selectedCode, setSelectedCode] = useState('');
  const [descDraft, setDescDraft] = useState('');
  const [condDraft, setCondDraft] = useState('');
  const [enabledDraft, setEnabledDraft] = useState(true);
  const [testResult, setTestResult] = useState<any | null>(null);
  const [newRuleOpen, setNewRuleOpen] = useState(false);
  const [newCode, setNewCode] = useState('CE-CUS-001');
  const [newName, setNewName] = useState('');
  const [newCat, setNewCat] = useState('persistence');
  const [newSev, setNewSev] = useState('HIGH');

  const { user } = useAuth();
  const { pushToast } = useToast();
  const queryClient = useQueryClient();
  const isAdmin = user?.role === 'ADMIN';

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['detection-rules', q],
    queryFn: async () => (await api.get('/api/rules', { params: { q } })).data,
  });

  const rules = data?.items || [];
  const activeRule = rules.find((r: any) => r.rule_code === selectedCode) || rules[0] || null;

  useEffect(() => {
    if (activeRule) {
      setDescDraft(activeRule.description || '');
      setCondDraft(JSON.stringify(activeRule.conditions_json || {}, null, 2));
      setEnabledDraft(Boolean(activeRule.enabled));
      setTestResult(null);
    }
  }, [activeRule?.rule_code]);

  const saveMut = useMutation({
    mutationFn: async () => {
      const parsed = JSON.parse(condDraft);
      return (
        await api.put(`/api/rules/${activeRule.rule_code}`, {
          description: descDraft,
          conditions_json: parsed,
          enabled: enabledDraft,
        })
      ).data;
    },
    onSuccess: () => {
      pushToast({ type: 'success', title: `Saved rule ${activeRule.rule_code}` });
      queryClient.invalidateQueries({ queryKey: ['detection-rules'] });
    },
    onError: (e) => pushToast({ type: 'error', title: 'Save failed', detail: getErrorMessage(e) }),
  });

  const testMut = useMutation({
    mutationFn: async () => (await api.post(`/api/rules/${activeRule.rule_code}/test`)).data,
    onSuccess: (res) => {
      setTestResult(res);
      pushToast({ type: 'info', title: `Rule ${res.rule_code} test complete`, detail: `${res.match_count} match(es)` });
    },
  });

  const createMut = useMutation({
    mutationFn: async () =>
      (
        await api.post('/api/rules', {
          rule_code: newCode,
          name: newName,
          category: newCat,
          severity: newSev,
          description: 'Custom analyst detection rule.',
          conditions_json: {
            logic: 'ALL',
            clauses: [{ field: 'category', op: 'eq', value: newCat }],
          },
        })
      ).data,
    onSuccess: (res) => {
      setNewRuleOpen(false);
      setNewName('');
      setSelectedCode(res.rule_code);
      pushToast({ type: 'success', title: `Created ${res.rule_code}` });
      queryClient.invalidateQueries({ queryKey: ['detection-rules'] });
    },
    onError: (e) => pushToast({ type: 'error', title: 'Create rule failed', detail: getErrorMessage(e) }),
  });

  if (isLoading) return <LoadingState />;
  if (error) return <ErrorState message={getErrorMessage(error)} onRetry={() => refetch()} />;

  return (
    <div className="flex flex-col gap-gutter-lg">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-outline pb-gutter-md">
        <div>
          <h1 className="font-headline text-display-md text-text-primary">Detection Rule Engine</h1>
          <p className="text-body-md text-text-secondary mt-1">
            Safe declarative JSON behavioural correlation rules, local IOC watchlist, and YARA-compatible static patterns.
          </p>
        </div>
        {isAdmin && (
          <button
            type="button"
            onClick={() => setNewRuleOpen(true)}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-sm bg-primary text-on-primary font-label text-label-lg"
          >
            <Plus className="w-4 h-4" />
            <span>New Rule</span>
          </button>
        )}
      </div>

      <input
        type="search"
        value={q}
        onChange={(e) => setQ(e.target.value)}
        placeholder="Filter rules by ID, name, or description..."
        className="w-full max-w-md rounded-sm bg-surface border border-outline px-3 py-2 text-body-md text-text-primary focus:border-primary focus:outline-none"
      />

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-gutter-lg items-start">
        <div className="lg:col-span-7 bg-surface border border-outline rounded overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-outline bg-surface-secondary text-label-sm uppercase text-text-secondary">
                <th className="px-4 py-2.5">Rule ID</th>
                <th className="px-4 py-2.5">Rule Name</th>
                <th className="px-4 py-2.5">Category</th>
                <th className="px-4 py-2.5">Severity</th>
                <th className="px-4 py-2.5">Ver</th>
                <th className="px-4 py-2.5">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-outline">
              {rules.map((r: any) => (
                <tr
                  key={r.rule_code}
                  onClick={() => setSelectedCode(r.rule_code)}
                  className={`cursor-pointer ${
                    activeRule?.rule_code === r.rule_code ? 'bg-surface-elevated' : 'hover:bg-surface-elevated'
                  }`}
                >
                  <td className="px-4 py-3 font-mono text-mono-sm text-primary">{r.rule_code}</td>
                  <td className="px-4 py-3 text-body-md text-text-primary">{r.name}</td>
                  <td className="px-4 py-3 text-body-md text-text-secondary capitalize">{r.category.replace('_', ' ')}</td>
                  <td className="px-4 py-3"><StatusBadge value={r.severity} /></td>
                  <td className="px-4 py-3 font-mono text-mono-sm text-text-secondary">{r.version}</td>
                  <td className="px-4 py-3"><StatusBadge value={r.enabled ? 'ENABLED' : 'DISABLED'} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="lg:col-span-5 bg-surface border border-outline rounded p-gutter-lg flex flex-col gap-4">
          {activeRule && (
            <>
              <div className="flex items-start justify-between border-b border-outline pb-3">
                <div>
                  <span className="font-mono text-mono-sm text-primary">
                    {activeRule.rule_code} · {activeRule.version}
                  </span>
                  <h2 className="font-headline text-headline-md text-text-primary">Rule Configuration</h2>
                </div>
                {activeRule.mitre_technique && (
                  <span className="font-mono text-mono-sm px-2 py-0.5 rounded-xs bg-background border border-outline text-secondary">
                    {activeRule.mitre_technique}
                  </span>
                )}
              </div>

              <textarea
                rows={2}
                disabled={!isAdmin}
                value={descDraft}
                onChange={(e) => setDescDraft(e.target.value)}
                className="rounded-sm bg-background border border-outline px-3 py-2 text-body-md text-text-secondary"
              />

              <label className="flex flex-col gap-1">
                <span className="font-label text-label-sm uppercase text-text-secondary">
                  Declarative JSON Condition
                </span>
                <textarea
                  rows={7}
                  disabled={!isAdmin}
                  value={condDraft}
                  onChange={(e) => setCondDraft(e.target.value)}
                  className="rounded-sm bg-background border border-outline px-3 py-2 font-mono text-mono-sm text-text-primary"
                />
              </label>

              <div className="flex items-center justify-between">
                <label className="inline-flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    disabled={!isAdmin}
                    checked={enabledDraft}
                    onChange={(e) => setEnabledDraft(e.target.checked)}
                    className="rounded-xs bg-background border-outline text-primary"
                  />
                  <span className="text-body-md text-text-primary">Rule Enabled</span>
                </label>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => testMut.mutate()}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-sm bg-surface-elevated border border-outline text-label-lg text-text-primary"
                  >
                    <Play className="w-3.5 h-3.5 text-secondary" />
                    <span>Test Rule</span>
                  </button>
                  {isAdmin && (
                    <button
                      type="button"
                      onClick={() => saveMut.mutate()}
                      className="px-4 py-1.5 rounded-sm bg-primary text-on-primary font-label text-label-lg"
                    >
                      Save Rule
                    </button>
                  )}
                </div>
              </div>

              {testResult && (
                <div className="p-3 rounded-sm bg-background border border-outline font-mono text-mono-sm">
                  <p className="text-primary">
                    Test Result: {testResult.matched ? `MATCHED (${testResult.match_count} records)` : '0 matches'}
                  </p>
                  {testResult.details?.reason && (
                    <p className="text-text-secondary mt-1">{testResult.details.reason}</p>
                  )}
                </div>
              )}
            </>
          )}
        </div>
      </div>

      {/* IOC & YARA Summary */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="bg-surface border border-outline rounded p-5 flex flex-col gap-3">
          <h2 className="font-headline text-headline-md text-text-primary">
            Local IOC Watchlist ({data?.iocs?.length || 0})
          </h2>
          {(data?.iocs || []).map((ioc: any) => (
            <div key={ioc.id} className="p-3 rounded-sm bg-background border border-outline flex items-center justify-between gap-2">
              <div className="min-w-0">
                <span className="font-mono text-mono-sm text-primary">{ioc.ioc_type}: {ioc.value}</span>
                <p className="text-body-md text-text-secondary truncate">{ioc.description}</p>
              </div>
              <StatusBadge value={ioc.severity} />
            </div>
          ))}
        </div>

        <div className="bg-surface border border-outline rounded p-5 flex flex-col gap-3">
          <h2 className="font-headline text-headline-md text-text-primary">
            YARA-Compatible Static Rules ({data?.yara_rules?.length || 0})
          </h2>
          {(data?.yara_rules || []).map((yr: any) => (
            <div key={yr.id} className="p-3 rounded-sm bg-background border border-outline">
              <div className="flex items-center justify-between">
                <span className="font-mono text-mono-sm text-secondary">{yr.name}</span>
                <StatusBadge value={yr.severity} />
              </div>
              <p className="text-body-md text-text-secondary mt-1">{yr.description}</p>
            </div>
          ))}
        </div>
      </div>

      <Modal open={newRuleOpen} onClose={() => setNewRuleOpen(false)} title="Create Detection Rule">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            createMut.mutate();
          }}
          className="flex flex-col gap-4"
        >
          <label className="flex flex-col gap-1">
            <span className="font-label text-label-lg text-text-primary">Rule Code *</span>
            <input required value={newCode} onChange={(e) => setNewCode(e.target.value)} className="rounded-sm bg-background border border-outline px-3 py-2 font-mono text-body-md text-text-primary" />
          </label>
          <label className="flex flex-col gap-1">
            <span className="font-label text-label-lg text-text-primary">Rule Name *</span>
            <input required value={newName} onChange={(e) => setNewName(e.target.value)} className="rounded-sm bg-background border border-outline px-3 py-2 text-body-md text-text-primary" />
          </label>
          <div className="grid grid-cols-2 gap-3">
            <select value={newCat} onChange={(e) => setNewCat(e.target.value)} className="rounded-sm bg-background border border-outline px-3 py-2 text-body-md text-text-primary">
              <option value="persistence">persistence</option>
              <option value="file_integrity">file_integrity</option>
              <option value="network">network</option>
              <option value="process">process</option>
              <option value="signature">signature</option>
              <option value="config">config</option>
            </select>
            <select value={newSev} onChange={(e) => setNewSev(e.target.value)} className="rounded-sm bg-background border border-outline px-3 py-2 text-body-md text-text-primary">
              <option value="CRITICAL">CRITICAL</option>
              <option value="HIGH">HIGH</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="LOW">LOW</option>
            </select>
          </div>
          <div className="flex justify-end gap-2">
            <button type="button" onClick={() => setNewRuleOpen(false)} className="px-4 py-2 rounded-sm bg-surface-elevated border border-outline text-text-secondary">
              Cancel
            </button>
            <button type="submit" className="px-4 py-2 rounded-sm bg-primary text-on-primary font-label text-label-lg">
              Create Rule
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
};
