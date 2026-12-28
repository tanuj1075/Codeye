import React, { useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Plus, Search } from 'lucide-react';
import { api, getErrorMessage } from '../api/client';
import { useAuth } from '../hooks/useAuth';
import { useToast } from '../hooks/useToast';
import {
  CollectionModeBadge,
  EmptyState,
  ErrorState,
  LoadingState,
  Modal,
  StatusBadge,
} from '../components/ObsidianUI';
import type { ApplicationItem } from '../types';

export const ApplicationLibraryPage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const [q, setQ] = useState(searchParams.get('q') || '');
  const [integrity, setIntegrity] = useState('ALL');
  const [signature, setSignature] = useState('ALL');
  const [viewMode, setViewMode] = useState<'table' | 'grid'>('table');
  const [modalOpen, setModalOpen] = useState(false);

  const [name, setName] = useState('');
  const [bundleId, setBundleId] = useState('');
  const [publisher, setPublisher] = useState('');
  const [baselineVer, setBaselineVer] = useState('v1.0.0');
  const [observedVer, setObservedVer] = useState('v1.0.1');
  const [description, setDescription] = useState('');

  const { user } = useAuth();
  const { pushToast } = useToast();
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const canEdit = user?.role === 'ADMIN' || user?.role === 'ANALYST';

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['applications', q, integrity, signature],
    queryFn: async () =>
      (
        await api.get('/api/applications', {
          params: { q, integrity, signature, page_size: 50 },
        })
      ).data,
  });

  const createMutation = useMutation({
    mutationFn: async () =>
      (
        await api.post('/api/applications', {
          name,
          bundle_id: bundleId || undefined,
          publisher: publisher || undefined,
          publisher_verified: false,
          baseline_version: baselineVer || undefined,
          observed_version: observedVer || undefined,
          description,
          collection_mode: 'IMPORTED',
        })
      ).data,
    onSuccess: (created) => {
      pushToast({ type: 'success', title: `Registered ${created.app_code}`, detail: created.name });
      queryClient.invalidateQueries({ queryKey: ['applications'] });
      setModalOpen(false);
      setName('');
      setBundleId('');
      setPublisher('');
      setDescription('');
    },
    onError: (err) => pushToast({ type: 'error', title: 'Registration failed', detail: getErrorMessage(err) }),
  });

  const items: ApplicationItem[] = data?.items || [];

  return (
    <div className="flex flex-col gap-gutter-lg">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-outline pb-gutter-md">
        <div>
          <h1 className="font-headline text-display-md text-text-primary">Application Library</h1>
          <p className="text-body-md text-text-secondary mt-1">
            Monitored software inventory, cryptographic signature posture, and baseline version lineage.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <div className="inline-flex rounded-sm border border-outline bg-surface p-0.5">
            <button
              type="button"
              onClick={() => setViewMode('table')}
              className={`px-3 py-1 rounded-xs font-label text-label-sm ${
                viewMode === 'table' ? 'bg-primary-tint text-primary' : 'text-text-secondary'
              }`}
            >
              Table View
            </button>
            <button
              type="button"
              onClick={() => setViewMode('grid')}
              className={`px-3 py-1 rounded-xs font-label text-label-sm ${
                viewMode === 'grid' ? 'bg-primary-tint text-primary' : 'text-text-secondary'
              }`}
            >
              Visual List
            </button>
          </div>
          {canEdit && (
            <button
              type="button"
              onClick={() => setModalOpen(true)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-sm bg-primary text-on-primary font-label text-label-lg hover:opacity-90"
            >
              <Plus className="w-4 h-4" />
              <span>Register Binary</span>
            </button>
          )}
        </div>
      </div>

      {/* Filter Bar */}
      <div className="flex flex-col md:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="w-4 h-4 text-text-secondary absolute left-3 top-2.5" />
          <input
            type="search"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Filter by application name, APP-ID, or publisher..."
            className="w-full rounded-sm bg-surface border border-outline pl-9 pr-3 py-2 text-body-md text-text-primary placeholder:text-text-muted focus:border-primary focus:outline-none"
          />
        </div>
        <select
          aria-label="Filter by integrity"
          value={integrity}
          onChange={(e) => setIntegrity(e.target.value)}
          className="rounded-sm bg-surface border border-outline px-3 py-2 text-body-md text-text-primary focus:border-primary focus:outline-none"
        >
          <option value="ALL">Integrity: All</option>
          <option value="VERIFIED">Verified</option>
          <option value="DRIFT">Drift</option>
          <option value="CRITICAL">Critical</option>
          <option value="UNSCANNED">Unscanned</option>
        </select>
        <select
          aria-label="Filter by signature"
          value={signature}
          onChange={(e) => setSignature(e.target.value)}
          className="rounded-sm bg-surface border border-outline px-3 py-2 text-body-md text-text-primary focus:border-primary focus:outline-none"
        >
          <option value="ALL">Signature: All</option>
          <option value="VALID">Valid</option>
          <option value="CHANGED">Changed</option>
          <option value="UNSIGNED">Unsigned</option>
          <option value="SELF-SIGNED">Self-Signed</option>
          <option value="VERIFICATION UNAVAILABLE">Verification Unavailable</option>
        </select>
      </div>

      {isLoading && <LoadingState />}
      {error && <ErrorState message={getErrorMessage(error)} onRetry={() => refetch()} />}

      {!isLoading && !error && items.length === 0 && (
        <EmptyState
          title="No matching applications"
          description="Try clearing your filters or register a new software artifact for baseline comparison."
        />
      )}

      {!isLoading && !error && items.length > 0 && viewMode === 'table' && (
        <div className="bg-surface border border-outline rounded overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-outline bg-surface-secondary">
                <th className="px-4 py-2.5 font-label text-label-sm uppercase text-text-secondary">APP ID</th>
                <th className="px-4 py-2.5 font-label text-label-sm uppercase text-text-secondary">Application</th>
                <th className="px-4 py-2.5 font-label text-label-sm uppercase text-text-secondary">Publisher</th>
                <th className="px-4 py-2.5 font-label text-label-sm uppercase text-text-secondary">Version</th>
                <th className="px-4 py-2.5 font-label text-label-sm uppercase text-text-secondary">Integrity</th>
                <th className="px-4 py-2.5 font-label text-label-sm uppercase text-text-secondary">Signature</th>
                <th className="px-4 py-2.5 font-label text-label-sm uppercase text-text-secondary">Mode</th>
                <th className="px-4 py-2.5 font-label text-label-sm uppercase text-text-secondary">History</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-outline">
              {items.map((app) => (
                <tr
                  key={app.app_code}
                  onClick={() => navigate(`/applications/${app.app_code}`)}
                  className="hover:bg-surface-elevated cursor-pointer"
                >
                  <td className="px-4 py-3 font-mono text-mono-sm text-primary">{app.app_code}</td>
                  <td className="px-4 py-3 font-label text-label-lg text-text-primary">{app.name}</td>
                  <td className="px-4 py-3 text-body-md text-text-secondary">
                    {app.publisher || 'Unverified / Unknown'}
                  </td>
                  <td className="px-4 py-3 font-mono text-mono-sm text-text-primary">
                    {app.observed_version || app.baseline_version || 'N/A'}
                  </td>
                  <td className="px-4 py-3">
                    <StatusBadge
                      value={
                        app.latest_bdf_score != null
                          ? `${app.integrity_status} (${Math.round(app.latest_bdf_score)})`
                          : app.integrity_status
                      }
                    />
                  </td>
                  <td className="px-4 py-3">
                    <StatusBadge value={app.signature_status} />
                  </td>
                  <td className="px-4 py-3">
                    <CollectionModeBadge mode={app.collection_mode} />
                  </td>
                  <td className="px-4 py-3 font-mono text-mono-sm text-text-secondary">
                    {app.scan_count} scan{app.scan_count === 1 ? '' : 's'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {!isLoading && !error && items.length > 0 && viewMode === 'grid' && (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {items.map((app) => (
            <Link
              key={app.app_code}
              to={`/applications/${app.app_code}`}
              className="bg-surface border border-outline hover:border-primary rounded p-5 flex flex-col justify-between gap-4"
            >
              <div>
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-mono-sm text-primary">{app.app_code}</span>
                  <CollectionModeBadge mode={app.collection_mode} />
                </div>
                <h2 className="font-headline text-headline-md text-text-primary mt-1">{app.name}</h2>
                <p className="text-body-md text-text-secondary mt-1 line-clamp-2">{app.description}</p>
              </div>
              <div className="flex items-center justify-between pt-3 border-t border-outline">
                <StatusBadge value={app.integrity_status} />
                <span className="font-mono text-mono-sm text-text-secondary">
                  BDF: {app.latest_bdf_score != null ? `${Math.round(app.latest_bdf_score)}/100` : 'Unscanned'}
                </span>
              </div>
            </Link>
          ))}
        </div>
      )}

      <Modal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        title="Register Software Application"
        subtitle="Creates a monitored inventory record for baseline vs observed inspection."
      >
        <form
          onSubmit={(e) => {
            e.preventDefault();
            createMutation.mutate();
          }}
          className="flex flex-col gap-4"
        >
          <label className="flex flex-col gap-1">
            <span className="font-label text-label-lg text-text-primary">Application Name *</span>
            <input
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g., VaultSync Daemon"
              className="rounded-sm bg-background border border-outline px-3 py-2 text-body-md text-text-primary focus:border-primary focus:outline-none"
            />
          </label>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="flex flex-col gap-1">
              <span className="font-label text-label-lg text-text-primary">Bundle / Package ID</span>
              <input
                value={bundleId}
                onChange={(e) => setBundleId(e.target.value)}
                placeholder="com.vendor.app"
                className="rounded-sm bg-background border border-outline px-3 py-2 text-body-md font-mono text-text-primary focus:border-primary focus:outline-none"
              />
            </label>
            <label className="flex flex-col gap-1">
              <span className="font-label text-label-lg text-text-primary">Declared Publisher</span>
              <input
                value={publisher}
                onChange={(e) => setPublisher(e.target.value)}
                placeholder="Optional (not auto-verified)"
                className="rounded-sm bg-background border border-outline px-3 py-2 text-body-md text-text-primary focus:border-primary focus:outline-none"
              />
            </label>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <label className="flex flex-col gap-1">
              <span className="font-label text-label-lg text-text-primary">Baseline Version</span>
              <input
                value={baselineVer}
                onChange={(e) => setBaselineVer(e.target.value)}
                className="rounded-sm bg-background border border-outline px-3 py-2 text-body-md font-mono text-text-primary focus:border-primary focus:outline-none"
              />
            </label>
            <label className="flex flex-col gap-1">
              <span className="font-label text-label-lg text-text-primary">Observed Version</span>
              <input
                value={observedVer}
                onChange={(e) => setObservedVer(e.target.value)}
                className="rounded-sm bg-background border border-outline px-3 py-2 text-body-md font-mono text-text-primary focus:border-primary focus:outline-none"
              />
            </label>
          </div>
          <label className="flex flex-col gap-1">
            <span className="font-label text-label-lg text-text-primary">Description</span>
            <textarea
              rows={2}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              className="rounded-sm bg-background border border-outline px-3 py-2 text-body-md text-text-primary focus:border-primary focus:outline-none"
            />
          </label>
          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setModalOpen(false)}
              className="px-4 py-2 rounded-sm bg-surface-elevated border border-outline text-label-lg text-text-secondary"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={createMutation.isPending}
              className="px-4 py-2 rounded-sm bg-primary text-on-primary font-label text-label-lg"
            >
              {createMutation.isPending ? 'Saving...' : 'Create Application'}
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
};
