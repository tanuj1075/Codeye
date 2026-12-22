import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Search } from 'lucide-react';
import { api, getErrorMessage } from '../api/client';
import { ErrorState, LoadingState, StatusBadge } from '../components/ObsidianUI';

export const AuditLogsPage: React.FC = () => {
  const [q, setQ] = useState('');
  const [resultFilter, setResultFilter] = useState('ALL');

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['audit-logs', q, resultFilter],
    queryFn: async () =>
      (await api.get('/api/audit-logs', { params: { q, result: resultFilter, page_size: 50 } })).data,
  });

  return (
    <div className="flex flex-col gap-gutter-lg">
      <div className="border-b border-outline pb-gutter-md">
        <h1 className="font-headline text-display-md text-text-primary">Chronological Audit Investigation</h1>
        <p className="text-body-md text-text-secondary mt-1">
          Append-only immutable record of analyst actions, configuration changes, inspections, and authentication events.
        </p>
      </div>

      <div className="flex flex-col sm:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="w-4 h-4 text-text-secondary absolute left-3 top-2.5" />
          <input
            type="search"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Search user, action, resource ID, or AUD-ID..."
            className="w-full rounded-sm bg-surface border border-outline pl-9 pr-3 py-2 text-body-md text-text-primary focus:border-primary focus:outline-none"
          />
        </div>
        <select
          aria-label="Filter result"
          value={resultFilter}
          onChange={(e) => setResultFilter(e.target.value)}
          className="rounded-sm bg-surface border border-outline px-3 py-2 text-body-md text-text-primary"
        >
          <option value="ALL">Result: All</option>
          <option value="SUCCESS">SUCCESS</option>
          <option value="DENIED">DENIED</option>
          <option value="FAILURE">FAILURE</option>
        </select>
      </div>

      {isLoading && <LoadingState />}
      {error && <ErrorState message={getErrorMessage(error)} onRetry={() => refetch()} />}

      {!isLoading && !error && (
        <div className="bg-surface border border-outline rounded overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-outline bg-surface-secondary text-label-sm uppercase text-text-secondary">
                <th className="px-4 py-2.5">Timestamp (UTC)</th>
                <th className="px-4 py-2.5">User</th>
                <th className="px-4 py-2.5">Action</th>
                <th className="px-4 py-2.5">Resource</th>
                <th className="px-4 py-2.5">Result</th>
                <th className="px-4 py-2.5">Source IP</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-outline">
              {(data?.items || []).map((a: any) => (
                <tr key={a.audit_code} className="hover:bg-surface-elevated">
                  <td className="px-4 py-3 font-mono text-mono-sm text-text-secondary">
                    {new Date(a.timestamp).toISOString().replace('T', ' ').slice(0, 19)}
                  </td>
                  <td className="px-4 py-3 text-body-md text-text-primary">{a.actor_name}</td>
                  <td className="px-4 py-3 font-mono text-mono-sm text-primary">{a.action}</td>
                  <td className="px-4 py-3 font-mono text-mono-sm text-text-primary">{a.target_id || a.target_entity}</td>
                  <td className="px-4 py-3"><StatusBadge value={a.result} /></td>
                  <td className="px-4 py-3 font-mono text-mono-sm text-text-secondary">{a.source_ip}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};
