import React, { useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Search, Upload } from 'lucide-react';
import { api, getErrorMessage } from '../api/client';
import { useAuth } from '../hooks/useAuth';
import { useToast } from '../hooks/useToast';
import { CollectionModeBadge, ErrorState, LoadingState, Modal, StatusBadge } from '../components/ObsidianUI';

export const SecurityEventLogsPage: React.FC = () => {
  const fileRef = useRef<HTMLInputElement | null>(null);
  const [q, setQ] = useState('');
  const [severity, setSeverity] = useState('ALL');
  const [parsingStatus, setParsingStatus] = useState('ALL');
  const [selectedEvent, setSelectedEvent] = useState<any | null>(null);
  const { user } = useAuth();
  const { pushToast } = useToast();
  const queryClient = useQueryClient();
  const canImport = user?.role === 'ADMIN' || user?.role === 'ANALYST';

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['security-events', q, severity, parsingStatus],
    queryFn: async () =>
      (
        await api.get('/api/events', {
          params: { q, severity, parsing_status: parsingStatus, page_size: 50 },
        })
      ).data,
  });

  const importMut = useMutation({
    mutationFn: async (file: File) => {
      const fd = new FormData();
      fd.append('file', file);
      return (await api.post('/api/events/import', fd)).data;
    },
    onSuccess: (res) => {
      pushToast({
        type: res.failed_rows > 0 ? 'warning' : 'success',
        title: `Imported ${res.parsed_rows}/${res.total_rows} events (${res.file_format})`,
        detail: `Failed: ${res.failed_rows}, Duplicates skipped: ${res.duplicate_rows}`,
      });
      queryClient.invalidateQueries({ queryKey: ['security-events'] });
    },
    onError: (e) => pushToast({ type: 'error', title: 'Event import failed', detail: getErrorMessage(e) }),
  });

  const items = data?.items || [];
  const batches = data?.import_history || [];
  const latestErr = batches.find((b: any) => b.errors?.length > 0)?.errors?.[0];

  return (
    <div className="flex flex-col gap-gutter-lg">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-outline pb-gutter-md">
        <div>
          <h1 className="font-headline text-display-md text-text-primary">SIEM Security Event Explorer</h1>
          <p className="text-body-md text-text-secondary mt-1">
            High-density event ingestion (JSON, JSONL, CSV), UTC normalization, duplicate detection, and explicit malformed-row diagnostics.
          </p>
        </div>
        {canImport && (
          <div className="flex items-center gap-2">
            <input
              ref={fileRef}
              type="file"
              accept=".json,.jsonl,.csv"
              className="hidden"
              onChange={(e) => {
                if (e.target.files?.[0]) importMut.mutate(e.target.files[0]);
              }}
            />
            <button
              type="button"
              onClick={() => fileRef.current?.click()}
              disabled={importMut.isPending}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-sm bg-primary text-on-primary font-label text-label-lg hover:opacity-90"
            >
              <Upload className="w-4 h-4" />
              <span>{importMut.isPending ? 'Importing...' : 'Upload CSV / JSON / JSONL'}</span>
            </button>
          </div>
        )}
      </div>

      {/* Filters */}
      <div className="flex flex-col md:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="w-4 h-4 text-text-secondary absolute left-3 top-2.5" />
          <input
            type="search"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Search event type, IP, application, or description..."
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
          <option value="WARNING">Warning</option>
          <option value="INFO">Info</option>
        </select>
        <select
          aria-label="Filter parsing status"
          value={parsingStatus}
          onChange={(e) => setParsingStatus(e.target.value)}
          className="rounded-sm bg-surface border border-outline px-3 py-2 text-body-md text-text-primary"
        >
          <option value="ALL">Parsing: All</option>
          <option value="PARSED">PARSED</option>
          <option value="ERR_SCHEMA">ERR_SCHEMA</option>
          <option value="DUPLICATE">DUPLICATE</option>
        </select>
      </div>

      {isLoading && <LoadingState />}
      {error && <ErrorState message={getErrorMessage(error)} onRetry={() => refetch()} />}

      {!isLoading && !error && (
        <>
          <div className="bg-surface border border-outline rounded overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-outline bg-surface-secondary text-label-sm uppercase text-text-secondary">
                  <th className="px-4 py-2.5">Timestamp (UTC)</th>
                  <th className="px-4 py-2.5">Event Type</th>
                  <th className="px-4 py-2.5">Source IP</th>
                  <th className="px-4 py-2.5">Destination</th>
                  <th className="px-4 py-2.5">Port / Proto</th>
                  <th className="px-4 py-2.5">Application</th>
                  <th className="px-4 py-2.5">Result</th>
                  <th className="px-4 py-2.5">Parsing</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-outline">
                {items.map((ev: any) => (
                  <tr
                    key={ev.event_code}
                    onClick={() => setSelectedEvent(ev)}
                    className="hover:bg-surface-elevated cursor-pointer"
                  >
                    <td className="px-4 py-3 font-mono text-mono-sm text-text-secondary">
                      {new Date(ev.timestamp).toISOString().replace('T', ' ').slice(0, 19)}
                    </td>
                    <td className="px-4 py-3 font-mono text-mono-sm text-text-primary">{ev.event_type}</td>
                    <td className="px-4 py-3 font-mono text-mono-sm text-text-secondary">{ev.src_ip || '—'}</td>
                    <td className="px-4 py-3 font-mono text-mono-sm text-critical">{ev.dst_ip || '—'}</td>
                    <td className="px-4 py-3 font-mono text-mono-sm text-text-primary">
                      {ev.port ? `${ev.port} / ${ev.protocol || 'TCP'}` : '—'}
                    </td>
                    <td className="px-4 py-3 text-body-md text-text-primary">{ev.application_name}</td>
                    <td className="px-4 py-3"><StatusBadge value={ev.result} /></td>
                    <td className="px-4 py-3"><StatusBadge value={ev.parsing_status} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="bg-surface border border-outline rounded p-5 flex flex-col gap-3">
              <h2 className="font-headline text-headline-md text-text-primary">Parser Error Details</h2>
              <div className="p-3 rounded-sm bg-critical-tint border border-critical/30 font-mono text-mono-sm text-on-critical-tint">
                {latestErr?.reason || 'No schema errors detected in recent batches.'}
              </div>
            </div>

            <div className="bg-surface border border-outline rounded p-5 flex flex-col gap-3">
              <h2 className="font-headline text-headline-md text-text-primary">Ingestion History</h2>
              <div className="flex flex-col gap-2">
                {batches.slice(0, 5).map((b: any) => (
                  <div key={b.batch_code} className="flex items-center justify-between font-mono text-mono-sm">
                    <span className="text-text-primary flex items-center gap-2">
                      {b.filename}
                      <CollectionModeBadge mode={b.collection_mode} />
                    </span>
                    <span className="text-secondary">
                      {b.parsed_rows} / {b.total_rows} parsed {b.failed_rows > 0 ? `(${b.failed_rows} err)` : ''}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </>
      )}

      <Modal
        open={Boolean(selectedEvent)}
        onClose={() => setSelectedEvent(null)}
        title={`Event ${selectedEvent?.event_code || ''}`}
        subtitle={selectedEvent?.timestamp}
      >
        {selectedEvent && (
          <div className="flex flex-col gap-3 text-body-md">
            <div className="flex items-center gap-2">
              <StatusBadge value={selectedEvent.severity} />
              <StatusBadge value={selectedEvent.parsing_status} />
              <CollectionModeBadge mode={selectedEvent.collection_mode} />
            </div>
            <p className="text-text-primary">{selectedEvent.description}</p>
            {selectedEvent.error_reason && (
              <div className="p-3 rounded-sm bg-critical-tint border border-critical/30 font-mono text-mono-sm text-on-critical-tint">
                {selectedEvent.error_reason}
              </div>
            )}
            <div className="p-3 rounded-sm bg-background border border-outline font-mono text-mono-sm text-text-secondary">
              <p>Source: {selectedEvent.source}</p>
              <p>Application: {selectedEvent.application_name}</p>
              <p>Network: {selectedEvent.src_ip || 'N/A'} → {selectedEvent.dst_ip || 'N/A'}:{selectedEvent.port || '-'}</p>
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
};
