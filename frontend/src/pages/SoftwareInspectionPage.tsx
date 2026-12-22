import React, { useRef, useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { Cpu, FileUp, ShieldCheck, Upload } from 'lucide-react';
import { api, getErrorMessage } from '../api/client';
import { useAuth } from '../hooks/useAuth';
import { useToast } from '../hooks/useToast';
import { CollectionModeBadge, StatusBadge } from '../components/ObsidianUI';

export const SoftwareInspectionPage: React.FC = () => {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [selectedAppId, setSelectedAppId] = useState<string>('');
  const [selectedResult, setSelectedResult] = useState<any | null>(null);
  const [uploadedItems, setUploadedItems] = useState<any[]>([]);
  const [localSnapshot, setLocalSnapshot] = useState<any | null>(null);
  const { user } = useAuth();
  const { pushToast } = useToast();
  const canInspect = user?.role === 'ADMIN' || user?.role === 'ANALYST';

  const { data: appsData } = useQuery({
    queryKey: ['apps-for-inspect'],
    queryFn: async () => (await api.get('/api/applications?page_size=50')).data,
  });

  const { data: recentFiles, refetch: refetchFiles } = useQuery({
    queryKey: ['inspected-files'],
    queryFn: async () => (await api.get('/api/inspection/files?limit=15')).data,
  });

  const uploadMut = useMutation({
    mutationFn: async (files: FileList) => {
      const fd = new FormData();
      Array.from(files).forEach((f) => fd.append('files', f));
      if (selectedAppId) fd.append('application_id', selectedAppId);
      return (await api.post('/api/inspection/upload', fd)).data;
    },
    onSuccess: (res) => {
      setUploadedItems(res.items || []);
      if (res.items?.length) setSelectedResult(res.items[0]);
      refetchFiles();
      pushToast({
        type: 'success',
        title: `Inspected ${res.count} file(s) safely`,
        detail: 'SHA-256 computed and stored read-only without execution.',
      });
    },
    onError: (err) => pushToast({ type: 'error', title: 'Upload inspection failed', detail: getErrorMessage(err) }),
  });

  const localSnapMut = useMutation({
    mutationFn: async () => (await api.post('/api/inspection/local-snapshot')).data,
    onSuccess: (res) => {
      setLocalSnapshot(res);
      pushToast({ type: 'info', title: 'Local read-only snapshot collected', detail: res.platform });
    },
    onError: (err) => pushToast({ type: 'error', title: 'Local inspection failed', detail: getErrorMessage(err) }),
  });

  const active = selectedResult || recentFiles?.items?.[0] || null;

  return (
    <div className="flex flex-col gap-gutter-lg">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-outline pb-gutter-md">
        <div>
          <h1 className="font-headline text-display-md text-text-primary">Read-Only Software Inspection</h1>
          <p className="text-body-md text-text-secondary mt-1">
            Static binary, installer, script, and package inspection. Uploaded artifacts are hashed and parsed in isolated memory—never executed.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <span className="font-mono text-mono-sm px-2.5 py-1 rounded-xs bg-secondary-tint border border-secondary/30 text-on-secondary-tint">
            READ-ONLY · NO EXECUTION
          </span>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-gutter-lg">
        {/* Left: Upload Zone & Recent Inspected Files */}
        <div className="lg:col-span-5 flex flex-col gap-4">
          <div className="bg-surface border border-outline rounded p-4 flex flex-col gap-3">
            <label className="flex flex-col gap-1">
              <span className="font-label text-label-sm text-text-secondary uppercase">
                Associate With Application (Optional)
              </span>
              <select
                value={selectedAppId}
                onChange={(e) => setSelectedAppId(e.target.value)}
                className="rounded-sm bg-background border border-outline px-3 py-2 text-body-md text-text-primary focus:border-primary focus:outline-none"
              >
                <option value="">Standalone Evidence Inspection</option>
                {(appsData?.items || []).map((a: any) => (
                  <option key={a.id} value={a.id}>
                    {a.app_code} — {a.name}
                  </option>
                ))}
              </select>
            </label>

            <div
              onDragOver={(e) => e.preventDefault()}
              onDrop={(e) => {
                e.preventDefault();
                if (canInspect && e.dataTransfer.files?.length) {
                  uploadMut.mutate(e.dataTransfer.files);
                }
              }}
              className="border border-dashed border-outline hover:border-primary rounded-sm bg-background p-8 text-center flex flex-col items-center gap-3 transition-colors"
            >
              <div className="w-11 h-11 rounded-sm bg-primary-tint border border-primary/30 flex items-center justify-center text-primary">
                <FileUp className="w-5 h-5" />
              </div>
              <div>
                <p className="font-headline text-title-sm text-text-primary">
                  Drop binary, archive, plist, or package to inspect
                </p>
                <p className="text-body-md text-text-secondary mt-1">
                  Supports single or multiple files (.exe, .pkg, .elf, .dylib, .plist, .zip, .sh, .conf)
                </p>
              </div>
              <input
                ref={fileInputRef}
                type="file"
                multiple
                className="hidden"
                onChange={(e) => {
                  if (e.target.files?.length) uploadMut.mutate(e.target.files);
                }}
              />
              <button
                type="button"
                disabled={!canInspect || uploadMut.isPending}
                onClick={() => fileInputRef.current?.click()}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-sm bg-primary text-on-primary font-label text-label-lg disabled:opacity-40"
              >
                <Upload className="w-4 h-4" />
                <span>{uploadMut.isPending ? 'Inspecting...' : 'Select Files from Workstation'}</span>
              </button>
              <span className="font-mono text-mono-sm text-text-secondary">
                Path-traversal guarded · Saved read-only (0444)
              </span>
            </div>
          </div>

          {/* Optional Authorized Local Snapshot */}
          <div className="bg-surface border border-outline rounded p-4 flex items-center justify-between gap-4">
            <div>
              <h2 className="font-headline text-title-sm text-text-primary">Optional Local Snapshot</h2>
              <p className="text-body-md text-text-secondary">
                Manually inspect permitted process names and user startup folder filenames (no credentials/keystrokes).
              </p>
            </div>
            <button
              type="button"
              disabled={!canInspect || localSnapMut.isPending}
              onClick={() => localSnapMut.mutate()}
              className="shrink-0 inline-flex items-center gap-1.5 px-3 py-2 rounded-sm bg-surface-elevated border border-outline hover:border-primary text-label-lg font-label text-text-primary disabled:opacity-40"
            >
              <Cpu className="w-4 h-4 text-secondary" />
              <span>{localSnapMut.isPending ? 'Collecting...' : 'Inspect Host'}</span>
            </button>
          </div>

          {/* Recent Uploaded / Inspected Files */}
          <div className="bg-surface border border-outline rounded overflow-hidden">
            <div className="px-4 py-2.5 border-b border-outline bg-surface-secondary flex items-center justify-between">
              <span className="font-label text-label-sm uppercase text-text-secondary">Inspected Artifacts</span>
              <span className="font-mono text-mono-sm text-text-secondary">
                {(uploadedItems.length ? uploadedItems : recentFiles?.items || []).length} items
              </span>
            </div>
            <div className="divide-y divide-outline max-h-64 overflow-y-auto">
              {(uploadedItems.length ? uploadedItems : recentFiles?.items || []).map((item: any, idx: number) => (
                <button
                  key={`${item.sha256}-${idx}`}
                  type="button"
                  onClick={() => setSelectedResult(item)}
                  className="w-full px-4 py-2.5 text-left hover:bg-surface-elevated flex items-center justify-between gap-3"
                >
                  <div className="min-w-0">
                    <p className="font-mono text-mono-sm text-text-primary truncate">{item.filename}</p>
                    <p className="font-mono text-mono-sm text-text-secondary truncate">
                      {item.sha256.slice(0, 20)}...
                    </p>
                  </div>
                  <CollectionModeBadge mode={item.collection_mode} />
                </button>
              ))}
            </div>
          </div>
        </div>

        {/* Right: Static Inspection Result */}
        <div className="lg:col-span-7 flex flex-col gap-4">
          <div className="bg-surface border border-outline rounded p-gutter-lg flex flex-col gap-4">
            <div className="flex items-center justify-between border-b border-outline pb-3">
              <h2 className="font-headline text-headline-md text-text-primary">Static Inspection Result</h2>
              {active && (
                <StatusBadge
                  value={active.mime_mismatch ? 'MIME MISMATCH' : active.static_indicators?.length ? 'INDICATORS FOUND' : 'STATIC CLEAN'}
                />
              )}
            </div>

            {!active ? (
              <p className="text-body-md text-text-secondary">Upload a file or select an inspected artifact to view its static metadata.</p>
            ) : (
              <>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div className="p-3 rounded-sm bg-background border border-outline">
                    <span className="font-mono text-mono-sm text-text-secondary uppercase">File Type / Header</span>
                    <p className="font-mono text-body-md text-text-primary mt-1">{active.executable_format}</p>
                  </div>
                  <div className="p-3 rounded-sm bg-background border border-outline">
                    <span className="font-mono text-mono-sm text-text-secondary uppercase">File Size</span>
                    <p className="font-mono text-body-md text-text-primary mt-1">
                      {active.size_bytes?.toLocaleString()} bytes
                    </p>
                  </div>
                </div>

                <div className="p-3 rounded-sm bg-background border border-outline">
                  <span className="font-mono text-mono-sm text-text-secondary uppercase">SHA-256 Digest</span>
                  <p className="font-mono text-mono-sm text-primary mt-1 break-all">{active.sha256}</p>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div className="p-3 rounded-sm bg-background border border-outline">
                    <span className="font-mono text-mono-sm text-text-secondary uppercase">Digital Signature</span>
                    <p className="font-mono text-mono-sm text-warning mt-1">{active.signature_status}</p>
                  </div>
                  <div className="p-3 rounded-sm bg-background border border-outline">
                    <span className="font-mono text-mono-sm text-text-secondary uppercase">Execution Mode</span>
                    <p className="font-mono text-mono-sm text-secondary mt-1">STATIC READ-ONLY (SANDBOXED)</p>
                  </div>
                </div>

                {active.static_indicators?.length > 0 && (
                  <div className="flex flex-col gap-2">
                    <span className="font-label text-label-sm uppercase text-text-secondary">
                      Static Pattern Indicators ({active.static_indicators.length})
                    </span>
                    {active.static_indicators.map((ind: any, idx: number) => (
                      <div key={idx} className="p-3 rounded-sm bg-background border border-outline flex items-start justify-between gap-3">
                        <div>
                          <span className="font-mono text-mono-sm text-primary uppercase">{ind.category}</span>
                          <p className="text-body-md text-text-primary">{ind.description}</p>
                          <p className="font-mono text-mono-sm text-text-secondary mt-0.5">Match: {ind.match}</p>
                        </div>
                        <StatusBadge value={ind.severity} />
                      </div>
                    ))}
                  </div>
                )}

                {active.yara_scan?.matches?.length > 0 && (
                  <div className="p-3 rounded-sm bg-warning-tint border border-warning/30">
                    <div className="flex items-center gap-2 text-on-warning-tint font-label text-label-lg">
                      <ShieldCheck className="w-4 h-4" />
                      <span>YARA Pattern Match ({active.yara_scan.engine})</span>
                    </div>
                    {active.yara_scan.matches.map((m: any, i: number) => (
                      <p key={i} className="font-mono text-mono-sm text-text-primary mt-1">
                        {m.rule_name}: {(m.matched_strings || []).join(', ')}
                      </p>
                    ))}
                  </div>
                )}
              </>
            )}
          </div>

          {localSnapshot && (
            <div className="bg-surface border border-outline rounded p-gutter-lg flex flex-col gap-3">
              <div className="flex items-center justify-between">
                <h2 className="font-headline text-headline-md text-text-primary">
                  Local Snapshot ({localSnapshot.platform})
                </h2>
                <CollectionModeBadge mode="LIVE" />
              </div>
              <p className="text-body-md text-text-secondary">{localSnapshot.privacy_notice}</p>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="p-3 rounded-sm bg-background border border-outline max-h-48 overflow-y-auto">
                  <span className="font-mono text-mono-sm text-secondary uppercase block mb-2">
                    {localSnapshot.processes_status}
                  </span>
                  {(localSnapshot.processes || []).slice(0, 20).map((p: any) => (
                    <div key={p.pid} className="font-mono text-mono-sm text-text-primary truncate">
                      [{p.pid}] {p.name}
                    </div>
                  ))}
                </div>
                <div className="p-3 rounded-sm bg-background border border-outline max-h-48 overflow-y-auto">
                  <span className="font-mono text-mono-sm text-secondary uppercase block mb-2">
                    {localSnapshot.startup_status}
                  </span>
                  {(localSnapshot.startup_entries || []).length === 0 ? (
                    <p className="font-mono text-mono-sm text-text-secondary">No user-level entries enumerated.</p>
                  ) : (
                    localSnapshot.startup_entries.map((s: any, i: number) => (
                      <div key={i} className="font-mono text-mono-sm text-text-primary truncate">
                        {s.name}
                      </div>
                    ))
                  )}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
