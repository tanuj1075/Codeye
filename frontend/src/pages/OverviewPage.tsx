import React from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { ResponsiveContainer, LineChart, Line, XAxis, YAxis, Tooltip, CartesianGrid } from 'recharts';
import { api, getErrorMessage } from '../api/client';
import { CollectionModeBadge, ErrorState, LoadingState, StatusBadge } from '../components/ObsidianUI';

export const OverviewPage: React.FC = () => {
  const navigate = useNavigate();

  const { data: summary, isLoading, error, refetch } = useQuery({
    queryKey: ['dashboard-summary'],
    queryFn: async () => (await api.get('/api/dashboard/summary')).data,
  });

  const { data: activity } = useQuery({
    queryKey: ['dashboard-activity'],
    queryFn: async () => (await api.get('/api/dashboard/activity?limit=5')).data,
  });

  if (isLoading) return <LoadingState label="Loading forensic command centre..." />;
  if (error) return <ErrorState message={getErrorMessage(error)} onRetry={() => refetch()} />;

  const kpis = summary?.kpis || {};
  const featured = summary?.featured_bdf;
  const trend = summary?.trend || [];
  const dist = summary?.category_distribution || [];
  const totalFindingsDist = dist.reduce((acc: number, d: { count: number }) => acc + d.count, 0) || 1;
  const bdfScore = featured?.bdf_score ?? 0;
  const dashOffset = 389.5 - (389.5 * Math.min(100, Math.max(0, bdfScore))) / 100;

  return (
    <div className="flex flex-col gap-gutter-xl">
      {/* Editorial Header + Key Telemetry Strip */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-gutter-lg items-end border-b border-outline pb-gutter-lg">
        <div className="lg:col-span-6 flex flex-col gap-gutter-xs">
          <span className="font-mono text-mono-sm text-primary uppercase">
            Forensic Command Centre · UTC Telemetry
          </span>
          <h1 className="font-headline text-display-md text-text-primary">
            Behavioural Intelligence Overview
          </h1>
          <p className="font-body text-body-md text-text-secondary max-w-prose">
            Active drift monitoring across {kpis.applications ?? 0} registered binaries.{' '}
            {featured
              ? `${featured.application_name} ${featured.observed_label} exhibits BDF ${featured.bdf_score}/100.`
              : 'Select or upload an application to inspect behavioural drift.'}
          </p>
        </div>

        <div className="lg:col-span-6 grid grid-cols-2 sm:grid-cols-4 gap-gutter-md">
          <div className="border-l border-outline pl-gutter-md flex flex-col">
            <span className="font-label text-label-sm text-text-secondary uppercase">Applications</span>
            <span className="font-headline text-headline-lg text-text-primary tabular-nums mt-1">
              {kpis.applications ?? 0}
            </span>
            <span className="font-mono text-mono-sm text-secondary">
              {kpis.verified_applications ?? 0} verified
            </span>
          </div>
          <div className="border-l border-outline pl-gutter-md flex flex-col">
            <span className="font-label text-label-sm text-text-secondary uppercase">Sessions</span>
            <span className="font-headline text-headline-lg text-text-primary tabular-nums mt-1">
              {kpis.sessions ?? 0}
            </span>
            <span className="font-mono text-mono-sm text-text-secondary">
              {kpis.security_events ?? 0} events
            </span>
          </div>
          <div className="border-l border-outline pl-gutter-md flex flex-col">
            <span className="font-label text-label-sm text-text-secondary uppercase">Active Findings</span>
            <span className="font-headline text-headline-lg text-warning tabular-nums mt-1">
              {kpis.active_findings ?? 0}
            </span>
            <span className="font-mono text-mono-sm text-warning">{kpis.active_alerts ?? 0} alerts</span>
          </div>
          <div className="border-l border-outline pl-gutter-md flex flex-col">
            <span className="font-label text-label-sm text-text-secondary uppercase">Critical Alerts</span>
            <span className="font-headline text-headline-lg text-critical tabular-nums mt-1">
              {kpis.critical_alerts ?? 0}
            </span>
            <span className="font-mono text-mono-sm text-critical">
              {kpis.open_incidents ?? 0} open incidents
            </span>
          </div>
        </div>
      </section>

      {/* Asymmetric Hero Row: Focal Drift Score + 7-Day Trend */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-gutter-lg">
        {/* Left Focal Panel */}
        <div className="lg:col-span-5 bg-surface border border-outline rounded p-gutter-lg flex flex-col justify-between gap-gutter-lg">
          <div className="flex items-start justify-between gap-gutter-md">
            <div>
              <span className="font-mono text-mono-sm text-text-secondary">
                SESSION {featured?.session_code || 'N/A'}
              </span>
              <h2 className="font-headline text-headline-md text-text-primary mt-0.5">
                {featured ? `${featured.application_name} ${featured.observed_label}` : 'No Completed Scan'}
              </h2>
              {featured && (
                <span className="font-body text-body-md text-text-secondary">
                  Baseline {featured.baseline_label} → Observed {featured.observed_label}
                </span>
              )}
            </div>
            <div className="flex items-center gap-2">
              {featured && <CollectionModeBadge mode={featured.collection_mode} />}
              <StatusBadge value={featured?.status || 'DRIFT DETECTED'} />
            </div>
          </div>

          <div className="flex flex-col sm:flex-row items-center gap-gutter-xl py-gutter-sm">
            <div className="relative w-36 h-36 shrink-0 flex items-center justify-center">
              <svg viewBox="0 0 140 140" className="w-full h-full" fill="none" aria-hidden="true">
                <circle cx="70" cy="70" r="62" stroke="#29332C" strokeWidth="6" />
                <circle
                  cx="70"
                  cy="70"
                  r="62"
                  stroke="#C5F477"
                  strokeWidth="6"
                  strokeDasharray="389.5"
                  strokeDashoffset={dashOffset}
                  strokeLinecap="round"
                  transform="rotate(-90 70 70)"
                />
                <circle cx="70" cy="70" r="46" stroke="#79C9A9" strokeWidth="1.5" strokeDasharray="10 6" />
              </svg>
              <div className="absolute inset-0 flex flex-col items-center justify-center">
                <span className="font-headline text-display-md text-text-primary tabular-nums">
                  {Math.round(bdfScore)}
                </span>
                <span className="font-mono text-mono-sm text-text-secondary">/ 100 BDF</span>
              </div>
            </div>

            <div className="flex flex-col gap-gutter-sm flex-1 w-full">
              {[
                { key: 'persistence', label: 'Startup/Persistence', cls: 'text-critical' },
                { key: 'file_integrity', label: 'File Integrity', cls: 'text-warning' },
                { key: 'network', label: 'Network Indicators', cls: 'text-primary' },
                { key: 'signature', label: 'Digital Signature', cls: 'text-warning' },
              ].map((row) => (
                <div key={row.key} className="flex items-center justify-between text-body-md">
                  <span className="text-text-secondary">{row.label}</span>
                  <span className={`font-mono tabular-nums ${row.cls}`}>
                    +{featured?.dimension_contributions?.[row.key] ?? 0} pts
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div className="flex items-center justify-between pt-gutter-md border-t border-outline">
            <span className="font-label text-label-sm text-text-secondary">
              Composite drift index (not malware probability)
            </span>
            <Link
              to={featured ? `/bdf/${featured.session_code}` : '/bdf'}
              className="font-label text-label-lg text-primary hover:underline"
            >
              Open BDF Explorer →
            </Link>
          </div>
        </div>

        {/* Right Analytical Panel */}
        <div className="lg:col-span-7 bg-surface border border-outline rounded p-gutter-lg flex flex-col justify-between gap-gutter-lg">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="font-headline text-headline-md text-text-primary">7-Day Behavioural Drift Trend</h2>
              <span className="font-body text-body-md text-text-secondary">
                Workspace drift baseline trajectory (DEMO baseline + latest scan)
              </span>
            </div>
            <span className="font-mono text-mono-sm text-secondary">BDF INDEX</span>
          </div>

          <div className="w-full h-44 bg-background border border-outline rounded-sm p-3">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={trend}>
                <CartesianGrid stroke="#1E2620" vertical={false} />
                <XAxis dataKey="day" stroke="#68736B" tick={{ fill: '#9AA49C', fontSize: 11 }} />
                <YAxis domain={[0, 100]} stroke="#68736B" tick={{ fill: '#9AA49C', fontSize: 11 }} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#141A17',
                    borderColor: '#29332C',
                    color: '#F3F5EF',
                    fontSize: '12px',
                  }}
                />
                <Line
                  type="monotone"
                  dataKey="score"
                  stroke="#C5F477"
                  strokeWidth={2}
                  dot={{ r: 3.5, fill: '#79C9A9', stroke: '#C5F477' }}
                />
              </LineChart>
            </ResponsiveContainer>
          </div>

          {/* Detection Category Distribution */}
          <div className="flex flex-col gap-gutter-sm">
            <div className="flex items-center justify-between">
              <span className="font-label text-label-lg text-text-primary">Detection Category Distribution</span>
              <span className="font-mono text-mono-sm text-text-secondary">
                {kpis.active_findings ?? 0} total findings
              </span>
            </div>
            <div className="w-full h-2.5 rounded-xs overflow-hidden flex bg-background">
              {dist.map((d: { category: string; count: number }, idx: number) => {
                const colors = ['bg-critical', 'bg-warning', 'bg-primary', 'bg-secondary'];
                const pct = Math.max(8, Math.round((d.count / totalFindingsDist) * 100));
                return (
                  <div
                    key={d.category}
                    className={`${colors[idx % colors.length]} h-full`}
                    style={{ width: `${pct}%` }}
                    title={`${d.category}: ${d.count}`}
                  />
                );
              })}
            </div>
            <div className="flex flex-wrap gap-gutter-md font-mono text-mono-sm text-text-secondary">
              {dist.map((d: { category: string; count: number }, idx: number) => {
                const dotColors = ['bg-critical', 'bg-warning', 'bg-primary', 'bg-secondary'];
                return (
                  <span key={d.category} className="flex items-center gap-1.5 capitalize">
                    <span className={`w-2 h-2 rounded-xs ${dotColors[idx % dotColors.length]}`} />
                    {d.category.replace('_', ' ')} ({d.count})
                  </span>
                );
              })}
            </div>
          </div>
        </div>
      </section>

      {/* Bottom Analytical Split */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-gutter-lg">
        {/* Recent Scans & Latest Evidence */}
        <div className="lg:col-span-7 flex flex-col gap-gutter-lg">
          <div className="flex items-center justify-between">
            <h2 className="font-headline text-headline-md text-text-primary">Recent Scans</h2>
            <Link to="/history" className="font-label text-label-lg text-secondary hover:text-primary">
              View all scans
            </Link>
          </div>
          <div className="bg-surface border border-outline rounded overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-outline bg-surface-secondary">
                  <th className="px-gutter-md py-gutter-sm font-label text-label-sm uppercase text-text-secondary">Session</th>
                  <th className="px-gutter-md py-gutter-sm font-label text-label-sm uppercase text-text-secondary">Application</th>
                  <th className="px-gutter-md py-gutter-sm font-label text-label-sm uppercase text-text-secondary">Drift</th>
                  <th className="px-gutter-md py-gutter-sm font-label text-label-sm uppercase text-text-secondary">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-outline">
                {(summary?.recent_scans || []).map((scan: any) => (
                  <tr
                    key={scan.session_code}
                    onClick={() => navigate(`/analysis/report/${scan.session_code}`)}
                    className="hover:bg-surface-elevated cursor-pointer"
                  >
                    <td className="px-gutter-md py-gutter-sm font-mono text-mono-sm text-primary">
                      {scan.session_code}
                    </td>
                    <td className="px-gutter-md py-gutter-sm text-body-md text-text-primary">
                      {scan.application_name}
                    </td>
                    <td className="px-gutter-md py-gutter-sm font-mono text-mono-sm text-warning tabular-nums">
                      {scan.bdf_score ?? '—'} / 100
                    </td>
                    <td className="px-gutter-md py-gutter-sm">
                      <StatusBadge value={scan.status} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="flex flex-col gap-gutter-sm">
            <div className="flex items-center justify-between">
              <h2 className="font-headline text-headline-md text-text-primary">Latest Evidence</h2>
              <Link to="/evidence" className="font-label text-label-lg text-secondary hover:text-primary">
                Explorer →
              </Link>
            </div>
            <div className="divide-y divide-outline border border-outline rounded bg-surface">
              {(summary?.latest_evidence || []).map((ev: any) => (
                <Link
                  key={ev.evidence_code}
                  to={`/evidence?q=${encodeURIComponent(ev.evidence_code)}`}
                  className="px-gutter-md py-gutter-sm flex items-center justify-between gap-gutter-md hover:bg-surface-elevated"
                >
                  <div className="flex items-center gap-gutter-md min-w-0">
                    <span className="font-mono text-mono-sm text-primary shrink-0">{ev.evidence_code}</span>
                    <span className="text-body-md text-text-primary truncate">{ev.description}</span>
                  </div>
                  <CollectionModeBadge mode={ev.collection_mode} />
                </Link>
              ))}
            </div>
          </div>
        </div>

        {/* Right Column: Security Event Timeline & Recent Incidents */}
        <div className="lg:col-span-5 flex flex-col gap-gutter-lg">
          <div className="bg-surface border border-outline rounded p-gutter-lg flex flex-col gap-gutter-md">
            <div className="flex items-center justify-between">
              <h2 className="font-headline text-headline-md text-text-primary">Security Event Timeline</h2>
              <span className="font-mono text-mono-sm text-text-secondary">UTC</span>
            </div>
            <ol className="border-l border-outline ml-2 pl-gutter-md flex flex-col gap-gutter-md">
              {(activity?.items || []).map((ev: any) => (
                <li key={ev.id} className="relative">
                  <span
                    className={`w-2 h-2 rounded-full absolute -left-[21px] top-1.5 ${
                      ev.severity === 'CRITICAL'
                        ? 'bg-critical'
                        : ev.severity === 'WARNING' || ev.severity === 'HIGH'
                        ? 'bg-warning'
                        : 'bg-primary'
                    }`}
                  />
                  <span className="font-mono text-mono-sm text-text-secondary">
                    {new Date(ev.timestamp).toISOString().slice(11, 19)} · {ev.source_ref}
                  </span>
                  <p className="text-body-md text-text-primary">{ev.title}</p>
                </li>
              ))}
            </ol>
          </div>

          <div className="bg-surface border border-outline rounded p-gutter-lg flex flex-col gap-gutter-sm">
            <div className="flex items-center justify-between">
              <h2 className="font-headline text-headline-md text-text-primary">Recent Incidents</h2>
              <Link to="/incidents" className="font-label text-label-lg text-secondary hover:text-primary">
                Manage
              </Link>
            </div>
            {(summary?.recent_incidents || []).map((inc: any) => (
              <Link
                key={inc.incident_code}
                to={`/incidents?id=${inc.incident_code}`}
                className="p-gutter-md rounded-sm bg-background border border-outline hover:border-text-secondary flex items-center justify-between gap-gutter-sm"
              >
                <div>
                  <span
                    className={`font-mono text-mono-sm ${
                      inc.severity === 'CRITICAL' ? 'text-critical' : 'text-warning'
                    }`}
                  >
                    {inc.incident_code} · {inc.severity}
                  </span>
                  <p className="text-body-md text-text-primary mt-0.5">{inc.title}</p>
                </div>
                <StatusBadge value={inc.status} />
              </Link>
            ))}
          </div>
        </div>
      </section>
    </div>
  );
};
