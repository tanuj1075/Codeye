import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { ArrowLeft, ArrowRight, CheckCircle2 } from 'lucide-react';
import { api } from '../api/client';
import { useAuth } from '../hooks/useAuth';
import { CodeEyeMark } from '../components/ObsidianUI';

const STEPS = [
  {
    num: '01',
    label: 'Behaviour Analysis',
    eyebrow: 'WELCOME TO CODEEYE',
    title: 'Detect covert software drift before it becomes an incident.',
    body: 'CODEEYE compares a trusted baseline version of any desktop or server application against observed releases—measuring structural, persistence, process, and network changes with zero payload execution.',
    cards: [
      { title: 'Behavioural Drift Fingerprint', desc: 'Weighted 6-dimension radial signature scoring from 0 to 100.' },
      { title: 'Read-Only Forensics', desc: 'Static metadata, cryptographic hashes, and SIEM event correlation.' },
    ],
  },
  {
    num: '02',
    label: 'Platform Capabilities',
    eyebrow: 'FORENSIC PIPELINE',
    title: 'Correlate file diffs, persistence keys, and SIEM telemetry.',
    body: 'Ingest JSON, JSONL, or CSV logs alongside software artifacts. Every indicator preserves chain-of-custody records and links back to its exact evidence reference.',
    cards: [
      { title: 'SIEM Event Ingestion', desc: 'Schema validation with explicit quarantine for malformed rows.' },
      { title: 'Explainable Detection Rules', desc: 'Declarative JSON rules, local IOC feeds, and MITRE ATT&CK mapping.' },
    ],
  },
  {
    num: '03',
    label: 'Application & Scope',
    eyebrow: 'ANALYTICAL BOUNDARIES',
    title: 'Know what BDF measures—and what it does not.',
    body: 'The Behavioural Drift Fingerprint (BDF) is a weighted structural and behavioural divergence index. It is never presented as malware probability, virus percentage, or proof of malicious intent.',
    cards: [
      { title: 'Source Provenance', desc: 'DEMO, IMPORTED, and LIVE records remain strictly separated.' },
      { title: 'Honest Signature Status', desc: 'Displays VERIFICATION UNAVAILABLE when certificates cannot be validated.' },
    ],
  },
  {
    num: '04',
    label: 'Privacy & Finish',
    eyebrow: 'DEFENSIVE SECURITY POSTURE',
    title: 'Zero hidden monitoring. Least-privilege operation.',
    body: 'CODEEYE never executes uploaded binaries, never collects passwords or keystrokes, and never performs destructive automatic quarantine or network blocking.',
    cards: [
      { title: 'Offline Local Ready', desc: 'Operates locally with SQLite or optional PostgreSQL—no paid APIs required.' },
      { title: 'Audit Accountability', desc: 'Every analyst action is recorded in an append-only audit ledger.' },
    ],
  },
];

export const OnboardingPage: React.FC = () => {
  const [stepIdx, setStepIdx] = useState(0);
  const navigate = useNavigate();
  const { refreshUser } = useAuth();
  const current = STEPS[stepIdx];

  const finish = async () => {
    try {
      await api.post('/api/auth/onboarding/complete');
      await refreshUser();
    } catch {
      // navigate even if offline
    }
    navigate('/overview');
  };

  return (
    <div className="min-h-screen bg-background text-text-primary flex flex-col">
      <header className="h-14 border-b border-outline bg-surface-secondary px-6 flex items-center justify-between">
        <div className="flex items-center gap-2">
          <CodeEyeMark size={24} />
          <span className="font-headline text-title-sm text-text-primary">CODEEYE</span>
          <span className="text-text-secondary">/</span>
          <span className="font-label text-label-lg text-text-secondary">Workspace Initialization</span>
        </div>
        <div className="flex items-center gap-4">
          <span className="font-mono text-mono-sm px-2 py-0.5 rounded-xs bg-surface border border-outline text-text-secondary">
            DEMO
          </span>
          <button
            type="button"
            onClick={finish}
            className="font-label text-label-lg text-text-secondary hover:text-primary"
          >
            Skip setup
          </button>
        </div>
      </header>

      <main className="flex-1 max-w-5xl w-full mx-auto px-6 py-10 flex flex-col justify-center gap-8">
        {/* Stepper Strip */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          {STEPS.map((s, idx) => (
            <button
              key={s.num}
              type="button"
              onClick={() => setStepIdx(idx)}
              className={`p-3 rounded-sm border text-left transition-colors ${
                idx === stepIdx
                  ? 'bg-surface border-primary'
                  : 'bg-surface-secondary border-outline hover:border-text-secondary'
              }`}
            >
              <span className="block font-mono text-mono-sm text-text-secondary">STEP {s.num}</span>
              <span className="block font-label text-label-lg text-text-primary mt-0.5">{s.label}</span>
            </button>
          ))}
        </div>

        {/* Main Card */}
        <div className="bg-surface border border-outline rounded p-8 grid grid-cols-1 lg:grid-cols-12 gap-8 items-center">
          <div className="lg:col-span-7 flex flex-col gap-5">
            <span className="font-mono text-mono-sm text-primary uppercase">{current.eyebrow}</span>
            <h1 className="font-headline text-display-md text-text-primary">{current.title}</h1>
            <p className="text-body-lg text-text-secondary">{current.body}</p>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 mt-2">
              {current.cards.map((c) => (
                <div key={c.title} className="p-4 rounded-sm bg-background border border-outline">
                  <h2 className="font-headline text-title-sm text-text-primary">{c.title}</h2>
                  <p className="text-body-md text-text-secondary mt-1">{c.desc}</p>
                </div>
              ))}
            </div>
          </div>

          <div className="lg:col-span-5 bg-background border border-outline rounded-sm p-8 flex flex-col items-center justify-center gap-4">
            <svg viewBox="0 0 180 180" className="w-40 h-40" fill="none" aria-hidden="true">
              <circle cx="90" cy="90" r="76" stroke="#29332C" strokeWidth="1" />
              <circle cx="90" cy="90" r="56" stroke="#79C9A9" strokeWidth="1.5" strokeDasharray="16 8" />
              <circle cx="90" cy="90" r="38" stroke="#C5F477" strokeWidth="2" strokeDasharray="24 10" />
              <circle cx="90" cy="90" r="7" fill="#C5F477" />
            </svg>
            <span className="font-mono text-mono-sm text-text-secondary uppercase">BDF ENGINE v2.4 · READY</span>
          </div>
        </div>

        {/* Footer Controls */}
        <div className="flex items-center justify-between">
          <button
            type="button"
            disabled={stepIdx === 0}
            onClick={() => setStepIdx((i) => Math.max(0, i - 1))}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-sm bg-surface border border-outline text-label-lg font-label text-text-primary disabled:opacity-40"
          >
            <ArrowLeft className="w-4 h-4" />
            <span>Previous</span>
          </button>

          <span className="font-mono text-mono-sm text-text-secondary">
            0{stepIdx + 1} / 0{STEPS.length}
          </span>

          {stepIdx < STEPS.length - 1 ? (
            <button
              type="button"
              onClick={() => setStepIdx((i) => Math.min(STEPS.length - 1, i + 1))}
              className="inline-flex items-center gap-2 px-5 py-2 rounded-sm bg-primary text-on-primary text-label-lg font-label hover:opacity-90"
            >
              <span>Continue</span>
              <ArrowRight className="w-4 h-4" />
            </button>
          ) : (
            <button
              type="button"
              onClick={finish}
              className="inline-flex items-center gap-2 px-5 py-2 rounded-sm bg-primary text-on-primary text-label-lg font-label hover:opacity-90"
            >
              <CheckCircle2 className="w-4 h-4" />
              <span>Enter Command Centre</span>
            </button>
          )}
        </div>
      </main>
    </div>
  );
};
