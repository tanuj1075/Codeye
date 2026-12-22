import React from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { RadialBDF } from '../components/RadialBDF';
import { StatusBadge, BDFDisclaimerBanner } from '../components/ObsidianUI';
import { LoginPage } from '../pages/LoginPage';
import { ToastProvider } from '../hooks/useToast';
import * as authHook from '../hooks/useAuth';
import type { BDFData } from '../types';

const mockBDF: BDFData = {
  session_code: 'BDF-2026-091',
  application_name: 'VaultSync Daemon',
  app_code: 'APP-1042',
  baseline_ref: 'v4.1.8',
  observed_ref: 'v4.2.1',
  total_score: 68,
  dimension_scores: {
    file_integrity: 72,
    persistence: 88,
    process: 48,
    network: 74,
    signature: 80,
    config: 20,
  },
  dimension_weights: {
    file_integrity: 25,
    persistence: 25,
    process: 15,
    network: 15,
    signature: 10,
    config: 10,
  },
  dimension_contributions: {
    file_integrity: 18,
    persistence: 22,
    process: 7,
    network: 11,
    signature: 8,
    config: 2,
  },
  dimension_details: {},
  counts: { added: 6, removed: 2, modified: 9, unchanged: 171, new_indicators: 4 },
  evidence_by_dimension: {},
  evidence_refs: ['EVD-8841'],
  calculation_version: 'BDF-v2.4',
  calculated_at: '2026-12-21T19:42:14Z',
  collection_mode: 'DEMO',
  disclaimer: 'Not malware probability',
};

describe('CODEEYE Obsidian UI & Components', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('renders StatusBadge and BDFDisclaimerBanner cleanly', () => {
    render(
      <div>
        <StatusBadge value="CRITICAL" />
        <BDFDisclaimerBanner />
      </div>
    );
    expect(screen.getByText('CRITICAL')).toBeInTheDocument();
    expect(screen.getByText(/NOT malware probability/i)).toBeInTheDocument();
  });

  it('renders RadialBDF with real score and handles dimension selection', () => {
    const onSelect = vi.fn();
    render(<RadialBDF bdf={mockBDF} selectedDim="persistence" onSelectDim={onSelect} />);
    expect(screen.getByText('68')).toBeInTheDocument();
    expect(screen.getByText('88%')).toBeInTheDocument();
    const fileBtn = screen.getByText('File Integrity').closest('button');
    expect(fileBtn).not.toBeNull();
    if (fileBtn) fireEvent.click(fileBtn);
    expect(onSelect).toHaveBeenCalledWith('file_integrity');
  });

  it('renders LoginPage with CODEEYE branding and Fill Demo Admin button', () => {
    vi.spyOn(authHook, 'useAuth').mockReturnValue({
      user: null,
      token: null,
      loading: false,
      login: vi.fn(),
      logout: vi.fn(),
      refreshUser: vi.fn(),
    });

    const qc = new QueryClient();
    render(
      <QueryClientProvider client={qc}>
        <ToastProvider>
          <MemoryRouter initialEntries={['/login']}>
            <Routes>
              <Route path="/login" element={<LoginPage />} />
            </Routes>
          </MemoryRouter>
        </ToastProvider>
      </QueryClientProvider>
    );

    expect(screen.getByText('CODEEYE')).toBeInTheDocument();
    expect(screen.getByText(/SEE THE CHANGE\. UNDERSTAND THE BEHAVIOUR\./i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Sign in to Workspace/i })).toBeInTheDocument();
  });
});
