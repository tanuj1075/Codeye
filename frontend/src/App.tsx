import React from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AuthProvider, useAuth } from './hooks/useAuth';
import { ToastProvider } from './hooks/useToast';
import { AppLayout } from './layouts/AppLayout';
import { LoadingState } from './components/ObsidianUI';
import { LoginPage } from './pages/LoginPage';
import { OnboardingPage } from './pages/OnboardingPage';
import { OverviewPage } from './pages/OverviewPage';
import { ApplicationLibraryPage } from './pages/ApplicationLibraryPage';
import { ApplicationIntelligencePage } from './pages/ApplicationIntelligencePage';
import { SoftwareInspectionPage } from './pages/SoftwareInspectionPage';
import { AnalysisWorkspacePage } from './pages/AnalysisWorkspacePage';
import { AnalysisProgressPage } from './pages/AnalysisProgressPage';
import { AnalysisReportPage } from './pages/AnalysisReportPage';
import { BDFExplorerPage } from './pages/BDFExplorerPage';
import { ExpectedVsObservedPage } from './pages/ExpectedVsObservedPage';
import { ActivityEvidencePage } from './pages/ActivityEvidencePage';
import { SecurityEventLogsPage } from './pages/SecurityEventLogsPage';
import { FindingsAlertsPage } from './pages/FindingsAlertsPage';
import { IncidentManagementPage } from './pages/IncidentManagementPage';
import { NetworkEvidencePage } from './pages/NetworkEvidencePage';
import { DetectionRulesPage } from './pages/DetectionRulesPage';
import { ScanHistoryPage } from './pages/ScanHistoryPage';
import { ReportCentrePage } from './pages/ReportCentrePage';
import { UserManagementPage } from './pages/UserManagementPage';
import { AuditLogsPage } from './pages/AuditLogsPage';
import { SettingsPage } from './pages/SettingsPage';

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      staleTime: 10000,
    },
  },
});

const ProtectedRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { user, loading } = useAuth();
  if (loading) {
    return (
      <div className="min-h-screen bg-background flex items-center justify-center p-6">
        <LoadingState label="Verifying CODEEYE session..." />
      </div>
    );
  }
  if (!user) return <Navigate to="/login" replace />;
  return <>{children}</>;
};

export const AppRoutes: React.FC = () => (
  <Routes>
    <Route path="/login" element={<LoginPage />} />
    <Route
      path="/onboarding"
      element={
        <ProtectedRoute>
          <OnboardingPage />
        </ProtectedRoute>
      }
    />
    <Route
      path="/"
      element={
        <ProtectedRoute>
          <AppLayout />
        </ProtectedRoute>
      }
    >
      <Route index element={<Navigate to="/overview" replace />} />
      <Route path="overview" element={<OverviewPage />} />
      <Route path="applications" element={<ApplicationLibraryPage />} />
      <Route path="applications/:appId" element={<ApplicationIntelligencePage />} />
      <Route path="inspection" element={<SoftwareInspectionPage />} />
      <Route path="analysis" element={<AnalysisWorkspacePage />} />
      <Route path="analysis/progress/:sessionId" element={<AnalysisProgressPage />} />
      <Route path="analysis/report/:sessionId" element={<AnalysisReportPage />} />
      <Route path="bdf" element={<BDFExplorerPage />} />
      <Route path="bdf/:sessionId" element={<BDFExplorerPage />} />
      <Route path="comparison" element={<ExpectedVsObservedPage />} />
      <Route path="comparison/:sessionId" element={<ExpectedVsObservedPage />} />
      <Route path="evidence" element={<ActivityEvidencePage />} />
      <Route path="events" element={<SecurityEventLogsPage />} />
      <Route path="alerts" element={<FindingsAlertsPage />} />
      <Route path="incidents" element={<IncidentManagementPage />} />
      <Route path="network" element={<NetworkEvidencePage />} />
      <Route path="rules" element={<DetectionRulesPage />} />
      <Route path="history" element={<ScanHistoryPage />} />
      <Route path="reports" element={<ReportCentrePage />} />
      <Route path="users" element={<UserManagementPage />} />
      <Route path="audit" element={<AuditLogsPage />} />
      <Route path="settings" element={<SettingsPage />} />
    </Route>
    <Route path="*" element={<Navigate to="/overview" replace />} />
  </Routes>
);

export function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <ToastProvider>
          <BrowserRouter>
            <AppRoutes />
          </BrowserRouter>
        </ToastProvider>
      </AuthProvider>
    </QueryClientProvider>
  );
}

export default App;
