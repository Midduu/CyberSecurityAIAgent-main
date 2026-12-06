import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { ProtectedRoute } from './components/ProtectedRoute';
import { AuthProvider } from './context/AuthContext';
import { AboutPage } from './pages/AboutPage';
import { AnalyticsPage } from './pages/AnalyticsPage';
import { DashboardPage } from './pages/DashboardPage';
import { IncidentResponsePage } from './pages/IncidentResponsePage';
import { LandingPage } from './pages/LandingPage';
import { LoginPage } from './pages/LoginPage';
import { LogMonitoringPage } from './pages/LogMonitoringPage';
import { PolicyCheckerPage } from './pages/PolicyCheckerPage';
import { ProfilePage } from './pages/ProfilePage';
import { ReportsPage } from './pages/ReportsPage';
import { SettingsPage } from './pages/SettingsPage';
import { SignupPage } from './pages/SignupPage';
import { ThreatIntelPage } from './pages/ThreatIntelPage';
import { VulnerabilityScannerPage } from './pages/VulnerabilityScannerPage';

export function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          {/* Public Routes */}
          <Route path="/" element={<LandingPage />} />
          <Route path="/about" element={<AboutPage />} />
          <Route path="/login" element={<LoginPage />} />
          <Route path="/signup" element={<SignupPage />} />

          {/* Authenticated Routes */}
          <Route path="/dashboard" element={<ProtectedRoute><DashboardPage /></ProtectedRoute>} />
          <Route path="/agents/log-monitoring" element={<ProtectedRoute><LogMonitoringPage /></ProtectedRoute>} />
          <Route path="/agents/vulnerability-scanner" element={<ProtectedRoute><VulnerabilityScannerPage /></ProtectedRoute>} />
          <Route path="/agents/threat-intelligence" element={<ProtectedRoute><ThreatIntelPage /></ProtectedRoute>} />
          <Route path="/agents/policy-checker" element={<ProtectedRoute><PolicyCheckerPage /></ProtectedRoute>} />
          <Route path="/agents/incident-response" element={<ProtectedRoute><IncidentResponsePage /></ProtectedRoute>} />
          <Route path="/analytics" element={<ProtectedRoute><AnalyticsPage /></ProtectedRoute>} />
          <Route path="/reports" element={<ProtectedRoute><ReportsPage /></ProtectedRoute>} />
          <Route path="/profile" element={<ProtectedRoute><ProfilePage /></ProtectedRoute>} />
          <Route path="/settings" element={<ProtectedRoute><SettingsPage /></ProtectedRoute>} />

          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}

export default App;
