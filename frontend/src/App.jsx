import { lazy, Suspense } from 'react';
import { Routes, Route, Navigate } from 'react-router-dom';
import { AuthProvider } from './auth/AuthContext.jsx';
import Layout from './components/Layout.jsx';
import { RequireAuth, AnonymousOnly } from './components/RequireAuth.jsx';
import { Loading } from './components/ui.jsx';
import Login from './pages/Login.jsx';
import Register from './pages/Register.jsx';
const Dashboard = lazy(() => import('./pages/Dashboard.jsx'));
const Analyze = lazy(() => import('./pages/Analyze.jsx'));
const History = lazy(() => import('./pages/History.jsx'));
const InvestigationDetail = lazy(() => import('./pages/InvestigationDetail.jsx'));
const ThreatIntel = lazy(() => import('./pages/ThreatIntel.jsx'));
const IocExplorer = lazy(() => import('./pages/IocExplorer.jsx'));
const Assistant = lazy(() => import('./pages/Assistant.jsx'));
const Reports = lazy(() => import('./pages/Reports.jsx'));
const Settings = lazy(() => import('./pages/Settings.jsx'));
const MailboxScanner = lazy(() => import('./pages/MailboxScanner.jsx'));

export function AppRoutes() {
  return (
    <Suspense fallback={<Loading />}>
    <Routes>
      <Route path="/login" element={<AnonymousOnly><Login /></AnonymousOnly>} />
      <Route path="/register" element={<AnonymousOnly><Register /></AnonymousOnly>} />
      <Route element={<RequireAuth><Layout /></RequireAuth>}>
        <Route index element={<Dashboard />} />
        <Route path="analyze" element={<Analyze />} />
        <Route path="investigations" element={<History />} />
        <Route path="investigations/:id" element={<InvestigationDetail />} />
        <Route path="threat-intel" element={<ThreatIntel />} />
        <Route path="iocs" element={<IocExplorer />} />
        <Route path="assistant" element={<Assistant />} />
        <Route path="reports" element={<Reports />} />
        <Route path="settings" element={<Settings />} />
        <Route path="mailbox" element={<MailboxScanner />} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
    </Suspense>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <AppRoutes />
    </AuthProvider>
  );
}
