import React, { useState, useEffect } from 'react';
import LandingPage from './components/LandingPage';
import AuthView from './components/AuthView';
import Sidebar from './components/Sidebar';
import TopBar from './components/TopBar';
import Overview from './components/Overview';
import RepositoriesPage from './components/RepositoriesPage';
import SecurityScansPage from './components/SecurityScansPage';
import IncidentList from './components/IncidentList';
import RotationConsole from './components/RotationConsole';
import VaultViewer from './components/VaultViewer';
import IntelligencePanel from './components/IntelligencePanel';
import MonitoringPanel from './components/MonitoringPanel';
import SettingsPage from './components/SettingsPage';
import IncidentDetailModal from './components/IncidentDetailModal';
import { api, getStoredToken } from './services/api';

export default function App() {
  const [viewMode, setViewMode] = useState(getStoredToken() ? 'dashboard' : 'home'); // 'home' | 'auth' | 'dashboard'
  const [authMode, setAuthMode] = useState('login'); // 'login' | 'register'
  const [activeTab, setActiveTab] = useState('overview');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [user, setUser] = useState(null);

  const [incidents, setIncidents] = useState([]);
  const [stats, setStats] = useState(null);
  const [analytics, setAnalytics] = useState(null);
  const [repositories, setRepositories] = useState([]);
  const [scans, setScans] = useState([]);

  const [searchQuery, setSearchQuery] = useState('');
  const [selectedRepo, setSelectedRepo] = useState('ALL');

  const [health, setHealth] = useState({
    backend: 'checking',
    postgres: 'checking',
    vault: 'checking',
    vaultVersion: null,
  });
  const [selectedIncident, setSelectedIncident] = useState(null);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [lastUpdated, setLastUpdated] = useState(new Date());

  const loadData = async () => {
    setIsRefreshing(true);
    try {
      // 1. Live Health Probes
      let backendStatus = 'unreachable';
      let pgStatus = 'checking';
      try {
        const be = await api.getBackendHealth();
        backendStatus = be.status === 'healthy' ? 'healthy' : 'degraded';
      } catch {
        backendStatus = 'unreachable';
      }

      try {
        const ready = await api.getHealthReady();
        pgStatus = ready.dependencies?.postgres === 'healthy' ? 'healthy' : 'unreachable';
      } catch {
        pgStatus = backendStatus === 'healthy' ? 'healthy' : 'unreachable';
      }

      let vaultStatus = 'unreachable';
      let vaultVer = null;
      try {
        const vh = await api.getVaultHealth();
        vaultStatus = vh.status === 'healthy' ? 'healthy' : 'unhealthy';
        vaultVer = vh.version || null;
      } catch {
        vaultStatus = 'unreachable';
      }

      setHealth({
        backend: backendStatus,
        postgres: pgStatus,
        vault: vaultStatus,
        vaultVersion: vaultVer,
      });

      // 2. Check Authenticated Multi-User Session
      let activeUser = null;
      if (getStoredToken()) {
        try {
          activeUser = await api.getMe();
          setUser(activeUser);
          setViewMode('dashboard');
        } catch {
          api.logout();
          setUser(null);
          setViewMode((prev) => (prev === 'auth' ? 'auth' : 'home'));
        }
      } else {
        setUser(null);
        setViewMode((prev) => (prev === 'auth' ? 'auth' : 'home'));
      }

      // 3. Load Tenant-Scoped Data Only When Authenticated
      if (activeUser) {
        const [incData, statData, repoRes, scanRes, ovRes] = await Promise.all([
          api.getIncidents({ limit: 100 }).catch(() => ({ incidents: [] })),
          api.getStats().catch(() => null),
          api.getRepositories().catch(() => ({ repositories: [] })),
          api.getScans().catch(() => ({ scans: [] })),
          api.getAnalyticsOverview().catch(() => null),
        ]);
        setIncidents(incData.incidents || []);
        setStats(statData);
        setRepositories(repoRes.repositories || []);
        setScans(scanRes.scans || []);
        setAnalytics(ovRes);
      } else {
        setIncidents([]);
        setStats(null);
        setRepositories([]);
        setScans([]);
        setAnalytics(null);
      }

      setLastUpdated(new Date());
    } finally {
      setIsRefreshing(false);
    }
  };

  useEffect(() => {
    loadData();
    const interval = setInterval(loadData, 30000);
    return () => clearInterval(interval);
  }, []);

  const handleOpenAuth = (mode = 'login') => {
    setAuthMode(mode);
    setViewMode('auth');
  };

  const handleAuthSuccess = async () => {
    setActiveTab('overview');
    setViewMode('dashboard');
    await loadData();
  };

  const handleLogout = () => {
    api.logout();
    setUser(null);
    setViewMode('home');
    loadData();
  };

  const handleTriggerRotate = async (incidentId, payload = {}) => {
    const res = await api.rotateCredential(incidentId, payload);
    await loadData();
    if (selectedIncident && selectedIncident.incident_id === incidentId) {
      const updated = await api.getIncident(incidentId);
      setSelectedIncident(updated);
    }
    return res;
  };

  // Global search + repository filter applied cleanly
  const filteredIncidents = incidents.filter((inc) => {
    const repoOk = selectedRepo === 'ALL' || inc.repository === selectedRepo;
    const q = searchQuery.trim().toLowerCase();
    const qOk =
      !q ||
      inc.incident_id.toLowerCase().includes(q) ||
      inc.repository.toLowerCase().includes(q) ||
      inc.detector_name.toLowerCase().includes(q) ||
      inc.file_path.toLowerCase().includes(q);
    return repoOk && qOk;
  });

  if (viewMode === 'home') {
    return (
      <LandingPage
        onOpenAuth={handleOpenAuth}
        health={health}
        user={user}
        onEnterDashboard={() => setViewMode('dashboard')}
      />
    );
  }

  if (viewMode === 'auth') {
    return (
      <AuthView
        initialMode={authMode}
        onBackHome={() => setViewMode('home')}
        onAuthSuccess={handleAuthSuccess}
      />
    );
  }

  return (
    <div className="min-h-screen bg-[#080711] text-slate-100 flex dashboard-shell relative">
      <div className="pointer-events-none fixed inset-0 hero-dot-grid opacity-25" />
      <Sidebar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        onGoHome={() => setViewMode('home')}
        incidentCount={filteredIncidents.length}
        repoCount={repositories.length}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
      />

      <div className="flex-1 flex flex-col min-w-0">
        <TopBar
          health={health}
          searchQuery={searchQuery}
          onSearchChange={setSearchQuery}
          repositories={repositories}
          selectedRepo={selectedRepo}
          onSelectRepo={setSelectedRepo}
          user={user}
          onOpenAuth={() => setActiveTab('settings')}
          onLogout={handleLogout}
          onRefresh={loadData}
          isRefreshing={isRefreshing}
          onOpenMobileMenu={() => setMobileMenuOpen(true)}
          incidents={filteredIncidents}
        />

        <main className="flex-1 p-4 lg:p-6 max-w-[1440px] w-full mx-auto space-y-6">
          {activeTab === 'overview' && (
            <Overview
              stats={stats}
              analytics={analytics}
              incidents={filteredIncidents}
              repositories={repositories}
              scans={scans}
              onSelectTab={setActiveTab}
              onSelectIncident={setSelectedIncident}
            />
          )}

          {activeTab === 'repositories' && (
            <RepositoriesPage
              repositories={repositories}
              user={user}
              onRefresh={loadData}
              onOpenAuth={() => setActiveTab('settings')}
            />
          )}

          {activeTab === 'scans' && (
            <SecurityScansPage
              repositories={repositories}
              scans={scans}
              user={user}
              onRefresh={loadData}
              onOpenAuth={() => setActiveTab('settings')}
            />
          )}

          {activeTab === 'incidents' && (
            <IncidentList
              incidents={filteredIncidents}
              onSelectIncident={setSelectedIncident}
              onTriggerRotate={handleTriggerRotate}
            />
          )}

          {activeTab === 'rotation' && (
            <RotationConsole
              incidents={filteredIncidents}
              onTriggerRotate={handleTriggerRotate}
              onSelectIncident={setSelectedIncident}
            />
          )}

          {activeTab === 'vault' && (
            <VaultViewer
              health={health}
              incidents={filteredIncidents}
            />
          )}

          {activeTab === 'monitoring' && <MonitoringPanel />}

          {activeTab === 'intelligence' && (
            <IntelligencePanel onRefreshIncidents={loadData} />
          )}

          {activeTab === 'settings' && (
            <SettingsPage
              user={user}
              onAuthSuccess={loadData}
              onLogout={handleLogout}
            />
          )}
        </main>

        <footer className="border-t border-white/[0.06] py-3 px-6 text-center text-[11px] font-mono text-slate-500">
          GitOps Secret Shield v5.0 &middot; Universal Multi-Tenant DevSecOps Platform &middot; Updated {lastUpdated.toLocaleTimeString()}
        </footer>
      </div>

      {selectedIncident && (
        <IncidentDetailModal
          incident={selectedIncident}
          onClose={() => setSelectedIncident(null)}
          onRefresh={loadData}
          onTriggerRotate={handleTriggerRotate}
        />
      )}
    </div>
  );
}
