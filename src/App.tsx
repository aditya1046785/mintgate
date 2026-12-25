import { useCallback, useEffect, useState } from 'react';
import { api } from './api';
import { ChangesView } from './components/ChangesView';
import { ConnectTunnelView } from './components/ConnectTunnelView';
import { FolderBrowserModal } from './components/FolderBrowserModal';
import { LiveStreamView } from './components/LiveStreamView';
import { PermissionPromptModal } from './components/PermissionPromptModal';
import { PermissionsView } from './components/PermissionsView';
import { ProjectFilesView } from './components/ProjectFilesView';
import { SettingsView } from './components/SettingsView';
import { Sidebar } from './components/Sidebar';
import { TestConsoleView } from './components/TestConsoleView';
import { TopBar } from './components/TopBar';
import type {
  McpLogEntry,
  NavSection,
  PendingPermissionRequest,
  PermissionDecision,
  SecretPolicyMode,
  ServerStateSnapshot,
} from './types';

export default function App() {
  const [state, setState] = useState<ServerStateSnapshot | null>(null);
  const [sseConnected, setSseConnected] = useState(false);
  const [section, setSection] = useState<NavSection>('stream');
  const [selectedLogId, setSelectedLogId] = useState<string | null>(null);
  const [folderBrowserOpen, setFolderBrowserOpen] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [darkMode, setDarkMode] = useState(() => {
    if (typeof window === 'undefined') return true;
    const saved = window.localStorage.getItem('mintgate-theme');
    return saved ? saved === 'dark' : true;
  });

  useEffect(() => {
    document.documentElement.classList.toggle('dark', darkMode);
    window.localStorage.setItem('mintgate-theme', darkMode ? 'dark' : 'light');
  }, [darkMode]);

  const refreshState = useCallback(async () => {
    const snap = await api.getState();
    setState(snap);
  }, []);

  useEffect(() => {
    let cancelled = false;
    api.getState().then((snap) => {
      if (!cancelled) setState(snap);
    }).catch(() => undefined);

    const es = new EventSource('/api/events');
    es.onopen = () => {
      if (!cancelled) setSseConnected(true);
    };
    es.onerror = () => {
      if (!cancelled) setSseConnected(false);
    };

    es.addEventListener('state', (evt) => {
      try {
        const next = JSON.parse((evt as MessageEvent).data) as ServerStateSnapshot;
        if (!cancelled) setState(next);
      } catch {
        // Ignore malformed event
      }
    });

    es.addEventListener('log', (evt) => {
      try {
        const entry = JSON.parse((evt as MessageEvent).data) as McpLogEntry;
        if (cancelled) return;
        setState((prev) => {
          if (!prev) return prev;
          const exists = prev.logs.some((l) => l.id === entry.id);
          const logs = exists ? prev.logs : [entry, ...prev.logs].slice(0, 250);
          return { ...prev, logs };
        });
        setSelectedLogId((prev) => prev ?? entry.id);
        if (entry.changeId) {
          refreshState().catch(() => undefined);
        }
      } catch {
        // Ignore malformed event
      }
    });

    es.addEventListener('log_update', (evt) => {
      try {
        const updated = JSON.parse((evt as MessageEvent).data) as McpLogEntry;
        if (cancelled) return;
        setState((prev) => {
          if (!prev) return prev;
          return {
            ...prev,
            logs: prev.logs.map((l) => (l.id === updated.id ? updated : l)),
          };
        });
        if (updated.changeId) {
          refreshState().catch(() => undefined);
        }
      } catch {
        // Ignore malformed event
      }
    });

    es.addEventListener('metrics', (evt) => {
      try {
        const metrics = JSON.parse((evt as MessageEvent).data) as ServerStateSnapshot['metrics'];
        if (cancelled) return;
        setState((prev) => (prev ? { ...prev, metrics } : prev));
      } catch {
        // Ignore malformed event
      }
    });

    es.addEventListener('permission_new', (evt) => {
      try {
        const perm = JSON.parse((evt as MessageEvent).data) as PendingPermissionRequest;
        if (cancelled) return;
        setState((prev) => {
          if (!prev) return prev;
          if (prev.pendingPermissions.some((p) => p.id === perm.id)) return prev;
          return {
            ...prev,
            pendingPermissions: [...prev.pendingPermissions, perm],
          };
        });
      } catch {
        // Ignore malformed event
      }
    });

    es.addEventListener('permission_resolved', (evt) => {
      try {
        const perm = JSON.parse((evt as MessageEvent).data) as PendingPermissionRequest;
        if (cancelled) return;
        setState((prev) => {
          if (!prev) return prev;
          return {
            ...prev,
            pendingPermissions: prev.pendingPermissions.filter((p) => p.id !== perm.id),
            permissionHistory: [perm, ...prev.permissionHistory.filter((h) => h.id !== perm.id)].slice(0, 100),
          };
        });
      } catch {
        // Ignore malformed event
      }
    });

    return () => {
      cancelled = true;
      es.close();
    };
  }, []);

  const handleToggleServer = async () => {
    if (!state) return;
    await api.toggleServer(!state.serverRunning);
    await refreshState();
  };

  const handleResolvePermission = async (id: string, decision: PermissionDecision) => {
    await api.resolvePermission(id, decision);
    await refreshState();
  };

  const handleRevokeSession = async (id: string) => {
    await api.revokeSession(id);
    await refreshState();
  };

  const handleChangeSecretPolicy = async (mode: SecretPolicyMode) => {
    await api.updatePolicy({ secretPolicy: mode });
    await refreshState();
  };

  const handleMountProject = async (rootPath: string) => {
    await api.mountProject(rootPath);
    await refreshState();
  };

  const handleClearLogs = async () => {
    await api.clearLogs();
    setSelectedLogId(null);
    await refreshState();
  };

  const handleRevertChange = async (changeId: string) => {
    await api.revertChange(changeId);
    await refreshState();
  };

  if (!state) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-50 dark:bg-[#0B0E11] text-slate-500 dark:text-[#8A96A6] text-xs font-mono">
        Connecting...
      </div>
    );
  }

  const perms = state.policy.permissions;
  const writeModeLabel =
    perms.write === 'deny' && perms.delete === 'deny' && perms.git_write === 'deny'
      ? 'Read-only'
      : perms.write === 'allow' && perms.delete === 'allow'
        ? 'Full access'
        : perms.write === 'allow'
          ? 'Auto-edit'
          : 'Ask mode';
  const unrevertedChanges = state.changes.filter((c) => !c.reverted).length;

  return (
    <div className="min-h-screen flex bg-slate-50 dark:bg-[#0B0E11] text-slate-900 dark:text-[#E6EDF3]">
      <Sidebar
        active={section}
        onSelect={setSection}
        pendingCount={state.pendingPermissions.length}
        changesCount={unrevertedChanges}
        writeModeLabel={writeModeLabel}
        serverRunning={state.serverRunning}
        sseConnected={sseConnected}
        projectName={state.project.name}
        openMobile={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
      />

      <div className="flex-1 min-w-0 flex flex-col min-h-screen">
        <TopBar
          section={section}
          projectName={state.project.name}
          serverRunning={state.serverRunning}
          pendingCount={state.pendingPermissions.length}
          darkMode={darkMode}
          onToggleServer={handleToggleServer}
          onOpenPermissions={() => setSection('permissions')}
          onToggleTheme={() => setDarkMode((d) => !d)}
          onOpenMobileMenu={() => setMobileMenuOpen(true)}
        />

        <main className="flex-1 px-6 py-5 max-w-[1440px] w-full mx-auto">
          {section === 'stream' && (
            <LiveStreamView
              state={state}
              selectedLogId={selectedLogId}
              onSelectLog={setSelectedLogId}
              onClearLogs={handleClearLogs}
              onOpenConsole={() => setSection('console')}
              onRevertChange={handleRevertChange}
              onOpenChanges={() => setSection('changes')}
            />
          )}

          {section === 'changes' && (
            <ChangesView state={state} onRefreshState={refreshState} />
          )}

          {section === 'permissions' && (
            <PermissionsView
              state={state}
              onResolvePermission={handleResolvePermission}
              onRevokeSession={handleRevokeSession}
              onChangeSecretPolicy={handleChangeSecretPolicy}
            />
          )}

          {section === 'files' && (
            <ProjectFilesView
              state={state}
              onOpenFolderBrowser={() => setFolderBrowserOpen(true)}
            />
          )}

          {section === 'connect' && (
            <ConnectTunnelView state={state} onRefreshState={refreshState} />
          )}

          {section === 'console' && (
            <TestConsoleView
              state={state}
              onJumpToStream={() => setSection('stream')}
            />
          )}

          {section === 'settings' && (
            <SettingsView state={state} onRefreshState={refreshState} />
          )}
        </main>
      </div>

      <PermissionPromptModal
        request={state.pendingPermissions[0] ?? null}
        queueLength={state.pendingPermissions.length}
        onResolve={handleResolvePermission}
      />

      <FolderBrowserModal
        open={folderBrowserOpen}
        initialPath={state.project.rootPath}
        onClose={() => setFolderBrowserOpen(false)}
        onMount={handleMountProject}
      />
    </div>
  );
}
