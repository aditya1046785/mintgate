import {
  ChevronDown,
  ChevronRight,
  FileCode2,
  Folder,
  FolderOpen,
  Lock,
  Save,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import { api, type FilePreviewResponse } from '../api';
import type { FileEntryNode, ServerStateSnapshot } from '../types';
import { formatBytes } from '../utils/format';
import { CodeViewer } from './CodeViewer';

interface ProjectFilesViewProps {
  state: ServerStateSnapshot;
  onOpenFolderBrowser: () => void;
}

export function ProjectFilesView({ state, onOpenFolderBrowser }: ProjectFilesViewProps) {
  const [tree, setTree] = useState<FileEntryNode[]>([]);
  const [expanded, setExpanded] = useState<Record<string, boolean>>({ src: true });
  const [selectedTab, setSelectedTab] = useState<'file' | 'agent'>('file');
  const [preview, setPreview] = useState<FilePreviewResponse | null>(null);
  const [agentFileName, setAgentFileName] = useState('AGENT.md');
  const [agentContent, setAgentContent] = useState('');
  const [agentSavedMsg, setAgentSavedMsg] = useState<string | null>(null);
  const [loadingTree, setLoadingTree] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadProjectData = async () => {
    setLoadingTree(true);
    setError(null);
    try {
      const [treeRes, agentRes] = await Promise.all([api.getProjectTree(), api.getAgentMd()]);
      setTree(treeRes.tree);
      setAgentFileName(agentRes.fileName);
      setAgentContent(agentRes.content);
      if (agentRes.exists) {
        const previewRes = await api.getFilePreview(agentRes.fileName);
        setPreview(previewRes);
      } else {
        setPreview(null);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Load failed');
    } finally {
      setLoadingTree(false);
    }
  };

  useEffect(() => {
    loadProjectData();
  }, [state.project.rootPath]);

  const openFile = async (relPath: string) => {
    setSelectedTab('file');
    setError(null);
    try {
      const res = await api.getFilePreview(relPath);
      setPreview(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Preview failed');
    }
  };

  const handleSaveAgentMd = async () => {
    setAgentSavedMsg(null);
    setError(null);
    try {
      const res = await api.saveAgentMd(agentContent);
      setAgentFileName(res.fileName);
      setAgentSavedMsg(`Saved (${formatBytes(res.savedBytes)})`);
      await loadProjectData();
      setSelectedTab('agent');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Save failed');
    }
  };

  const renderNodes = (nodes: FileEntryNode[], depth = 0) =>
    nodes.map((node) => {
      if (node.type === 'directory') {
        const isOpen = expanded[node.relativePath] ?? depth < 1;
        return (
          <div key={node.relativePath}>
            <button
              type="button"
              onClick={() =>
                setExpanded((prev) => ({ ...prev, [node.relativePath]: !isOpen }))
              }
              style={{ paddingLeft: `${8 + depth * 12}px` }}
              className="w-full flex items-center gap-1.5 pr-2 py-1 text-left text-xs hover:bg-slate-100 dark:hover:bg-[#171E27] text-slate-800 dark:text-[#DCE3EC]"
            >
              {isOpen ? (
                <ChevronDown className="w-3 h-3 text-slate-400 shrink-0" />
              ) : (
                <ChevronRight className="w-3 h-3 text-slate-400 shrink-0" />
              )}
              <Folder className="w-3.5 h-3.5 text-slate-400 shrink-0" />
              <span className="font-mono truncate">{node.name}</span>
            </button>
            {isOpen && node.children && renderNodes(node.children, depth + 1)}
          </div>
        );
      }

      const active = selectedTab === 'file' && preview?.relativePath === node.relativePath;
      return (
        <button
          key={node.relativePath}
          type="button"
          onClick={() => openFile(node.relativePath)}
          style={{ paddingLeft: `${22 + depth * 12}px` }}
          className={`w-full flex items-center justify-between gap-2 pr-2 py-1 text-left text-xs transition-colors ${
            active
              ? 'bg-emerald-600/12 text-emerald-700 dark:text-emerald-400'
              : 'hover:bg-slate-100 dark:hover:bg-[#171E27] text-slate-700 dark:text-[#C4CEDB]'
          }`}
        >
          <span className="flex items-center gap-1.5 min-w-0">
            {node.isSecret ? (
              <Lock className="w-3 h-3 text-amber-600 dark:text-amber-400 shrink-0" />
            ) : (
              <FileCode2 className="w-3 h-3 text-slate-400 shrink-0" />
            )}
            <span className="font-mono truncate">{node.name}</span>
          </span>
          <span className="font-mono text-[10px] text-slate-500 dark:text-[#7D8A99] shrink-0 tabular-nums">
            {node.isSecret ? 'secret' : node.isAgentFile ? 'auto' : node.lineCount !== undefined ? `${node.lineCount}L` : ''}
          </span>
        </button>
      );
    });

  return (
    <div className="space-y-4">
      {/* Mounted Project Header Card */}
      <div className="p-4 rounded-lg border border-slate-200 dark:border-[#222B36] bg-white dark:bg-[#11161C] flex items-center justify-between gap-4">
        <div className="min-w-0">
          <div className="font-display font-semibold text-sm text-slate-900 dark:text-[#E6EDF3] truncate">
            {state.project.name}
          </div>
          <div className="mt-0.5 text-[11px] text-slate-500 dark:text-[#7D8A99] font-mono tabular-nums truncate">
            {state.project.fileCount} files · {state.project.totalLines.toLocaleString()}L · {state.project.secretFileCount} secret · {state.project.rootPath}
          </div>
        </div>
        <button
          type="button"
          onClick={onOpenFolderBrowser}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-md text-xs font-semibold bg-emerald-600 hover:bg-emerald-700 text-white whitespace-nowrap shrink-0"
        >
          <FolderOpen className="w-3.5 h-3.5" />
          <span>Open Folder</span>
        </button>
      </div>

      {error && (
        <div className="px-4 py-2.5 text-xs bg-red-500/10 border border-red-500/30 rounded-lg text-red-700 dark:text-red-400">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
        {/* File Tree Card */}
        <div className="lg:col-span-4 border border-slate-200 dark:border-[#222B36] rounded-lg bg-white dark:bg-[#11161C] overflow-hidden">
          <div className="px-3.5 py-2.5 border-b border-slate-200 dark:border-[#222B36] bg-slate-50 dark:bg-[#131820] flex items-center justify-between text-xs text-slate-500 dark:text-[#7D8A99]">
            <span className="font-medium">Tree</span>
            <span className="font-mono tabular-nums">{state.project.fileCount}</span>
          </div>
          <div className="max-h-[540px] overflow-y-auto py-1.5">
            {loadingTree ? (
              <div className="p-3 text-xs text-slate-500 dark:text-[#7D8A99]">Loading...</div>
            ) : (
              renderNodes(tree)
            )}
          </div>
        </div>

        {/* Preview / AGENT.md */}
        <div className="lg:col-span-8 space-y-3">
          <div className="flex items-center justify-between gap-3">
            <div className="inline-flex rounded-md border border-slate-200 dark:border-[#222B36] bg-white dark:bg-[#11161C] p-0.5">
              <button
                type="button"
                onClick={() => setSelectedTab('file')}
                className={`px-3 py-1 rounded text-xs font-medium transition-colors whitespace-nowrap ${
                  selectedTab === 'file'
                    ? 'bg-emerald-600 text-white'
                    : 'text-slate-600 dark:text-[#98A4B3] hover:text-slate-900 dark:hover:text-[#E6EDF3]'
                }`}
              >
                Preview
              </button>
              <button
                type="button"
                onClick={() => setSelectedTab('agent')}
                className={`px-3 py-1 rounded text-xs font-medium transition-colors whitespace-nowrap ${
                  selectedTab === 'agent'
                    ? 'bg-emerald-600 text-white'
                    : 'text-slate-600 dark:text-[#98A4B3] hover:text-slate-900 dark:hover:text-[#E6EDF3]'
                }`}
              >
                {agentFileName}
              </button>
            </div>

            {selectedTab === 'agent' && (
              <div className="flex items-center gap-3">
                {agentSavedMsg && (
                  <span className="text-[11px] font-mono text-emerald-700 dark:text-emerald-400">
                    {agentSavedMsg}
                  </span>
                )}
                <button
                  type="button"
                  onClick={handleSaveAgentMd}
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md text-xs font-semibold bg-emerald-600 hover:bg-emerald-700 text-white whitespace-nowrap"
                >
                  <Save className="w-3.5 h-3.5" />
                  <span>Save</span>
                </button>
              </div>
            )}
          </div>

          {selectedTab === 'agent' ? (
            <textarea
              value={agentContent}
              onChange={(e) => setAgentContent(e.target.value)}
              rows={20}
              aria-label="AGENT.md editor"
              placeholder="# Agent Instructions"
              className="w-full p-3.5 font-mono text-xs leading-5 border border-slate-200 dark:border-[#222B36] rounded-lg bg-white dark:bg-[#0D1117] text-slate-900 dark:text-[#E6EDF3] focus:outline-none focus:ring-1 focus:ring-emerald-600 resize-y"
            />
          ) : preview ? (
            <div className="space-y-2.5">
              {preview.isSecret && (
                <div className="px-3.5 py-2 rounded-md border border-amber-500/40 bg-amber-500/10 text-[11px] font-mono text-amber-800 dark:text-amber-300">
                  Protected · {preview.secretReason}
                </div>
              )}
              <CodeViewer
                content={preview.content}
                fileName={preview.relativePath}
                maxHeightClass="max-h-[540px]"
              />
            </div>
          ) : (
            <div className="rounded-lg border border-slate-200 dark:border-[#222B36] bg-white dark:bg-[#11161C] py-12 text-center text-xs text-slate-500 dark:text-[#7D8A99]">
              Select file
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
