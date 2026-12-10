'use client';

import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  BookOpen,
  Check,
  ChevronDown,
  ChevronUp,
  Download,
  Eye,
  FileText,
  FolderPlus,
  Pin,
  PinOff,
  Plus,
  SlidersHorizontal,
  Store,
  Trash2,
  Upload,
  Wand2,
  X,
} from 'lucide-react';
import {
  capReasonLabel,
  looksLikeSecretDraft,
  resolveEffectiveAccessForRouting,
  resolveProfileAppAccess,
  resolveVaultAgentsSummary,
  resolveWorkspaceMemoryPolicy,
  vaultAccessLabel,
  type SafetyCeiling,
} from '../../lib/grants';
import { AGENT_MEMORY_INTRO_PROMPT, MEMORY_IMPORT_PROMPT } from '../../lib/onboarding-prompts';
import type {
  AgentItem,
  ConnectionItem,
  HarnessItem,
  MemoryEntitySummary,
  MemoryItem,
  MemoryVaultItem,
  PermissionProfileItem,
  PolicyRecord,
} from '../types';
import { BrandIcon, resolveConnectionBrand } from '../ui/BrandIcon';
import { Button } from '../ui/button';
import { Card } from '../ui/card';
import { ConfirmDialog } from '../ui/confirm-dialog';
import { Dialog, DialogDescription, DialogHeader, DialogTitle } from '../ui/dialog';
import { Input } from '../ui/input';
import { Label } from '../ui/label';
import { CopyButton, Empty, TabsList, TabsTrigger } from '../ui/primitives-extra';
import { RowTag } from '../ui/resource-list';
import { RowMenu } from '../ui/row-menu';
import { Select } from '../ui/select';
import { Alert, Sheet } from '../ui/sheet';
import { Switch } from '../ui/switch';
import { Textarea } from '../ui/textarea';

const MEMORY_BANK_DOCS = [
  { filename: 'projectbrief.md', label: 'Project Brief', hint: 'Core goals, scope, and requirements.' },
  { filename: 'productContext.md', label: 'Product Context', hint: 'Why this exists and UX goals.' },
  { filename: 'activeContext.md', label: 'Active Context', hint: 'Current focus and next steps.' },
  { filename: 'systemPatterns.md', label: 'System Patterns', hint: 'Architecture and key decisions.' },
  { filename: 'techContext.md', label: 'Tech Context', hint: 'Stack, dependencies, and setup.' },
  { filename: 'progress.md', label: 'Progress', hint: 'Completed work and open items.' },
] as const;

const CATEGORY_LABELS: Record<string, string> = {
  preference: 'Preference',
  decision: 'Decision',
  person: 'Person',
  project: 'Project',
  workflow: 'Workflow',
  constraint: 'Rule',
  fact: 'Fact',
};

const MIGRATION_PROMPT_CHAT = MEMORY_IMPORT_PROMPT;

interface SearchResultHit {
  id: string;
  title: string;
  content: string;
  excerpt: string;
  score: number;
  matchedEntities: string[];
  estimatedTokens: number;
  fullTokens: number;
}

const focusRing =
  'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background';

export function MemoryView({
  workspaceId,
  memories,
  vaults = [],
  entities = [],
  profiles = [],
  agents = [],
  harnesses = [],
  connections = [],
  policy = null,
  safetyCeiling = 'none',
  initialOpenExtract = false,
  onConsumeInitialOpenExtract,
  onManageProfiles,
  onOpenConnections,
  onOpenSkills,
  onCreate,
  onExtract,
  onSearch,
  onConfirm,
  onConfirmAll,
  onExport,
  onInitMemoryBank,
  onUpdateMemory,
  onDeleteMemory,
  onCreateVault,
  onUpdateVault,
  onDeleteVault,
}: {
  workspaceId?: string;
  memories: MemoryItem[];
  vaults?: MemoryVaultItem[];
  entities?: MemoryEntitySummary[];
  profiles?: PermissionProfileItem[];
  agents?: AgentItem[];
  harnesses?: HarnessItem[];
  connections?: ConnectionItem[];
  policy?: PolicyRecord | null;
  safetyCeiling?: SafetyCeiling;
  initialOpenExtract?: boolean;
  onConsumeInitialOpenExtract?: () => void;
  onManageProfiles?: () => void;
  onOpenConnections?: () => void;
  onOpenSkills?: () => void;
  onCreate: (input: {
    vaultId?: string;
    title: string;
    content: string;
    scope: string;
    category?: string;
    classification: 'general' | 'sensitive' | 'restricted';
    pinned?: boolean;
  }) => Promise<void>;
  onExtract?: (input: {
    vaultId?: string;
    rawText: string;
    scope: string;
    classification: 'general' | 'sensitive' | 'restricted';
  }) => Promise<{
    extractedCount: number;
    extractor: string;
    hasMore?: boolean;
    omittedCount?: number;
    nextOffset?: number | null;
    warning?: string | null;
  }>;
  onSearch?: (input: { query: string; vaultId?: string; entity?: string }) => Promise<{
    results: SearchResultHit[];
    meta: { totalMatched: number; estimatedTokens: number; savedTokens: number; signalsUsed: string[] };
  }>;
  onConfirm: (id: string, decision: 'confirmed' | 'rejected') => Promise<void>;
  onConfirmAll?: (decision: 'confirmed' | 'rejected') => Promise<void>;
  onExport: (format: 'markdown' | 'json', vaultId?: string) => Promise<void>;
  onInitMemoryBank?: (vaultId?: string) => Promise<void>;
  onUpdateMemory?: (
    id: string,
    input: {
      vaultId?: string;
      title?: string;
      content?: string;
      scope?: string;
      category?: string;
      classification?: 'general' | 'sensitive' | 'restricted';
      pinned?: boolean;
    },
  ) => Promise<void>;
  onDeleteMemory?: (id: string) => Promise<void>;
  onCreateVault?: (input: { name: string; description?: string; stateless?: boolean }) => Promise<MemoryVaultItem | void>;
  onUpdateVault?: (vaultId: string, input: { name?: string; description?: string; stateless?: boolean }) => Promise<void>;
  onDeleteVault?: (vaultId: string) => Promise<void>;
}) {
  const [selectedVaultId, setSelectedVaultId] = useState<string>('all');
  const [vaultDialog, setVaultDialog] = useState<null | { mode: 'create' } | { mode: 'edit'; vault: MemoryVaultItem }>(
    null,
  );
  const [newVaultName, setNewVaultName] = useState('');
  const [newVaultDesc, setNewVaultDesc] = useState('');
  const [newVaultStateless, setNewVaultStateless] = useState(false);
  const [savingVault, setSavingVault] = useState(false);
  const [confirmDeleteVault, setConfirmDeleteVault] = useState<MemoryVaultItem | null>(null);

  useEffect(() => {
    if (selectedVaultId !== 'all' && vaults.length > 0 && !vaults.some((v) => v.id === selectedVaultId)) {
      setSelectedVaultId('all');
    }
  }, [vaults, selectedVaultId]);

  const defaultVault = useMemo(() => vaults.find((v) => v.is_default) ?? vaults[0] ?? null, [vaults]);
  const activeVault = useMemo(
    () => (selectedVaultId === 'all' ? null : (vaults.find((v) => v.id === selectedVaultId) ?? null)),
    [vaults, selectedVaultId],
  );
  const targetWriteVaultId = activeVault?.id ?? defaultVault?.id;

  const [title, setTitle] = useState('');
  const [content, setContent] = useState('');
  const [scope, setScope] = useState('default');
  const [category, setCategory] = useState('preference');
  const [classification, setClassification] = useState<'general' | 'sensitive' | 'restricted'>('general');
  const [pinOnCreate, setPinOnCreate] = useState(false);
  const [showAddOptions, setShowAddOptions] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);
  const [vaultError, setVaultError] = useState<string | null>(null);
  const [extractError, setExtractError] = useState<string | null>(null);
  const [docError, setDocError] = useState<string | null>(null);

  const [search, setSearch] = useState('');
  const [selectedEntity, setSelectedEntity] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState<'all' | 'pinned' | 'proposed' | 'rejected'>('all');
  const [searching, setSearching] = useState(false);
  const [liveSearchRes, setLiveSearchRes] = useState<{
    results: SearchResultHit[];
    meta: { totalMatched: number; estimatedTokens: number; savedTokens: number; signalsUsed: string[] };
  } | null>(null);

  const [extractOpen, setExtractOpen] = useState(initialOpenExtract);
  const [extractText, setExtractText] = useState('');
  const [extractScope, setExtractScope] = useState('default');
  const [extracting, setExtracting] = useState(false);

  const [importPromptOpen, setImportPromptOpen] = useState(false);
  const [importPromptMode, setImportPromptMode] = useState<'import' | 'intro'>('import');

  useEffect(() => {
    if (!initialOpenExtract) return;
    setExtractOpen(true);
    onConsumeInitialOpenExtract?.();
  }, [initialOpenExtract, onConsumeInitialOpenExtract]);
  const [previewOpen, setPreviewOpen] = useState(false);
  const [confirmDeleteNote, setConfirmDeleteNote] = useState<MemoryItem | null>(null);
  const [confirmingAll, setConfirmingAll] = useState<'confirmed' | 'rejected' | null>(null);

  const [showProjectDocs, setShowProjectDocs] = useState(false);
  const [selectedDoc, setSelectedDoc] = useState<string>('projectbrief.md');
  const [docContent, setDocContent] = useState('');
  const [savingDoc, setSavingDoc] = useState(false);
  const [initializingBank, setInitializingBank] = useState(false);

  const memoryDisabled = activeVault ? activeVault.stateless : Boolean(defaultVault?.stateless);
  const draftLooksSecret = looksLikeSecretDraft(`${title}\n${content}`);
  const activeConnections = useMemo(
    () => connections.filter((c) => c.status === 'active'),
    [connections],
  );
  const memoryPolicy = useMemo(
    () => resolveWorkspaceMemoryPolicy(policy, safetyCeiling),
    [policy, safetyCeiling],
  );

  async function toggleMemoryDisabled() {
    const target = activeVault ?? defaultVault;
    if (target && onUpdateVault) {
      await onUpdateVault(target.id, { stateless: !target.stateless });
    }
  }

  function openCreateVault() {
    setNewVaultName('');
    setNewVaultDesc('');
    setNewVaultStateless(false);
    setVaultError(null);
    setVaultDialog({ mode: 'create' });
  }

  function openEditVault(vault: MemoryVaultItem) {
    setNewVaultName(vault.name);
    setNewVaultDesc(vault.description ?? '');
    setNewVaultStateless(vault.stateless);
    setVaultError(null);
    setVaultDialog({ mode: 'edit', vault });
  }

  useEffect(() => {
    const q = search.trim();
    if (!onSearch || (!q && !selectedEntity)) {
      setLiveSearchRes(null);
      return;
    }
    const timer = setTimeout(async () => {
      setSearching(true);
      try {
        const res = await onSearch({
          query: q || selectedEntity || '',
          vaultId: activeVault?.id,
          entity: selectedEntity ?? undefined,
        });
        setLiveSearchRes(res);
      } catch {
        setLiveSearchRes(null);
      } finally {
        setSearching(false);
      }
    }, 180);
    return () => clearTimeout(timer);
  }, [search, selectedEntity, activeVault?.id, onSearch]);

  const vaultScopedMemories = useMemo(() => {
    if (!activeVault) return memories;
    return memories.filter((m) => m.vault_id === activeVault.id);
  }, [memories, activeVault]);

  const noteMemories = useMemo(() => {
    return vaultScopedMemories.filter((m) => m.scope !== 'memory-bank' || m.trust_status === 'proposed');
  }, [vaultScopedMemories]);

  const confirmedCount = noteMemories.filter((m) => m.trust_status === 'confirmed').length;
  const pinnedMemories = noteMemories.filter((m) => m.trust_status === 'confirmed' && m.pinned);
  const pendingProposalsCount = vaultScopedMemories.filter((m) => m.trust_status === 'proposed').length;
  const pinnedTokens = pinnedMemories.reduce(
    (acc, m) => acc + Math.max(1, Math.ceil((m.title.length + m.content.length) / 4)),
    0,
  );
  const noteCountAll = memories.filter((m) => m.scope !== 'memory-bank').length;

  const memoryById = useMemo(() => {
    const map = new Map<string, MemoryItem>();
    for (const m of memories) map.set(m.id, m);
    return map;
  }, [memories]);

  const displayedItems = useMemo(() => {
    if (liveSearchRes && statusFilter === 'all') {
      const hitMap = new Map(liveSearchRes.results.map((r) => [r.id, r]));
      return liveSearchRes.results
        .map((hit) => {
          const full = memoryById.get(hit.id);
          return full ? { item: full, hit } : null;
        })
        .filter((x): x is { item: MemoryItem; hit: SearchResultHit } => Boolean(x && hitMap.has(x.item.id)));
    }

    const q = search.trim().toLowerCase();
    return noteMemories
      .filter((m) => {
        if (statusFilter === 'pinned' && !(m.pinned && m.trust_status === 'confirmed')) return false;
        if (statusFilter === 'proposed' && m.trust_status !== 'proposed') return false;
        if (statusFilter === 'rejected' && m.trust_status !== 'rejected') return false;
        if (selectedEntity) {
          const ents = (m.entities ?? []).map((e) => e.toLowerCase());
          const hasEnt =
            ents.some((e) => e.includes(selectedEntity.toLowerCase())) ||
            m.title.toLowerCase().includes(selectedEntity.toLowerCase()) ||
            m.content.toLowerCase().includes(selectedEntity.toLowerCase());
          if (!hasEnt) return false;
        }
        if (!q) return true;
        return (
          m.title.toLowerCase().includes(q) ||
          m.content.toLowerCase().includes(q) ||
          m.scope.toLowerCase().includes(q) ||
          (m.entities ?? []).some((e) => e.toLowerCase().includes(q))
        );
      })
      .map((item) => ({ item, hit: null as SearchResultHit | null }));
  }, [liveSearchRes, statusFilter, memoryById, noteMemories, selectedEntity, search]);

  const bankConfirmedByFile = useMemo(() => {
    const map = new Map<string, MemoryItem>();
    for (const m of vaultScopedMemories) {
      if (m.scope === 'memory-bank' && m.trust_status === 'confirmed') {
        map.set(m.title, m);
      }
    }
    return map;
  }, [vaultScopedMemories]);
  const hasBankInitialized = bankConfirmedByFile.size > 0;
  const activeBankMeta = MEMORY_BANK_DOCS.find((d) => d.filename === selectedDoc) ?? MEMORY_BANK_DOCS[0];
  const activeBankItem = bankConfirmedByFile.get(selectedDoc);

  useEffect(() => {
    setDocContent(activeBankItem?.content ?? '');
  }, [selectedDoc, activeBankItem?.id, activeBankItem?.content]);

  const corePreviewText = useMemo(() => {
    if (pinnedMemories.length === 0 && confirmedCount === 0) {
      return '(No confirmed memories yet)';
    }
    const coreLines = pinnedMemories.map((m) => `- [${CATEGORY_LABELS[m.category] ?? m.category}] ${m.title}: ${m.content}`);
    const recentOther = noteMemories
      .filter((m) => m.trust_status === 'confirmed' && !m.pinned)
      .slice(0, 6)
      .map((m) => `- [${m.scope}] ${m.title}: ${m.content.slice(0, 140)}`);
    return [
      `=== Core Pinned Memories (~${pinnedTokens} tokens) ===`,
      coreLines.length > 0 ? coreLines.join('\n') : '(None pinned yet)',
      '',
      '=== Top Entities ===',
      entities.slice(0, 12).map((e) => `${e.entity} (${e.count})`).join(', ') || '(None yet)',
      '',
      '=== Recent Searchable Memories ===',
      recentOther.join('\n') || '(None yet)',
    ].join('\n');
  }, [pinnedMemories, confirmedCount, noteMemories, pinnedTokens, entities]);

  const vaultAgents = useMemo(() => {
    if (!activeVault) return [];
    return resolveVaultAgentsSummary({
      vault: activeVault,
      workspaceId,
      agents,
      harnesses,
      profiles,
      safetyCeiling,
      policy,
    });
  }, [activeVault, workspaceId, agents, harnesses, profiles, safetyCeiling, policy]);

  function accessForProfile(profile: PermissionProfileItem, vault: MemoryVaultItem) {
    return resolveEffectiveAccessForRouting({
      memoryRouting: profile.memory_routing ?? null,
      allowedScopes: profile.allowed_scopes ?? [],
      preset: profile.base_preset,
      vaultId: vault.id,
      vaultStateless: vault.stateless,
      safetyCeiling,
      policy,
    });
  }

  function connectedAppsLine(profile: PermissionProfileItem): string {
    if (!(profile.allowed_scopes ?? []).includes('mcp:tools')) return 'Connected apps off';
    if (activeConnections.length === 0) return 'No apps connected';
    const on = activeConnections.filter(
      (c) => resolveProfileAppAccess(profile, c.provider, c.id).mode !== 'off',
    );
    if (on.length === 0) return 'Every connected app is off';
    const names = on.slice(0, 3).map((c) => c.display_name);
    return on.length > 3 ? `${names.join(', ')} +${on.length - 3}` : names.join(', ');
  }

  return (
    <section className="flex flex-col gap-5">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="text-2xl font-semibold tracking-tight text-foreground">Memory</h1>
            {pendingProposalsCount > 0 && (
              <span className="inline-flex min-h-7 items-center rounded-full bg-primary px-2.5 text-xs font-medium text-primary-foreground">
                {pendingProposalsCount} to review
              </span>
            )}
          </div>
          <p className="mt-1 text-sm text-muted-foreground">
            Save, organize, and move facts your AI agents can recall.
          </p>
        </div>
        <div className="flex flex-wrap shrink-0 items-center gap-2">
          <Button variant="outline" onClick={() => setImportPromptOpen(true)}>
            <Upload />
            Import existing memory
          </Button>
          {onCreateVault && (
            <Button variant="outline" onClick={openCreateVault}>
              <FolderPlus />
              New vault
            </Button>
          )}
          <RowMenu
          ariaLabel="Memory actions"
          className="size-9 shrink-0"
          items={[
            ...(onExtract
              ? [
                  {
                    label: 'Paste and extract',
                    icon: <Wand2 />,
                    onSelect: () => setExtractOpen(true),
                  },
                ]
              : []),
            {
              label: 'What agents see',
              icon: <Eye />,
              onSelect: () => setPreviewOpen(true),
            },
            {
              label: 'Import existing memory',
              icon: <Upload />,
              onSelect: () => setImportPromptOpen(true),
            },
            {
              label: 'Export Markdown',
              icon: <Download />,
              separatorBefore: true,
              onSelect: () => void onExport('markdown', activeVault?.id),
            },
            {
              label: 'Export JSON',
              icon: <Download />,
              onSelect: () => void onExport('json', activeVault?.id),
            },
          ]}
        />
        </div>
      </div>

      <div className="flex flex-col gap-6">
        <div
          role="listbox"
          aria-label="Memory vaults"
          className="flex gap-1 overflow-x-auto"
        >
          <VaultRow
            selected={selectedVaultId === 'all'}
            label="All memories"
            meta={`${noteCountAll}`}
            testId="memory-vault-all"
            onSelect={() => setSelectedVaultId('all')}
          />
          {vaults.map((v) => (
            <VaultRow
              key={v.id}
              selected={selectedVaultId === v.id}
              label={v.name}
              meta={`${v.memory_count}`}
              stateless={v.stateless}
              pending={v.pending_count}
              testId={`memory-vault-${v.slug}`}
              onSelect={() => setSelectedVaultId(v.id)}
            />
          ))}
        </div>

        <div className="flex min-w-0 flex-col gap-4">
          {memoryDisabled && (
            <Alert>
              <strong>Stateless mode is on for {(activeVault ?? defaultVault)?.name ?? 'this vault'}.</strong>{' '}
              Agents can still read confirmed facts. They cannot save or suggest new ones until you resume saving.
            </Alert>
          )}

          {selectedEntity && (
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setSelectedEntity(null)}
                className={`inline-flex min-h-8 items-center gap-1.5 rounded-full bg-accent px-3 text-sm font-medium text-accent-foreground cursor-pointer ${focusRing}`}
              >
                <span>Topic: {selectedEntity}</span>
                <X className="size-3.5" aria-hidden />
                <span className="sr-only">Clear topic filter</span>
              </button>
            </div>
          )}

          <form
            onSubmit={async (e) => {
              e.preventDefault();
              if (!title.trim() || !content.trim() || draftLooksSecret) return;
              setCreateError(null);
              setSubmitting(true);
              try {
                await onCreate({
                  vaultId: targetWriteVaultId,
                  title: title.trim(),
                  content: content.trim(),
                  scope: scope.trim() || 'default',
                  category,
                  classification,
                  pinned: pinOnCreate,
                });
                setTitle('');
                setContent('');
                setPinOnCreate(false);
              } catch (err) {
                setCreateError(err instanceof Error ? err.message : 'Unable to save memory.');
              } finally {
                setSubmitting(false);
              }
            }}
            className="flex flex-col gap-3 rounded-xl border border-border bg-background p-4"
          >
            <div className="flex flex-wrap items-baseline justify-between gap-2">
              <h3 className="text-sm font-semibold text-foreground">New memory</h3>
              <p className="text-xs text-muted-foreground">
                Saves into {activeVault?.name ?? defaultVault?.name ?? 'the default vault'}
              </p>
            </div>
            <Input
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="Memory title"
              aria-label="Memory title"
              maxLength={200}
            />
            <Textarea
              value={content}
              onChange={(e) => setContent(e.target.value)}
              rows={3}
              placeholder="Context content (do not paste passwords or API keys)"
              aria-label="Context content"
              maxLength={20000}
            />
            {draftLooksSecret && (
              <Alert variant="destructive" className="flex flex-wrap items-center justify-between gap-2">
                <span className="flex items-start gap-2 text-sm">
                  <AlertTriangle className="mt-0.5 size-4 shrink-0" />
                  <span>This looks like a secret. Store it in Connected Apps, not in a memory vault.</span>
                </span>
                {onOpenConnections && (
                  <Button type="button" variant="outline" size="sm" onClick={onOpenConnections}>
                    <Store />
                    Connected Apps
                  </Button>
                )}
              </Alert>
            )}
            {showAddOptions && (
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                <Select value={category} onChange={(e) => setCategory(e.target.value)} aria-label="Category">
                  <option value="preference">Preference</option>
                  <option value="decision">Decision</option>
                  <option value="person">Person</option>
                  <option value="project">Project</option>
                  <option value="workflow">Workflow</option>
                  <option value="constraint">Rule</option>
                  <option value="fact">Fact</option>
                </Select>
                <Input
                  value={scope}
                  onChange={(e) => setScope(e.target.value)}
                  placeholder="Topic (e.g. default, work)"
                  aria-label="Topic"
                  maxLength={120}
                />
                <Select
                  value={classification}
                  onChange={(e) => setClassification(e.target.value as typeof classification)}
                  aria-label="Privacy level"
                >
                  <option value="general">Normal</option>
                  <option value="sensitive">Private</option>
                  <option value="restricted">Restricted</option>
                </Select>
              </div>
            )}
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-4">
                <label className="inline-flex min-h-8 cursor-pointer items-center gap-2 text-sm text-muted-foreground">
                  <input
                    type="checkbox"
                    checked={pinOnCreate}
                    onChange={(e) => setPinOnCreate(e.target.checked)}
                    className="size-4 accent-primary"
                  />
                  <span>Pin to Core</span>
                </label>
                <button
                  type="button"
                  onClick={() => setShowAddOptions((v) => !v)}
                  className={`inline-flex min-h-8 items-center gap-1.5 text-sm text-muted-foreground hover:text-foreground cursor-pointer ${focusRing} rounded-md`}
                >
                  <SlidersHorizontal className="size-3.5" />
                  <span>{showAddOptions ? 'Hide options' : 'Category and privacy'}</span>
                </button>
              </div>
              <Button type="submit" size="sm" disabled={submitting || draftLooksSecret}>
                <Plus />
                Save Confirmed Memory
              </Button>
            </div>
            {createError && (
              <Alert variant="destructive" className="text-xs">
                {createError}
              </Alert>
            )}
          </form>

          <div className="flex flex-col gap-3">
            <label className="relative block">
              <span className="sr-only">Search memory</span>
              <Input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search memory"
                className="h-10"
              />
            </label>
            <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
              <TabsList aria-label="Filter memories">
                <TabsTrigger active={statusFilter === 'all'} onClick={() => setStatusFilter('all')}>
                  All ({noteMemories.length})
                </TabsTrigger>
                <TabsTrigger active={statusFilter === 'pinned'} onClick={() => setStatusFilter('pinned')}>
                  Pinned ({pinnedMemories.length})
                </TabsTrigger>
                <TabsTrigger active={statusFilter === 'proposed'} onClick={() => setStatusFilter('proposed')}>
                  Suggestions ({pendingProposalsCount})
                </TabsTrigger>
                <TabsTrigger active={statusFilter === 'rejected'} onClick={() => setStatusFilter('rejected')}>
                  Declined
                </TabsTrigger>
              </TabsList>
              <p className="text-xs text-muted-foreground">
                {searching
                  ? 'Searching…'
                  : liveSearchRes && statusFilter === 'all'
                    ? `${liveSearchRes.meta.totalMatched} matches · about ${liveSearchRes.meta.estimatedTokens} tokens`
                    : `${displayedItems.length} shown`}
              </p>
            </div>
          </div>

          {pendingProposalsCount > 0 && onConfirmAll && (statusFilter === 'all' || statusFilter === 'proposed') && (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-border bg-accent/60 px-4 py-3">
              <p className="text-sm text-foreground">
                {pendingProposalsCount === 1
                  ? '1 suggestion is waiting for you.'
                  : `${pendingProposalsCount} suggestions are waiting for you.`}
              </p>
              <div className="flex items-center gap-2">
                <Button
                  size="sm"
                  disabled={confirmingAll !== null}
                  onClick={async () => {
                    setConfirmingAll('confirmed');
                    try {
                      await onConfirmAll('confirmed');
                    } finally {
                      setConfirmingAll(null);
                    }
                  }}
                >
                  <Check />
                  {confirmingAll === 'confirmed' ? 'Approving…' : 'Approve all'}
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  disabled={confirmingAll !== null}
                  onClick={async () => {
                    setConfirmingAll('rejected');
                    try {
                      await onConfirmAll('rejected');
                    } finally {
                      setConfirmingAll(null);
                    }
                  }}
                >
                  <X />
                  {confirmingAll === 'rejected' ? 'Declining…' : 'Decline all'}
                </Button>
              </div>
            </div>
          )}

          {displayedItems.length === 0 ? (
            <Empty
              icon={<BookOpen className="size-5" />}
              title={search || selectedEntity ? 'No matching memories' : 'No saved memories yet'}
              description={
                search || selectedEntity
                  ? 'Try another search, or clear the topic filter.'
                  : 'Write a memory above, or use Paste & Extract to pull facts out of a chat.'
              }
            />
          ) : (
            <ul className="divide-y divide-border border-y border-border">
              {displayedItems.map(({ item: m, hit }) => (
                <li key={m.id} className="flex flex-col gap-2 py-4">
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        {m.pinned && (
                          <span title="Pinned core memory">
                            <Pin className="size-4 text-primary shrink-0" aria-hidden />
                            <span className="sr-only">Pinned</span>
                          </span>
                        )}
                        <span className="text-sm font-semibold text-foreground">{m.title}</span>
                        {m.trust_status !== 'confirmed' && (
                          <RowTag tone={m.trust_status === 'rejected' ? 'danger' : 'accent'}>
                            {m.trust_status === 'proposed' ? 'Suggested' : 'Declined'}
                          </RowTag>
                        )}
                      </div>
                      <div className="mt-1.5 flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
                        {m.vault_name && !activeVault && <RowTag tone="accent">{m.vault_name}</RowTag>}
                        <RowTag tone="neutral">{CATEGORY_LABELS[m.category] ?? m.category}</RowTag>
                        {m.scope !== 'default' && <RowTag tone="neutral">{m.scope}</RowTag>}
                        {m.classification !== 'general' && (
                          <RowTag tone="warning">
                            {m.classification === 'sensitive' ? 'Private' : 'Restricted'}
                          </RowTag>
                        )}
                        {(m.recall_count ?? 0) > 0 && <span>Used {m.recall_count} times</span>}
                        {hit && <span>{Math.round(hit.score * 100)}% match</span>}
                      </div>
                    </div>
                    {(onUpdateMemory || onDeleteMemory) && (
                      <RowMenu
                        ariaLabel={`Actions for ${m.title}`}
                        className="border-transparent bg-transparent hover:border-border hover:bg-muted shrink-0"
                        items={[
                          ...(onUpdateMemory && m.trust_status === 'confirmed'
                            ? [
                                {
                                  label: m.pinned ? 'Unpin from Core' : 'Pin to Core',
                                  icon: m.pinned ? <PinOff /> : <Pin />,
                                  onSelect: () => void onUpdateMemory(m.id, { pinned: !m.pinned }),
                                },
                              ]
                            : []),
                          ...(onUpdateMemory && vaults.length > 1
                            ? vaults
                                .filter((v) => v.id !== m.vault_id)
                                .map((v) => ({
                                  label: `Move to ${v.name}`,
                                  icon: <BookOpen />,
                                  onSelect: () => void onUpdateMemory(m.id, { vaultId: v.id }),
                                }))
                            : []),
                          ...(onDeleteMemory
                            ? [
                                {
                                  label: 'Delete memory',
                                  icon: <Trash2 />,
                                  destructive: true,
                                  separatorBefore: Boolean(onUpdateMemory && m.trust_status === 'confirmed'),
                                  onSelect: () => setConfirmDeleteNote(m),
                                },
                              ]
                            : []),
                        ]}
                      />
                    )}
                  </div>

                  {m.contains_secret_warning && (
                    <Alert variant="destructive" className="flex flex-wrap items-center justify-between gap-2">
                      <span className="flex items-center gap-2 text-sm">
                        <AlertTriangle className="size-4 shrink-0" />
                        This looks like a secret. Move it to Connected Apps and delete it here.
                      </span>
                      {onOpenConnections && (
                        <Button type="button" variant="outline" size="sm" onClick={onOpenConnections}>
                          Connected Apps
                        </Button>
                      )}
                    </Alert>
                  )}

                  <p className="text-sm leading-relaxed text-foreground/90 whitespace-pre-wrap break-words">{m.content}</p>

                  {Array.isArray(m.entities) && m.entities.length > 0 && (
                    <div className="flex flex-wrap gap-1.5">
                      {m.entities.slice(0, 6).map((ent) => (
                        <button
                          key={ent}
                          type="button"
                          onClick={() => {
                            setStatusFilter('all');
                            setSelectedEntity(ent);
                          }}
                          className={`rounded-full border border-border bg-muted/50 px-2.5 py-1 text-xs text-foreground hover:bg-muted cursor-pointer ${focusRing}`}
                        >
                          {ent}
                        </button>
                      ))}
                    </div>
                  )}

                  {m.trust_status === 'proposed' && (
                    <div className="flex flex-wrap items-center gap-2 pt-1">
                      <Button size="sm" onClick={() => onConfirm(m.id, 'confirmed')}>
                        <Check />
                        Approve and save
                      </Button>
                      <Button variant="outline" size="sm" onClick={() => onConfirm(m.id, 'rejected')}>
                        <X />
                        Decline
                      </Button>
                    </div>
                  )}
                </li>
              ))}
            </ul>
          )}

          <div className="border-t border-border pt-4">
            <button
              type="button"
              onClick={() => setShowProjectDocs((v) => !v)}
              aria-expanded={showProjectDocs}
              className={`flex w-full items-center justify-between gap-3 rounded-lg py-1 text-left cursor-pointer ${focusRing}`}
            >
              <span>
                <span className="block text-sm font-semibold">Project docs</span>
                <span className="mt-0.5 block text-xs text-muted-foreground">
                  Optional Markdown files for coding tools. {bankConfirmedByFile.size} of 6 saved
                  {activeVault ? ` in ${activeVault.name}` : ''}.
                </span>
              </span>
              {showProjectDocs ? (
                <ChevronUp className="size-4 shrink-0 text-muted-foreground" />
              ) : (
                <ChevronDown className="size-4 shrink-0 text-muted-foreground" />
              )}
            </button>

            {showProjectDocs && (
              <Card className="mt-3 overflow-hidden">
                {!hasBankInitialized ? (
                  <div className="flex flex-col items-center justify-center gap-3 px-6 py-8 text-center">
                    <p className="max-w-md text-sm text-muted-foreground">
                      Creates six files — brief, context, active work, patterns, tech, and progress — that agents can read one section at a time.
                    </p>
                    {onInitMemoryBank && (
                      <Button
                        size="sm"
                        disabled={initializingBank}
                        onClick={async () => {
                          setDocError(null);
                          setInitializingBank(true);
                          try {
                            await onInitMemoryBank(targetWriteVaultId);
                          } catch (err) {
                            setDocError(err instanceof Error ? err.message : 'Unable to create project docs.');
                          } finally {
                            setInitializingBank(false);
                          }
                        }}
                      >
                        <Plus />
                        {initializingBank ? 'Creating…' : 'Create project docs'}
                      </Button>
                    )}
                    {docError && (
                      <Alert variant="destructive" className="text-xs text-left max-w-md">
                        {docError}
                      </Alert>
                    )}
                  </div>
                ) : (
                  <div className="grid grid-cols-1 divide-y divide-border md:grid-cols-[200px_1fr] md:divide-x md:divide-y-0">
                    <div className="flex flex-col bg-muted/25" role="listbox" aria-label="Project docs">
                      {MEMORY_BANK_DOCS.map((doc) => {
                        const active = selectedDoc === doc.filename;
                        const saved = bankConfirmedByFile.get(doc.filename);
                        return (
                          <button
                            key={doc.filename}
                            type="button"
                            role="option"
                            aria-selected={active}
                            onClick={() => setSelectedDoc(doc.filename)}
                            className={`flex min-h-10 items-center justify-between gap-2 px-3 py-2 text-left text-sm cursor-pointer ${focusRing} ${
                              active ? 'bg-card font-medium text-foreground' : 'text-muted-foreground hover:bg-muted/40'
                            }`}
                          >
                            <span className="flex min-w-0 items-center gap-2">
                              <FileText className="size-3.5 shrink-0" />
                              <span className="truncate">{doc.label}</span>
                            </span>
                            {saved && <span className="text-xs text-muted-foreground">v{saved.revision}</span>}
                          </button>
                        );
                      })}
                    </div>
                    <div className="flex flex-col gap-3 p-4">
                      <div className="flex items-center justify-between gap-2">
                        <div>
                          <div className="text-sm font-semibold">{activeBankMeta.label}</div>
                          <p className="text-xs text-muted-foreground">{activeBankMeta.hint}</p>
                        </div>
                        <Button
                          size="sm"
                          disabled={savingDoc || !docContent.trim()}
                          onClick={async () => {
                            setDocError(null);
                            setSavingDoc(true);
                            try {
                              if (activeBankItem && onUpdateMemory) {
                                await onUpdateMemory(activeBankItem.id, { content: docContent });
                              } else {
                                await onCreate({
                                  vaultId: targetWriteVaultId,
                                  title: activeBankMeta.filename,
                                  content: docContent,
                                  scope: 'memory-bank',
                                  classification: 'general',
                                });
                              }
                            } catch (err) {
                              setDocError(err instanceof Error ? err.message : 'Unable to save document.');
                            } finally {
                              setSavingDoc(false);
                            }
                          }}
                        >
                          {savingDoc ? 'Saving…' : 'Save'}
                        </Button>
                      </div>
                      {docError && (
                        <Alert variant="destructive" className="text-xs">
                          {docError}
                        </Alert>
                      )}
                      <Textarea
                        value={docContent}
                        onChange={(e) => setDocContent(e.target.value)}
                        rows={8}
                        aria-label={activeBankMeta.label}
                        className="font-mono text-xs leading-relaxed"
                      />
                    </div>
                  </div>
                )}
              </Card>
            )}
          </div>
        </div>

        <details className="group border-t border-border pt-4">
          <summary className={`cursor-pointer text-sm font-medium text-foreground ${focusRing} rounded-md`}>
            Who can use {activeVault?.name ?? 'these vaults'}
          </summary>
          <div className="mt-4 flex flex-col gap-5">
          <p className="text-sm text-muted-foreground">
            Grants decide who can read or save. Connected apps never live inside a vault.
          </p>

          <div className="flex flex-col gap-2">
            <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Safety ceiling</h3>
            <p className="text-sm text-foreground">
              {memoryPolicy.readEffect === 'deny'
                ? 'Memory search is blocked by your safety rules.'
                : memoryPolicy.proposeEffect === 'deny'
                  ? 'Agents may read memory. Suggestions are off.'
                  : safetyCeiling === 'ask_writes'
                    ? 'Direct saves are capped to suggestions.'
                    : safetyCeiling === 'read_only'
                      ? 'Safety ceiling is set to read only.'
                      : 'Reads and suggestions follow each profile.'}
            </p>
            <p className="text-xs text-muted-foreground">
              Agents can read up to {memoryPolicy.maxClassification === 'general' ? 'normal' : memoryPolicy.maxClassification} facts.
            </p>
          </div>

          <div className="flex flex-col gap-2">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                {activeVault ? 'Grants for this vault' : 'Grants by profile'}
              </h3>
              {onManageProfiles && (
                <button
                  type="button"
                  onClick={onManageProfiles}
                  className={`text-xs font-medium text-primary hover:underline cursor-pointer ${focusRing} rounded-sm`}
                >
                  Edit in Profiles
                </button>
              )}
            </div>
            {profiles.length === 0 ? (
              <p className="text-sm text-muted-foreground">No profiles yet. Create one in Profiles to grant vault access.</p>
            ) : activeVault ? (
              <ul className="flex flex-col divide-y divide-border rounded-lg border border-border bg-background">
                {profiles.map((profile) => {
                  const access = accessForProfile(profile, activeVault);
                  const cap = capReasonLabel(access.capReason);
                  const using = vaultAgents.filter((a) => a.profileId === profile.id);
                  return (
                    <li key={profile.id} className="flex flex-col gap-1 px-3 py-2.5">
                      <div className="flex items-start justify-between gap-2">
                        <span className="text-sm font-medium text-foreground">{profile.name}</span>
                        <span className="shrink-0 text-xs font-medium text-foreground">{vaultAccessLabel(access.effective)}</span>
                      </div>
                      {access.configured !== access.effective && access.configured !== 'off' && (
                        <p className="text-xs text-muted-foreground">
                          Set to {vaultAccessLabel(access.configured).toLowerCase()}
                          {cap ? `. ${cap}.` : '.'}
                        </p>
                      )}
                      {access.configured === access.effective && cap && (
                        <p className="text-xs text-muted-foreground">{cap}</p>
                      )}
                      {access.isDefaultWriteVault && (
                        <p className="text-xs text-muted-foreground">Default place new memories are saved.</p>
                      )}
                      <p className="text-xs text-muted-foreground">Apps: {connectedAppsLine(profile)}</p>
                      {using.length > 0 && (
                        <p className="text-xs text-muted-foreground">
                          Agents: {using.map((a) => a.name).join(', ')}
                        </p>
                      )}
                    </li>
                  );
                })}
              </ul>
            ) : (
              <ul className="flex flex-col divide-y divide-border rounded-lg border border-border bg-background">
                {profiles.map((profile) => (
                  <li key={profile.id} className="flex flex-col gap-1 px-3 py-2.5">
                    <span className="text-sm font-medium text-foreground">{profile.name}</span>
                    <p className="text-xs leading-relaxed text-muted-foreground">{profileGrantSummary(profile, vaults, safetyCeiling, policy)}</p>
                    <p className="text-xs text-muted-foreground">Apps: {connectedAppsLine(profile)}</p>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="flex flex-col gap-2">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Connected apps</h3>
              {onOpenConnections && (
                <button
                  type="button"
                  onClick={onOpenConnections}
                  className={`text-xs font-medium text-primary hover:underline cursor-pointer ${focusRing} rounded-sm`}
                >
                  Open
                </button>
              )}
            </div>
            <p className="text-xs leading-relaxed text-muted-foreground">
              Passwords and API keys belong here, not in memory. A profile’s app grant is separate from its vault grant.
            </p>
            {activeConnections.length === 0 ? (
              <p className="text-sm text-muted-foreground">No apps connected.</p>
            ) : (
              <ul className="flex flex-col gap-1.5">
                {activeConnections.slice(0, 6).map((c) => {
                  const brand = resolveConnectionBrand(c);
                  return (
                    <li key={c.id} className="flex items-center gap-2 text-sm text-foreground">
                      <span className="flex size-6 shrink-0 items-center justify-center rounded-md border border-border bg-background">
                        <BrandIcon
                          name={c.display_name}
                          domain={brand.domain}
                          simpleIconSlug={brand.simpleIconSlug}
                          iconUrl={brand.iconUrl}
                          className="size-3.5"
                        />
                      </span>
                      <span className="min-w-0 truncate">{c.display_name}</span>
                    </li>
                  );
                })}
                {activeConnections.length > 6 && (
                  <li className="text-xs text-muted-foreground">+{activeConnections.length - 6} more</li>
                )}
              </ul>
            )}
          </div>

          {onOpenSkills && (
            <button
              type="button"
              onClick={onOpenSkills}
              className={`rounded-lg border border-dashed border-border px-3 py-2.5 text-left text-xs leading-relaxed text-muted-foreground hover:bg-background cursor-pointer ${focusRing}`}
            >
              <span className="font-medium text-foreground">Skills are separate.</span> Reusable instructions live in Skills, not in this vault.
            </button>
          )}

          {activeVault && onUpdateVault && (
            <div className="flex flex-col gap-3 border-t border-border pt-4">
              <div className="flex items-center justify-between gap-3">
                <div>
                  <div className="text-sm font-medium">Stateless mode</div>
                  <p className="text-xs text-muted-foreground">Pause new saves. Reading stays on.</p>
                </div>
                <Switch
                  checked={activeVault.stateless}
                  aria-label={`Stateless mode for ${activeVault.name}`}
                  onCheckedChange={(val) => void onUpdateVault(activeVault.id, { stateless: val })}
                />
              </div>
              <div className="flex flex-wrap gap-2">
                <Button variant="outline" size="sm" onClick={() => openEditVault(activeVault)}>
                  Edit vault
                </Button>
                {!activeVault.is_default && onDeleteVault && (
                  <Button variant="outline" size="sm" onClick={() => setConfirmDeleteVault(activeVault)}>
                    <Trash2 />
                    Delete vault
                  </Button>
                )}
              </div>
            </div>
          )}

          {!activeVault && defaultVault && onUpdateVault && (
            <div className="flex items-center justify-between gap-3 border-t border-border pt-4">
              <div>
                <div className="text-sm font-medium">Stateless on {defaultVault.name}</div>
                <p className="text-xs text-muted-foreground">New memories save here unless you pick another vault.</p>
              </div>
              <Switch
                checked={defaultVault.stateless}
                aria-label={`Stateless mode for ${defaultVault.name}`}
                onCheckedChange={() => void toggleMemoryDisabled()}
              />
            </div>
          )}
          </div>
        </details>
      </div>

      <Sheet
        open={extractOpen}
        onOpenChange={setExtractOpen}
        title="Paste and extract"
        description="Paste notes or a chat. Glassgate splits them into facts you can approve. Leave passwords and API keys out."
      >
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            if (!onExtract || !extractText.trim() || looksLikeSecretDraft(extractText)) return;
            setExtractError(null);
            setExtracting(true);
            try {
              await onExtract({
                vaultId: targetWriteVaultId,
                rawText: extractText.trim(),
                scope: extractScope.trim() || 'default',
                classification: 'general',
              });
              setExtractText('');
              setExtractOpen(false);
            } catch (err) {
              setExtractError(err instanceof Error ? err.message : 'Unable to extract facts.');
            } finally {
              setExtracting(false);
            }
          }}
          className="flex flex-col gap-4"
        >
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="extract-scope">Topic</Label>
            <Input
              id="extract-scope"
              value={extractScope}
              onChange={(e) => setExtractScope(e.target.value)}
              placeholder="default, work, personal"
              maxLength={120}
            />
          </div>
          <Textarea
            value={extractText}
            onChange={(e) => setExtractText(e.target.value)}
            rows={10}
            placeholder="Paste facts, preferences, or chat notes here"
            aria-label="Text to extract"
            maxLength={30000}
            required
          />
          {extractError && (
            <Alert variant="destructive" className="text-xs">
              {extractError}
            </Alert>
          )}
          {looksLikeSecretDraft(extractText) && (
            <Alert variant="destructive">
              This paste looks like a secret. Remove it and connect the app instead.
            </Alert>
          )}
          <Button type="submit" disabled={extracting || !extractText.trim() || looksLikeSecretDraft(extractText)}>
            <Wand2 />
            {extracting ? 'Extracting…' : 'Extract and save facts'}
          </Button>
        </form>
      </Sheet>

      <Sheet
        open={importPromptOpen}
        onOpenChange={setImportPromptOpen}
        title="Import existing memory"
        description="Paste this prompt into any AI assistant to migrate memory or introduce Glassgate. Facts only, never secrets."
      >
        <div className="flex flex-col gap-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <TabsList>
              <TabsTrigger active={importPromptMode === 'import'} onClick={() => setImportPromptMode('import')}>
                Import memory
              </TabsTrigger>
              <TabsTrigger active={importPromptMode === 'intro'} onClick={() => setImportPromptMode('intro')}>
                Let agent know
              </TabsTrigger>
            </TabsList>
            <CopyButton
              value={importPromptMode === 'import' ? MIGRATION_PROMPT_CHAT : AGENT_MEMORY_INTRO_PROMPT}
              label="Copy prompt"
            />
          </div>
          <pre className="overflow-auto rounded-lg border border-border bg-muted/40 p-4 font-mono text-xs leading-relaxed whitespace-pre-wrap">
            {importPromptMode === 'import' ? MIGRATION_PROMPT_CHAT : AGENT_MEMORY_INTRO_PROMPT}
          </pre>
        </div>
      </Sheet>

      <Sheet
        open={previewOpen}
        onOpenChange={setPreviewOpen}
        title="What agents see"
        description="Pinned facts and recent notes returned when an agent connects to this view."
      >
        <div className="flex flex-col gap-3">
          <div className="flex justify-end">
            <CopyButton value={corePreviewText} label="Copy all" />
          </div>
          <pre className="overflow-auto rounded-lg border border-border bg-muted/40 p-4 font-mono text-xs leading-relaxed whitespace-pre-wrap">
            {corePreviewText}
          </pre>
        </div>
      </Sheet>

      <ConfirmDialog
        open={Boolean(confirmDeleteNote)}
        onOpenChange={(v) => {
          if (!v) setConfirmDeleteNote(null);
        }}
        title={confirmDeleteNote ? `Delete “${confirmDeleteNote.title}”?` : 'Delete memory?'}
        description="This memory leaves the vault. Agents will no longer see it."
        confirmLabel="Delete memory"
        busyLabel="Deleting…"
        onConfirm={async () => {
          if (!confirmDeleteNote || !onDeleteMemory) return;
          await onDeleteMemory(confirmDeleteNote.id);
        }}
      />

      <Dialog
        open={Boolean(vaultDialog)}
        onOpenChange={(v) => {
          if (!v && !savingVault) setVaultDialog(null);
        }}
        className="max-w-md"
      >
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            if (!newVaultName.trim() || !vaultDialog) return;
            setVaultError(null);
            setSavingVault(true);
            try {
              if (vaultDialog.mode === 'create') {
                if (!onCreateVault) return;
                const created = await onCreateVault({
                  name: newVaultName.trim(),
                  description: newVaultDesc.trim(),
                  stateless: newVaultStateless,
                });
                setVaultDialog(null);
                if (created && typeof created === 'object' && 'id' in created) {
                  setSelectedVaultId(created.id);
                }
              } else if (onUpdateVault) {
                await onUpdateVault(vaultDialog.vault.id, {
                  name: newVaultName.trim(),
                  description: newVaultDesc.trim(),
                  stateless: newVaultStateless,
                });
                setVaultDialog(null);
              }
            } catch (err) {
              setVaultError(err instanceof Error ? err.message : 'Unable to save memory vault.');
            } finally {
              setSavingVault(false);
            }
          }}
          className="flex flex-col gap-4"
        >
          <DialogHeader>
            <DialogTitle>{vaultDialog?.mode === 'edit' ? 'Edit vault' : 'New memory vault'}</DialogTitle>
            <DialogDescription>
              Keep personal, work, or project facts apart. Who can use the vault is set in Profiles, not here.
            </DialogDescription>
          </DialogHeader>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="vault-name">Vault name</Label>
            <Input
              id="vault-name"
              value={newVaultName}
              onChange={(e) => setNewVaultName(e.target.value)}
              placeholder="Personal, Work, Client"
              maxLength={80}
              required
              autoFocus
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="vault-desc">What belongs here</Label>
            <Input
              id="vault-desc"
              value={newVaultDesc}
              onChange={(e) => setNewVaultDesc(e.target.value)}
              placeholder="Optional short note"
              maxLength={240}
            />
          </div>
          <div className="flex items-center justify-between gap-3 rounded-lg border border-border px-3 py-2.5">
            <div>
              <div className="text-sm font-medium">Stateless mode</div>
              <p className="text-xs text-muted-foreground">Agents can read, but cannot save into this vault.</p>
            </div>
            <Switch
              checked={newVaultStateless}
              aria-label="Start in stateless mode"
              onCheckedChange={setNewVaultStateless}
            />
          </div>
          {vaultError && (
            <Alert variant="destructive" className="text-xs">
              {vaultError}
            </Alert>
          )}
          <div className="flex items-center justify-end gap-2">
            <Button type="button" variant="outline" size="sm" onClick={() => setVaultDialog(null)}>
              Cancel
            </Button>
            <Button type="submit" size="sm" disabled={savingVault || !newVaultName.trim()}>
              {savingVault ? 'Saving…' : vaultDialog?.mode === 'edit' ? 'Save vault' : 'Create vault'}
            </Button>
          </div>
        </form>
      </Dialog>

      <ConfirmDialog
        open={Boolean(confirmDeleteVault)}
        onOpenChange={(v) => {
          if (!v) setConfirmDeleteVault(null);
        }}
        title={confirmDeleteVault ? `Delete “${confirmDeleteVault.name}”?` : 'Delete vault?'}
        description="Notes in this vault move to the General vault. Agents keep seeing them there."
        confirmLabel="Delete vault"
        busyLabel="Deleting…"
        onConfirm={async () => {
          if (!confirmDeleteVault || !onDeleteVault) return;
          await onDeleteVault(confirmDeleteVault.id);
          setSelectedVaultId('all');
        }}
      />
    </section>
  );
}

function VaultRow({
  selected,
  label,
  meta,
  stateless,
  pending,
  testId,
  onSelect,
}: {
  selected: boolean;
  label: string;
  meta: string;
  stateless?: boolean;
  pending?: number;
  testId: string;
  onSelect: () => void;
}) {
  return (
    <button
      type="button"
      role="option"
      aria-selected={selected}
      data-testid={testId}
      onClick={onSelect}
      className={`flex min-h-10 shrink-0 items-center justify-between gap-2 rounded-lg px-3 py-2 text-left text-sm cursor-pointer ${focusRing} ${
        selected
          ? 'bg-accent font-medium text-accent-foreground'
          : 'text-foreground hover:bg-muted/70'
      }`}
    >
      <span className="flex min-w-0 items-center gap-2">
        <span className="truncate">{label}</span>
        {stateless && <span className="shrink-0 text-xs font-medium text-amber-800 dark:text-amber-200">Paused</span>}
        {(pending ?? 0) > 0 && (
          <span className="inline-flex min-w-5 items-center justify-center rounded-full bg-primary px-1.5 text-xs font-medium text-primary-foreground">
            {pending}
          </span>
        )}
      </span>
      <span className={`shrink-0 text-xs ${selected ? 'text-accent-foreground/80' : 'text-muted-foreground'}`}>{meta}</span>
    </button>
  );
}

function profileGrantSummary(
  profile: PermissionProfileItem,
  vaults: MemoryVaultItem[],
  safetyCeiling: SafetyCeiling,
  policy: PolicyRecord | null,
): string {
  const routing = profile.memory_routing;
  if (routing?.mode === 'none') return 'No memory';
  if (routing?.mode === 'selected') {
    const parts = (routing.vaults ?? []).map((route) => {
      const vault = vaults.find((v) => v.id === route.vaultId);
      const access = resolveEffectiveAccessForRouting({
        memoryRouting: routing,
        allowedScopes: profile.allowed_scopes ?? [],
        preset: profile.base_preset,
        vaultId: route.vaultId,
        vaultStateless: vault?.stateless,
        safetyCeiling,
        policy,
      });
      return `${vault?.name ?? 'Vault'} · ${vaultAccessLabel(access.effective)}`;
    });
    return parts.length > 0 ? parts.join(', ') : 'No vaults selected';
  }
  const sample = vaults[0];
  if (!sample) return 'No vaults yet';
  const access = resolveEffectiveAccessForRouting({
    memoryRouting: routing ?? null,
    allowedScopes: profile.allowed_scopes ?? [],
    preset: profile.base_preset,
    vaultId: sample.id,
    vaultStateless: false,
    safetyCeiling,
    policy,
  });
  return `All vaults · ${vaultAccessLabel(access.effective)}`;
}
