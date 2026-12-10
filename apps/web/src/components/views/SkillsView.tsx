'use client';

import React, { useEffect, useMemo, useState } from 'react';
import { Copy, FileCode2, Plus, Search, Share2 } from 'lucide-react';
import { ClientSnippetModal } from '../ClientSnippetModal';
import type { PermissionProfileItem, SkillItem } from '../types';
import { Button } from '../ui/button';
import { Dialog, DialogDescription, DialogHeader, DialogTitle } from '../ui/dialog';
import { Input } from '../ui/input';
import { Label } from '../ui/label';
import { Empty } from '../ui/primitives-extra';
import { CountPill, ResourceSearchInput, RowTag } from '../ui/resource-list';
import { Alert } from '../ui/sheet';
import { Textarea } from '../ui/textarea';

export function SkillsView({
  workspaceId,
  skills,
  profiles = [],
  initialOpenCreate = false,
  onConsumeInitialOpenCreate,
  onManageProfiles,
  onCreate,
}: {
  workspaceId?: string;
  skills: SkillItem[];
  profiles?: PermissionProfileItem[];
  initialOpenCreate?: boolean;
  onConsumeInitialOpenCreate?: () => void;
  onManageProfiles?: () => void;
  onCreate: (input: { slug: string; name: string; description: string; skillMarkdown: string }) => Promise<void>;
}) {
  const [createOpen, setCreateOpen] = useState(initialOpenCreate);

  useEffect(() => {
    if (initialOpenCreate) {
      setCreateOpen(true);
      onConsumeInitialOpenCreate?.();
    }
  }, [initialOpenCreate, onConsumeInitialOpenCreate]);
  const [slug, setSlug] = useState('');
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [skillMd, setSkillMd] = useState('# Skill\n\nWrite clear step-by-step instructions for your AI agents.');
  const [submitting, setSubmitting] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);
  const [selected, setSelected] = useState<SkillItem | null>(null);
  const [distributeSkill, setDistributeSkill] = useState<SkillItem | null>(null);
  const [searchQuery, setSearchQuery] = useState('');

  const filteredSkills = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return skills;
    return skills.filter((s) =>
      `${s.name} ${s.slug} ${s.description ?? ''}`.toLowerCase().includes(q),
    );
  }, [skills, searchQuery]);

  const skillProfiles = useMemo(
    () => profiles.filter((p) => (p.allowed_scopes ?? []).includes('skills:read')),
    [profiles],
  );

  useEffect(() => {
    setSelected((current) => {
      if (current && filteredSkills.some((s) => s.id === current.id)) {
        return filteredSkills.find((s) => s.id === current.id) ?? current;
      }
      return filteredSkills[0] ?? null;
    });
  }, [filteredSkills]);

  async function copyText(val: string) {
    try {
      await navigator.clipboard.writeText(val);
    } catch {
      // ignore
    }
  }

  return (
    <section className="flex flex-col gap-5">
      {/* Header */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0 flex-1">
          <h1 className="text-2xl font-semibold tracking-tight text-foreground">Skills</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Create and share reusable instructions that guide how your agents work.
          </p>
        </div>
        <Button size="default" onClick={() => setCreateOpen(true)} className="h-9 shrink-0 self-start sm:self-auto">
          <Plus />
          Add skill
        </Button>
      </div>

      {/* Search + Count Pill */}
      {skills.length > 0 && (
        <div className="flex flex-col gap-3">
          <ResourceSearchInput
            value={searchQuery}
            onChange={setSearchQuery}
            placeholder="Search skills by name or ID..."
            ariaLabel="Search skills"
            className="sm:max-w-md"
          />
          <div className="flex items-center gap-2">
            <CountPill
              filtered={filteredSkills.length}
              total={skills.length}
              singular="skill"
              plural="skills"
              isFiltered={Boolean(searchQuery.trim())}
            />
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 items-start gap-4 lg:grid-cols-[minmax(0,1fr)_280px]">
        {skills.length === 0 ? (
          <Empty
            icon={<FileCode2 className="size-5" />}
            title="No skills yet"
            description="Add instructions your agents can follow. They stay out of Memory Vaults."
            action={
              <Button size="sm" onClick={() => setCreateOpen(true)}>
                <Plus />
                Add skill
              </Button>
            }
          />
        ) : filteredSkills.length === 0 ? (
          <Empty
            icon={<Search className="size-5" />}
            title="No matching skills"
            description="Try a different name."
            action={
              <Button size="sm" variant="outline" onClick={() => setSearchQuery('')}>
                Clear search
              </Button>
            }
          />
        ) : (
          <div className="grid min-h-[420px] grid-cols-1 overflow-hidden rounded-xl border border-border bg-card lg:grid-cols-[240px_minmax(0,1fr)]">
            <div role="listbox" aria-label="Skills" className="flex flex-col border-b border-border lg:border-b-0 lg:border-r lg:bg-muted/30">
              {filteredSkills.map((s) => {
                const active = selected?.id === s.id;
                return (
                  <button
                    key={s.id}
                    type="button"
                    role="option"
                    aria-selected={active}
                    onClick={() => setSelected(s)}
                    className={`flex min-h-11 flex-col items-start gap-0.5 px-3 py-2.5 text-left cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring ${
                      active ? 'bg-accent text-accent-foreground' : 'hover:bg-muted/60'
                    }`}
                  >
                    <span className="w-full truncate text-sm font-medium">{s.name}</span>
                    <span className={`w-full truncate text-xs ${active ? 'text-accent-foreground/80' : 'text-muted-foreground'}`}>
                      {s.description || s.slug}
                    </span>
                  </button>
                );
              })}
            </div>
            {selected && (
              <div className="flex min-w-0 flex-col gap-3 p-4">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="min-w-0">
                    <h2 className="text-lg font-semibold tracking-tight">{selected.name}</h2>
                    <p className="mt-0.5 text-sm text-muted-foreground">{selected.description || 'Shared skill'}</p>
                    <div className="mt-2">
                      <RowTag tone="neutral" className="font-mono">{selected.slug}</RowTag>
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <Button variant="outline" size="sm" onClick={() => void copyText(selected.skill_markdown)}>
                      <Copy />
                      Copy
                    </Button>
                    <Button variant="outline" size="sm" onClick={() => setDistributeSkill(selected)}>
                      <Share2 />
                      Use in agent
                    </Button>
                  </div>
                </div>
                <pre className="max-h-[560px] overflow-auto whitespace-pre-wrap rounded-lg border border-border bg-muted/30 p-4 font-mono text-xs leading-relaxed">
                  {selected.skill_markdown}
                </pre>
              </div>
            )}
          </div>
        )}

        <aside aria-label="Who can use skills" className="flex flex-col gap-3 rounded-xl border border-border bg-muted/20 p-4">
          <div>
            <h2 className="text-sm font-semibold">Who can use skills</h2>
            <p className="mt-1 text-xs leading-relaxed text-muted-foreground">
              This grant is Use skills on a profile. It does not open a Memory Vault or a connected app.
            </p>
          </div>
          {profiles.length === 0 ? (
            <p className="text-sm text-muted-foreground">No profiles yet.</p>
          ) : (
            <ul className="flex flex-col divide-y divide-border rounded-lg border border-border bg-background">
              {profiles.map((p) => {
                const allowed = skillProfiles.some((s) => s.id === p.id);
                return (
                  <li key={p.id} className="flex items-center justify-between gap-2 px-3 py-2.5">
                    <span className="min-w-0 truncate text-sm font-medium">{p.name}</span>
                    <span className="shrink-0 text-xs text-muted-foreground">{allowed ? 'Can use' : 'Off'}</span>
                  </li>
                );
              })}
            </ul>
          )}
          {onManageProfiles && (
            <button
              type="button"
              onClick={onManageProfiles}
              className="self-start text-xs font-medium text-primary hover:underline cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm"
            >
              Edit in Profiles
            </button>
          )}
        </aside>
      </div>

      {/* Add Skill Dialog */}
      <Dialog
        open={createOpen}
        onOpenChange={(v) => {
          setCreateOpen(v);
          if (!v) setCreateError(null);
        }}
        className="max-w-2xl"
      >
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            setCreateError(null);
            const resolvedSlug = (
              slug.trim() ||
              name
                .trim()
                .toLowerCase()
                .replace(/[^a-z0-9]+/g, '-')
                .replace(/^-|-$/g, '')
            )
              .toLowerCase()
              .replace(/[^a-z0-9-]+/g, '-')
              .replace(/^-+|-+$/g, '')
              .slice(0, 64);
            if (!name.trim()) return;
            if (!/^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$/.test(resolvedSlug)) {
              setCreateError('Short ID must be 3–64 lowercase letters, numbers, or hyphens.');
              return;
            }
            if (!skillMd.trim()) {
              setCreateError('Skill content (Markdown) is required.');
              return;
            }
            setSubmitting(true);
            try {
              await onCreate({
                slug: resolvedSlug,
                name: name.trim(),
                description: description.trim(),
                skillMarkdown: skillMd,
              });
              setSlug('');
              setName('');
              setDescription('');
              setCreateError(null);
              setCreateOpen(false);
            } catch (err) {
              setCreateError(err instanceof Error ? err.message : 'Unable to save skill.');
            } finally {
              setSubmitting(false);
            }
          }}
          className="flex flex-col gap-4"
        >
          <DialogHeader>
            <DialogTitle>Add skill</DialogTitle>
            <DialogDescription>
              Save a reusable skill that your connected agents can follow.
            </DialogDescription>
          </DialogHeader>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="skill-name" className="text-xs">Name</Label>
              <Input
                id="skill-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. Clean Commits"
                required
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="skill-slug" className="text-xs">Short ID (optional)</Label>
              <Input
                id="skill-slug"
                value={slug}
                onChange={(e) => setSlug(e.target.value)}
                placeholder="auto-filled if blank"
                className="font-mono text-xs"
              />
            </div>
            <div className="flex flex-col gap-1.5 sm:col-span-2">
              <Label htmlFor="skill-desc" className="text-xs">Description (optional)</Label>
              <Input
                id="skill-desc"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="What this skill covers"
              />
            </div>
            <div className="flex flex-col gap-1.5 sm:col-span-2">
              <Label htmlFor="skill-md" className="text-xs">Skill content (Markdown)</Label>
              <Textarea
                id="skill-md"
                value={skillMd}
                onChange={(e) => setSkillMd(e.target.value)}
                rows={6}
                className="font-mono text-xs"
              />
            </div>
          </div>

          {createError && (
            <Alert variant="destructive" className="text-xs">
              {createError}
            </Alert>
          )}

          <div className="flex justify-end gap-2">
            <Button type="button" variant="outline" size="sm" onClick={() => setCreateOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" size="sm" disabled={submitting || !name.trim()}>
              {submitting ? 'Saving…' : 'Save skill'}
            </Button>
          </div>
        </form>
      </Dialog>

      <ClientSnippetModal
        open={Boolean(distributeSkill)}
        onClose={() => setDistributeSkill(null)}
        agentName={distributeSkill ? `Skill: ${distributeSkill.name}` : 'Skill'}
        workspaceId={workspaceId}
      />
    </section>
  );
}
