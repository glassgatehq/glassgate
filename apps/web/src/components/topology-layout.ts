import type { ApprovalItem, ReceiptItem } from './types';

export type TargetNodeItem = {
  key: string;
  label: string;
  subtitle: string;
  kind: 'connection' | 'memory' | 'skills';
  connectionId?: string;
  vaultId?: string;
  skillSlug?: string;
  provider?: string;
  baseUrlHost?: string | null;
  needsReconnect?: boolean;
  brand?: { domain?: string; simpleIconSlug?: string; iconUrl?: string };
  toolCount?: number;
};

export interface SlotSwapState {
  workspaceId?: string;
  slotKeys: string[];
  seqByKey: Record<string, number>;
  nextSeq: number;
  knownKeys: string[];
  lastActiveSignature: string;
}

export function adapterMatchesNode(adapter: string, nodeKey: string): boolean {
  const a = adapter.trim().toLowerCase();
  const k = nodeKey.trim().toLowerCase();
  if (!a || !k) return false;
  if (a === k) return true;
  if (a.startsWith(`${k}.`) || a.startsWith(`${k}:`) || a.startsWith(`mcp.${k}.`) || a.startsWith(`mcp:${k}:`)) {
    return true;
  }
  if (
    k === 'memory' &&
    (a === 'memory' || a === 'memory_vault' || a.startsWith('memory.') || a.startsWith('memory:'))
  ) {
    return true;
  }
  if (
    k === 'skills' &&
    (a === 'skills' || a === 'skill' || a === 'instructions' || a.startsWith('skills.') || a.startsWith('skills:'))
  ) {
    return true;
  }
  return false;
}

export function approvalMatchesNode(approval: ApprovalItem, nodeKey: string): boolean {
  const providerFact =
    typeof approval.trusted_facts?.provider === 'string' ? approval.trusted_facts.provider : null;
  if (providerFact && adapterMatchesNode(providerFact, nodeKey)) return true;
  return adapterMatchesNode(approval.action, nodeKey) || adapterMatchesNode(approval.destination, nodeKey);
}

function getTargetMatchKey(t: TargetNodeItem): string {
  return t.provider ?? (t.kind === 'memory' ? 'memory' : t.kind === 'skills' ? 'skills' : t.key);
}

function connectionSpecificScore(t: TargetNodeItem, receipt: ReceiptItem): number {
  let score = 0;
  const dest = receipt.destination?.trim().toLowerCase();
  if (dest && t.baseUrlHost && dest === t.baseUrlHost.trim().toLowerCase()) {
    score += 4;
  }
  const labelLower = t.label.trim().toLowerCase();
  if (labelLower) {
    if (
      receipt.resources?.some((res) =>
        res.displayLabel?.trim().toLowerCase().startsWith(`${labelLower} ·`),
      )
    ) {
      score += 3;
    }
    if (receipt.plain_summary?.toLowerCase().includes(labelLower)) {
      score += 2;
    }
  }
  return score;
}

function skillSpecificMatches(t: TargetNodeItem, receipt: ReceiptItem): boolean {
  const summary = receipt.plain_summary?.toLowerCase() ?? '';
  const slug = t.skillSlug?.trim().toLowerCase();
  if (slug && (summary.includes(`"${slug}"`) || summary.includes(`"${slug}/`))) {
    return true;
  }
  const label = t.label.trim().toLowerCase();
  if (label && summary.includes(`"${label}"`)) {
    return true;
  }
  return false;
}

function vaultSpecificMatches(t: TargetNodeItem, receipt: ReceiptItem): boolean {
  const summary = receipt.plain_summary?.toLowerCase() ?? '';
  const baseName = t.label.replace(/\s+vault$/i, '').trim().toLowerCase();
  if (!baseName) return false;
  if (summary.includes(`"${baseName}"`) || summary.includes(`${baseName} vault`)) {
    return true;
  }
  if (
    receipt.resources?.some((res) => res.displayLabel?.trim().toLowerCase().startsWith(`${baseName}:`))
  ) {
    return true;
  }
  return false;
}

export function targetMatchesReceipt(
  target: TargetNodeItem,
  receipt: ReceiptItem,
  allTargets: TargetNodeItem[],
): boolean {
  const matchKey = getTargetMatchKey(target);
  if (!adapterMatchesNode(receipt.adapter, matchKey)) return false;

  const sameKindMatches = allTargets.filter(
    (other) => other.kind === target.kind && adapterMatchesNode(receipt.adapter, getTargetMatchKey(other)),
  );
  if (sameKindMatches.length <= 1) return true;

  if (target.kind === 'connection') {
    const scored = sameKindMatches.map((item) => ({
      item,
      score: connectionSpecificScore(item, receipt),
    }));
    const maxScore = Math.max(...scored.map((s) => s.score));
    if (maxScore > 0) {
      return connectionSpecificScore(target, receipt) === maxScore;
    }
    return true;
  }

  if (target.kind === 'skills') {
    const anySpecific = sameKindMatches.some((item) => skillSpecificMatches(item, receipt));
    if (anySpecific) return skillSpecificMatches(target, receipt);
    return sameKindMatches[0]?.key === target.key;
  }

  if (target.kind === 'memory') {
    const anySpecific = sameKindMatches.some((item) => vaultSpecificMatches(item, receipt));
    if (anySpecific) return vaultSpecificMatches(target, receipt);
    return sameKindMatches[0]?.key === target.key;
  }

  return true;
}

export function targetMatchesApproval(
  target: TargetNodeItem,
  approval: ApprovalItem,
  allTargets: TargetNodeItem[],
): boolean {
  const factConnId =
    typeof approval.trusted_facts?.connectionId === 'string'
      ? approval.trusted_facts.connectionId
      : null;
  if (target.kind === 'connection' && factConnId) {
    const hasExactConn = allTargets.some((t) => t.kind === 'connection' && t.connectionId === factConnId);
    if (hasExactConn) {
      return target.connectionId === factConnId;
    }
  }

  const factVaultId =
    typeof approval.trusted_facts?.vaultId === 'string' ? approval.trusted_facts.vaultId : null;
  if (target.kind === 'memory' && factVaultId) {
    const hasExactVault = allTargets.some((t) => t.kind === 'memory' && t.vaultId === factVaultId);
    if (hasExactVault) {
      return target.vaultId === factVaultId;
    }
  }

  const factSkillSlug =
    typeof approval.trusted_facts?.skillSlug === 'string'
      ? approval.trusted_facts.skillSlug
      : null;
  if (target.kind === 'skills' && factSkillSlug) {
    const hasExactSkill = allTargets.some((t) => t.kind === 'skills' && t.skillSlug === factSkillSlug);
    if (hasExactSkill) {
      return target.skillSlug === factSkillSlug;
    }
  }

  const matchKey = getTargetMatchKey(target);
  if (!approvalMatchesNode(approval, matchKey)) return false;

  const sameKindMatches = allTargets.filter(
    (other) => other.kind === target.kind && approvalMatchesNode(approval, getTargetMatchKey(other)),
  );
  if (sameKindMatches.length <= 1) return true;

  if (target.kind === 'connection') {
    const serviceFact =
      typeof approval.trusted_facts?.service === 'string'
        ? approval.trusted_facts.service.trim().toLowerCase()
        : null;
    const dest = approval.destination?.trim().toLowerCase();
    const specificMatches = sameKindMatches.filter((item) => {
      if (serviceFact && item.label.trim().toLowerCase() === serviceFact) return true;
      if (dest && item.baseUrlHost && item.baseUrlHost.trim().toLowerCase() === dest) return true;
      return false;
    });
    if (specificMatches.length > 0) {
      return specificMatches.some((item) => item.key === target.key);
    }
    return true;
  }

  if (target.kind === 'memory' || target.kind === 'skills') {
    return sameKindMatches[0]?.key === target.key;
  }

  return true;
}

function pickVictimIndex<T extends { key: string; kind?: string }>(
  slots: string[],
  byKey: Map<string, T>,
  incomingItem: T,
  activeSet: Set<string>,
  seqByKey: Record<string, number>,
): number {
  const candidates = slots.map((key, idx) => {
    const item = byKey.get(key);
    return {
      idx,
      key,
      sameKind: item?.kind === incomingItem.kind,
      isActive: activeSet.has(key),
      seq: seqByKey[key] ?? 0,
    };
  });

  const pickBest = (list: typeof candidates): number | null => {
    if (list.length === 0) return null;
    // Prefer unpromoted (seq === 0) rightmost; else smallest seq, rightmost on tie
    const sorted = [...list].sort((a, b) => {
      if (a.seq !== b.seq) return a.seq - b.seq;
      return b.idx - a.idx;
    });
    return sorted[0]!.idx;
  };

  return (
    pickBest(candidates.filter((c) => c.sameKind && !c.isActive && c.seq === 0)) ??
    pickBest(candidates.filter((c) => c.sameKind && !c.isActive && c.seq > 0)) ??
    pickBest(candidates.filter((c) => !c.isActive && c.seq === 0)) ??
    pickBest(candidates.filter((c) => !c.isActive && c.seq > 0)) ??
    pickBest(candidates.filter((c) => c.sameKind)) ??
    candidates.length - 1
  );
}

/**
 * Resolves the visible topology slots, automatically bringing up any active item
 * that is currently hidden behind "+N More" and swapping it into an idle slot.
 * Preserves existing slot positions so other nodes stay visually stationary.
 */
export function reconcileSlotLayout<T extends { key: string; kind?: string }>({
  workspaceId,
  allItems,
  baseVisible,
  activeKeys,
  prevState,
}: {
  workspaceId?: string;
  allItems: T[];
  baseVisible: T[];
  activeKeys: string[];
  prevState: SlotSwapState | null;
}): {
  visibleItems: T[];
  nextState: SlotSwapState;
} {
  const byKey = new Map(allItems.map((item) => [item.key, item]));
  const baseKeys = baseVisible.map((item) => item.key);
  const allKeys = allItems.map((item) => item.key);

  if (allItems.length <= baseVisible.length) {
    const unchanged =
      prevState !== null &&
      prevState.workspaceId === workspaceId &&
      prevState.slotKeys.length === baseKeys.length &&
      prevState.slotKeys.every((k, i) => k === baseKeys[i]) &&
      prevState.knownKeys.length === allKeys.length &&
      prevState.knownKeys.every((k, i) => k === allKeys[i]) &&
      prevState.lastActiveSignature === '';

    return {
      visibleItems: baseVisible,
      nextState: unchanged
        ? prevState
        : {
            workspaceId,
            slotKeys: baseKeys,
            seqByKey: {},
            nextSeq: 1,
            knownKeys: allKeys,
            lastActiveSignature: '',
          },
    };
  }

  const sameWorkspace = prevState !== null && prevState.workspaceId === workspaceId;
  const knownSet = new Set(sameWorkspace ? prevState.knownKeys : []);
  const activeSignature = activeKeys.join('|');

  let slots: string[] = [];
  const seqByKey: Record<string, number> = {};
  if (sameWorkspace) {
    for (const [k, v] of Object.entries(prevState.seqByKey)) {
      if (byKey.has(k)) seqByKey[k] = v;
    }
  }
  let nextSeq = sameWorkspace ? prevState.nextSeq : 1;

  if (!sameWorkspace) {
    slots = [...baseKeys];
  } else {
    const kept = prevState.slotKeys.slice(0, baseKeys.length);
    const used = new Set(kept.filter((k) => byKey.has(k)));
    const pool = [...baseKeys, ...allKeys];
    slots = kept
      .map((k) => {
        if (byKey.has(k)) return k;
        const replacement = pool.find((cand) => !used.has(cand) && byKey.has(cand));
        if (replacement) {
          used.add(replacement);
          return replacement;
        }
        return k;
      })
      .filter((k) => byKey.has(k));

    // Backfill if baseVisible grew (e.g. up to budget)
    const inSlots = new Set(slots);
    for (const k of pool) {
      if (slots.length >= baseKeys.length) break;
      if (!inSlots.has(k) && byKey.has(k)) {
        slots.push(k);
        inSlots.add(k);
      }
    }
  }

  const activeSet = new Set(activeKeys.filter((k) => byKey.has(k)));

  // If a brand-new item appeared in baseVisible (e.g., user just connected a new app),
  // surface it unless it would displace an active node.
  if (sameWorkspace) {
    const inSlots = new Set(slots);
    for (const k of baseKeys) {
      if (!knownSet.has(k) && !inSlots.has(k)) {
        const item = byKey.get(k);
        if (!item) continue;
        const victimIdx = pickVictimIndex(slots, byKey, item, activeSet, seqByKey);
        if (victimIdx >= 0 && !activeSet.has(slots[victimIdx]!)) {
          slots[victimIdx] = k;
          inSlots.clear();
          for (const sk of slots) inSlots.add(sk);
        }
      }
    }
  }

  const signatureChanged = !sameWorkspace || prevState.lastActiveSignature !== activeSignature;

  // Bring up any active key that is currently hidden in "+N More" and swap it in
  for (const k of activeKeys) {
    const item = byKey.get(k);
    if (!item) continue;
    if (!slots.includes(k)) {
      const victimIdx = pickVictimIndex(slots, byKey, item, activeSet, seqByKey);
      if (victimIdx >= 0) {
        slots[victimIdx] = k;
        seqByKey[k] = nextSeq++;
      }
    } else if (signatureChanged || (seqByKey[k] ?? 0) === 0) {
      seqByKey[k] = nextSeq++;
    }
  }

  const visibleItems = slots.map((k) => byKey.get(k)!).filter(Boolean);

  const unchanged =
    sameWorkspace &&
    prevState.slotKeys.length === slots.length &&
    prevState.slotKeys.every((k, i) => k === slots[i]) &&
    prevState.knownKeys.length === allKeys.length &&
    prevState.knownKeys.every((k, i) => k === allKeys[i]) &&
    prevState.lastActiveSignature === activeSignature &&
    Object.keys(prevState.seqByKey).length === Object.keys(seqByKey).length &&
    Object.entries(seqByKey).every(([k, v]) => prevState.seqByKey[k] === v);

  return {
    visibleItems,
    nextState: unchanged
      ? prevState
      : {
          workspaceId,
          slotKeys: slots,
          seqByKey,
          nextSeq,
          knownKeys: allKeys,
          lastActiveSignature: activeSignature,
        },
  };
}
