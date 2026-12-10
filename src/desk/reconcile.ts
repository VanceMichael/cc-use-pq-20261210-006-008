import { canonical, cmp, hex, MAX_TICK, nameOf, ranged } from '../binary/core.js';
import type { Section } from './measure.js';

export interface ClaimedWindow {
  tag: string;
  start: number;
  end: number;
}

export interface ReconciledAudit {
  id: string;
  lost: boolean;
  order: string | null;
  table: string | null;
  claimed: ClaimedWindow[];
  detail: string | null;
  sections: Section[];
}

interface Claim {
  audit: string;
  span: [number, number];
  status: 'verified' | 'hold';
  reason: string | null;
  measured: number | null;
  expected: number | null;
  basis: string[];
}

interface LostClaim {
  audit: string;
  span: [number, number];
}

interface Piece {
  start: number;
  end: number;
  agreed: boolean;
  counts: number | null;
  basis: string[];
  confirming: string[];
  unconfirmed: string[];
  reasons: string[];
  claims: Claim[];
  lost: LostClaim[];
}

function basisOf(section: Section): string[] {
  const origins = new Set<string>();
  for (const origin of [...section.counterOrigins, ...section.referenceOrigins]) {
    origins.add(origin.fingerprint);
  }
  return [...origins].sort(cmp);
}

function unionSorted(sets: string[][]): string[] {
  const all = new Set<string>();
  for (const set of sets) {
    for (const item of set) {
      all.add(item);
    }
  }
  return [...all].sort(cmp);
}

function chainCompatible(sets: string[][]): boolean {
  const ordered = sets.map(set => [...set]).sort((a, b) => a.length - b.length || cmp(a.join(','), b.join(',')));
  for (let index = 1; index < ordered.length; index++) {
    const prior = ordered[index - 1]!;
    const next = ordered[index]!;
    if (!prior.every(item => next.includes(item))) {
      return false;
    }
  }
  return true;
}

export function reconcileRange(
  station: string,
  from: number,
  until: number,
  audits: ReconciledAudit[],
  delivery: string | null,
) {
  nameOf(station, 'receiving station');
  ranged(from, 1, MAX_TICK - 1, 'handover from');
  ranged(until, from + 1, MAX_TICK, 'handover through');
  const ordered = [...audits].sort((a, b) => cmp(a.id, b.id));
  const cuts = new Set<number>([from, until]);
  for (const audit of ordered) {
    const spans = audit.lost ? audit.claimed : audit.sections;
    for (const span of spans) {
      if (span.start > from && span.start < until) {
        cuts.add(span.start);
      }
      if (span.end > from && span.end < until) {
        cuts.add(span.end);
      }
    }
  }
  const points = [...cuts].sort((a, b) => a - b);
  const trustworthy = ordered.filter(audit => !audit.lost)
    .map(audit => ({ audit, sections: [...audit.sections].sort((a, b) => a.start - b.start) }));
  const unproven = ordered.filter(audit => audit.lost)
    .map(audit => ({ audit, claimed: [...audit.claimed].sort((a, b) => a.start - b.start) }));
  const trustCursor = trustworthy.map(() => 0);
  const lostCursor = unproven.map(() => 0);
  const pieces: Piece[] = [];
  let outside = 0;
  for (let index = 1; index < points.length; index++) {
    const start = points[index - 1]!;
    const end = points[index]!;
    const claims: Claim[] = [];
    const lostClaims: LostClaim[] = [];
    trustworthy.forEach((entry, slot) => {
      let cursor = trustCursor[slot]!;
      while (cursor < entry.sections.length && entry.sections[cursor]!.end <= start) {
        cursor++;
      }
      trustCursor[slot] = cursor;
      const section = entry.sections[cursor];
      if (!section || section.start > start || section.end < end) {
        return;
      }
      claims.push({
        audit: entry.audit.id,
        span: [section.start, section.end],
        status: section.status,
        reason: section.reason,
        measured: section.measured,
        expected: section.expected,
        basis: basisOf(section),
      });
    });
    unproven.forEach((entry, slot) => {
      let cursor = lostCursor[slot]!;
      while (cursor < entry.claimed.length && entry.claimed[cursor]!.end <= start) {
        cursor++;
      }
      lostCursor[slot] = cursor;
      const claim = entry.claimed[cursor];
      if (!claim || claim.start > start || claim.end < end) {
        return;
      }
      lostClaims.push({ audit: entry.audit.id, span: [claim.start, claim.end] });
    });
    if (!claims.length && !lostClaims.length) {
      outside += end - start;
      continue;
    }
    const unconfirmed = [...new Set(lostClaims.map(row => row.audit))].sort(cmp);
    const holds = claims.filter(claim => claim.status !== 'verified');
    const compatible = chainCompatible(claims.map(claim => claim.basis));
    const exact = claims.filter(claim => claim.status === 'verified' && claim.span[0] === start && claim.span[1] === end);
    const consistent = new Set(exact.map(claim => claim.measured)).size <= 1;
    if (claims.length && !holds.length && compatible && consistent) {
      pieces.push({
        start, end, agreed: true,
        counts: exact.length ? exact[0]!.measured : null,
        basis: unionSorted(claims.map(claim => claim.basis)),
        confirming: claims.map(claim => claim.audit).sort(cmp),
        unconfirmed, reasons: [], claims, lost: lostClaims,
      });
      continue;
    }
    const reasons = new Set<string>();
    if (!claims.length) {
      reasons.add('proof-lost');
    }
    for (const hold of holds) {
      reasons.add(hold.reason ?? 'hold');
    }
    if (claims.length > 1 && !compatible) {
      reasons.add('basis-differs');
    }
    if (!consistent) {
      reasons.add('total-mismatch');
    }
    pieces.push({
      start, end, agreed: false, counts: null, basis: [], confirming: [], unconfirmed,
      reasons: [...reasons].sort(cmp), claims, lost: lostClaims,
    });
  }

  const verifiedSections: Section[] = [];
  for (const audit of ordered) {
    if (!audit.lost) {
      verifiedSections.push(...audit.sections.filter(
        section => section.status === 'verified' && section.start >= from && section.end <= until));
    }
  }
  const bySpan = new Map<string, Set<number | null>>();
  for (const section of verifiedSections) {
    const key = section.start + '/' + section.end;
    const measured = bySpan.get(key) ?? new Set<number | null>();
    measured.add(section.measured);
    bySpan.set(key, measured);
  }
  const disputed = verifiedSections.filter(section => bySpan.get(section.start + '/' + section.end)!.size > 1);
  const demote = (piece: Piece) => {
    piece.agreed = false;
    piece.reasons = [...new Set([...piece.reasons, 'total-mismatch'])].sort(cmp);
  };
  for (const piece of pieces) {
    if (piece.agreed && disputed.some(section => section.start <= piece.start && section.end >= piece.end)) {
      demote(piece);
    }
  }
  for (const section of verifiedSections) {
    const covered = pieces.filter(piece => piece.start >= section.start && piece.end <= section.end);
    if (covered.length < 2 || covered.some(piece => !piece.agreed || piece.counts === null)) {
      continue;
    }
    if (covered.reduce((sum, piece) => sum + piece.counts!, 0) !== section.measured) {
      covered.forEach(demote);
    }
  }

  const agreed: {
    start: number; end: number; ticks: number; counts: number | null;
    basis: string[]; confirming: string[]; unconfirmed: string[];
  }[] = [];
  let run: Piece[] = [];
  const closeRun = () => {
    if (!run.length) {
      return;
    }
    const start = run[0]!.start;
    const end = run[run.length - 1]!.end;
    const quoted = new Set<number>();
    for (const audit of ordered) {
      if (audit.lost) {
        continue;
      }
      for (const section of audit.sections) {
        if (section.status === 'verified' && section.start === start && section.end === end && section.measured !== null) {
          quoted.add(section.measured);
        }
      }
    }
    let counts: number | null = null;
    if (quoted.size === 1) {
      counts = [...quoted][0]!;
    } else if (quoted.size === 0 && run.every(piece => piece.counts !== null)) {
      counts = run.reduce((sum, piece) => sum + piece.counts!, 0);
    }
    agreed.push({
      start, end, ticks: end - start, counts,
      basis: unionSorted(run.map(piece => piece.basis)),
      confirming: run.slice(1).reduce(
        (keep, piece) => keep.filter(id => piece.confirming.includes(id)),
        [...run[0]!.confirming],
      ),
      unconfirmed: unionSorted(run.map(piece => piece.unconfirmed)),
    });
    run = [];
  };
  const pending: {
    start: number; end: number; ticks: number;
    reasons: string[]; claims: Claim[]; lost: LostClaim[];
  }[] = [];
  let openRun: Piece[] = [];
  const signature = (piece: Piece) => canonical({ reasons: piece.reasons, claims: piece.claims, lost: piece.lost }).toString('utf8');
  const closeOpen = () => {
    if (!openRun.length) {
      return;
    }
    const first = openRun[0]!;
    pending.push({
      start: first.start, end: openRun[openRun.length - 1]!.end,
      ticks: openRun[openRun.length - 1]!.end - first.start,
      reasons: first.reasons, claims: first.claims, lost: first.lost,
    });
    openRun = [];
  };
  for (const piece of pieces) {
    if (piece.agreed) {
      closeOpen();
      run.push(piece);
      continue;
    }
    closeRun();
    if (openRun.length && signature(openRun[openRun.length - 1]!) !== signature(piece)) {
      closeOpen();
    }
    openRun.push(piece);
  }
  closeRun();
  closeOpen();

  const summaries = ordered.map(audit => audit.lost
    ? { id: audit.id, status: 'proof-lost' as const, claimed: audit.claimed, detail: audit.detail }
    : { id: audit.id, status: 'trustworthy' as const, order: audit.order, table: audit.table, windows: audit.claimed });
  const result = { station, from, until, delivery, audits: summaries, agreed, pending, outside };
  return { ...result, fingerprint: hex(canonical(result)) };
}
