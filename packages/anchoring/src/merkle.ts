/**
 * Binary Merkle tree over hex leaves (the chain's line hashes, in seq order).
 * Odd levels duplicate the last node. Node hash = sha256(left || right) over
 * the raw 32-byte digests, so a root is 64 hex characters like a leaf.
 */
import * as crypto from 'node:crypto';

export function sha256Hex(data: Buffer | string): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

function pair(left: string, right: string): string {
  return sha256Hex(Buffer.concat([Buffer.from(left, 'hex'), Buffer.from(right, 'hex')]));
}

export function merkleRoot(leaves: readonly string[]): string {
  if (leaves.length === 0) return sha256Hex('');
  let level = leaves.map((l) => l.toLowerCase());
  while (level.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i]!;
      const right = level[i + 1] ?? left;
      next.push(pair(left, right));
    }
    level = next;
  }
  return level[0]!;
}

export interface MerkleProofStep {
  hash: string;
  position: 'left' | 'right';
}

/** Sibling path from `leaves[index]` to the root. */
export function merkleProof(leaves: readonly string[], index: number): MerkleProofStep[] {
  if (index < 0 || index >= leaves.length) throw new RangeError('leaf index out of range');
  const steps: MerkleProofStep[] = [];
  let level = leaves.map((l) => l.toLowerCase());
  let i = index;
  while (level.length > 1) {
    const isRight = i % 2 === 1;
    const siblingIndex = isRight ? i - 1 : i + 1;
    const sibling = level[siblingIndex] ?? level[i]!;
    steps.push({ hash: sibling, position: isRight ? 'left' : 'right' });
    const next: string[] = [];
    for (let j = 0; j < level.length; j += 2) next.push(pair(level[j]!, level[j + 1] ?? level[j]!));
    level = next;
    i = Math.floor(i / 2);
  }
  return steps;
}

export function verifyMerkleProof(leaf: string, proof: readonly MerkleProofStep[], root: string): boolean {
  let acc = leaf.toLowerCase();
  for (const step of proof) acc = step.position === 'left' ? pair(step.hash, acc) : pair(acc, step.hash);
  return acc === root.toLowerCase();
}
