export type Verdict = 'allow' | 'gate' | 'deny' | 'hide';
export interface Rule {
  route: string;
  tool: string;
  verdict: Verdict;
  requireReadOnly?: boolean;
  requireDestructive?: boolean;
  rejectDestructive?: boolean;
}
export interface Layer {
  rules: readonly Rule[];
  /** Decimal USD. At most six fractional digits. */
  budget?: string;
  /** Namespaced identifiers such as github__delete_repository. */
  blockedTools?: readonly string[];
  needs?: readonly string[];
}
export interface Policy { layers: readonly Layer[] }
export interface ToolRequest {
  route: string;
  tool: string;
  estimatedCost?: string;
  satisfiedNeeds?: readonly string[];
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
}
export interface Preview {
  verdict: Verdict;
  reason: 'ruleMatch' | 'blockedTool' | 'unsatisfiedNeed' | 'defaultDeny' | 'overBudget' | 'missingEstimate';
  budgetMicros: string | null;
  estimatedMicros: string | null;
}
export interface Snapshot { payload: string; signature: string }
export interface Latch {
  evaluate(request: ToolRequest): Preview;
  close(): void;
}
export function init(module: WebAssembly.Module | BufferSource): void;
export function createLatch(policy: Policy): Latch;
export function verifySnapshot(snapshot: Snapshot, publicKey: string): Latch;
