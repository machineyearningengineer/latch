#!/usr/bin/env node
// Mutation check for the P3 model (spec/p3/README.md, "Mutants"). The runner
// is spec/tools/mutants.mjs.
//
// Usage: node spec/p3/mutants.mjs [name ...]   (quint on PATH)
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { checkMutants } from '../tools/mutants.mjs'

const here = dirname(fileURLToPath(import.meta.url))

// [name, what it breaks, text in p3.qnt, replacement, and 'init' if the
// bounded check alone must catch it too]
const MUTANTS = [
  ['one-scope', 'admission checks only the worktree scope, not the sibling caps',
    'def fits(o: int, est: int): bool = OP_SCOPES.get(o).forall(',
    'def fits(o: int, est: int): bool = Set("w").forall(', 'init'],
  ['holds-ignored', 'admission counts settled spend but not holds',
    'forall(sc => committed(sc) + est <= CAP.get(sc))',
    'forall(sc => s.latch.settled.get(sc) + est <= CAP.get(sc))', 'init'],
  ['estimate-ignored', 'admission checks what is committed but not the estimate',
    'forall(sc => committed(sc) + est <= CAP.get(sc))',
    'forall(sc => committed(sc) <= CAP.get(sc))', 'init'],
  ['strict-cap', 'admission refuses an estimate that exactly fills the cap',
    'forall(sc => committed(sc) + est <= CAP.get(sc))',
    'forall(sc => committed(sc) + est < CAP.get(sc))'],
  ['refusal-holds', 'a refused admission still holds its estimate',
    'val stage = if (fits(o, est)) "held" else "refused"',
    'val stage = "held"', 'init'],
  ['release-dispatched', 'a dispatched hold is released without a charge',
    '    s.ops.get(o).stage == "held",\n    s\' = moved(s, setStage(s.ops, o, "released"), s.now),',
    '    Set("held", "dispatched").contains(s.ops.get(o).stage),\n    s\' = moved(s, setStage(s.ops, o, "released"), s.now),', 'init'],
  ['settle-cut', 'a cut, unmetered response is settled instead of kept for a person',
    'if (s.ops.get(o).est == 0 or (complete and (metered or error)))',
    'if (true)'],
  ['keep-zero', 'a zero estimate is kept for a person instead of settled',
    'if (s.ops.get(o).est == 0 or (complete and (metered or error)))',
    'if (complete and (metered or error))'],
  ['crash-releases', 'a crash releases holds',
    '{ ...s.ops.get(o), stage: "unresolved" }',
    '{ ...s.ops.get(o), stage: "released" }', 'init'],
  ['reconcile-twice', 'a charged operation can be reconciled again',
    '    s.ops.get(o).stage == "unresolved",\n    s\' = charge(s, o, actual, "reconciled"),',
    '    Set("unresolved", "settled", "reconciled").contains(s.ops.get(o).stage),\n    s\' = charge(s, o, actual, "reconciled"),', 'init'],
  ['long-window', 'a settled charge keeps counting after its window',
    'now - op.at < WINDOW',
    'now - op.at <= WINDOW'],
  ['short-window', 'a settled charge stops counting before its window ends',
    'now - op.at < WINDOW',
    'now - op.at < WINDOW - 1'],
  ['holds-age', 'time passing releases holds kept for a person',
    "s' = moved(s, s.ops, s.now + 1),",
    "s' = moved(s, OPS.mapBy(o => if (s.ops.get(o).stage == \"unresolved\") { ...s.ops.get(o), stage: \"released\" } else s.ops.get(o)), s.now + 1),", 'init'],
]

await checkMutants({
  label: 'P3',
  path: join(here, 'p3.qnt'),
  mutants: MUTANTS,
  // The depth of the bounded check; p3.yml and spec/p3/README.md use the same.
  windowSteps: '5',
})
