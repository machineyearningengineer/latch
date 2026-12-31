#!/usr/bin/env node
// Mutation check for the P2 models (spec/p2/README.md, "Mutants"). The runner
// is spec/tools/mutants.mjs.
//
// Usage: node spec/p2/mutants.mjs [name ...]   (quint on PATH)
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { checkMutants } from '../tools/mutants.mjs'

const here = dirname(fileURLToPath(import.meta.url))

// [name, what it breaks, text in the model, replacement]
const LATCH = [
  ['no-fence', 'the source keeps its authority to refresh while it moves the token',
    '...s.keeps(h, NONE, token, id),', '...s.keeps(h, token, token, id),'],
  ['send-during-refresh', 'a move takes the token while a refresh is under way',
    '    s.refresh.get(h) == NONE,\n    val again', '    val again'],
  ['new-id', 'a repeated move offers the token under a new ID',
    "    val again = s.latch.fenced.get(h) != NONE\n    val token = s.latch.holds.get(h)",
    "    val again = false\n    val token = if (s.latch.fenced.get(h) != NONE) s.latch.fenced.get(h) else s.latch.holds.get(h)"],
  ['takes-again', 'the destination takes an offer again that it had taken',
    'if (t.decided == "open") decide(st.keeps(other', 'if (t.decided != "refused") decide(st.keeps(other'],
  ['takes-refused', 'the destination takes an offer it has refused',
    'if (t.decided == "open") decide(st.keeps(other', 'if (t.decided != "took") decide(st.keeps(other'],
  ['took-unrecorded', 'the destination takes a token without recording it',
    't.token, NONE, NONE), id, "took")', 't.token, NONE, NONE), id, "open")'],
  ['keeps-own-fence', 'a token that comes back leaves the older fence in place',
    'decide(st.keeps(other(t.from), t.token, NONE, NONE), id, "took")',
    'decide(st.keeps(other(t.from), t.token, st.latch.fenced.get(other(t.from)), st.fence.get(other(t.from))), id, "took")'],
  ['cancel-wins', 'the Hub refuses a transfer it had taken',
    'if (open) decide(s, s.id, "refused") else s', 'decide(s, s.id, "refused")'],
  ['cancel-unrecorded', 'the source gets its token back, and the Hub does not record that',
    'if (open) decide(s, s.id, "refused") else s',
    'if (open) s.keeps(s.transfers.get(s.id).from, s.latch.fenced.get(s.transfers.get(s.id).from), NONE, NONE) else s'],
  ['give-up-unfences', 'the source that gets no answer uses its token again',
    "    s' = { ...s, stage: \"idle\" },\n  }\n\n  action arriveR",
    "    s' = { ...s.keeps(s.transfers.get(s.id).from, s.latch.fenced.get(s.transfers.get(s.id).from), NONE, NONE), stage: \"idle\" },\n  }\n\n  action arriveR"],
  ['give-up-deletes', 'the source that gets no answer deletes its token',
    "    s' = { ...s, stage: \"idle\" },\n  }\n\n  action arriveR",
    "    s' = { ...s.keeps(s.transfers.get(s.id).from, NONE, NONE, NONE), stage: \"idle\" },\n  }\n\n  action arriveR"],
]

const FENCED = [
  ['no-fence', 'the source keeps its authority to refresh while it moves the token',
    '{ role: "fenced", token: token, transfer: id }',
    '{ role: "active", token: token, transfer: id }'],
  ['fenced-refreshes', 'a fenced copy may be refreshed',
    '    s.copies.get(h).role == "active",\n    s.refresh.get(h) == NONE,\n    s.newest < MAX_TOKEN,',
    '    s.copies.get(h).role != "none",\n    s.refresh.get(h) == NONE,\n    s.newest < MAX_TOKEN,'],
  ['begin-during-refresh', 'a move begins while a refresh is under way',
    '    s.refresh.get(h) == NONE,\n    s.begun < MAX_TRANSFERS,',
    '    s.begun < MAX_TRANSFERS,'],
  ['no-ids', 'the destination takes every offer, also one it has decided',
    "s' = if (t.decided == \"open\") {",
    "s' = if (t.decided != \"refused\") {"],
  ['late-offer', 'the destination takes an offer it has refused',
    "s' = if (t.decided == \"open\") {",
    "s' = if (t.decided != \"took\") {"],
  ['cancel-wins', 'a cancel overturns a transfer that was taken',
    'decided: if (t.decided == "open") "refused" else t.decided',
    'decided: "refused"'],
  ['cancel-unrecorded', 'the destination answers a cancel without recording it',
    'decided: if (t.decided == "open") "refused" else t.decided',
    'decided: t.decided'],
  ['give-up', 'the source takes its authority back without an answer',
    '      t.answered,\n', ''],
  ['any-answer', 'the source settles its transfer by the answer to another',
    '      copy.role == "fenced",\n      copy.transfer == id,\n      s\' = { ...s, copies',
    '      copy.role == "fenced",\n      s\' = { ...s, copies'],
]

await checkMutants({ label: 'P2', path: join(here, 'p2.qnt'), mutants: LATCH })
await checkMutants({ label: 'P2 fenced', path: join(here, 'p2_fenced.qnt'), mutants: FENCED })
