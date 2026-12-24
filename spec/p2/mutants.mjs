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
const TODAY = [
  ['activate-keeps', 'the destination keeps a token it already holds',
    '...stored(s, "dst", s.sent), stage: "activated"',
    '...stored(s, "dst", if (s.latch.holds.get("dst") == NONE) s.sent else s.latch.holds.get("dst")), stage: "activated"'],
  ['ack-keeps', 'the source keeps its token after a confirmed move',
    '...stored(s, "src", NONE), stage: "idle"',
    '...s, stage: "idle"'],
  ['read-during-refresh', 'a move reads the token while a refresh is under way',
    '    not(s.refresh.get("src").on),\n', ''],
  ['refresh-during-move', 'the source refreshes while it moves the token',
    '    h == "src" implies s.stage == "idle",\n', ''],
  ['lose-deletes', 'the source deletes its token although the reply was lost',
    '...s, stage: "idle", lost: true',
    '...stored(s, "src", NONE), stage: "idle", lost: true'],
  ['drop-arrives', 'a lost request still reaches the destination',
    "    s.stage == \"read\",\n    s' = { ...s, stage: \"idle\" },",
    "    s.stage == \"read\",\n    s' = { ...stored(s, \"dst\", s.sent), stage: \"idle\" },"],
  ['store-overwrites', 'a refresh stores its token although the stored one changed',
    'if (r.got != NONE and not(r.changed)) r.got',
    'if (r.got != NONE) r.got'],
  ['refusal-deletes', 'a refused refresh deletes the stored token',
    'if (r.got != NONE and not(r.changed)) r.got',
    'if (not(r.changed)) r.got'],
  ['no-rotation', 'the provider accepts a retired token',
    'val good = s.latch.holds.get(h) == s.latch.newest',
    'val good = s.latch.holds.get(h) != NONE'],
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

checkMutants({ label: 'P2', path: join(here, 'p2.qnt'), mutants: TODAY })
checkMutants({ label: 'P2 fenced', path: join(here, 'p2_fenced.qnt'), mutants: FENCED })
