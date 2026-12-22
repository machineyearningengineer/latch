#!/usr/bin/env node
// Mutation check for the P5 model (spec/p5/README.md, "Mutants"). The runner
// is spec/tools/mutants.mjs.
//
// Usage: node spec/p5/mutants.mjs [name ...]   (quint on PATH)
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { checkMutants } from '../tools/mutants.mjs'

const here = dirname(fileURLToPath(import.meta.url))

// [name, what it breaks, text in p5.qnt, replacement, bounded window (optional)]
const MUTANTS = [
  // Pairing and membership.
  ['no-grant', 'the host admits a key that paired with it before the provider granted it',
    'def member(k: int): bool = h.paired.contains(k) and h.grants.contains(k) and',
    'def member(k: int): bool = h.paired.contains(k) and'],
  ['no-pull-grants', 'a lost grant frame is never recovered',
    'grants: h.grants.union(p.granted),',
    ''],
  ['unrevoke', 'a late member grant re-admits a revoked key',
    'grants: if (h.revoked.contains(p.k)) h.grants else h.grants.union(Set(p.k)) }',
    'grants: h.grants.union(Set(p.k)), revoked: h.revoked.exclude(Set(p.k)) }'],
  ['no-sync', 'the host judges membership with its revocation log behind',
    'val current = h.up and synced and fresh',
    'val current = h.up and fresh'],
  ['no-welcome', 'the welcome on reconnect does not raise the head',
    'host: { ...h, up: true, head: max(h.head, s.provider.rev) }',
    'host: { ...h, up: true }'],
  ['old-heartbeat', 'a heartbeat naming a position behind the head still counts',
    '      else if (p.n < h.head) h\n',
    ''],
  ['no-fresh', 'the host judges membership without a fresh heartbeat (P1\'s bound)',
    'val current = h.up and synced and fresh',
    'val current = h.up and synced', 'initRemoval'],
  ['heartbeat-arrival', 'the host counts silence from a heartbeat\'s arrival, not its issue time',
    'lastHb: max(h.lastHb, p.t)',
    'lastHb: s.now', 'initRemoval'],
  // Replay and key rotation.
  ['no-replay', 'the host takes a frame whose sequence number it has seen',
    'val fresh2 = m.seq > h.lastSeq.get(k)',
    'val fresh2 = true'],
  ['logout-by-seq', 'a logout overtaken by the device\'s next frame is refused as a replay',
    '      else if (m.kind == "logout") "logout"\n',
    '      else if (m.kind == "logout" and fresh2) "logout"\n      else if (m.kind == "logout") "replay"\n'],
  ['logout-no-seq', 'a logout does not raise the key\'s last sequence number',
    'lastSeq: if (authed) h.lastSeq.set',
    'lastSeq: if (authed and m.kind != "logout") h.lastSeq.set'],
  ['delete-by-seq', 'a delete overtaken by the device\'s next frame is refused as a replay',
    'else if (m.kind != "delete" and not(fresh2)) "replay"',
    'else if (not(fresh2)) "replay"'],
  ['retry-jar', 'the extension resends a refused jar',
    'val retry = m.kind == "delete" and',
    'val retry = m.kind != "logout" and'],
  ['old-key', 'the host opens a jar sealed to a retired key',
    '      else if (m.kind == "jar" and m.hk != h.hk) "stale_host_key"\n',
    ''],
  // Stale copies and recipes.
  ['no-expiry', 'the host imports a jar older than the queue limit',
    '      else if (s.now - m.t > QMAX) "expired"\n',
    ''],
  ['no-recipe', 'the host imports a jar under a recipe version it lacks',
    '      else if (m.kind == "jar" and not(m.recipe)) "unknown_recipe"\n',
    ''],
  // Deletion tombstones.
  ['no-epoch', 'the host takes a frame made under an older site epoch',
    '      else if (m.epoch != h.epoch) "stale_epoch"\n',
    '', 'initStale'],
  ['stale-select', 'a select made before a deletion re-opens the site',
    'else if (m.epoch != h.epoch) "stale_epoch"',
    'else if (m.kind != "select" and m.epoch != h.epoch) "stale_epoch"'],
  ['delete-keeps-session', 'deleting the site leaves the synced session in the browser',
    'brw: if (DEVICES.contains(st.host.brw.src)) EMPTY else st.host.brw },',
    'brw: st.host.brw },'],
  // Logout propagation.
  ['logout-noclear', 'the host keeps the session from a device that logged out',
    'pure def clean(x: Slot, d: int, lo: int): Slot = if (loggedOut(x, d, lo)) EMPTY else x',
    'pure def clean(x: Slot, d: int, lo: int): Slot = x', 'initImporting'],
  ['logout-keeps-copy', 'a logout leaves the device\'s session in the previous copies',
    'host: { ...hh, jar: clean(hh.jar, d, lo), brw: clean(hh.brw, d, lo), prevJar: pj,\n        prevBrw: clean(hh.prevBrw, d, lo) },',
    'host: { ...hh, jar: clean(hh.jar, d, lo), brw: clean(hh.brw, d, lo) },'],
  ['logout-keeps-queue', 'the extension keeps a queued jar after the person logs out',
    'queue: if (dv.paired and dv.contacted) dv.queue.filter(q => q.kind != "jar").union(Set(m)) else dv.queue',
    'queue: if (dv.paired and dv.contacted) dv.queue.union(Set(m)) else dv.queue'],
  // Concurrent rotation and atomic replace.
  ['clobber', 'an import replaces a valid session the person did not ask to replace',
    '      else if (isValid(h.brw.tok) and not(m.replace)) "kept"\n',
    ''],
  ['concurrent-import', 'a second import starts while one is being checked',
    '      else if (h.checking and m.kind != "select") "busy"\n',
    ''],
  ['commit-always', 'the check commits an import the site no longer accepts',
    'val ok = isValid(h.brw.tok)',
    'val ok = true'],
  ['keep-backup', 'a commit keeps the previous copies',
    'host: { ...h, checking: false, prevJar: EMPTY, prevBrw: EMPTY },',
    'host: { ...h, checking: false },'],
  ['restart-keeps', 'a restart mid-import keeps the unchecked jar',
    'val st = if (h.checking) rollback(s) else s',
    'val st = { ...s, host: { ...h, checking: false } }', 'initImporting'],
  // The sync switch and offline devices.
  ['off-jar', 'the host imports a jar while sync is off',
    '      else if (m.kind != "delete" and not(h.syncOn)) "sync_off"\n',
    ''],
  ['off-restore', 'the host restores a stored jar while sync is off',
    'action restore: bool = all {\n    h.syncOn,\n',
    'action restore: bool = all {\n'],
  ['off-mid-import', 'turning sync off leaves an import in progress',
    'val st = if (not(on) and h.checking) rollback(s) else s',
    'val st = s'],
  ['lock-mid-import', 'the lock leaves an import in progress',
    'val undone = if (h.checking) rollback(s) else s',
    'val undone = s'],
  ['unlock', 'a config change turns sync on under the strict lock',
    'on implies not(h.locked),',
    'true,'],
  ['off-keeps-queue', 'the extension keeps queued jars after it learns sync is off',
    'q.kind != "jar" or (h.syncOn and q.hk == h.hk',
    'q.kind != "jar" or (q.hk == h.hk'],
  ['removed-keeps-queue', 'a removed device keeps its queue',
    '{ ...dv, paired: false, removed: true, selected: false, queue: Set() }',
    '{ ...dv, paired: false, removed: true, selected: false }'],
]

// The bounded windows' depth and step actions; spec/p5/README.md and p5.yml
// use the same.
checkMutants({
  label: 'P5',
  path: join(here, 'p5.qnt'),
  mutants: MUTANTS,
  windowSteps: '3',
  windowStep: { initRemoval: 'stepDevice1', initImporting: 'stepDevice1', initStale: 'stepDevice2' },
})
