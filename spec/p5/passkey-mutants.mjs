#!/usr/bin/env node
// Mutation check for the agent passkey model (spec/p5/README.md, "Agent
// passkey"). The runner is spec/tools/mutants.mjs.
//
// Usage: node spec/p5/passkey-mutants.mjs [name ...]   (quint on PATH)
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { checkMutants } from '../tools/mutants.mjs'

const here = dirname(fileURLToPath(import.meta.url))

// [name, what it breaks, text in passkey.qnt, replacement, bounded window (optional)]
const MUTANTS = [
  ['unbound-permit', 'the authenticator signs a ceremony for any challenge while loaded',
    '      c.ch == s.permitCh,\n',
    '', 'init'],
  ['late-remove', 'the credential stays loaded after it signs, until Relay sees the event',
    '        loaded: false,\n        asserts:',
    '        asserts:', 'init'],
  ['rearm-after-crash', 'an approval armed before a crash is armed again',
    '      x.st == "open",',
    '      (x.st == "open" or x.st == "armed"),', 'init'],
  ['counter-not-reserved', 'arming does not reserve the counter durably, so a crash reuses it',
    '        stored: s.stored + 1,\n',
    ''],
  ['arm-expired', 'an expired approval is armed',
    '      s.now < x.exp,\n',
    ''],
  ['tick-no-disarm', 'expiry does not disarm',
    "      s' = if (s.armedAp != NONE and st.now >= s.ap.get(s.armedAp).exp) disarm(st) else st,",
    "      s' = st,"],
  ['revoke-keeps-loaded', 'a revoke leaves the credential loaded',
    'val st = disarm({ ...s, revoked: true })',
    'val st = { ...s, revoked: true }'],
  ['crash-keeps-loaded', 'a crash leaves the credential loaded without its approval',
    "    s' = { ...s, loaded: false, permitCh: NONE, armedAp: NONE, pending: Set(),",
    "    s' = { ...s, armedAp: NONE, pending: Set(),"],
  ['cancel-keeps-loaded', 'a cancelled ceremony leaves the credential loaded',
    "      s' = if (s.loaded and s.cer.get(i).ch == s.permitCh) disarm(st) else st,",
    "      s' = st,"],
  ['two-armed', 'a second approval is armed while one is',
    '      s.armedAp == NONE,\n',
    ''],
  ['arm-at-expiry', 'an approval is armed at the instant it expires',
    '      s.now < x.exp,',
    '      s.now <= x.exp,', 'init'],
  ['tick-late-disarm', 'the tick that reaches the expiry leaves the credential loaded',
    'st.now >= s.ap.get(s.armedAp).exp',
    'st.now > s.ap.get(s.armedAp).exp', 'init'],
  ['arm-no-ceremony', 'Relay arms without a live ceremony',
    '      s.cer.get(i).live,\n      s.cer.get(i).ch == x.ch,\n',
    '      s.cer.get(i).ch == x.ch,\n'],
  ['arm-other-challenge', 'Relay arms for a ceremony with another challenge',
    '      s.cer.get(i).ch == x.ch,\n',
    ''],
  ['event-unloads-any', 'a late event for one approval unloads the credential armed for another',
    '      loaded: if (s.armedAp == a) false else s.loaded,',
    '      loaded: false,'],
  ['crash-renews', 'a crash renews open approvals from the time of the crash',
    '      cer: CERS.mapBy(_ => { ch: 0, live: false }) },',
    '      cer: CERS.mapBy(_ => { ch: 0, live: false }),\n      ap: APPROVALS.mapBy(a => if (s.ap.get(a).st == "open") { ...s.ap.get(a), exp: s.now + TTL } else s.ap.get(a)) },'],
  ['crash-reopens', 'a crash before the assertion reopens the armed approval',
    '      cer: CERS.mapBy(_ => { ch: 0, live: false }) },',
    '      cer: CERS.mapBy(_ => { ch: 0, live: false }),\n      ap: APPROVALS.mapBy(a => if (a == s.armedAp and not(s.pending.contains(a))) { ...s.ap.get(a), st: "open" } else s.ap.get(a)) },'],
]

// The bounded check's depth; spec/p5/README.md and p5.yml use the same.
await checkMutants({
  label: 'Passkey',
  path: join(here, 'passkey.qnt'),
  mutants: MUTANTS,
  windowSteps: '8',
})
