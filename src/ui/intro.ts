import { NIST } from '../nist/fixtures'
import { DRAND } from '../drand/fixtures'
import { el, glossary, panel } from './dom'

export function mountIntro(host: HTMLElement): void {
  const sec = panel('intro', 'What is a randomness beacon?')
  sec.append(
    el(
      'p',
      {},
      'A randomness beacon publishes a fresh random number on a fixed schedule, for anyone to use: picking audit samples, drawing lottery winners, choosing who serves on a committee. Participants can compare the published value for the same round even if they receive it at different times.',
    ),
    el(
      'p',
      {},
      'The hard part is trust. Could the operator have known the number early, or picked one that suited them? This lab checks two beacons in service today using their real published outputs: NIST’s, run by one government lab, and drand’s, run jointly by a group of organisations called the League of Entropy. You re-run every check they allow, break each check on purpose, and find where checking stops.',
    ),
    el(
      'nav',
      { class: 'actnav', 'aria-label': 'Acts' },
      el(
        'ol',
        {},
        ...[
          ['guided', 'The 90-second experiment'],
          ['act1', 'Recompute a NIST pulse'],
          ['act2', 'Walk the chain, then rewrite history'],
          ['act3', 'Skip from a month ago to now'],
          ['finding', 'Live deployment finding'],
          ['act4', 'Who vouches for the pulse?'],
          ['act5', 'Verify a drand round'],
          ['act6', 'Why a threshold makes the output unique'],
          ['properties', 'What you can and cannot check'],
        ].map(([id, t]) => el('li', {}, el('a', { href: `#${id}`, text: t }))),
      ),
    ),
    glossary([
      ['Pulse / round', 'One published output: NIST emits a pulse every 60 seconds; drand’s quicknet emits a round every 3 seconds, its default chain every 30.'],
      ['Hash chain', 'Each pulse links to the previous pulse’s output hash. Check those links against an independently trusted anchor to detect changes.'],
      ['Precommitment', 'The operator chooses the next pulse’s local random input and publishes its hash before revealing the input. The hash binds that input. The complete output also depends on the other fields and signature.'],
      ['Threshold signature', 'A signature that needs any t of n key-share holders to cooperate. Fewer than t learn nothing and can produce nothing.'],
      ['Pairing', 'A map on the BLS12-381 curve that lets anyone check a BLS signature with one equation, using only the public key.'],
    ]),
    el(
      'p',
      { class: 'muted' },
      `Data: ${new Set([...NIST.recent, ...NIST.preRotation, NIST.rotation, ...NIST.skiplist.pulses].map((p) => p.pulseIndex)).size} real NIST pulses captured ${NIST.fetchedAt.slice(0, 10)}, and ${DRAND.default.genesisRounds.length + DRAND.default.recentRounds.length + DRAND.quicknet.rounds.length} real drand rounds captured ${DRAND.fetchedAt.slice(0, 10)}. The page makes no network requests.`,
    ),
  )
  host.appendChild(sec)
}
