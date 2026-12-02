/**
 * Live deployment finding — the 2026-09-03 key rotation, as a card beside
 * Act 4. Every row is computed from the newest pinned pulse by the same
 * verifiers the acts use; the dates come from the fixtures. The wording is
 * deliberately narrow: origin cannot be verified against the certificate the
 * pulse NAMES. It does not say the beacon is compromised.
 */
import { parseCertificate } from '../core/der'
import { certFor, NIST } from '../nist/fixtures'
import type { Pulse } from '../nist/types'
import { checkCertificateId, checkOutputValue, checkPrecommitment, checkPreviousLink, checkSignature } from '../nist/verify'
import { el } from './dom'
import { tag } from './verdict'

export async function mountFinding(host: HTMLElement): Promise<void> {
  const latest = NIST.recent.at(-1) as Pulse
  const prev = NIST.recent.at(-2) as Pulse
  const pem = certFor(latest)
  const own = checkOutputValue(latest)
  const link = checkPreviousLink(prev, latest)
  const pc = checkPrecommitment(prev, latest)
  const cid = pem ? checkCertificateId(latest, pem) : null
  const sig = await checkSignature(latest, pem)
  const keyBits = pem ? parseCertificate(pem).modulusBits : 0

  const row = (label: string, check: string, ok: boolean, code?: string) =>
    el('tr', {}, el('th', { scope: 'row', text: label }), el('td', {}, tag(check, ok, 'passes', 'fails', code)))

  const card = el(
    'section',
    { class: 'finding', id: 'finding', 'aria-labelledby': 'finding-h', 'data-claim': 'live-finding' },
    el('h2', { id: 'finding-h', text: 'NIST certificate finding, October 2026' }),
    el(
      'p',
      { class: 'meta' },
      `Observed: ${NIST.rotation.timeStamp.slice(0, 10)} (NIST pulse #${NIST.rotation.pulseIndex}, statusCode ${NIST.rotation.statusCode}). Rechecked: ${NIST.fetchedAt.slice(0, 10)} on pulse #${latest.pulseIndex}.`,
    ),
    el(
      'table',
      { class: 'finding-table' },
      el('caption', { class: 'sr-only', text: 'Checks on the newest pinned NIST pulse' }),
      el(
        'tbody',
        {},
        row('Pulse hash', 'f-output', own.ok, own.code),
        row('Hash-chain link', 'f-link', link.ok, link.code),
        row('Precommitment', 'f-precommit', pc.ok, pc.code),
        row('Named certificate', 'f-certid', cid?.ok ?? false, cid?.code),
        row('Signature verification', 'f-sig', sig.ok, sig.code),
      ),
    ),
    el(
      'p',
      {},
      el('strong', { text: 'Why: ' }),
      `the signature is ${sig.sigBits} bits; the RSA modulus in the certificate the pulse names is ${keyBits} bits.`,
    ),
    el(
      'p',
      { class: 'finding-claim', 'data-claim': 'finding-claim' },
      sig.ok
        ? 'Origin verifies against the certificate the pulse names.'
        : 'Origin cannot be verified against the certificate the pulse names. That is a statement about what a verifier can check, not a claim that the beacon is compromised.',
    ),
    el('p', {}, 'In its ',
      el('a', { href: 'https://csrc.nist.gov/projects/interoperable-randomness-beacons/beacon-20', text: 'October 23, 2026 notice' }),
      ', NIST identified an incorrect certificate reference for Chain 2 pulses 1,925,734–1,996,050 inclusive. NIST says their signatures verify under the certificate introduced at pulse 1,996,051. The check above uses the certificate originally named in the pinned pulse.'),
    el('p', {}, 'On November 24, 2026, the signature on ',
      el('a', { href: 'https://beacon.nist.gov/beacon/2.0/chain/2/pulse/2042187', text: 'NIST pulse #2042187' }),
      ' verified using its named 4096-bit RSA key. The table above uses the October snapshot.'),
    el('p', { class: 'muted' }, 'The weekly check verifies the newest pulse against its named certificate.'),
  )
  host.appendChild(card)
}
