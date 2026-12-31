# Pulse Chain

**NIST Beacon 2.0 · NISTIR 8213 · drand threshold BLS**

Recompute real NIST Randomness Beacon pulses byte by byte, walk their SHA-512 hash chain and skiplist, verify real drand League of Entropy rounds with a BLS12-381 pairing, and find the one thing no check can tell you: whether the operator knew the number first.

> Not production crypto — a teaching demo. To consume a beacon, use the operator's maintained client and pin its keys.

## What It Is

A randomness beacon publishes a fresh random value on a schedule for anyone to use: audit sampling, lotteries, committee selection. This lab verifies two that are in service, using their own published outputs, pinned in the repository:

- **NIST Randomness Beacon 2.0** (chain 2, one pulse per minute), specified by NISTIR 8213 (Draft, May 2019). Each pulse's `outputValue` is SHA-512 over a byte serialization of nineteen fields plus an RSA PKCS #1 v1.5 / SHA-512 signature. Pulses link to the previous pulse and to the first published pulse in the previous pulse’s UTC hour, day, month and year (the distinction matters at rollovers and after gaps), and each pulse publishes `precommitmentValue = SHA-512(next localRandomValue)`.
- **drand** (League of Entropy): the `default` chain (`pedersen-bls-chained`: public key on G1, signatures on G2, message `SHA-256(previous_signature ‖ uint64_be(round))`) and `quicknet` (`bls-unchained-g1-rfc9380`: signatures on G1, message `SHA-256(uint64_be(round))`). Randomness is `SHA-256(signature)`. Distributed key generation gives each member a share. Signing a round requires a quorum.

**Security model.** A beacon is judged on four properties: unpredictability, signature output uniqueness, public verifiability and liveness. A hash path checks consistency with trusted evidence. A signature checks integrity and origin under a trusted verification key. NIST’s precommitment shows the engine already held the next `localRandomValue`. The commitment does not establish when it knew the complete `outputValue`.

**What this lab measured, rather than assumed.** It tested every serialization variant against 56 real pulses:

| Question | NISTIR 8213 draft text | What `beacon.nist.gov` computes |
|---|---|---|
| Length prefix of strings and hashes | 8-byte `uint64` (eq. 4) | **4 bytes** |
| `external.statusCode` | `uint64` (Algorithm 2, line 11) | **4 bytes** |
| `outputValue` preimage | signature serialized with its length | **raw 512-byte signature, no prefix** |
| `certificateId` | hash of the PEM file (§4.8.2) | **SHA-512 of the certificate's DER bytes** |

The draft-text reading reproduces **none** of the 56 pulses. `src/nist/nist.test.ts` pins each row as a regression test.

**A dated finding (captured 2026-10-01).** NIST rotated its signing certificate at pulse 1925734 (2026-09-03 21:08 UTC). That pulse self-reports `statusCode 6` (a gap plus a certificate change) after 10 missing pulses. The post-rotation pulses in the October 1 snapshot carry a 4096-bit signature, while the certificate their `certificateId` names (`CN=engine.beacon.nist.gov`, valid 2026-09-03 to 2027-03-20) has a 2048-bit key. Those signatures cannot be verified against the certificate they name, though every hash, link and precommitment still checks. Pulse 1925733, the last under the previous 4096-bit certificate, verifies completely. On November 24, 2026, [pulse 2042187](https://beacon.nist.gov/beacon/2.0/chain/2/pulse/2042187) and [pulse 2042257](https://beacon.nist.gov/beacon/2.0/chain/2/pulse/2042257) both verified with the 4096-bit key in their named certificate. In its [October 23, 2026 notice](https://csrc.nist.gov/projects/interoperable-randomness-beacons/beacon-20), NIST identified a wrong certificate reference in Chain 2 pulses 1,925,734–1,996,050 inclusive and designated the certificate introduced at pulse 1,996,051 for verification. The original reference remains distinct from the key that can verify the unchanged signed bytes. The weekly checker verifies the newest pulse against its named certificate.

**Real vs simulated.** Every pulse, certificate and round is real and unmodified, and every check is real cryptography: SHA-512 and SHA-256 from `@noble/hashes`; RSA through WebCrypto plus a hand-rolled `s^e mod n` recovery so the padding can be shown; BLS12-381 hash-to-curve and pairings from `@noble/curves`. Act 6's threshold beacon is real BLS arithmetic with simulated signers and a **trusted dealer**. drand itself uses distributed key generation.

**What it does not prove.** It does not show that NIST did not know or choose a value, or that fewer than the threshold of drand members colluded. It does not validate the certificate's own signature or its chain to a CA, NIST's hardware or entropy sources, drand's key ceremony, or the `external.value` field, which is all zeros in every pinned pulse.

## Exhibits

0. **Guided experiment (about 90 seconds).** The newcomer's route, above the acts: *Can a random number be cryptographically verified — and still not be fair?* Verify pulse 1925733 on five real checks, flip one bit and watch the three checks that cover it fail, restore it to reach the climax ("Verified — NIST already held the local random input. Nothing failed. That is the lesson."), then pick operators for a 3-of-5 threshold signer and see two different quorums print one signature while two operators print none. "Want to see what actually happened?" opens the shares, Lagrange coefficients and pairing check. It ends with four sentences: the signature check needs a trusted key, the hash chain needs an independently trusted anchor, the checks cannot show when the operator knew the complete output, and threshold signing changes who must be trusted.
1. **Recompute a NIST pulse.** A byte map of the nineteen serialized fields with offsets and length prefixes, and the published vs recomputed `outputValue` compared digit by digit. Break it two ways: switch to the draft's 8-byte prefixes, or flip one bit of `localRandomValue`.
2. **Walk the chain, then rewrite history.** Eight consecutive signed pulses with four independent checks per row (self-hash, previous link, precommitment, RSA signature). Rewrite one pulse the way a forger without NIST's key would: change it and re-hash it. Three different checks catch it.
3. **Skip from a month ago to now.** A 33-pulse skiplist (NISTIR 8213 Algorithm 6) from pulse 1925733 to 1965616, spanning 39,884 pulses, mostly by `day` links. Remove any pulse and the path breaks at exactly that hop.
4. **Who vouches for the pulse?** Certificate ID, RSA signature (opened by hand to its `00 01 FF…FF 00 ‖ DigestInfo ‖ H` block), precommitment. Pulse 1925733 passes everything and is the negative-claim exhibit: **VERIFIED — NIST ALREADY HELD THE LOCAL INPUT**. Post-rotation pulses show the signature/key size mismatch.
5. **Verify a drand round.** The message bytes, hash-to-curve with the right DST, both sides of the pairing equation compared, randomness against the value drand's v1 API published, and separate checks for round 1 against the pinned genesis seed and for individual links between adjacent pinned rounds. The snapshot has a gap between its early and recent rounds. Break it by claiming the next round or substituting a wrong previous signature.
6. **Why a threshold makes the output unique.** A 3-of-5 BLS beacon. Choose which signers respond, combine partials by Lagrange interpolation in the exponent, and see every quorum produce the same signature for the fixed key and exact message while two signers produce nothing valid. This does not guarantee that a quorum publishes on time.
- **Live deployment finding.** A card beside Act 4 that recomputes the 2026-09-03 rotation finding from the newest pinned pulse: hash, link, precommitment and named certificate pass, and signature verification fails (4096-bit signature, 2048-bit modulus). It is worded narrowly: origin cannot be verified against the certificate the pulse names, which is not a claim that the beacon is compromised.
7. **What you can and cannot check, side by side.** Tamper evidence plus the four properties, NIST vs drand, as the closing summary. Cells that depend on a check are computed from that check, and each links to the experiment that shows it.

## When to Use It

- To learn what a public randomness beacon's outputs can and cannot prove, before relying on one.
- To check your own NIST Beacon 2.0 verifier against real pulses: 4-byte prefixes, 4-byte `external.statusCode`, raw signature in the output hash, DER for `certificateId`.
- To compare a single-operator beacon with a threshold beacon property by property.
- **Do NOT** use this code to consume a beacon in production. It has no network client, no key pinning or rotation handling, and no certificate-chain validation.
- **Do NOT** treat a verified NIST pulse as unpredictable to NIST, or as fit for any use where the operator is an adversary (Act 4).

## Live Demo

**https://systemslibrarian.github.io/crypto-lab-pulse-chain/**

Recompute and tamper with real pulses, verify and break drand rounds, operate a toy threshold beacon, and compare the two beacons on four properties. The page makes no network requests; all data is pinned.

## What Can Go Wrong

- **Trusting the spec text over the deployment.** A verifier written from NISTIR 8213's prose (8-byte lengths, `uint64` external status, PEM-hashed `certificateId`) rejects every real pulse. This lab only found the deployed layout by testing variants against published values.
- **Hash chain mistaken for authenticity.** Anyone can extend or re-hash a chain. Use an independently trusted anchor for the history and a trusted verification key to establish origin. For example, and the signatures in the pinned post-rotation sample fail verification against the named certificate.
- **Skiplist without self-hashes.** Algorithm 6 checks only the links between entries. A path whose pulses do not each hash to their own `outputValue` proves nothing, so the lab checks both.
- **Operator foreknowledge.** NIST's engine holds each value before release. The precommitment stops it changing its mind after committing; it does not stop it choosing what to commit, or skipping a pulse.
- **Mixing drand schemes.** Using the wrong DST, group, or chained/unchained message format makes valid rounds fail, or makes a verifier accept a round under the wrong chain. Act 5 and the unit tests exercise each.
- **v2 drand responses omit `randomness`.** Deriving it as `SHA-256(signature)` is correct, but there is then nothing published to compare against. This lab keeps the v1 value for that comparison.
- **Threshold collusion.** If at least t drand members collude they can compute rounds early; the signature stays unique for the fixed key and exact message. A quorum can also withhold it, affecting liveness.

## Real-World Usage

- **NIST Randomness Beacon** (`beacon.nist.gov`), Version 2.0 Beta, described in NISTIR 8213 (Draft); used for public demonstrations of verifiable randomness and as one input in combined-beacon designs.
- **drand / League of Entropy** (`api.drand.sh`): `default` since 2020, `quicknet` since 2023. Used for timelock encryption (tlock), leader election, and on-chain randomness.

## How to Run Locally

```sh
npm ci
npm run dev          # http://localhost:5173/crypto-lab-pulse-chain/
npm test             # Vitest: unit tests and KATs
npm run build        # both typechecks, then vite build
npx playwright install chromium   # never --with-deps
npm run test:a11y    # every Playwright spec: WCAG gate + claims suite
npm run mutate       # mutation runner (slow; ~10 min)
node scripts/live-check.mjs       # ask the live beacons whether the pinned facts still hold
```

The Playwright preview runs on port **4717**. If your machine's pre-installed Chromium differs from the pinned Playwright build, set `PW_CHROMIUM=/path/to/chrome`; CI never sets it.

## Build & Verify

| Suite | Count | What it checks |
|---|---|---|
| Vitest (`npm test`) | **52 tests** | 56 real NIST pulses under both layouts, 2 certificates, RSA verify and recovery, hash chain, precommitment, skiplist; 13 real drand rounds by pairing and randomness; threshold toy; byte and DER helpers |
| Spec KATs | 7 vectors | RFC 9380 Appendix J.9.1 hash-to-G1 (5), FIPS 180-4 SHA-512 and SHA-256 "abc" (2), in `src/fixtures/kat.json` |
| Claims suite (`e2e/claims.spec.ts`) | **33 tests** | Headline values re-derived in Node by an independent route; every failure code reached through its control; retirement and a no-op guard; the §4.1d negative claim |
| a11y gate (`e2e/a11y.spec.ts`) | 2 tests (1280px and 380px), 31 scanned states each | axe WCAG 2.1 A/AA (violations and incomplete), arithmetic text contrast, non-text contrast (empty baseline), reflow at 380px, keyboard-reachable scrollers, no invisible focus targets |
| Mutation runner (`npm run mutate`) | **16 mutations, 16 killed** | Concrete patches with owning tests; a kill requires the owner to pass unmutated in the same run, the patch to apply, the bundle hash to move, and the mutant to build |

Fixtures: `src/fixtures/nist.json` (captured from `beacon.nist.gov` on 2026-10-01), `src/fixtures/drand.json` (captured from `api.drand.sh` on 2026-10-01, with each round's v1 `randomness`), `src/fixtures/kat.json`. Nothing in them is computed by the lab.

The e2e directory has its own `tsconfig.e2e.json`. The gate files are copied from `crypto-lab-schnorr-forge`, which is written without `noUncheckedIndexedAccess`, and the lab's own source keeps that stricter setting. `npm run build` typechecks both.

CI (`.github/workflows/`): `deploy.yml` runs unit tests and builds on supported Node 22/24, then every Playwright spec before deploying, and gates and auto-merges non-major grouped Dependabot bumps. Major bumps stay open for human review. `mutation.yml` runs the mutation runner on changes to `src/`, `e2e/` or the runner itself. `live-check.yml` runs the drift check weekly.

## Performance

A BLS12-381 pairing in pure JavaScript takes tens of milliseconds, and Act 5 computes two per verification. Act 6 deals five G2 key shares and verifies each partial on demand. RSA verification goes through WebCrypto and is asynchronous, so Acts 2 and 4 render when their verifications resolve. The page marks `#exhibits[data-ready]` once all of them have.

## Curve status · Dec 2026

Reviewed **31 December 2026**. **OFFICIAL ACTION:** on 30 December 2026, ODNI, ONCD, NSA, CISA and NIST put **pairing-based cryptography** in the group to mitigate immediately, as part of the move to post-quantum cryptography. This lab computes pairings on BLS12-381, so that group includes it. The statement does not name BLS12-381, and it publishes no attack, cost, or security level. [Joint statement](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography) · [dated notice and sources](https://github.com/systemslibrarian/crypto-lab/blob/main/docs/curve-status-2026-12.md)

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Beacon format draft.** John Kelsey, Luís T. A. N. Brandão, Rene Peralta, Harold Booth. A Reference for Randomness Beacons: Format and Protocol Version 2. NISTIR 8213, initial public draft, May 2019. [doi:10.6028/NIST.IR.8213-draft](https://doi.org/10.6028/NIST.IR.8213-draft). Draft reference for the pulse format. The lab documents differences between this draft text and its pinned deployment bytes.
- **SHA-256 and SHA-512.** National Institute of Standards and Technology (US). Secure Hash Standard (SHS). FIPS 180-4, NIST, 2015. [doi:10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4). Defines the SHA-256 and SHA-512 digests used by the beacon checks.
- **RSA signature encoding.** K. Moriarty (editor), B. Kaliski, J. Jonsson, A. Rusch. PKCS #1: RSA Cryptography Specifications Version 2.2. RFC 8017, RFC Editor, 2016. [doi:10.17487/RFC8017](https://doi.org/10.17487/RFC8017). Defines the PKCS #1 v1.5 signature encoding checked by the NIST pulse verifier.
- **Original BLS signatures.** Dan Boneh, Ben Lynn, Hovav Shacham. Short Signatures from the Weil Pairing. Advances in Cryptology — ASIACRYPT 2001, LNCS 2248, pp. 514–532, 2001. [doi:10.1007/3-540-45682-1_30](https://doi.org/10.1007/3-540-45682-1_30). The paper that introduced BLS short signatures from a pairing. Every drand round in Act 5 and the group signature of Act 6 is a BLS signature on the BLS12-381 curve, checked with a pairing equation.
- **drand hash-to-curve.** A. Faz-Hernandez, S. Scott, N. Sullivan, R. S. Wahby, C. A. Wood. Hashing to Elliptic Curves. RFC 9380, RFC Editor, 2023. [doi:10.17487/RFC9380](https://doi.org/10.17487/RFC9380). Reference for the hash-to-curve operations; the lab records the chain-specific messages and domain-separation tags separately.
- **Threshold BLS under adaptive corruption.** Renas Bacho, Julian Loss. On the Adaptive Security of the Threshold BLS Signature Scheme. ACM CCS 2022, pp. 193–207, 2022. [doi:10.1145/3548606.3560656](https://doi.org/10.1145/3548606.3560656). Explains why unique threshold signatures suit distributed coin flipping, and proves Boldyreva’s threshold BLS scheme unforgeable against t adaptive corruptions given a distributed key generation with a property it defines. Act 6 shows the uniqueness with a trusted dealer in place of that key generation.
- **Manipulating a randomness beacon.** Ábel Nagy, János Tapolcai, István András Seres, Bence Ladóczki. Forking the RANDAO: Manipulating Ethereum’s Distributed Randomness Beacon. ACM CCS 2025, pp. 873–887, 2025. [doi:10.1145/3719027.3744852](https://doi.org/10.1145/3719027.3744852). Analyses how validators manipulate Ethereum’s RANDAO beacon by leaving blocks out of the chain, either withholding their own or, in the new forking attack, forking out an honest proposer’s. Manipulation by leaving an output out is also the limit the lab’s closing comparison names for NIST, whose precommitment does not stop the operator from skipping a pulse.
- **Survey of public randomness.** Alireza Kavousi, Zhipeng Wang, Philipp Jovanovic. SoK: Public Randomness. IEEE European Symposium on Security and Privacy (EuroS&P) 2024, pp. 216–234, 2024. [doi:10.1109/eurosp60621.2024.00020](https://doi.org/10.1109/eurosp60621.2024.00020). Systematizes protocols that generate public randomness in a distributed way, with a focus on the cryptographic tools that make the output publicly verifiable. Wider context for the closing comparison of a single-operator beacon with a threshold one.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`, and the related demos below share `src/related.json`. Run `npm run reading:write` after editing either; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records DOI, edition and byline metadata, including the NISTIR draft’s Crossref discrepancies. Existing deployment findings and their review dates are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Beacon Lock](https://systemslibrarian.github.io/crypto-lab-beacon-lock/)
- [Icy DVRF](https://systemslibrarian.github.io/crypto-lab-icy-dvrf/)
- [DKG Gate](https://systemslibrarian.github.io/crypto-lab-dkg-gate/)
- [VRF Gate](https://systemslibrarian.github.io/crypto-lab-vrf-gate/)
- [Pairing Gate](https://systemslibrarian.github.io/crypto-lab-pairing-gate/)
- [PKI Chain](https://systemslibrarian.github.io/crypto-lab-pki-chain/)

<!-- END GENERATED RELATED DEMOS -->

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
