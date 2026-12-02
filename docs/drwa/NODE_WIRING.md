# DRWA node lifecycle wiring — F1, initial synthetic qualification

## Owner decisions — 1 December 2026 (entries 154–157)

The options below supersede the earlier recommendations and open-choice
wording in this document. Bundle decisions are for the independently pinned
synthetic localnet profile only; they are not production values or permission
to use a native route. The earlier inventory records what was available before
the experimental implementations.

| Decision | Current implementation and boundary |
|---|---|
| Q8a A/A | Keep CEB epoch and metachain zero count/explicit empty root at the exact transition for the synthetic profile. |
| Q8b A | Fixed setup-control inventory now reads the exact seven carrier identities, terminal funding and independent canonical all-target phase commitments (including consumed phase parent receipts). OPEN replication has its own bound canonical phase and independent destination receipt, reserved in the initiating journal; `VerifyOpenControlCompletion` checks all-target application plus terminal funding. The completion observer also requires the same origin inventory gate after restart. SP2-54 now has a contiguous native-store history reader and canonical per-target observations in its experimental composition, but native ingress remains refused under Q54.3–5. The administrative/value historical owners and native shard quiescence also remain missing. |
| Q9 B fallback | The bounded separate SETUP_ADMIN_ACK phase, exact current binding and re-read of the admin fence follow B. C is not selected because listed-role reads do not cover unlisted role holders. The classified synthetic path installs the actual meta native token-admin reader and zero-effect/fence owner, and the shard registry/admin-writer/confirmation owner together. The phase closes the meta admission and local role-mutation windows durably. No C selection, no retroactive empty index, and no complete native OPEN claim. |
| Q10 A | Keep an extra final per-partition state item under the common phase; existing seal/position verification is retained. No sum-equality rule is added. All-shard positive supply qualification remains dependent on the admitted supply route. |
| Q11 A | Keep exact current owner and explicit recovery/root fence reader contract. Experimental SP2-52/55 owners are not admitted. Missing native current prepared/recovery fact producers and separately approved applicable root-authority roster mean OPEN refuses. |
| Q12 + Q12.1 | Use the separate setup action fallback B until the actual inception owner proves no overwrite of any earlier head or pending predecessor. The experimental first-head owner checks exact generation, explicit nonexistence, predecessor and version; it is not installed at native inception. Holder inception and exact version, authority, key/encoding, bit interpretation and profile proofs remain separately reviewed. Explicit canonical inactive token head is mandatory; no absent-as-inactive. |
| Q7 + 49-Q4 amount | A for positive quantities. The pinned synthetic lifecycle input has an optional positive amount width; no measured value has been admitted, so it is unset and no positive route is installed. B remains for zero initialization only; decimals remain an issuer issuance choice. |
| Q13 | First ordinary bounded inception/increase construction only for synthetic testing, subject to SP2-49. Keep ordinary decreases and terminal obligations separate; no standalone mint permission. |

For SP2-54 and SP2-49 detail see their respective decision files. SP2-52
and SP2-55 remain unselected; their production routes remain refusing and
the outstanding decision questions are in OPEN_QUESTIONS_52_55.md.


Scope: the factory-built node from the SP2-81C baseline plus F1's activation
bound and lifecycle catalogue (1c0d27da42). This is an experimental startup
handoff, not a profile admission, price freeze, production format selection,
or a claim of a complete localnet lifecycle. The absence of a required
input remains a refusal; no missing state is interpreted as zero/inactive.
Ordinary nodes and ordinary token execution retain upstream behavior.

**Citations:** A = approved `RWA_Architecture_v4.2.8.md`, Part A, line
numbers; B = approved `DRWA_Part_B_Implementation_Specification.md`, Part B,
line numbers; D = owner decision number in
`evidence/claude_reviews/briefs/OWNER_DECISIONS.md`. Source paths below are
relative to the node repository at this change. "Measured" means counted
work with derived provisional gas estimates, not measured end-to-end
resource/funding sufficiency or production approval.

## One startup path

The already independently selected startup record pins the overlay file's
absolute canonical path, digest and byte ceiling. `cmd/node/drwaStartupRecord.go:309–369`
binds that member and the profile/release, and the managed core loader
uses `node/nodeRunner.go:1999–2011` and
`factory/core/drwaConfigurationAdmission.go:61–88`. The bounded
reader at 92–122 checks its immutable pin before strict TOML decoding.
The existing processing constructor at `factory/processing/processComponents.go:277–370`
requires the exact startup overlay and effective native handlers before
it binds the switches.

The optional new section of that **same pinned file** is
`[DRWASyntheticLifecycle]`; its fields are the names in the table below
(`factory/core/drwaSyntheticLifecycle.go:3–28`). It has no independent
operator path, default values, or production interpretation. Its boolean
`ClassifiedSyntheticQualification` must be explicitly true. Omission,
false, or an unpinned candidate cannot enable these switches; a missing
numeric prerequisite leaves its dependent entry off. The new product
binder is `factory/processing/drwaSyntheticLifecycle.go:9–42`.
No repository config, gas schedule, profile or startup package values
are added. Only an independently admitted synthetic package may set
these fields, with the same pinned bytes for all participating nodes.
The values in Go tests are isolated synthetic fixtures, not a package
recommendation. A localnet package assembler must supply the settled
values explicitly; it must omit unresolved inputs. Production numerical
values, class-specific certificate schedule, price placement and format
remain separately subject to owner approval (A5392, B670, D59-A).

The existing factory calls the registration, authority installation,
activation/phase, and setup installers in
`factory/processing/blockProcessorCreator.go:1252–1263`. This change
does not replace those owners or their independent authorization,
native authentication, budget, readiness, canonicality, or gas checks.

## Switch and input inventory

| Entry or input (code) | Authoritative source and fixed disposition | Startup behavior / question |
|---|---|---|
| DRWA deployment gate and enforcement coordinate: `factory/processing/drwaClassification.go:19–24`, `processComponents.go:277–326` (same directory) | Admitted startup record + effective native files, E05 A608–616; B344–347. Existing native feature, round, processor and relay matrix held to actual handlers. | Existing gate unchanged; no startup record means no deployment. |
| Synthetic classification; `factory/core/drwaSyntheticLifecycle.go:9`, `factory/processing/drwaSyntheticLifecycle.go:13–16,29` | D61 H-1 explicitly synthetic only; H-2 NORMAL, H-3 approved independent coapproval, H-4 experimental call. D68 narrow issuer direction for synthetic, D70 direct/guarded authentication and relay refusal. A2376–2407; B957. | Fixed scope, explicit boolean in pinned section; not inferred from localnet, chain ID or family. Production submitter/high-impact map Q1. |
| Registration lifetime, `MaxCertificateValidityMilliseconds`; `factory/processing/drwaRegistrationIngress.go:18,77–103`; `process/drwa/registrationIngress.go:49,114` | A1169, A2390–2407, A5392; B670. One authoritative per-class, bounded, versioned schedule required; no numeric bound chosen. | Explicit synthetic ceiling only; zero/absent disables entire ingress. Q2. |
| Bootstrap intent `IntentGas`, `drwaRegistrationIngress.go:21,103`; actual registration's native issuance fee | A2179–2191, A2195–2207, A5398; B666; D59/59-A. Retained-intent work price open; native issuance fee already comes from pinned deployment's native economics schedule. | Zero intent own price leaves intent off; exact issuance fee unchanged. Q3a. |
| Programme authority installation `AuthorityInstallationGas`, `drwaRegistrationIngress.go:24,176–197` | A2347–2351, A1116–1121; B344–347. No accepted numerical own price. | Requires price, ingress bounds, real metachain header time, installed drivers. Q3b. |
| Withdrawal `AdmissionWithdrawalGas`, `drwaRegistrationIngress.go:27,118–127` | A2390–2395; A1116–1121; D50 B1 and D59-A methodology only. | Nonzero explicit own gas and lifetime; Q3c. |
| Unused intent cancellation `IntentCancellationGas`, `drwaRegistrationIngress.go:30,128–137` | A2179–2191; A1116–1121; no selected own cost. | Nonzero explicit own gas and lifetime; Q3d. |
| Programme enrolment `ProgrammeEnrolmentGas`, `drwaRegistrationIngress.go:34,138–150` | A1166–1174 and A2347–2351; D98 genesis appointment (no post-genesis open enrolment), D114.3 independent Program Recovery Authority and experimental proof. | Nonzero explicit own gas; actual committed appointment/proofs still mandatory. Q3e. |
| Issuer admission `IssuerAdmissionGas`, `drwaRegistrationIngress.go:38,152–160` | A2390–2395; D114.4 programme's current admission set, experimental. | Nonzero explicit own gas and lifetime; Q3f. |
| Domain, record/field/role/family byte limits, max members, admission/independent role, marshaller/hasher, retained records/bytes and rate; `drwaRegistrationIngress.go:40–73,81–104,185–197`; `config/drwaInitialProgramme.go:13–39,81–96` | A616, A1166–1174, A2390–2407; B344–347, B360–362. Startup profile and genesis-committed budget, native family flag checks and constant native family name lengths. D59 fixed certificate carriage, D98/D114 authority proofs. | Existing bounded readers, domain, native flags and budget accessor; not new knobs. Numerical profile quotas are those separately admitted, not defaults. Q4 for release admission. |
| Activation `ActivationGas`, `drwaActivationIngress.go:16,59–97` | A2376–2407; A1116–1121, A3756–3758. Provisional own estimate **83,710,350** derived in `qual_f1_activation_gas_bound_test.go` / `docs/drwa/LIFECYCLE.md:65–76`; D152 approves material/reference cap, not final price. D59-A approves synthetic methodology. | Existing price installer receives explicit estimate if selected for package; no automatic production value. All other inputs still required. Q3g. |
| Activation D03 `ActionTotalCapacity`, `ActionOrdinaryCapacity`, `ActionProtectedCapacity`, `drwaActivationIngress.go:17,89–91`; binder :31–41 | A1544–1556; B358, B1119; D31 shape fixed, numeric and class policy open. | All nonzero, exact partition and ordinary <= total. If unset or inconsistent, activation off. Q5. |
| Activation class list: `config/drwaInitialProgramme.go:47–61`, `cmd/node/drwaStartupRecord.go:185–223`, `process/drwa/actionClassParameter.go:117–138`; activation `process/drwa/activationRecords.go:224–230` | A1499–1501, A2385; D50 B11/B12 and D55/D56: class list and subject placement, fixes and proposals not a final list. Startup record does not load it. | Requires exact genesis-committed registry, no default counters or inferred classes. Not wired to unapproved list. Q6. |
| Activation additional inputs `drwaActivationIngress.go:41–61,67–96`; `process/drwa/activationRecords.go:195–230` | A2376–2407; B957. Bootstrap family owner with bounded authority bodies, convergence/funding/replication hosts, actual number of shards, native economics per-epoch max gas, canonical admission, CEB and authority proof. D152 accepted DRWA cap (56 materials, 4,294 aggregate material bytes, 3,128 CEB bytes, 58 references). | Existing installers and guards unchanged; cap enforced by F1 Task3; no switch substitutes for this evidence. Consumed intent's own expiry is not reintroduced; the independent admission expiry remains checked. |
| Phase acknowledgement `PhaseAcknowledgementGas`; `drwaActivationIngress.go:19–22`, `drwaPhaseDrivers.go:22–27,55–118` | A1116–1121; A2489–2503; B960; independent priced evidence verification, price not selected. | With ingress/bootstrap host and canonical phase/funding owners, nonzero explicit price registers acknowledgment independently of activation capacity/price. Q3h. Other phase drivers use funded carriers; no synthetic header replacement. |
| Carrier gas: `factory/processing/drwaFinalityImport.go:152`, `process/drwa/carrierPricing.go:10–69` | Native notifier's versioned `[DRWACarrierCost]` section; five entries per class: Source, Destination, Success, Refund, Completion. A3756–3758, A1116–1121, B1080; D59-A methodology and location. Measured estimates below. | Already wired. Missing entry refuses; explicitly present zero is a price for that leg. Preserve pinned schedule serviceability and qualification; Q3i. |
| Setup owner and time, `factory/processing/drwaSetup.go:27–89`; seal/open dispatch at :106–196 | A2415–2457, A2480–2503, B958–960. Existing actual setup readiness, profile bounds, shard coordinator, header source, funded carrier and registration prerequisites. D72 issuer direction synthetic only and fail-closed emergency head. | Installs existing owners only under existing conditions, never manufactures dependencies. No new setup enable flag. |
| Setup amount width, `drwaSetup.go:24–26,48,117` | A2422–2457, A3014–3022; B624, B982; D73.12. Record bound used for zero initialization only; positive supply amount bound unresolved. | No positive supply path installed. Q7. |
| Shard quiescence source `drwaSetup.go:20–22`, `process/drwa/setupShard.go:142`; metachain accumulator `drwaSetup.go:130–133` | A2496, A4428; D69 and D74.2 require honest complete effect accounting. Complete maintenance mandatory, refusal until maintained. | Shard source uninstalled, metachain source already installed for maintained effects. Q8; no configuration override. |
| Pre-seal/current all-shard token-admin `process/drwa/setupOperations.go:83–91`; `setupTransitionHost.go:295–318` | A2480–2487, A2497; D74.1 C conditionally (authenticated current complete evidence and no open effects). | Historical inventory before the Q9 B provider return; see the current decision table and construction below. |
| Supply and position verifiers `drwaSetup.go:134–145`; `setupTransitionHost.go:320–334` | A2438–2457, A2498; B330–331, B960. Already bind origin's attested initialization. D73.5 open question about evidence behind seal. | Actual verifiers present, no assumption of continuing validity beyond proof. Q10. |
| OPEN fence `setupOperations.go:115–124`; `setupTransitionHost.go:336–341` | B960, A2489–2503; authentic current ownership/fence evidence. | No verifier installed. Q11. |
| Token emergency head `setupOperations.go:126–134`; `setupTransitionHost.go:307–311,342–345` | A2501–2502; B960; D72 explicit fail-closed requirement; D73.10 SP2-54 canonical state owner. | No verifier installed; absent/active head refuses. Q12. |
| Supply native operation `process/drwa/supplyNativeOperation.go:25–44,79–87` | A993, A1102, A2905–3023; B330, B982; owner D72 retains supply obligations. Native source wrapper must be in actual protocol-only verified, journaled authorization owner. | Not a dispatcher or configuration toggle. No full owning production context; uninstalled. Q13. |
| Transfer route `process/drwa/routeAdmission.go:19–38,106–110` | A1116–1125, A3325–3420, A3420 onward, A5025; B167, B286, B445, B612. Native routes must retain classification, authentication, holder/CEB, context, accounting and settlement under actual boundary. | No product installer. Q14. Ordinary transfer behavior stays upstream. |

Carrier estimates already available at this base (`LIFECYCLE.md:61–78`;
order: Source / Destination / Success / Refund / Completion). These
are **not** own-operation gas and not the native transaction gas limit.

| Class | Provisional gas entries |
|---|---|
| RegistryDelta | 20,286,600 / 2,018,000 / 0 / 0 / 4,185,600 |
| AdminEffect | 35,442,150 / 9,406,350 / 536,350 / 0 / 10,810,750 |
| BootstrapState | 78,613,350 / 73,273,450 / 0 / 0 / 5,707,950 |
| ActivationState | 102,584,950 / 125,070,500 / 0 / 0 / 4,286,600 |
| SetupPhase | 42,336,800 / 47,224,400 / 0 / 0 / 13,083,150 |
| LifecycleSeal | 13,145,950 / 14,204,050 / 0 / 0 / 4,030,200 (corrected admissible maximum, D133.2; `process/drwa/qual_sp238_h_seal_maximum_test.go:28–35`). D114.5 earlier real-source destination estimate was 5,985,100 at the smaller setup world (`qual_sp238_s_seal_work_measure_test.go:100–108`); neither that nor the stub is the maximum. |

D59-A requires the measured work, derived gas, and unmeasured components
to be clearly distinguished; the catalogue's estimates omit full
funding/refund proof. Activation measured three-leg reserve 490,656,250
plus own 83,710,350 = 574,366,600; highest measured plain native
requirement 599,980,100. These are bounds for the measured configuration,
not new defaults. Production pricing must use an approved versioned
schedule with retained costs (A3756–3758), not treat this experimental
startup input as a final pricing mechanism.

## Owner questions (options and recommendations, not selections)

All questions are conditional on independently admitted synthetic
qualification or production approval as indicated. No missing policy
is converted into a configuration default.

1. **Q1 — scope and sender.** Keep D61's production high-impact and
   submitter decisions open. Confirm the final per-class high-impact
   map/coapproval and production submitter, including fee-payer and
   relay routes. Options: a scoped designated role or a specified
   natively authenticated account class (D68); explicit class
   classification (D61 H-1 B) or refuse unclassified profiles.
   Recommend the documented narrow synthetic issuer rule only now and
   explicit approved production map plus complete native route proof
   before production support. D70 retains guarded authentication and
   relay refusal for synthetic only; no mandatory relay support waived.
2. **Q2 — certificate lifetime.** What exact ms duration lower/upper
   bound, inclusive/exclusive rules, class, version, source and update
   authority apply to each registration/intent/admission/activation/
   installation/withdrawal/cancellation/setup certificate? A5392, B670
   require class-specific authoritative schedule. Approve measured
   proposals under the admitted profile or keep the affected profile
   closed. Recommend the former; explicitly approve a bounded
   synthetic common ceiling only if compatible with every participating
   class, with production per-class implementation and approval separate.
   F06 projection lifetime (D63) is a different value.
3. **Q3 — gas.** Under A1116–1121, A3756–3758, B624 and D59-A, what
   precise own-operation costs are admitted for synthetic qualification:
   (a) intent retention, (b) authority installation, (c) withdrawal,
   (d) cancellation, (e) enrolment, (f) admission, (g) activation,
   (h) phase evidence verification? For each of (a–f,h), options are
   measured upstream-derived explicit provisional values or no entry
   until measured; recommend first after counted bounded work, including
   denied shapes and worst-case proof/retention. For (g) approve the
   existing 83,710,350-derived estimate for the exact synthetic capped
   profile or require an updated measurement before setting it;
   recommend the measured estimate for synthetic only, with final
   funding evidence. (i) Confirm the generated schedule's five entries
   per carrier from the measured records, including D133.2 corrected maximum,
   and whether seal/open themselves require own prices (D73.8:
   fan-out only versus separate schedule prices). Recommend measured
   separate own prices for production; no unpriced verification
   assumed. Approve final versioned price representation, update
   authority and retained-schedule proof separately; do not set prices
   in production config from these provisional figures.
4. **Q4 — resource and profile limits.** Which exact admissible
   profile/quotas, role identifiers, native route/processor matrix and
   canonical D07 policy are approved for the synthetic package and
   subsequently production? A616, B360–362/B1119. Options: independently
   modeled measured bounded profile and reviewed D07 allocation policy,
   or unsupported profile. Recommend the first with actual limits
   committed through existing startup and genesis; never infer quotas
   or grant a platform share. D152's activation material cap stays
   fixed and does not fix the D07 policy.
5. **Q5 — D03 capacities.** What exact finite total/ordinary/protected
   limits, unit, permitted class eligibility, per-subject/funding and
   recovery scheduling/cleanup rules are admitted? A1544–1556, B358,
   D31. Options: measure and approve finite partition preserving exact
   aggregate and independent admission, or leave profile unsupported.
   Recommend the former under SP2-28/SP2-29 budget and SP2-79 funding
   evidence; no numerical selection by this lane.
6. **Q6 — active class registry.** Approve exact v1 names, subject kinds,
   token-affecting flags and recovery/root/network ownership after
   reconciled D55/D56 and SP2-55/SP2-56 proposals. A1499–1501,
   A2385. Options: accept an exact manifest from the owning rows or
   provide the exact registry directly; recommend first, pinned
   startup/profile declaration and genesis commitment with matching
   readback. No implicit list, class alias or zero counter.
7. **Q7 — amount width.** What positive integer byte-width bound for
   SupplyState, nonce supply and position quantities, tied to the
   admitted profile? D73.12 A: separate startup limits field; B:
   record-width bound (setup zeros only). Recommend A with measured
   family-specific maxima and overflow checks before SP2-49; retain
   record bound for existing initialization of zeros.
8. **Q8 — quiescence.** D69 and D74.2 settle engineering direction:
   complete accumulator maintenance, no missing-record-means-zero.
   D73.1–3 still asks setup fence closure version (CEB epoch vs separate
   counter), metachain proof timing (canonical transition read vs
   separately recorded item), and empty/nonempty root representation.
   Recommend CEB epoch, canonical transition read, and reviewed bounded
   binding root before any nonempty-root consumer. No enabling until
   complete owner/effect-accounting proof. If proposing D74.2 B, return
   complete pre-OPEN operation inventory for decision; do not choose B.
9. **Q9 — token-admin proof.** Under D74.1 C, which complete authenticated
   current per-shard role/property evidence and canonical producer
   composition does the owning row deliver before seal and OPEN?
   C (pre-seal current evidence plus zero effects) if the guarantee can
   be demonstrated; B (additional phase) or another conforming
   construction for approval otherwise. Recommend C only with full
   proof; not a configuration boolean.
10. **Q10 — supply/position OPEN evidence.** Under D73.4/.5 and A2498,
    approve readiness-only evidence with proven preservation through
    setup, or post-seal canonical evidence of continuing binding.
    Recommend the latter when preservation cannot be independently
    shown; no assumption from initialization alone.
11. **Q11 — fences.** Which canonical owner/state records and current
    binding proof constitute "no prohibited owner/fence" for the exact
    setup-to-OPEN transition (B960)? Options: owning rows supply
    independently reviewed current state readers with exact lifecycle/
    CEB binding, or dependent OPEN remains refused. Recommend explicit
    reader and cross-shard/restart proof; not an operator override.
12. **Q12 — emergency.** SP2-54 must produce the canonical initial
    inactive token head and authorised state transitions/read semantics
    (D72, D73.10). Which approved schema/locus/current binding will be
    consumed? Options: integrate the canonical owner when proven, or
    leave OPEN refused. Recommend the former. The guard itself is
    mandatory, not an owner choice to omit it.
13. **Q13 — supply.** A2905–3023/B982 fix the locus and atomic
    semantics, not an already admitted native wrapper. Which exact
    family/direction/phase/role/CEB policy, bounded amount profile Q7,
    approved supply context producer and accounting owner is admitted
    by SP2-49? Options: use the existing native gate beneath the
    verified journaled supply wrapper with complete accounting and
    evidence, or keep dependent regulated supply unsupported until it
    exists. Recommend the first, with both closure profiles and all
    adopted capabilities independently qualified. Do not install
    `newSupplyNativeOperation` alone; it owns neither authorisation
    nor journal. Holder eligibility and native role checks remain
    independent predicates.
14. **Q14 — transfer.** A3325–3420, A5025 and B167/B286/B445 fix
    the native integration obligations. Which actual family/mode/
    processor route matrix, source holder and destination admissibility,
    policy/context producers, journal and settlement/accounting owners,
    shape limits and gate prices are approved? Options: bind the native
    operation to the complete admitted source and continuation owner
    under the selected profile, or keep that route closed until the
    required qualification. Recommend first, preserving unchanged
    ordinary routes, actual current binding and native authentication,
    and positive and negative tests for all mandatory routes. No
    standalone installation of `newRouteNativeOperation`.

## Verification contract

The source inventory checks now require the one pinned synthetic binder
(the earlier assertion that *no* product assignment exists is precisely
the condition this task changes). Every installer/refusal behavior check
remains. New tests cover pinned strict decoding and unchanged/unpinned/
unclassified/ordinary startup, exact constructor pin, complete explicit
installer wiring, independent zero prices, and missing/inconsistent D03
partition. This does not certify a localnet lifecycle, accept any
unselected owner input or install any missing policy/state verifier.

The existing T10 lexical route fixture remains strict. Its ten affected
source pins in `testscommon/testdata/drwa/t10/routes_01.json` are rebound
to the exact postimage, with all nine previously inventoried core
function bodies and call expressions byte-identical (line positions
shifted by five), and the processing constructor's additional call to
`factory.configureDRWASyntheticLifecycle` included. No required route,
assertion, or inventory scope was removed.

## Path to OPEN and transfer

This is the F1 follow-on to the startup inventory, in dependency order.
The semantic checks below are engineering components, not an approval of
an experimental format or the missing canonical state producers. No
product switch has been enabled. In particular D69/D74 and D80 retain the
shard-quiescence and pre-seal-admin HOLDs, and D72 retains the mandatory
emergency-head guard. The positive tests of a component do not establish
an authenticated end-to-end localnet path.

### Fixed engineering (a) and still-open construction (b)

**Q7 — positive amount bound (transfer).** A2422–2457, A3014–3022,
B624/B982; D73.12 and D77.3. The native setup owner initializes explicit
zero supply and (preserve only) position records; its current record-width
bound is sufficient for those zeros only. The supply and position
codecs and native accounting already take a required positive-width
argument, enforce amounts and overflow, and co-journal accounting with
native balances. See `setupInitialization.go`, `rootLeafRecords.go`
and `supplyNativeWrite.go`. The positive amount width is not derivable
from the record limit. No new limit or cap is assumed.

**Q8 — zero quiescence (OPEN).** A2496, A3530–3555, A4054–4055,
A4426–4438; D69, D73.1–3, D74.2, D77.1/.3. The common `OpenEffects`
owner already exists, with explicit initialization, atomic keyed
membership, duplicate refusal, exact removal and count/empty-root
read. A nonempty set has no returned root under D77.1 D; the
collision-resistant root for a nonempty set and its finite member limit
belong to the first nonempty-root consumer. There is no choice to treat
an absent or unmaintained set as zero. The metachain's own zero is
checked in the transition and again by the strengthened admin verifier:
both count zero and explicit empty root must hold. Tests include
missing/nonempty root at count zero and refusal without mutation.

The known pre-OPEN carrier inventory at this candidate is:

| Effect/class and origin | Existing origin owner / completion observation | Accumulator status |
|---|---|---|
| RegistryDelta, metachain registration | `registrationEffectsOwner.go`: native callback funding bitmap, MemberAcknowledged | Registration initializes the accumulator; the fixed reader requires terminal funding and the canonical TYPE_PROFILE_READINESS membership proof. |
| AdminEffect, metachain (including registration type/burn normalization and role/property effects) | `adminEffectOrigin.go` (Open and Acknowledge): open and exact canonical applied acknowledgements | Existing Add/Remove ownership. |
| BootstrapState, metachain | `bootstrapStateOrigin.go`: funded replication + exact canonical-final phase item checked by `phaseAcknowledgements.go`; callback funding separately | The fixed reader requires terminal funding and the consumed canonical phase plus parent receipt. |
| ActivationState, metachain | `activationStateOrigin.go`: funded activation replica and native outcome | The fixed reader requires terminal funding and consumed readiness evidence of the exact epoch-one CEB and dependency/initialization receipt. |
| SetupPhase readiness and quiescence, metachain | `setupOrigin.go`: funded calls, phase proof at canonical credit, native outcome separately | Quiescence's own control replication starts behind the setup fence. |
| LifecycleSeal (including SETUP_SEALED and OPEN replication), metachain | `lifecycleSealOrigin.go`: funded replication/outcome and canonical seal credit | The seal and bound OPEN carrier have separate canonical phase commitments and independent destination receipts. The OPEN phase is reserved at initiation, not added to the fenced value/admin accumulator. |
| Setup-local supply, positions, holder metadata, admin applications | Actual shard-local/native mutation; existing accounting/initialization owners do not constitute a complete asynchronous effect inventory | Synchronous native changes do not themselves establish all their asynchronous continuations' terminality; identify every permitted mode in its owning row. |
| SP2-45/46 shard value effects | Owning source/settlement/return rows | Not completely integrated; D74.2 A explicitly holds shard quiescence. |
| SP2-54 emergency fan-out | Emergency origin and shard application | No complete native per-target historical terminal inventory reader yet. |

The transition's local quiescence proves the frozen token state, not
a remote aggregate or a carrier gas outcome. The full admitted-effect
inventory must include every asynchronous security-relevant mutation,
exact opening journal, effect identity and terminal proof. In particular
`OpenEffects.Add` currently refuses after SETUP_SEALED; the lifecycle
and quiescence *control* messages themselves are created behind that
fence. Merely registering them in Add, ignoring its refusal, removing
them on a gas callback, or exempting them without a reviewed construction
would be wrong. No such change is made. D74.2 B is not selected, and this
inventory is not represented as complete for the as-yet-unbuilt owners.
The fixed reader is `SetupControlCompletion.PreOpenControlInventory`.
`SetupOperations.verifyPreOpenInventory` requires the three distinct native
`SetupPreOpenEffectOwners` in addition to that reader. The exact missing
interfaces are: SP2-32/38 `AdminEffects.ReadPreOpenEffectInventory`
(retain and authenticate every opened effect and canonical applied leg,
including closed effects, in the native journal); SP2-45/46 value origins'
`SetupPreOpenEffectInventoryReader.ReadPreOpenEffectInventory` and
`SetupShard.SetQuiescenceSource` (all source, settlement and return
origin writers must maintain the shard accumulator); SP2-54 emergency
origin's `(*emergencyReplication).ReadPreOpenEffectInventory` now reads
contiguous canonical-final versions and terminal independently proved shard
receipts from actual native state. Each version has bounded reserved receipt
slots and retained original canonical source bytes; each slot and funding
outcome are written in one journal. Inception is explicitly a first inactive
head whose fan-out is itself mandatory. No missing head, missing history or
zero accumulator is accepted as an authenticated empty emergency history.
The history remains an experimental composition: Q54.3's native
`EmergencyHeadPolicy.CurrentEmergencyContext` and
`EmergencyHeadOwner.VerifyPromotion` crossing/terminal serviceability,
Q54.4's bounded historical canonical proof availability
(`emergencyCanonicalSource.VerifyEmergencyReplica` and
`ConvergenceHost.ReadFinalItem`), and Q54.5's native gas partition and admitted
dispatch/acknowledgement ingress are not established. No shape-valid injected
list or experimental payer is installed as a substitute.

Per A2489–2503, the metachain LRC transition precedes asynchronous OPEN
replication. `SetupOrigin.VerifyOpenControlCompletion` is a separate
read-only check of the latter, not a permission grant. The new canonical
OPEN phase is reserved with its carrier and LRC in the same originating
journal, and the destination records its exact bound receipt and phase
ACK together. A callback alone cannot complete either. A lagging shard
continues under its local lifecycle. The three-shard fixture tests both
completion and refusal. Its canonical-emergency subcase uses the same
meta store for the history and setup owners, actual B confirmation and
canonical per-version emergency replicas/ACKs, with missing-version and
missing-target refusal including after restart. Its registration/bootstrap
history, administrative/value inventory and remaining fence sources are
fixture inputs, not native-origin qualification. The distinct standalone
role-writer test exercises actual registry and protected native admin
application; the joined fixture starts from explicit native role values.

The selected synthetic per-shard binding uses CEB epoch; the meta contribution is
read at the exact transition (Q8a A/A, synthetic Bundle only).

**Q9 — token-admin state (OPEN, first blocks seal).** A2279–2286,
A2480–2487/A2497 and A2652–2661; D74.1 C conditional, D80.14 HOLD;
D98 explicit creation-role property. The metachain verifier
(`setupAdminState.go`) now checks the *current pointer*, actual
supported CEB/native type, explicit empty accumulator including root,
the committed reserved manager, and the immutable manager properties
independently of an expected-state hash. In particular the D98 creator
transfer property is true for the six creator families, false for
fungible, while the intended canUpgrade=false and other fixed profile
bits remain required. The exact role assignment/hash and every shard's
authenticated-current evidence remain independent checks. Matching a
hash of an inadmissible profile cannot pass.

The shard-side read-only component
`SetupShard.VerifyLocalSetupAdminFacts` (`setupShardAdminFacts.go`)
reads its own actual native store: permanent membership, exact current
CEB, supply-origin shard binding, materialized native type and clear
paused/limited-transfer/global-burn flags, EOA address and no-code hash
at each listed local role holder, and exact native local role set (no
missing, extra or duplicate assignment). It reuses the existing
experimental role-binding decoder; no new format is selected. Reads
are bounded by the record bound and deterministic. Tests cover all
fixed meta profile properties and seven families, explicit current
pointer and accumulator, local role/type failures, mismatched
identity, no effect on root or journal. This component can contribute
to an authenticated shard evidence producer, but checking listed
accounts is NOT proof that there are no unlisted holders, all type-admin
facts are complete, or remote canonical finality. Neither it nor a
successful individual admin acknowledgement substitutes for B. The owner
selected the B fallback. `BindNativePreSealRoleInventory` installs one
bounded holder-history owner with registry inception, native role writes
(including both creator-transfer parties), and the confirmation source.
Removed holders remain indexed; the source refuses an unlisted holder with
any current role, missing history or an unexpected transfer-role item. An
already classified token cannot acquire an inferred empty history through
registry replay. `SetupOperations.BindNativePreSealAdmin` installs the
actual native meta ESDT management reader over the exact accumulator and
`SetupNativePreSealFence`. The durable phase itself locks `OpenEffects.Add`
during SETUP; the local window closure and confirmation receipt are written
together, checked by the protected admin gate and setup seal. The origin
checks all canonical B applications and terminal carrier funding. The
construction is installed only on the classified synthetic path; new
per-holder retained work and the extra confirmation work still need
measured price/resource qualification. A complete native OPEN additionally
requires all effect origins to maintain the relevant fences and read their
own terminal history; no default config change.

**Q10 — supply/position evidence (OPEN).** A2438–2457/A2498,
A4528–4535, B330–331/B960; D73.4/.5, D108, D109. Readiness must
commit the actual explicit initialized origin SupplyState and each
preserve shard's PositionTrackingState. The existing setup phase's
extra canonical item and the seal's state item already commit the
actual records; `setupOrigin.go:178–211` verifies canonical seal
credit for the exact current CEB and `verifyPhaseAcknowledgement`
validates this state in the same final header. The factory installs
both verifiers. D109 A allows refusal at seal for missing/nonmatching
origin supply, in addition to the mandatory OPEN guard. D108 A says
do NOT add sum equality as an OPEN guard; validate B only. Existing
`TestQualSP238SMeasureTrackedQuantitySumAgainstLiveSupplyAtTheSeal`
measures all seven families and both plans in the zero-initialization
world. F1 also exercises the actual origin-native accounting owner
with a positive initial mint/create in each of the fourteen
combinations, including exact cap refusal with no writes, native
accounting/nonce, preserve quantity equal to origin live supply,
burn-and-retire with no position state, and rollback. These are
isolated accounting fixtures, not the missing full authenticated
supply effect or all-shard seal proof. In particular a burn-and-retire
plan has no PositionTrackingState by design, so its absent sum must
not be compared to positive live supply as a required predicate. The
all-shard positive-supply seal/OPEN proof still depends on Q7/Q13's
admitted setup effects. No new meta quantities or guard for option B.

**Q11 — prohibited owner/fence (OPEN).** A984/A986/A1002/A1070,
B960: prepared ownership is never gate-usable; exact recovery fence
is deny-only; required root lineages must be unfenced. The existing
`SetupOpenFenceVerifier` takes the exact token, current epoch and
hash; the transition denies without this verifier or on its error.
There is no implementation of the prepared-owner/fence records in
this candidate's owning requalification/recovery/root rows. The
correct logical checks are already required; their authoritative
physical readers and the exact root-lineage dependency set for
initial OPEN remain unprovided. An absent key from an unimplemented
writer cannot establish a clear fence.

**Q12 — token emergency head (OPEN).** A990/A2501–2502,
A4572–4640, B960; D72, D73.10. The metachain's canonical current
token-scope head must be explicitly inactive: any active head
blocks OPEN regardless of its mask. F1 adds the read-only
`SetupTokenEmergencyVerifier` (`setupEmergencyHead.go`), using a
typed canonical-current native reader, checking exact token/subject
and TOKEN scope, explicit inactive and zero decoded mask. Wrong
scope/identity, missing or unavailable reader/head, active and
inconsistent inactive head all deny. No token is initialized,
reclassified or authorized by this component. Native head creation,
version/ID/codec, full canonical-final writer/promotion and
application, and authenticated authority transition rules belong
to SP2-54. The reader interface deliberately assigns those
obligations to that owner rather than accepting a transaction
assertion or a configured inactive value. It is not installed until
the real reader exists. The host's mandatory guard remains.

**Q13 — native supply (transfer; also any nonzero setup supply).**
A2422–2475/A2905–3023, B982; D72 retains this scope. The already
specified implementation is the real natively parsed local
mint/create/add/burn wrapper, exact origin/CEB/readiness,
native role/capability, amount/cap and sequence checking, consumed
action nonce before effect, exact resulting nonce/balance,
co-journaled supply and preserve positions, rollback. Existing
`supplyNativeOperation.go`, `supplyNativeWrite.go`,
`supplyPolicyAccounting.go` and their native/ordinary differential
tests own those mechanisms. F1's positive quantity measurement
above exercises the fixed accounting mechanics. An ordinary increase
may be authorized in SETUP/OPEN; terminal and ordinary decrease
classes are disjoint and no failed ordinary check may fall through.
The exact authenticated class/purpose/dual-approval context with
normalized-effect and replay binding, complete ordinary factor/
lifecycle/capability matrix, admitted bounds and certificate/metadata
interpretation are not selected by the current code. SP2-49 must
supply that actual owning ingress; the existing operation alone is
not authorization and is not installed.

**Q14 — direct holder transfer (transfer).** A1081–1105,
A3325–3355/A3420 onward/A5025, B167/B286/B445/B612. For an ordinary
gated-direct source, C2/C4 require a canonical-final decision at the
exact CEB/control epoch, may_send and no transfer lock; C1 is required
at the source only if the current CEB opts in. On ordinary credit,
C1/C3/C4 require may_hold, may_receive and no receive lock; D1 is a
separate canonical-final positive with exact binding and clearance
expiry on each applicable side. Time windows are inclusive.
`holderForwardFactors.go` implements those logical factors, with
explicit current profile selection and no implicit positive; tests
cover both source policies, destination positives, separate D1,
exact coordinate/currentness and every missing/false/expired/locked
refusal. These are pure factor checks on observations of canonical
state; no storage or authorization producer, no route, no effect
or capability is created by a positive result. Native holder
authentication, B3 EOA/profile, A/B/D4/E1, source versus
destination execution locus, CEB capability and price/budget,
settlement/refund and position accounting remain independent mandatory
checks. The existing native same-shard position wrapper and ordinary
routes stay unchanged. With the decision bodies, canonical readers,
full native route owner and admitted profile still outstanding, no
regulated transfer dispatcher is installed.

### Owner questions (b), narrowed to unresolved dispositions

The engineering choices already made in D69/D72/D74/D77/D80/D98/D108/
D109 are not reopened. Tests of a fixed part do not resolve a policy or
authorize a missing writer.

| Question | Options and recommendation |
|---|---|
| **Q7 (transfer)** Which positive amount width is admitted? | D73.12 A: explicit admitted profile field with measured per-family maxima, or B: record width. Recommend A for positive supply/positions; retain B solely for zero initialization. |
| **Q8a (OPEN)** Which closure version and meta zero proof are frozen for setup? | D73.1 A: CEB epoch; B: separate setup-seal counter. D73.2 A: exact transition read; B: separate canonical meta phase item. Recommend A/A (current experimental construction). |
| **Q8b (OPEN)** How should the pre-OPEN control carriers be accounted for through the fence? | Use exact all-target canonical completion for value/admin/control obligations, including a conforming control-carrier construction that cannot reopen setup effects; or leave the fence closed until that construction is reviewed. Recommend the former, owner review of the complete inventory, identity, journal and terminal proofs before enabling. D74.2 A stands; B may only return on complete evidence for fresh approval. No root for nonempty sets under D77.1 D. |
| **Q9 (OPEN)** Once the complete pre-seal evidence is demonstrated, adopt C or require a separate pre-seal phase? | D74.1 C: authenticated complete current shard evidence and meta zero; B: extra bounded canonical pre-seal phase; or another conforming construction. Recommend C only with proof including unlisted assignments and all authoritative loci, otherwise B. HOLD remains until approved. No format or evidence producer inferred from a matching hash. |
| **Q10 (OPEN)** Which readiness attestation representation is selected? | D73.4 A: extra canonical per-shard state item under one common phase binding; B: per-shard dependency binding, changing the common binding contract. Recommend A, with the built seal evidence under D109. D108 A stays; ask about B only after qualified positive-supply all-shard measurements (preserve plan). |
| **Q11 (OPEN)** Which authoritative current owner/fence records and root lineage set apply at initial OPEN? | Exact readers from the owning prepared/recovery and root-authority rows, with profile-defined applicable lineage set; or remain closed until derived. Recommend the former; require explicit, canonical negative evidence, not a missing reader or default clear state. |
| **Q12 (OPEN)** Which canonical initial head creation point and SP2-54 format/reader are adopted? | Protocol initialization at the owning token lifecycle transition before first use, or a separately authenticated initialization phase before any consumer. Recommend the first if the owner demonstrates it cannot overwrite an earlier active head and composes with finality/replication; else the second. Explicit mandatory current-head check is not optional. |
| **Q13 (transfer)** Which admitted ordinary supply context/class representation and complete direction-specific factor/capability/lifecycle profile shall SP2-49 consume? | Review the owning row's exact two independent approvals, effect/replay binding, metadata and Q7 bounds against the native family matrix, or keep supply closed. Recommend the reviewed bounded inception/increase route under the selected profile first, with all ordinary decrease/terminal obligations retained and no unsigned substitute. |
| **Q14 (transfer)** Which exact canonical decision-body/profile interpretation and native route matrix shall the holder and transfer owning rows supply? | Admit the actual gated-direct same-shard EOA route with canonical decision readers, source/destination/fence/emergency checks, native context/price/boundary and positive/negative accounting, then separately qualify mediated and cross-shard routes; or keep the regulated dispatcher closed. Recommend the former as first synthetic route, no waiver of the full mandatory scope. |

No change to the ordinary dispatcher, localnet or production config,
approved documents, tracker or startup identity. Rows remain unaccepted.
