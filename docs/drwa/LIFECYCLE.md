# DRWA lifecycle transaction catalogue (F1, synthetic qualification)

**Status at base da68c4aec2: not a runnable localnet recipe.** The node
does not yet install the complete regulated lifecycle. The JSON catalogue
and `TestQualF1LifecycleCatalogue` describe transaction shapes tested on
the available qualification segments, not deployed parameters or a claim
of a successful investor transfer. No network transaction was sent.

## Reading the catalogue

The receiver of a metachain original is the raw 32-byte ESDT system
contract address (hex in JSON). `value` is the native integer amount, not
a token amount. Data is the case-sensitive function name followed by
`@` and lower-case hex for **each whole argument**, including empty
arguments. `bytes` means the original bytes, not the hex representation
of those bytes. Addresses are raw 32-byte public addresses; hashes are
the product's 32-byte hashes; `u32be` and `u64be` are fixed-width
unsigned big-endian values. `frame` is a canonical protobuf Batch:
one repeated bytes field 1 per item, in order, including empty items
(`qualRecordFrame`). A witness is the canonical-final account item proof
serialized by the corresponding evidence helper, not a signature
issued by the platform.

Native originals carry the sender's ordinary signature, nonce, chain ID,
version, gas price and gas limit. The lease fixture uses the native
transaction validator and its receipt; the driver operations do not
require a lease. No user sends a protected shard carrier as an original.
Ordinary localnet sender accounts must be funded and possess their own
signing keys. The scopes and rosters must have been committed by genesis.

In this exact fixture the execution header is at 1000 ms, and the
certificate interval is [950,1040] ms. Those numbers are test values,
not a proposed validity policy. The fixture's data charge is
`1 + len(data)`; the package's plain-original charge is
`50000 + 1500*len(data)` (bytes of ASCII transaction data, before any
guarded/relayed additions), with a 600,000,000 gas per-transaction ceiling.
The JSON deliberately labels fixture gas, and lists automatic carriers
separately with each shard address and the retained price entries. Replace
only the fixture intrinsic term in each measured formula with the native
intrinsic charge when interpreting a package limit. A null carrier price
indicates that a complete measured price is unavailable. A constant fixture gas or fee
is **not** a measured node price. In particular the 1000 native units of
the registration fixture are not the network issuance fee.

For measured replication gas, add the native intrinsic charge to the
execution reserve; the reserve for three shards is Source + 3*leg.
The retained leg price is Destination + max(Success, Refund) +
Completion, except AdminEffect, where Completion is paid by the
separate evidence presentation.
The shard's processor creates the callback to ESDTSC, not the sender
of the original: success code `00`, then the returned fields, then
the native async callback arguments. RegistryDelta returns token and
ordinal; BootstrapState and ActivationState return the carrier name
and token; SetupPhase and LifecycleSeal return carrier name, token,
epoch and phase/lifecycle. The callback brings the unspent leg gas.
The metachain settles the retained Completion charge; phase credit is
a separate canonical-final evidence transaction. AdminEffect completion
is instead paid by its applied-item presentation. These are provisional synthetic
measurements, not a configuration approval.

| Class | Source | Destination | Success | Refund | Completion | Three-leg reserve |
|---|---:|---:|---:|---:|---:|---:|
| RegistryDelta | 20,286,600 | 2,018,000 | 0 | 0 | 4,185,600 | 38,897,400 |
| AdminEffect | 35,442,150 | 9,406,350 | 536,350 | 0 | 10,810,750 | 65,270,250 |
| BootstrapState | 78,613,350 | 73,273,450 | 0 | 0 | 5,707,950 | 315,557,550 |
| ActivationState | 102,584,950 | 125,070,500 | 0 | 0 | 4,286,600 | 490,656,250 |
| SetupPhase | 42,336,800 | 47,224,400 | 0 | 0 | 13,083,150 | 223,259,450 |

Activation also needs 83,710,350 for its own operation: the total execution
reserve is 574,366,600. With the measured material/body limits its highest
plain native gas requirement is 599,980,100. See
`qual_f1_activation_gas_bound_test.go`. The other source measurements
are pinned in `qual_sp238_e_registry_delta_price_max_test.go`,
`qual_sp238_e_admin_price_max_test.go`,
`qual_sp238_h_bootstrap_maximum_test.go` and
`qual_sp238_s_max_world_test.go`. A separate configured price for each
enrolment, admission, intent, authority installation and phase evidence
verification does not exist at this base. The lifecycle seal measurements
in `qual_sp237_h_work_measure_test.go` and
`qual_sp238_s_seal_work_measure_test.go` are not a complete maximum
price for a seal plus all of its product prerequisites.

## Order and test boundaries

1. **Enrol the programme.** `DRWAEnrolProgrammeAuthorities` is the
   scope owner's transaction. It installs two genesis-appointed authority
   heads and versions. The test checks the actual signed original and
   both heads.
2. **Admit the issuer.** `DRWAAdmitIssuer` creates the issuer's decision
   and standing under the current programme admission head. This is not
   holder admission. In the issuer fixture the enrolled heads are
   pre-existing, but neither the admission decision nor intent is
   pre-existing.
3. **Retain the intent.** `DRWARegisterBootstrapIntent` binds the creation
   profile, requested family, authority bodies, decision and future
   creation to the issuer. The test gets OPEN with no token.
4. **Create the token.** `DRWARegisterToken` consumes that same OPEN
   intent, creates a member in the permanent registry and creates the
   native token with the reserved manager as owner. Its own original
   carries the native issuance fee. A configured registration funds
   `DRWARegistryDelta` to each shard; each delta must be acknowledged
   before other registration effects. The issuer segment tests native creation, all three priced delta legs
   and their callbacks, including the member acknowledgement.
5. **Install programme authorities.** `DRWAInstallProgramAuthority`
   installs the exact sets bound by the consumed intent. The test uses
   the same registered token and compares the installed bodies and hashes.
6. **Establish native readiness.** The registration-readiness driver
   `DRWAOpenRegistrationReadiness@token` is callable by any account
   with zero value after all registry acknowledgements. It funds native
   type materialization when required and burn-for-all normalization.
   `DRWAAcknowledgeAdminEffect@effectID@leg:u32be@evidence` (any payer,
   zero value) presents each applied item. The catalogue runs these owner-level drivers at the measured price in
   a native-readiness fixture; the joined fixture also performs them before
   bootstrap. For the two-effect case
   reserve two AdminEffect fan-outs; a presentation separately pays the
   retained Completion entry. The shard leg is the producer's
   `DRWAAdminEffect` envelope (including the retained destination price),
   not a platform-generated user call.
7. **Replicate bootstrap state.** `DRWAReplicateBootstrapState` funds all
   three `DRWABootstrapState` legs. Each carries token, phase binding,
   intent ID, family, creation profile, manager, type effect (possibly
   empty), burn-normalization effect, public schema profile, network
   profile, authority materials in body order, and destination work as
   u64be. It originates at ESDTSC and targets each shard system address.
   The node's SCR transport adds async arguments and locked gas.
   Callbacks settle carrier reservations but credit no readiness.
8. **Present readiness.** `DRWAAcknowledgePhase` presents both
   canonical-final bootstrap items and the native-readiness commitments
   in the JSON's order, once per shard. The third credit permits
   activation. The bootstrap and activation segment starts from the
   registered, installed and natively ready joined fixture (a different
   token/world from step 4); it drives the three shard calls, callbacks
   and presentations on that world.
9. **Activate.** `DRWAActivateProgram` is the issuer's original. It
   supplies the genesis CEB, admission/administration/recovery certificate
   frame and dependency material frame. It funds the initial
   `DRWAActivationState` replicates in that original. Each leg carries
   token, bootstrap binding, activation record, CEB, ordered nonauthority
   materials and retained Destination u64be. Three shard destinations
   retain the same Active record and SETUP lifecycle. There is no
   separate initial activation-state replication payment.
10. **Setup readiness.** `DRWAOpenSetupPhase@token@SETUP_READY_ACK`
    emits `DRWASetupPhase` to every execution shard. Those calls carry
    token, CEB epoch (u64be), phase, binding, Destination (u64be).
    Each shard callback settles the effect, then a
    `DRWAAcknowledgePhase` with family, phase, token, shard u32be,
    executed header hash, phase-item witness and readiness-item witness
    credits it. The separate setup fixture starts from Active/SETUP.
11. **Protected issuance and token administration in SETUP.** Product
    operations for creating regulated supply and admitting holder
    delivery are absent. No synthetic balance or eligibility record
    is evidence of this step.
12. **Seal.** `DRWASealSetup` carries token and scoped administration
    certificate frame. The node needs all setup-ready credits and the
    admin-state precondition. A successful seal would emit
    `DRWALifecycleSeal@token@epoch:u64be@SETUP_SEALED@binding@destination:u64be`
    and the shard phase would be credited using final witnesses.
    The same setup-ready fixture tests the actual ordinary refusal without
    the product admin verifier.
13. **Quiescence.** `DRWAOpenSetupPhase@token@DRWAQuiescenceAck` is
    the later driver, after SETUP_SEALED is credited on every shard.
    It uses the same SetupPhase class and requires the shard quiescence
    source. It cannot complete on this product.
14. **OPEN.** `DRWAOpenProgram` takes the token and its distinct scoped
    administration approval, with the seal, quiescence and independent
    OPEN guards in place. It would replicate OPEN with LifecycleSeal.
    The tested refusal in a separate pre-seeded sealed fixture leaves
    SETUP_SEALED unchanged.
15. **Ordinary holder delivery.** For a fungible token an upstream
    transfer's data is `ESDTTransfer@hex(token)@hex(amount)`, with value
    zero and the destination holder as receiver. This isn't an installed
    regulated transfer on this base. There is no qualified transaction
    for admitting a holder, nor an accepted regulated transfer or a
    price for that route. Do not substitute an unregulated token flow
    or create balances by editing the store.

## Synthetic certificates

Use the existing qualification builders with the synthetic authority
rosters; each builder derives its messages from the actual scope, token
or intent, creation and dependency commitments and validity interval.
The ordinary sender key is separate from the roster keys.
The fixtures sign the canonical message hash with Ed25519, using
members 0, 2 and 4 of the applicable roster. In particular:

- `sp238EnrolAppointment.possession`: the admission and independent
  install-form possession envelopes over the genesis appointment.
- `sp238Admission.signed`: the scoped admission decision certificate.
- `sp238Registration.intentProofs`: admission certificate, proposed
  administration possession proof, independent intent approval, in that
  order. The registration certificates are distinct signatures over
  the creation commitment (`sp238Registration.sign`).
- `sp238Installation.proof`: separate set possession proof, ordered
  as the intent's sets; do not reuse the enrolment proof.
- `sp238Entry.certificates`: scoped activation certificates, admission,
  administration and recovery, each bound to the genesis CEB commitment.
- `sp238SCertificateFrame`: scoped setup seal or OPEN administration
  certificate; the two purposes differ.

The framed message/positions/signatures envelopes and compact scoped
certificate encodings differ. These builders are the executable
qualification references, not a license to invent a certificate format,
and their synthetic keys are not deployment credentials.

## Product gaps (base da68c4aec2)

- `factory/processing/drwaRegistrationIngress.go:13-18,82-85`:
  ingress's input has no product setter; registration is refused before
  a lease. Installation also depends on undecided input at line 184.
- `factory/processing/drwaActivationIngress.go:10-18,63-66`:
  activation inputs are test-only; the phase acknowledgement price also
  gates driver registration.
- `factory/processing/drwaSetup.go:20-22,100-105,122-149`:
  missing shard quiescence source, token-admin seal precondition and
  Emergency Restriction OPEN head. These are intentional fail-closed
  gates, not tests to be weakened.
- `process/drwa/supplyNativeOperation.go:44` and
  `process/drwa/routeAdmission.go:36`: operations exist as constructors,
  but no production caller installs them.
  `qual_sp238_f09_issuance_order_test.go:36-62` pins that absence.
  `factory/processing/qual_sp238_s_pre_open_inventory_test.go:56-125`
  exercises the production shard hook and checks that regulated native
  operations are refused without state mutation.

The qualification uses the package retention bounds on the enrolled,
admission/registration, replication and setup writers under test, with
the existing synthetic roster and header/evidence fixtures. It does
not install an equivalent product deployment profile.

Thus the catalogue is qualified in segments. It does not establish
one unbroken genesis-to-transfer run; no holder-to-holder regulated
transfer accepted result is asserted on this base.
