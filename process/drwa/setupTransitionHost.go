package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"

	"github.com/multiversx/mx-chain-go/common"
)

// ErrSetupTransition refuses the setup seal or the open of a token.
var ErrSetupTransition = errors.New("DRWA setup transition refused")

// SetupAdminStateVerifier establishes the seal's precondition of Part A
// L2480-2487 and L2497: every configured privileged role assignment and
// property of the token matches the genesis CEB's token_admin_role_bindings
// and expected_token_admin_state_hash on every execution shard, the base
// manager is the permanent DRWA system manager, role targets are CEB-approved
// accounts without code, and the supply roles are held only by the CEB's
// supply origin. No implementation is installed by this row: the check is
// built nowhere (the CEB carries the expected hash; nothing derives or
// compares the actual one). Without a verifier every seal is refused.
type SetupAdminStateVerifier interface {
	VerifySetupAdminState(token []byte, epoch uint64, cebHash []byte) error
	IsInterfaceNil() bool
}

// SetupEmergencyHead gives the metachain's current token-scope Emergency
// Restriction head of a token (Part A L2501-2502: LRC may move to OPEN "only
// while the plane is NORMAL and the metachain's current token-scope Emergency
// Restriction head is inactive"). It returns nil only when the head is
// established as inactive. No implementation is installed by this row: the
// emergency heads are tracker row SP2-54. Without a source no token is
// opened; an absent head is not read as inactive.
type SetupEmergencyHead interface {
	VerifyTokenRestrictionInactive(token []byte) error
	IsInterfaceNil() bool
}

// SetupSupplyStateVerifier establishes the open's condition of Part A
// L2489-2503 on the supply: "canonical SupplyState exists at the CEB supply
// origin and matches the token/current supply-origin binding". It returns nil
// only when that is established for the token's current CEB. No
// implementation is installed by this row: the readiness call writes the
// initial record on the supply-origin shard and commits its hash; the current
// record and its evidence at the open belong to the supply row, tracker row
// SP2-49 ("P05 all-family supply: origin-only creation, caps/nonces … both
// decrease classes, co-committed positions"). Without a verifier no token is
// opened; an absent record is not read as a matching one.
type SetupSupplyStateVerifier interface {
	VerifyOpenSupplyState(token []byte, epoch uint64, cebHash []byte) error
	IsInterfaceNil() bool
}

// SetupPositionTrackingVerifier establishes, for a token whose closure plan
// is preserve-and-close, the open's condition of Part A L4528-4531: "A
// preserve program may not OPEN unless setup attestations prove every
// shard's PositionTrackingState exists, is initialized from the protocol
// EMPTY_ROOT/0 transition, and is consistent with all initial position
// effects. Absence is never interpreted as an empty root or zero quantity."
// It returns nil only when that is established. For burn-and-retire it is
// not asked (L2461-2462: "no PositionTrackingState is created or required").
// No implementation is installed by this row: the readiness call writes each
// shard's initial record and commits its hash; the state after the initial
// position effects is co-committed by the supply row, tracker row SP2-49
// ("co-committed positions"). Without a verifier no preserve-and-close token
// is opened.
type SetupPositionTrackingVerifier interface {
	VerifyOpenPositionTracking(token []byte, epoch uint64, cebHash []byte) error
	IsInterfaceNil() bool
}

// SetupOpenFenceVerifier establishes the open's condition of Part B L960
// (18.1, Initial OPEN): "no prohibited owner/fence". It returns nil only when
// it is established that the token has no prepared-ownership owner (a
// prepared CEB bound to an owner action, Part A L984) and no active fence (the
// token's Recovery Rebind Fence, Part A L986). Whether a Root Authority
// Effectivity Fence of a lineage the open depends on is part of it is Lane
// S's reading of Part A L1070 (route predicate A4), not stated by the clause.
// No implementation exists: the records it reads have no writer yet (the
// requalification and recovery families; DEFECTS 55: "record reading owed to
// the writer's row"), so no format is chosen here and no source is installed
// by the factory. Without a source no token is opened.
type SetupOpenFenceVerifier interface {
	VerifyNoProhibitedOwnerOrFence(token []byte, epoch uint64, cebHash []byte) error
	IsInterfaceNil() bool
}

// The causes of a refused open that name the predicate not established. Each
// is joined to ErrSetupTransition; a caller of the transaction is told none
// of them (owner decision entry 79: a refusal's cause may go to the node's
// own log only).
var (
	// ErrSetupOpenAdminState: the all-shard token-admin state is not
	// established equal to the CEB's expected hash at the open.
	ErrSetupOpenAdminState = errors.New("DRWA open: token-admin state not established")
	// ErrSetupOpenSupplyState: the canonical SupplyState at the supply origin
	// is not established as matching the token and its current binding.
	ErrSetupOpenSupplyState = errors.New("DRWA open: supply state not established")
	// ErrSetupOpenPositionTracking: a preserve-and-close token's
	// PositionTrackingState is not established on every execution shard.
	ErrSetupOpenPositionTracking = errors.New("DRWA open: position tracking state not established")
	// ErrSetupOpenFence: the absence of a prohibited owner or fence of the
	// token is not established (DEFECTS 55).
	ErrSetupOpenFence = errors.New("DRWA open: no prohibited owner or fence not established")
)

// setupTransitionHost is the setupLifecycleHost of one native call on the
// metachain. From the node's own state and the call's bytes only, it
// verifies a setup transition of an activated token:
//   - the phase evidence is of exactly the phases the transition needs: the
//     readiness phase for the seal; the seal's phase and the quiescence phase,
//     in that order, for the open; each of the setup family, of this token,
//     this CEB epoch and this CEB hash;
//   - the certificate: one Program Administration approval of the current
//     installed set, through the scoped authority check under the use of the
//     transition (Part A L1749-1750, L985), over a digest that binds the
//     network domain, the token, the CEB epoch and hash and the transition;
//   - for the seal, the token-admin precondition (SetupAdminStateVerifier);
//   - for the open (L2489-2503): the token-admin state established again at
//     the open (the same SetupAdminStateVerifier the seal asks: the current
//     state, not the seal's earlier answer), the canonical SupplyState at
//     the supply origin (SetupSupplyStateVerifier), for a preserve-and-close
//     token the PositionTrackingState of every execution shard
//     (SetupPositionTrackingVerifier), the metachain's own open-effect
//     accumulator at zero with the empty root, the plane NORMAL, and the
//     token-scope Emergency Restriction head inactive (SetupEmergencyHead).
//     The fourth state predicate of the open is "no prohibited owner/fence"
//     (SetupOpenFenceVerifier, Part B L960).
//     A predicate without its source refuses the open: none is assumed.
//
// It reads only. The lifecycle write is setupLifecycle's.
type setupTransitionHost struct {
	approvals  *registrationApprovalCodec
	admissions *scopedAdmissionRecords
	source     HeaderTimeSource
	limits     scopedAuthorityLimits
	// actor is the natively authenticated sender of the call.
	actor []byte
	// effects is the metachain's own accumulator; admin the seal's
	// precondition. Either may be nil: the transition that needs it is then
	// refused.
	effects   SetupQuiescenceSource
	admin     SetupAdminStateVerifier
	emergency SetupEmergencyHead
	// supply and positions are the open's two state predicates; nil refuses
	// the open (positions: of a preserve-and-close token).
	supply    SetupSupplyStateVerifier
	positions SetupPositionTrackingVerifier
	// fences is the open's fourth state predicate (DEFECTS 55); nil refuses
	// the open.
	fences        SetupOpenFenceVerifier
	preSealOrigin *SetupOrigin
}

func newSetupTransitionHost(approvals *registrationApprovalCodec, admissions *scopedAdmissionRecords, source HeaderTimeSource,
	limits scopedAuthorityLimits, actor []byte, effects SetupQuiescenceSource, admin SetupAdminStateVerifier,
	emergency SetupEmergencyHead) (*setupTransitionHost, error) {
	if approvals == nil || approvals.source == nil || approvals.codec == nil || admissions == nil || admissions.codec != approvals.source ||
		check.IfNil(source) || len(actor) == 0 || limits.members == 0 || limits.proofs == 0 || limits.bytes == 0 || limits.lifetime == 0 {
		return nil, ErrSetupTransition
	}
	return &setupTransitionHost{approvals: approvals, admissions: admissions, source: source, limits: limits,
		actor: bytes.Clone(actor), effects: effects, admin: admin, emergency: emergency}, nil
}

// IsInterfaceNil returns true if there is no value under the interface.
func (h *setupTransitionHost) IsInterfaceNil() bool { return h == nil }

// setupTransitionDigest is what a setup certificate signs for (EXPERIMENTAL):
// H(frame(network domain, token, CEB epoch (8 bytes), CEB hash, transition)).
func setupTransitionDigest(codec *registrationRecords, domain, token []byte, epoch uint64, cebHash []byte, next string) ([]byte, error) {
	payload, err := codec.frame(domain, token, binary.BigEndian.AppendUint64(nil, epoch), cebHash, []byte(next))
	if err != nil {
		return nil, err
	}
	return codec.hasher.Compute(string(payload)), nil
}

// setupTransitionPhases is the phase evidence each transition needs, in order.
var setupTransitionPhases = map[string][]string{
	"SETUP_SEALED": {setupReadinessPhase},
	"OPEN":         {"SETUP_SEALED", setupQuiescencePhase},
}

// VerifySetupTransition is setupLifecycleHost.
func (h *setupTransitionHost) VerifySetupTransition(context *HeaderTimeContext, view lifecycleReadView, next string, phases []setupPhaseEvidence, certificates []byte) error {
	if h == nil {
		return ErrSetupTransition
	}
	c := h.approvals
	preSealRequired := h.preSealOrigin != nil && h.preSealOrigin.preSealRequired
	wanted := setupRequiredPhases(next, preSealRequired)
	_, known := setupTransitionPhases[next]
	if context == nil || !known || len(phases) != len(wanted) || len(certificates) == 0 || view.activation != "Active" {
		return ErrSetupTransition
	}
	current, err := h.source.EvaluatedHeaderTimeContext()
	if err != nil {
		return err
	}
	if current != context {
		return ErrInactiveHeaderTime
	}
	for i, phase := range phases {
		b, e := decodeConvergenceBinding(c.codec, phase.binding)
		if e != nil {
			return e
		}
		if string(b.Family) != ConvergenceFamilySetup || string(b.Phase) != wanted[i] || !bytes.Equal(b.Token, view.token) ||
			b.Version != view.cebEpoch || !bytes.Equal(b.Digest, view.cebHash) || len(phase.commitment) != c.codec.hasher.Size() {
			return ErrSetupTransition
		}
	}

	// The programme of the token, from the registration the node holds.
	stored, _, err := c.source.registeredToken(view.token)
	if err != nil {
		return err
	}
	intent := stored.body
	decision, err := c.fields(intent.issuerProgramAdmissionDecision, 6, c.bounds.bytes)
	if err != nil {
		return err
	}
	named, err := c.fields(decision[0], 3, c.bounds.bytes)
	if err != nil {
		return err
	}
	d, scope, err := c.decodeBootstrapAdmissionDecision(h.admissions, intent, named[1])
	if err != nil {
		return err
	}

	// The current Program Administration set: the installed one (L2347-2351).
	bodies, err := newAuthorityBodyCodec(c.source, authorityBodyBounds{c.bounds.bytes, c.bounds.fieldBytes, c.bounds.roleBytes, c.bounds.maxMembers})
	if err != nil {
		return err
	}
	proposed, err := bodies.selectIntentPA(intent, d.owner, d.program)
	if err != nil {
		return err
	}
	state := c.source.state
	_, installed, _, err := InstalledProgrammeAuthoritySets(state.accounts, c.source.marshaller, c.source.hasher, c.source.maxBytes,
		c.bounds.fieldBytes, c.bounds.roleBytes, c.bounds.maxMembers, view.token)
	if err != nil {
		return err
	}
	found := false
	for _, hash := range installed {
		found = found || bytes.Equal(hash, proposed.hash)
	}
	if !found {
		return ErrSetupTransition
	}

	use := scopedSetupSeal
	if next == "OPEN" {
		use = scopedSetupOpen
	}
	digest, err := setupTransitionDigest(c.codec, intent.networkDomain, view.token, view.cebEpoch, view.cebHash, next)
	if err != nil {
		return err
	}
	// The plane must be NORMAL for both transitions: for the open by Part A
	// L2501, for the seal because the scoped authority check admits a
	// Program Administration control operation only on a NORMAL plane.
	plane, err := setupPlane(c.source)
	if err != nil {
		return err
	}
	// The action and its owner are the setup instance of this token and CEB:
	// the first phase's instance coordinate, the same for every phase.
	first, err := decodeConvergenceBinding(c.codec, phases[0].binding)
	if err != nil {
		return err
	}
	request := scopedAuthorityRequest{use: use, phase: scopedDirect, locus: core.MetachainShardId, targetShard: core.MetachainShardId,
		domain: intent.networkDomain, scope: scope, subject: view.token, action: first.Action, owner: first.Action, digest: digest}
	authority := scopedAuthorityView{request: request.clone(), time: context,
		current: map[string]scopedAuthoritySet{scopedPA: activationSet(proposed)},
		plane:   plane, activation: view.activation, lrc: view.lifecycle,
		scopeAppointment: &scopedAppointmentContext{owner: d.owner, scope: scope, domain: intent.networkDomain},
		nativeActor:      bytes.Clone(h.actor), issuerIdentity: intent.issuer, memberRule: scopedSyntheticThresholdOnly}
	raw, err := registrationBoundedFields(c.codec, certificates, 1, 1, c.codec.maxBytes)
	if err != nil {
		return ErrSetupTransition
	}
	proof, err := decodeScopedAuthorityProof(c.codec, h.limits, raw[0], scopedAuthorityRequirement{scopedPA, "approval", scopedCurrent})
	if err != nil {
		return err
	}
	if err = verifyScopedAuthorityAt(context, c.codec, &protectedViewReader{authority}, request, []scopedAuthorityProof{proof}, h.limits); err != nil {
		return err
	}

	if next == "SETUP_SEALED" {
		if preSealRequired {
			if err = h.preSealOrigin.verifyPreSealFence(view.token, view.cebEpoch, view.cebHash); err != nil {
				return err
			}
		}
		if check.IfNil(h.admin) {
			return ErrSetupTransition
		}
		if err = h.admin.VerifySetupAdminState(bytes.Clone(view.token), view.cebEpoch, bytes.Clone(view.cebHash)); err != nil {
			return err
		}
		// DEFECTS 54 (owner decision 74, decision 1 C): no seal while any
		// admin effect of the token is open, read from the same metachain
		// accumulator the open reads. Without the accumulator, refused.
		return h.noOpenEffects(view.token)
	}
	// OPEN: the plane NORMAL (checked above), the token's emergency head
	// inactive, and the metachain's own zero.
	if check.IfNil(h.effects) || check.IfNil(h.emergency) {
		return ErrSetupTransition
	}
	// The three state predicates of the open, each from its own source and
	// each refusing without one (Part A L2489-2503, L4528-4531).
	if check.IfNil(h.admin) {
		return errors.Join(ErrSetupTransition, ErrSetupOpenAdminState)
	}
	if err = h.admin.VerifySetupAdminState(bytes.Clone(view.token), view.cebEpoch, bytes.Clone(view.cebHash)); err != nil {
		return errors.Join(ErrSetupTransition, ErrSetupOpenAdminState, err)
	}
	if err = h.verifyOpenState(view); err != nil {
		return err
	}
	if check.IfNil(h.fences) {
		return errors.Join(ErrSetupTransition, ErrSetupOpenFence)
	}
	if err = h.fences.VerifyNoProhibitedOwnerOrFence(bytes.Clone(view.token), view.cebEpoch, bytes.Clone(view.cebHash)); err != nil {
		return errors.Join(ErrSetupTransition, ErrSetupOpenFence, err)
	}
	if err = h.emergency.VerifyTokenRestrictionInactive(bytes.Clone(view.token)); err != nil {
		return err
	}
	return h.noOpenEffects(view.token)
}

// verifyOpenState establishes the origin SupplyState and, when required,
// every shard's continuing PositionTrackingState. Neither state is assumed.
func (h *setupTransitionHost) verifyOpenState(view lifecycleReadView) error {
	if check.IfNil(h.supply) {
		return errors.Join(ErrSetupTransition, ErrSetupOpenSupplyState)
	}
	if err := h.supply.VerifyOpenSupplyState(bytes.Clone(view.token), view.cebEpoch, bytes.Clone(view.cebHash)); err != nil {
		return errors.Join(ErrSetupTransition, ErrSetupOpenSupplyState, err)
	}
	if bytes.Equal(view.closurePlan, []byte("preserve-and-close")) {
		if check.IfNil(h.positions) {
			return errors.Join(ErrSetupTransition, ErrSetupOpenPositionTracking)
		}
		// The classified factory binds both predicates to the same native
		// SetupOrigin. Its two methods establish the same exact all-shard
		// sealed state: each credited shard has independently checked both
		// the supply and position records under this CEB. Within this one
		// read-only native operation nothing intervenes between these
		// predicates; do not read the same CEB/dependencies/credit twice.
		// Distinct or non-native owners still execute both independent
		// checks. Neither an absent position owner nor a partial phase
		// can take this reuse path.
		supply, nativeSupply := h.supply.(*SetupOrigin)
		positions, nativePositions := h.positions.(*SetupOrigin)
		if nativeSupply && nativePositions && supply == positions {
			return nil
		}
		if err := h.positions.VerifyOpenPositionTracking(bytes.Clone(view.token), view.cebEpoch, bytes.Clone(view.cebHash)); err != nil {
			return errors.Join(ErrSetupTransition, ErrSetupOpenPositionTracking, err)
		}
	} else if !bytes.Equal(view.closurePlan, []byte("burn-and-retire")) {
		return ErrSetupTransition
	}
	return nil
}

// noOpenEffects requires the metachain's own accumulator of the token to hold
// no open effect: count zero and the empty root. It only reads.
func (h *setupTransitionHost) noOpenEffects(token []byte) error {
	if check.IfNil(h.effects) {
		return ErrSetupTransition
	}
	count, root, err := h.effects.OpenEffects(bytes.Clone(token))
	if err != nil {
		return err
	}
	if count != 0 || !bytes.Equal(root, common.EmptyTrieHash) {
		return ErrSetupTransition
	}
	return nil
}

// setupPlane reads the plane state as activation does (owner decision 61,
// H-2 A): NORMAL exactly while the record the metachain genesis wrote has its
// genesis NORMAL form.
func setupPlane(codec *registrationRecords) (string, error) {
	account, err := codec.state.systemAccount()
	if err != nil {
		return "", err
	}
	plane, _, err := account.RetrieveValue([]byte(genesisPlaneKey))
	if err != nil {
		return "", err
	}
	if len(plane) != 46 || !bytes.Equal(plane[:14], append([]byte("NORMAL"), make([]byte, 8)...)) {
		return "", ErrSetupTransition
	}
	return "NORMAL", nil
}

// ReserveSetupTransition is setupLifecycleHost. The transition replaces the
// token's one lifecycle record by a record of the same token and CEB epoch;
// it retains no new record. The propagation it starts is prepaid when it is
// emitted (LifecycleSealOrigin.Replicate funds the whole fan-out before a
// call is added), in the same journal. This method admits exactly that
// replacement and charges nothing itself.
func (h *setupTransitionHost) ReserveSetupTransition(token []byte, epoch uint64, hash, predecessor, successor []byte) error {
	c := h.approvals.codec
	if len(hash) != c.hasher.Size() {
		return ErrSetupTransition
	}
	for next, prior := range map[string]string{"SETUP_SEALED": "SETUP", "OPEN": "SETUP_SEALED"} {
		before, err := lifecycleSealRecord(c, token, epoch, prior)
		if err != nil {
			return err
		}
		after, err := lifecycleSealRecord(c, token, epoch, next)
		if err != nil {
			return err
		}
		if bytes.Equal(before, predecessor) && bytes.Equal(after, successor) {
			return nil
		}
	}
	return ErrSetupTransition
}
