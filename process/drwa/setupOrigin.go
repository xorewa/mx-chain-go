package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"

	"github.com/multiversx/mx-chain-go/common"
)

// SetupPhaseCarrierClass is the carrier class of the call by which the
// metachain asks every shard for a setup phase the shard produces. Its five
// schedule entries are this class name followed by Source, Destination,
// Success, Refund and Completion. EXPERIMENTAL as the carrier section is; no
// repository schedule has the entries (owner decision entry 59-A).
const SetupPhaseCarrierClass = "SetupPhase"

// setupPhaseEffectTag separates the funding identity of one setup phase's
// fan-out from every other effect.
const setupPhaseEffectTag = "DRWA/SETUP_PHASE_EFFECT/experimental1"

// ErrSetupOrigin refuses a setup phase operation on the metachain.
var ErrSetupOrigin = errors.New("invalid DRWA setup phase operation")

// ArgsSetupOrigin holds the owners the setup phases act through, all over the
// metachain node's account store. No value has a default.
type ArgsSetupOrigin struct {
	// Seal is the owner of the setup family: it derives a phase's coordinates
	// from the metachain's lifecycle record and current CEB pointer, and holds
	// the node's local dependency gate.
	Seal    *LifecycleSealOrigin
	Funding *CarrierFunding
	// Host is the node's convergence host: it admits a phase's creation.
	Host        *ConvergenceHost
	AmountBytes int
}

// SetupOrigin is the metachain owner of the two setup phases a shard produces
// itself (SETUP_READY_ACK and DRWAQuiescenceAck; Part A L2413-2468,
// L2489-2499). It gives each setup phase's instance from the node's own
// state, opens a phase (creates its record and asks every execution shard,
// funded before anything is emitted), sends an unanswered shard's call again,
// applies a call's native callback to its funding, and is the additional
// condition for crediting a shard's acknowledgement: the shard's commitment
// to its own state, read as canonically final, must be exactly what the
// metachain derives from the CEB. It writes no lifecycle record and credits
// no acknowledgement itself.
type SetupOrigin struct {
	args                 ArgsSetupOrigin
	codec                *registrationRecords
	records              *rootLeafRecords
	boundary             *RollbackContainment
	preSealRequired      bool
	openEvidenceRequired bool
	preSealFence         SetupPreSealAdminFence
	nativeAdminFence     *setupAdminMutationFence // candidate concrete origin component; never sufficient alone
	openInventory        *SetupOperations
}

// NewSetupOrigin creates the owner at node construction, over a store without
// uncommitted changes. It reads no state.
func NewSetupOrigin(args ArgsSetupOrigin) (*SetupOrigin, error) {
	// The setup carrier, lifecycle family, and canonical convergence host
	// must be the actual owners of the same native journal and block.
	if args.Seal == nil || args.Funding == nil || args.Host == nil || args.Seal.args.Shards == 0 ||
		args.Seal.args.Funding != args.Funding ||
		args.Funding.codec.state.accounts != args.Seal.codec.state.accounts ||
		args.Host.args.Accounts != args.Seal.codec.state.accounts ||
		args.Host.args.Block != args.Funding.args.Block ||
		args.Host.args.Owners[ConvergenceFamilySetup] != args.Seal {
		return nil, ErrSetupOrigin
	}
	records, err := newRootLeafRecords(args.Seal.codec, args.AmountBytes)
	if err != nil {
		return nil, errors.Join(ErrSetupOrigin, err)
	}
	boundary, err := NewRollbackContainment(args.Seal.codec.state.accounts)
	if err != nil {
		return nil, errors.Join(ErrSetupOrigin, err)
	}
	return &SetupOrigin{args: args, codec: args.Seal.codec, records: records, boundary: boundary}, nil
}

// IsInterfaceNil returns true if there is no value under the interface.
func (o *SetupOrigin) IsInterfaceNil() bool { return o == nil }

// transition returns the one instance of a setup phase of token, from the
// metachain's own state: the coordinates the family owner derives while the
// metachain's lifecycle record is the state the phase belongs to, the
// dependency hash of the current CEB as the metachain's own gate holds it
// complete, and every configured execution shard.
func (o *SetupOrigin) transition(token []byte, phase string) (convergenceTransition, error) {
	var none convergenceTransition
	action, digest, target, lineage, predecessor, epoch, err := o.args.Seal.SetupPhaseCoordinates(token, phase)
	if err != nil {
		return none, err
	}
	return o.transitionOf(token, phase, epoch, action, digest, target, lineage, predecessor)
}

// transitionToCome returns the instance of the phase a transition of token
// will create once it has written the lifecycle record next — the seal's own
// phase, which belongs to the state SETUP_SEALED and so has no coordinates
// while the record is still SETUP. It is derived from the token, the epoch
// and the CEB hash alone, as the family owner derives it after the write, so
// that the operation can ask, before its first write, whether the creation
// will be admitted. It reads only.
func (o *SetupOrigin) transitionToCome(token []byte, epoch uint64, cebHash []byte, phase string) (convergenceTransition, error) {
	var none convergenceTransition
	states, known := setupPhaseStates[phase]
	if !known {
		return none, ErrSetupOrigin
	}
	action, digest, target, lineage, predecessor, err := setupPhaseCoordinates(o.codec, token, epoch, cebHash, states)
	if err != nil {
		return none, err
	}
	return o.transitionOf(token, phase, epoch, action, digest, target, lineage, predecessor)
}

func (o *SetupOrigin) transitionOf(token []byte, phase string, epoch uint64, action, digest, target, lineage, predecessor []byte) (convergenceTransition, error) {
	var none convergenceTransition
	cebHash, dependencies, err := o.args.Seal.args.Dependencies.VerifyCurrentEpoch(token, epoch)
	if err != nil {
		return none, err
	}
	if !bytes.Equal(cebHash, digest) {
		return none, ErrSetupOrigin
	}
	shards := make([]uint32, o.args.Seal.args.Shards)
	ids := make([][]byte, len(shards))
	for i := range shards {
		shards[i] = uint32(i)
		ids[i] = binary.BigEndian.AppendUint32(nil, uint32(i))
	}
	set, err := o.codec.frame(ids...)
	if err != nil {
		return none, err
	}
	return convergenceTransition{action: action, digest: digest, token: bytes.Clone(token), version: epoch, target: target,
		dependencies: dependencies, requiredSet: o.codec.hasher.Compute(string(set)), shards: shards,
		context: &convergencePhaseContext{family: []byte(ConvergenceFamilySetup), phase: []byte(phase), lineage: lineage, predecessor: predecessor}}, nil
}

// setupPhaseOf is one setup phase of the origin: the PhaseTransitionSource of
// the presenter of acknowledgements, and for the two phases a shard produces
// itself its PhaseAcknowledgementCheck.
type setupPhaseOf struct {
	origin *SetupOrigin
	phase  string
}

// SetupPhaseNames are the phases of the setup family, in the order a token
// passes them.
func SetupPhaseNames() []string {
	return []string{setupReadinessPhase, "SETUP_SEALED", setupQuiescencePhase}
}

// EnabledPhaseNames describes the presenter's exact construction-time phase
// inventory from the same native origin that supplies Phase. The additional
// confirmation and OPEN evidence obligations are selected by the origin,
// not independently by the dispatch factory. Each returned list is detached.
func (o *SetupOrigin) EnabledPhaseNames() []string {
	if o == nil {
		return nil
	}
	phases := []string{setupReadinessPhase}
	if o.preSealRequired {
		phases = append(phases, SetupPreSealAdminPhase)
	}
	phases = append(phases, "SETUP_SEALED", setupQuiescencePhase)
	if o.openEvidenceRequired {
		phases = append(phases, "OPEN")
	}
	return phases
}

// Phase returns the source and the check of one phase of the setup family,
// for PhaseAcknowledgements.SetPhase. Every phase of the family has a check:
// no shard is credited in a setup phase on its acknowledgement item alone.
func (o *SetupOrigin) Phase(phase string) (PhaseTransitionSource, PhaseAcknowledgementCheck, error) {
	if _, known := setupPhaseStates[phase]; !known || (phase == SetupPreSealAdminPhase && !o.preSealRequired) || (phase == "OPEN" && !o.openEvidenceRequired) {
		return nil, nil, ErrSetupOrigin
	}
	p := &setupPhaseOf{origin: o, phase: phase}
	return p, p, nil
}

// VerifyOpenSupplyState is the source of the open's condition "canonical
// SupplyState exists at the CEB supply origin and matches the token/current
// supply-origin binding" (Part A L2497-2499; SetupSupplyStateVerifier).
//
// The SupplyState is on the supply-origin shard, not here. What the metachain
// holds is the seal's phase: a shard is credited in it only when the
// presenter was shown the records that shard committed when it applied the
// seal and they passed the rules under the metachain's own CEB
// (verifyPhaseAcknowledgement), and nothing changes the records on a sealed
// shard. So the condition holds when the seal's phase of exactly this token,
// CEB epoch and CEB hash is credited by every shard, and that is what is
// read here. It is not recomputed from the records at the open: a shard's
// entry in the phase record is one hash. A phase record written by anything
// but the presenter is therefore not evidence of the condition.
func (o *SetupOrigin) VerifyOpenSupplyState(token []byte, epoch uint64, cebHash []byte) error {
	return o.sealCredited(token, epoch, cebHash)
}

// VerifyOpenPositionTracking is the source of the open's condition on a
// preserve-and-close token (Part A L4528-4531: "setup attestations prove
// every shard's PositionTrackingState exists, is initialized ..., and is
// consistent with all initial position effects"; SetupPositionTrackingVerifier).
// The attestations are the shards' seal acknowledgements with their state
// items, as for VerifyOpenSupplyState. Whether the tracked quantities add up
// to the live supply is not checked at the open (owner entry 108: "for now A").
func (o *SetupOrigin) VerifyOpenPositionTracking(token []byte, epoch uint64, cebHash []byte) error {
	return o.sealCredited(token, epoch, cebHash)
}

// sealCredited requires the seal's phase of token under exactly this CEB
// epoch and hash to be credited by every execution shard. It only reads.
func (o *SetupOrigin) sealCredited(token []byte, epoch uint64, cebHash []byte) error {
	t, err := o.transitionToCome(token, epoch, cebHash, "SETUP_SEALED")
	if err != nil {
		return errors.Join(ErrSetupOrigin, err)
	}
	records := &convergenceRecords{codec: o.codec, boundary: o.boundary, maxShards: len(t.shards), host: o.args.Host}
	key, binding, err := records.encode(t)
	if err != nil {
		return errors.Join(ErrSetupOrigin, err)
	}
	progress, err := records.load(key, binding, len(t.shards))
	if err != nil {
		return errors.Join(ErrSetupOrigin, err)
	}
	if !progress.full() {
		return ErrSetupOrigin
	}
	return nil
}

func (p *setupPhaseOf) phaseTransition(token []byte) (convergenceTransition, error) {
	return p.origin.transition(token, p.phase)
}

// view reads the fields of the token's current CEB that fix what a shard
// initializes, from the metachain's own body of that epoch and hash.
func (o *SetupOrigin) view(token []byte, epoch uint64, cebHash []byte) (lifecycleReadView, error) {
	var none lifecycleReadView
	identity, err := o.codec.frame(token, binary.BigEndian.AppendUint64(nil, epoch))
	if err != nil {
		return none, err
	}
	account, err := o.codec.state.systemAccount()
	if err != nil {
		return none, err
	}
	raw, _, err := account.RetrieveValue(append([]byte(currentLocalBodyPrefix), identity...))
	if err != nil {
		return none, err
	}
	if len(raw) == 0 || !bytes.Equal(o.codec.hasher.Compute(string(raw)), cebHash) {
		return none, ErrSetupOrigin
	}
	body, err := decodeCEB(o.codec, raw)
	if err != nil {
		return none, err
	}
	if !bytes.Equal(body.token, token) || body.epoch != epoch || body.supplyOriginShard >= o.args.Seal.args.Shards {
		return none, ErrSetupOrigin
	}
	return lifecycleReadView{token: bytes.Clone(token), cebHash: bytes.Clone(cebHash), cebEpoch: epoch, closurePlan: body.closurePlan,
		supplyOrigin: body.supplyOrigin, supplyOriginShard: body.supplyOriginShard, tokenType: body.tokenType}, nil
}

// verifyPhaseAcknowledgement is the setup family's condition for crediting a
// shard in a phase (PhaseAcknowledgementCheck). The presenter carries the
// evidence of the shard's second item and, for the seal, the SupplyState and
// PositionTrackingState records the shard committed in it (empty for a
// record the shard does not hold).
//
// It refuses unless that item is final in the very executed header the
// acknowledgement names and its value is exactly the commitment the metachain
// derives itself: for readiness, to the exact initialized SupplyState and
// PositionTrackingState the CEB gives that shard (Part A L2438-2439,
// L2455-2457) with the binding's dependency hash; for quiescence, to
// {token, CEB epoch, open_effect_count = 0, the empty root} (L2496,
// L4054-4055); for the seal, to the two records the presenter shows, which
// must be what the CEB the metachain holds allows that shard to hold - the
// SupplyState exactly on the supply-origin shard and of the token, family,
// origin address and origin shard of that CEB (L2497-2499), the
// PositionTrackingState exactly under preserve-and-close (L2456-2458,
// L4528-4531) - by the decoder the shard itself read them with. Neither record is accepted alone: the acknowledgement item is
// the host's condition, this item is this one's, both under one binding, one
// shard and one executed header. It returns the item's value as the
// acknowledgement's attachment.
func (p *setupPhaseOf) verifyPhaseAcknowledgement(token, binding []byte, shard uint32, origin []byte, items PhaseFinalItems, extra [][]byte) ([]byte, error) {
	o := p.origin
	carried := 1
	if p.phase == "SETUP_SEALED" {
		carried = 3
	}
	if items == nil || len(extra) != carried || len(extra[0]) == 0 || shard >= o.args.Seal.args.Shards {
		return nil, ErrSetupOrigin
	}
	b, err := decodeConvergenceBinding(o.codec, binding)
	if err != nil {
		return nil, err
	}
	if string(b.Family) != ConvergenceFamilySetup || string(b.Phase) != p.phase || !bytes.Equal(b.Token, token) {
		return nil, ErrSetupOrigin
	}
	var key, expected []byte
	switch p.phase {
	case SetupPreSealAdminPhase:
		if e := o.verifyPreSealFence(token, b.Version, b.Digest); e != nil {
			return nil, e
		}
		admin, e := setupExpectedAdmin(o.codec, token, b.Version, b.Digest)
		if e != nil {
			return nil, e
		}
		key, expected, err = setupPreSealItem(o.codec, binding, shard, admin)
	case "OPEN":
		identity, e := o.codec.frame(token, []byte("OPEN"))
		if e != nil {
			return nil, e
		}
		key = append([]byte(lifecycleSealAckPrefix), identity...)
		expected, err = o.codec.frame(binary.BigEndian.AppendUint64(nil, b.Version), o.codec.hasher.Compute(string(binding)))
	case setupReadinessPhase:
		view, e := o.view(token, b.Version, b.Digest)
		if e != nil {
			return nil, e
		}
		supply, positions, e := setupInitialRecords(o.records, view, shard)
		if e != nil {
			return nil, e
		}
		key, expected, err = setupReadinessStateItem(o.codec, binding, shard, supply, positions, b.Dependencies)
	case setupQuiescencePhase:
		key, expected, err = setupQuiescenceStateItem(o.codec, binding, shard, token, b.Version, 0, common.EmptyTrieHash)
	case "SETUP_SEALED":
		view, e := o.view(token, b.Version, b.Digest)
		if e != nil {
			return nil, e
		}
		if e = attestedLocalState(o.records, view, shard, extra[1], extra[2]); e != nil {
			return nil, errors.Join(ErrSetupOrigin, e)
		}
		key, expected, err = setupSealStateItem(o.codec, token, binding, shard, extra[1], extra[2])
	default:
		return nil, ErrSetupOrigin
	}
	if err != nil {
		return nil, err
	}
	header, value, err := items(key, extra[0])
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(header, origin) || !bytes.Equal(value, expected) {
		return nil, ErrSetupOrigin
	}
	// The item's value is the further authenticated part of the shard's
	// acknowledgement: bound into the shard's entry of the phase record, and
	// so into the phase's completed commitment.
	return bytes.Clone(value), nil
}

// setupPhaseLeg is what one call of a phase carries, and its funding identity.
type setupPhaseLeg struct {
	t             convergenceTransition
	binding       []byte
	effect, data  []byte
	epoch         uint64
	phase         string
	alreadyExists bool
}

// admit builds the call of a phase of token from this node's state. Only the
// two phases a shard produces are opened here.
func (o *SetupOrigin) admit(output *vmcommon.VMOutput, token []byte, phase string) (*setupPhaseLeg, error) {
	if output == nil || (phase != setupReadinessPhase && phase != setupQuiescencePhase && phase != SetupPreSealAdminPhase) {
		return nil, ErrSetupOrigin
	}
	t, err := o.transition(token, phase)
	if err != nil {
		return nil, err
	}
	if phase == SetupPreSealAdminPhase {
		if err = o.verifyPreSealFence(token, t.version, t.digest); err != nil {
			return nil, err
		}
		if err = o.verifyPreSealReadiness(token); err != nil {
			return nil, err
		}
	}
	key, binding, err := (&convergenceRecords{codec: o.codec, maxShards: len(t.shards)}).encode(t)
	if err != nil {
		return nil, err
	}
	account, err := o.codec.state.systemAccount()
	if err != nil {
		return nil, err
	}
	record, _, err := account.RetrieveValue(key)
	if err != nil {
		return nil, err
	}
	preimage, err := o.codec.frame([]byte(setupPhaseEffectTag), binding)
	if err != nil {
		return nil, err
	}
	data := SetupPhaseFunctionName + "@" + hexEncode(token) + "@" + hexEncode(binary.BigEndian.AppendUint64(nil, t.version)) +
		"@" + hexEncode([]byte(phase)) + "@" + hexEncode(binding)
	return &setupPhaseLeg{t: t, binding: binding, effect: o.codec.hasher.Compute(string(preimage)), data: []byte(data),
		epoch: t.version, phase: phase, alreadyExists: len(record) != 0}, nil
}

// emit adds one native asynchronous call for shard to output, after every
// transfer already in it. The call carries, as its LAST argument, eight bytes
// big-endian, the destination work of the effect's RETAINED price (DEFECTS
// 80, as the admin envelope's work limit, Part A L3222): the shard consumes
// at most that much of the gas the call brings. The open and every redrive
// emit it from the retained price, so a redrive is the same leg, byte for
// byte.
func (l *setupPhaseLeg) emit(output *vmcommon.VMOutput, shard uint32, gas, destination uint64) error {
	index, err := setupNextTransferIndex(output, 1)
	if err != nil {
		return err
	}
	address := registryDeltaSystemAddress(shard)
	if output.OutputAccounts == nil {
		output.OutputAccounts = make(map[string]*vmcommon.OutputAccount, 1)
	}
	account, exists := output.OutputAccounts[string(address)]
	if !exists {
		account = &vmcommon.OutputAccount{Address: address, BalanceDelta: big.NewInt(0)}
		output.OutputAccounts[string(address)] = account
	}
	delivery := append(bytes.Clone(l.effect), uint8(shard))
	account.OutputTransfers = append(account.OutputTransfers, vmcommon.OutputTransfer{
		Index: index, Value: big.NewInt(0), GasLimit: gas,
		Data:      append(bytes.Clone(l.data), "@"+hexEncode(binary.BigEndian.AppendUint64(nil, destination))...),
		AsyncData: []byte("@" + hexEncode(delivery) + "@" + hexEncode(l.effect)),
		CallType:  vmData.AsynchronousCall, SenderAddress: bytes.Clone(core.ESDTSCAddress),
	})
	return nil
}

// setupNextTransferIndex returns the index the next transfer added to output
// takes, after every transfer already in it, and refuses an output to which
// calls more transfers cannot be added (a missing account entry, the index
// space exhausted). The operations ask it before their first write, so that
// an output they cannot write to is refused with nothing written.
func setupNextTransferIndex(output *vmcommon.VMOutput, calls uint32) (uint32, error) {
	index := uint32(0)
	for _, account := range output.OutputAccounts {
		if account == nil {
			return 0, ErrSetupOrigin
		}
		for _, transfer := range account.OutputTransfers {
			if transfer.Index >= index {
				if transfer.Index == ^uint32(0) {
					return 0, ErrSetupOrigin
				}
				index = transfer.Index + 1
			}
		}
	}
	if calls == 0 || index > ^uint32(0)-(calls-1) {
		return 0, ErrSetupOrigin
	}
	return index, nil
}

// OpenPhase opens a setup phase of token that the shards produce: it creates
// the phase's record (admitted and charged by the convergence host), funds
// the whole fan-out from available gas units of the operation in execution,
// and adds to output, for every execution shard, the call that asks for the
// shard's acknowledgement. Readiness is opened while the metachain's
// lifecycle record is SETUP, quiescence while it is SETUP_SEALED; the family
// owner refuses every other state. A phase is opened once; a shard that did
// not answer is served by Redrive. It runs in the journal of the native call
// that carries it and neither commits nor reverts.
func (o *SetupOrigin) OpenPhase(output *vmcommon.VMOutput, token []byte, phase string, available uint64) (uint64, error) {
	leg, err := o.admit(output, token, phase)
	if err != nil {
		return 0, errors.Join(ErrSetupOrigin, err)
	}
	if leg.alreadyExists {
		return 0, ErrSetupOrigin
	}
	records := &convergenceRecords{codec: o.codec, boundary: o.boundary, maxShards: len(leg.t.shards), host: o.args.Host}
	create, err := records.prepareCreate(leg.t)
	if err != nil {
		return 0, errors.Join(ErrSetupOrigin, err)
	}
	shards := o.args.Seal.args.Shards
	if _, err = setupNextTransferIndex(output, shards); err != nil {
		return 0, err
	}
	// Everything the opening retains and pays is asked for before its first
	// write (DEFECTS items 36 and 37): what the phase's creation retains,
	// then the funding record of the fan-out, in that order, against the
	// chain-global budget of the host and of the funding owner, and the gas
	// of the whole fan-out. A phase is never created and then left unfunded.
	creation, err := records.creationWrites(leg.t)
	if err != nil {
		return 0, errors.Join(ErrSetupOrigin, err)
	}
	funded, err := o.args.Funding.acceptWrite(SetupPhaseCarrierClass, leg.effect, shards)
	if err != nil {
		return 0, errors.Join(ErrSetupOrigin, err)
	}
	if err = o.args.Host.admitsRetained(append(append([]scopedAdmissionWrite(nil), creation...), funded)...); err != nil {
		return 0, errors.Join(ErrSetupOrigin, err)
	}
	if err = o.args.Funding.admitsAccept(SetupPhaseCarrierClass, leg.effect, shards, available, creation...); err != nil {
		return 0, errors.Join(ErrSetupOrigin, err)
	}
	if _, err = create(); err != nil {
		return 0, errors.Join(ErrSetupOrigin, err)
	}
	reservation, err := o.args.Funding.Accept(SetupPhaseCarrierClass, leg.effect, shards, available)
	if err != nil {
		return 0, err
	}
	// A call without gas is applied and never answered.
	if reservation.LegGas == 0 {
		return 0, ErrSetupOrigin
	}
	for shard := uint32(0); shard < shards; shard++ {
		if err = leg.emit(output, shard, reservation.LegGas, reservation.Price.Destination); err != nil {
			return 0, err
		}
	}
	return reservation.Remaining, nil
}

// Redrive adds the same call again for one execution shard whose outcome has
// not arrived, funded at the retained entries. The shard writes nothing
// twice. A phase that was not opened, and a shard the effect has no leg for,
// are refused.
func (o *SetupOrigin) Redrive(output *vmcommon.VMOutput, token []byte, phase string, shard uint32, available uint64) (uint64, error) {
	leg, err := o.admit(output, token, phase)
	if err != nil {
		return 0, errors.Join(ErrSetupOrigin, err)
	}
	if !leg.alreadyExists {
		return 0, ErrSetupOrigin
	}
	if _, err = setupNextTransferIndex(output, 1); err != nil {
		return 0, err
	}
	reservation, err := o.args.Funding.Redrive(SetupPhaseCarrierClass, leg.effect, shard, available)
	if err != nil {
		return 0, err
	}
	if err = leg.emit(output, shard, reservation.LegGas, reservation.Price.Destination); err != nil {
		return 0, err
	}
	return reservation.Remaining, nil
}

// SetupPhaseOutcome is the native callback of one shard's setup phase call.
type SetupPhaseOutcome struct {
	Shard   uint32
	TokenID []byte
	Epoch   uint64
	Phase   string
}

// Outcome is the metachain's funded application of the native callback of a
// setup phase call: the leg of that shard gets its one outcome, paid at the
// retained completion entry from the gas the callback carries. It is no
// acknowledgement and credits nothing: a shard is acknowledged only by its
// items read as canonically final. The callback's arguments are the return
// code, the function's name, the token, the eight-byte epoch and the phase;
// the name in the second place, which is no token identifier, tells it from
// every other callback of the contract. The funding identity is derived from
// the metachain's own state of that phase, so a callback of a phase the
// metachain no longer holds in that state finds no leg.
func (o *SetupOrigin) Outcome(input *vmcommon.ContractCallInput) (*SetupPhaseOutcome, CarrierOutcomeResult, error) {
	var none CarrierOutcomeResult
	shards := o.args.Seal.args.Shards
	if input == nil || input.CallType != vmData.AsynchronousCallBack ||
		input.Function != RegistryAcknowledgmentFunctionName || !bytes.Equal(input.RecipientAddr, core.ESDTSCAddress) ||
		input.CallValue == nil || input.CallValue.Sign() != 0 ||
		len(input.CallerAddr) != len(core.SystemAccountAddress) || len(input.Arguments) != 5 ||
		!bytes.Equal(input.Arguments[0], []byte{byte(vmcommon.Ok)}) || string(input.Arguments[1]) != SetupPhaseFunctionName ||
		!vmcommon.ValidateToken(input.Arguments[2]) || len(input.Arguments[3]) != 8 {
		return nil, none, ErrSetupOrigin
	}
	shard := uint32(input.CallerAddr[len(input.CallerAddr)-1])
	if shard >= shards || !bytes.Equal(input.CallerAddr, registryDeltaSystemAddress(shard)) {
		return nil, none, ErrSetupOrigin
	}
	phase, epoch := string(input.Arguments[4]), binary.BigEndian.Uint64(input.Arguments[3])
	leg, err := o.admit(&vmcommon.VMOutput{}, input.Arguments[2], phase)
	if err != nil {
		return nil, none, errors.Join(ErrSetupOrigin, err)
	}
	if leg.epoch != epoch || !leg.alreadyExists {
		return nil, none, ErrSetupOrigin
	}
	result, err := o.args.Funding.Outcome(SetupPhaseCarrierClass, leg.effect, shard, input.GasProvided)
	if err != nil {
		return nil, none, err
	}
	return &SetupPhaseOutcome{Shard: shard, TokenID: bytes.Clone(input.Arguments[2]), Epoch: epoch, Phase: phase}, result, nil
}
