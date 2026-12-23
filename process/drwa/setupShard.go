package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// SetupPhaseFunctionName is the protected built-in call by which the
// metachain asks an execution shard for its acknowledgement of a setup phase
// the shard produces itself (Part A 4.1 Step 4 and Step 5): the setup
// readiness, before which the shard initializes its own protocol-owned state
// of the token, and the setup quiescence. It uses the native transport of the
// registry delta and of the lifecycle seal. EXPERIMENTAL name and argument
// form: the approved documents allocate none.
const SetupPhaseFunctionName = "DRWASetupPhase"

// The two phases a shard produces. The seal's own phase (SETUP_SEALED) is
// acknowledged by the seal call (LifecycleSeal).
const (
	setupReadinessPhase  = "SETUP_READY_ACK"
	setupQuiescencePhase = "DRWAQuiescenceAck"
)

// ErrSetupShard refuses a setup phase call on an execution shard.
var ErrSetupShard = errors.New("invalid DRWA setup phase on this shard")

// EXPERIMENTAL items of an execution shard's system account (SP2-38):
//   - setupInitializedPrefix + frame(token): that this shard initialized its
//     protocol-owned state of the token under one CEB, with the hashes of the
//     records it wrote (empty where the shard has none to hold);
//   - setupReadinessStatePrefix + H(binding): the shard's commitment to its
//     own initialized state under one readiness phase instance;
//   - setupQuiescenceStatePrefix + H(binding): the shard's commitment to its
//     own open-effect accumulator under one quiescence phase instance.
const (
	setupInitializedPrefix     = core.ProtectedKeyPrefix + "DRWA@setupInitialized@"
	setupReadinessStatePrefix  = core.ProtectedKeyPrefix + "DRWA@setupReadinessState@"
	setupQuiescenceStatePrefix = core.ProtectedKeyPrefix + "DRWA@setupQuiescenceState@"
	// setupSealStatePrefix + frame(token): the shard's commitment to the
	// SupplyState and PositionTrackingState it holds when it applies the
	// setup seal. One item per token, as the seal's acknowledgement is: the
	// seal of a later CEB epoch replaces it.
	setupSealStatePrefix = core.ProtectedKeyPrefix + "DRWA@setupSealState@"
)

// SetupQuiescenceSource gives an execution shard's own open-effect
// accumulator of a token (Part A L4426-4438): the number of open effects whose
// origin is this shard and the root of their keyed set. Without a source
// every quiescence phase is refused. The native value owner attaches the
// shard's own accumulator only after its source and funding inputs exist.
type SetupQuiescenceSource interface {
	OpenEffects(token []byte) (count uint64, root []byte, err error)
	IsInterfaceNil() bool
}

// ArgsSetupShard holds the native dependencies of one execution shard's
// setup owner. No value has a default.
type ArgsSetupShard struct {
	Accounts    state.AccountsAdapter
	Marshaller  marshal.Marshalizer
	Hasher      hashing.Hasher
	Coordinator vmcommon.Coordinator
	RecordBytes int
	AmountBytes int
	// Dependencies is this shard's local dependency gate, with the CEB decoder.
	Dependencies *LocalDependencyGate
	// Effects is this shard's open-effect accumulator owner. The token's
	// accumulator is created with the shard's setup initialization.
	Effects *OpenEffects
}

// SetupShard is the execution-shard owner of the setup phases a shard
// produces (Part A L2413-2468, L2489-2499). For the readiness phase it
// initializes, once, the SupplyState on the supply-origin shard and the
// PositionTrackingState of a preserve-and-close plan, through the existing
// setup initialization, and the token's open-effect accumulator; it then reads the initialized state back through the
// existing local-state reader, commits to it in an item of its own, and
// writes the phase's acknowledgement, all in the journal of the native call.
// It acknowledges nothing before the state exists (L2416-2420), reads no
// other shard and nothing of the metachain, and never commits: persistence
// is the native block processor's.
type SetupShard struct {
	// Experimental requalification binding; native installation is held by 52-Q5.
	requalification      *requalificationRecords
	args                 ArgsSetupShard
	codec                *registrationRecords
	records              *rootLeafRecords
	ack                  *ConvergenceAckWriter
	source               HeaderTimeSource
	quiescence           SetupQuiescenceSource
	preSealAdmin         SetupPreSealAdminSource
	nativeAdminInventory *NativeSetupAdminInventory
	c7RootCheck          *RootOpenFenceCheck
}

// NewSetupShard creates the owner. It reads no state.
func NewSetupShard(args ArgsSetupShard) (*SetupShard, error) {
	if check.IfNil(args.Accounts) || check.IfNil(args.Coordinator) || args.Coordinator.NumberOfShards() == 0 ||
		args.Coordinator.NumberOfShards() > maxCarrierLegs || args.Coordinator.SelfId() >= args.Coordinator.NumberOfShards() ||
		args.Dependencies == nil || args.Dependencies.codec.state.accounts != args.Accounts ||
		args.Effects == nil || args.Effects.codec.state.accounts != args.Accounts {
		return nil, ErrSetupShard
	}
	codec, err := newRegistrationRecords(args.Accounts, args.Marshaller, args.Hasher, args.RecordBytes)
	if err != nil {
		return nil, err
	}
	records, err := newRootLeafRecords(codec, args.AmountBytes)
	if err != nil {
		return nil, err
	}
	return &SetupShard{args: args, codec: codec, records: records,
		ack: &ConvergenceAckWriter{records: codec, shard: args.Coordinator.SelfId()}}, nil
}

// IsInterfaceNil returns true if there is no value under the interface
func (s *SetupShard) IsInterfaceNil() bool { return s == nil }

// SetHeaderTimeSource gives the owner the node's time source, once: the
// block-chain hook of the processing VM factory, which exists only after the
// built-in container the owner's call is added to. Without it every call is
// refused.
func (s *SetupShard) SetHeaderTimeSource(source HeaderTimeSource) error {
	if check.IfNil(source) || s.source != nil || source.GetAccountsAdapter() != s.args.Accounts {
		return ErrSetupShard
	}
	s.source = source
	return nil
}

// SetQuiescenceSource gives the owner the shard's open-effect accumulator,
// once. See SetupQuiescenceSource.
func (s *SetupShard) SetQuiescenceSource(source SetupQuiescenceSource) error {
	if check.IfNil(source) || s.quiescence != nil {
		return ErrSetupShard
	}
	s.quiescence = source
	return nil
}

// SetupShardOf returns the setup owner behind an installed setup phase call,
// or nil when the function is not one.
func SetupShardOf(function vmcommon.BuiltinFunction) *SetupShard {
	call, _ := function.(*setupPhaseFunction)
	if call == nil {
		return nil
	}
	return call.setup
}

// setupInitialRecords returns the exact records setup initialization writes
// on shard for a token under a CEB (Part A L2422-2462): the SupplyState on the
// supply-origin shard only, the PositionTrackingState only under a
// preserve-and-close plan; nil where the shard holds none. They follow from
// the CEB alone, so the metachain derives the same bytes for every shard.
func setupInitialRecords(records *rootLeafRecords, view lifecycleReadView, shard uint32) (supply, positions []byte, err error) {
	family := core.ESDTType(view.tokenType)
	if family != core.Fungible && !nonceFamily(family) {
		return nil, nil, errSetupInitialization
	}
	if shard == view.supplyOriginShard {
		var nonceRoot []byte
		if nonceFamily(family) {
			nonceRoot = bytes.Clone(common.EmptyTrieHash)
		}
		supply, err = records.encodeSupplyRecord(&initializedSupplyState{token: view.token, family: family, origin: view.supplyOrigin,
			originShard: view.supplyOriginShard, accounting: newSupplyAccounting(), nonceRoot: nonceRoot})
		if err != nil {
			return nil, nil, err
		}
	}
	if bytes.Equal(view.closurePlan, []byte("preserve-and-close")) {
		positions, err = records.encodePositionRecord(&initializedPositionState{token: view.token, family: family,
			root: bytes.Clone(common.EmptyTrieHash), quantity: new(big.Int)})
		if err != nil {
			return nil, nil, err
		}
	}
	return supply, positions, nil
}

// setupRecordHash is the hash of a record a shard holds, and empty for a
// record the shard does not hold.
func setupRecordHash(hasher hashing.Hasher, record []byte) []byte {
	if len(record) == 0 {
		return nil
	}
	return hasher.Compute(string(record))
}

// setupInitializedItem is the item a shard keeps of its own initialization.
func setupInitializedItem(codec *registrationRecords, token []byte, epoch uint64, cebHash, supply, positions []byte) (key, value []byte, err error) {
	identity, err := codec.frame(token)
	if err != nil {
		return nil, nil, err
	}
	value, err = codec.frame(binary.BigEndian.AppendUint64(nil, epoch), cebHash,
		setupRecordHash(codec.hasher, supply), setupRecordHash(codec.hasher, positions))
	if err != nil {
		return nil, nil, err
	}
	return append([]byte(setupInitializedPrefix), identity...), value, nil
}

// setupReadinessStateItem is the shard's commitment to its initialized state
// under one readiness phase instance (Part A L2438-2439, L2455-2457: the
// readiness commits the exact local SupplyState and PositionTrackingState
// hashes): key H(binding), value H(frame(binding, shard, supply hash,
// position hash, dependency hash)). EXPERIMENTAL form.
func setupReadinessStateItem(codec *registrationRecords, binding []byte, shard uint32, supply, positions, dependencies []byte) (key, value []byte, err error) {
	body, err := codec.frame(binding, binary.BigEndian.AppendUint32(nil, shard),
		setupRecordHash(codec.hasher, supply), setupRecordHash(codec.hasher, positions), dependencies)
	if err != nil {
		return nil, nil, err
	}
	return append([]byte(setupReadinessStatePrefix), codec.hasher.Compute(string(binding))...), codec.hasher.Compute(string(body)), nil
}

// setupQuiescenceStateItem is the shard's commitment to its open-effect
// accumulator under one quiescence phase instance (Part A L4054-4055:
// {token_id, closure_version, open_effect_count=0, open_effect_root}): key
// H(binding), value H(frame(binding, shard, token, CEB epoch, count, root)).
// EXPERIMENTAL form; the closure version of the setup fence is taken to be
// the CEB epoch of the binding, which the documents do not state.
func setupQuiescenceStateItem(codec *registrationRecords, binding []byte, shard uint32, token []byte, epoch, count uint64, root []byte) (key, value []byte, err error) {
	body, err := codec.frame(binding, binary.BigEndian.AppendUint32(nil, shard), token,
		binary.BigEndian.AppendUint64(nil, epoch), binary.BigEndian.AppendUint64(nil, count), root)
	if err != nil {
		return nil, nil, err
	}
	return append([]byte(setupQuiescenceStatePrefix), codec.hasher.Compute(string(binding))...), codec.hasher.Compute(string(body)), nil
}

// setupShardHost is the host of the setup initialization and of the
// local-state reader of one call. It holds the call's token and CEB.
type setupShardHost struct {
	setup   *SetupShard
	token   []byte
	epoch   uint64
	cebHash []byte
}

func (h *setupShardHost) IsInterfaceNil() bool { return h == nil }

// EmptyRoot is setupInitializationHost's: the empty root of the node's own
// trie for the nonce supply of a nonce family and for a position map. No
// other family has a root.
func (h *setupShardHost) EmptyRoot(tokenType uint32, position bool) ([]byte, error) {
	family := core.ESDTType(tokenType)
	if !nonceFamily(family) && !(position && family == core.Fungible) {
		return nil, errSetupInitialization
	}
	return bytes.Clone(common.EmptyTrieHash), nil
}

// ReserveInitialization is setupInitializationHost's. It admits exactly the
// records of this call's token and CEB that this shard is to hold, and
// charges nothing on the shard: the work of the call is prepaid by the
// metachain operation that emitted it, and no shard-side budget exists for
// the shard's own protocol records (decision point R of the setup half).
func (h *setupShardHost) ReserveInitialization(token []byte, epoch uint64, hash []byte, keys, values [][]byte) error {
	if !bytes.Equal(token, h.token) || epoch != h.epoch || !bytes.Equal(hash, h.cebHash) ||
		len(keys) == 0 || len(keys) > 2 || len(keys) != len(values) {
		return errSetupInitialization
	}
	supplyKey, err := h.setup.records.outerKey(supplyStatePrefix, token)
	if err != nil {
		return err
	}
	positionKey, err := h.setup.records.outerKey(positionTrackingPrefix, token)
	if err != nil {
		return err
	}
	for i, key := range keys {
		if len(values[i]) == 0 || len(values[i]) > h.setup.codec.maxBytes ||
			!bytes.Equal(key, supplyKey) && !bytes.Equal(key, positionKey) || i > 0 && bytes.Equal(key, keys[0]) {
			return errSetupInitialization
		}
	}
	return nil
}

// setupSealStateItem is the shard's commitment to the state it holds when it
// applies the seal of one instance (Part A L2456-2458: a missing,
// uninitialized or malformed PositionTrackingState "prevents
// SETUP_SEALED/OPEN"; L2499: the SupplyState at the CEB supply origin is a
// condition of OPEN): key frame(token), value H(frame(binding, shard, supply
// hash, position hash)). The binding names the token, the CEB epoch and the
// CEB hash, so the value is of one seal instance; the key is the token's, so
// the shard keeps one item per token. The hash of a record the shard does not
// hold is empty. Unlike the readiness item it commits the records as they are
// at the seal, which an initial mint or create in SETUP may have changed
// (L2464-2466). EXPERIMENTAL form.
func setupSealStateItem(codec *registrationRecords, token, binding []byte, shard uint32, supply, positions []byte) (key, value []byte, err error) {
	identity, err := codec.frame(token)
	if err != nil {
		return nil, nil, err
	}
	body, err := codec.frame(binding, binary.BigEndian.AppendUint32(nil, shard),
		setupRecordHash(codec.hasher, supply), setupRecordHash(codec.hasher, positions))
	if err != nil {
		return nil, nil, err
	}
	return append([]byte(setupSealStatePrefix), identity...), codec.hasher.Compute(string(body)), nil
}

// VerifyLocalSetupState is setupLocalStateHost's, for the readiness producer:
// the records the reader found are exactly the ones this shard's own
// initialization wrote under this CEB (its item names their hashes), and
// they are still the exact initialized state the CEB gives (L2438: "the exact
// initialized SupplyState hash"; L2457: "tracked_position_quantity=0 before
// any position effect").
func (h *setupShardHost) VerifyLocalSetupState(_ *HeaderTimeContext, view lifecycleReadView, supply, positions []byte) error {
	s := h.setup
	if !bytes.Equal(view.token, h.token) || view.cebEpoch != h.epoch || !bytes.Equal(view.cebHash, h.cebHash) {
		return errSetupLocalState
	}
	wantSupply, wantPositions, err := setupInitialRecords(s.records, view, s.args.Coordinator.SelfId())
	if err != nil {
		return err
	}
	if !bytes.Equal(supply, wantSupply) || !bytes.Equal(positions, wantPositions) {
		return errSetupLocalState
	}
	key, value, err := setupInitializedItem(s.codec, h.token, h.epoch, h.cebHash, supply, positions)
	if err != nil {
		return err
	}
	account, err := s.codec.state.systemAccount()
	if err != nil {
		return err
	}
	held, _, err := account.RetrieveValue(key)
	if err != nil {
		return vm.DRWALocalRecordFault("setup initialized item", err)
	}
	if !bytes.Equal(held, value) {
		return errSetupLocalState
	}
	return nil
}

func (s *SetupShard) item(key []byte) (state.UserAccountHandler, []byte, error) {
	account, err := s.codec.state.systemAccount()
	if err != nil {
		return nil, nil, err
	}
	value, _, err := account.RetrieveValue(key)
	if err != nil {
		return nil, nil, vm.DRWALocalRecordFault("setup shard account item", err)
	}
	return account, value, nil
}

// VerifySetupReadiness tells whether this shard's own setup-readiness state
// of token under CEB epoch exists (Part A 4.1: "A shard accepts a setup
// effect only after its own local setup-readiness state is canonical; no
// setup transaction may rely on a remote shard being ready, and readiness can
// never be acknowledged first and completed by later state initialization").
// It returns nil only when the shard holds its initialization item of exactly
// this token and epoch — the item the readiness call writes in one journal
// with its readiness state item and its acknowledgement — and the current
// CEB still matches that item's exact hash and every local dependency.
// A retained readiness item is not a current authority bundle. This check
// reads only; it does not initialize or re-drive missing material.
func (s *SetupShard) VerifySetupReadiness(token []byte, epoch uint64) error {
	if s == nil || epoch == 0 || !vmcommon.ValidateToken(token) || len(token) > s.codec.maxBytes {
		return ErrSetupShard
	}
	if s.requalification != nil {
		if err := s.requalification.verifySetupGeneration(s.codec, token); err != nil {
			return err
		}
	}
	identity, err := s.codec.frame(token)
	if err != nil {
		return err
	}
	_, raw, err := s.item(append([]byte(setupInitializedPrefix), identity...))
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return ErrSetupShard
	}
	fields, err := s.codec.unframe(raw, 4)
	if err != nil {
		return errors.Join(ErrSetupShard, vm.DRWAKeepClass(err, err))
	}
	if len(fields[0]) != 8 || binary.BigEndian.Uint64(fields[0]) != epoch || len(fields[1]) != s.codec.hasher.Size() {
		return ErrSetupShard
	}
	current, _, err := s.args.Dependencies.verifiedCurrentEpoch(token, epoch)
	if err != nil || !bytes.Equal(current.hash, fields[1]) {
		return errors.Join(ErrSetupShard, err)
	}
	if err = s.verifyC7LocalInception(token, epoch, current.hash); err != nil {
		return err
	}
	// The genesis marker is a commitment to the explicitly initialized
	// records, not just a statement of the CEB epoch. Derive that commitment
	// from this exact verified CEB. Do not compare continuing records to
	// zero: legitimate SETUP issuance changes them after readiness. Later
	// epochs are governed by their separate requalification lineage.
	if epoch == registrationGenesisEpoch {
		if err = s.verifyGenesisSetupMarker(current, raw); err != nil {
			return errors.Join(ErrSetupShard, err)
		}
	}
	return nil
}

func (s *SetupShard) verifyGenesisSetupMarker(current *currentLocalView, raw []byte) error {
	ceb, err := decodeCEB(s.codec, current.body)
	if err != nil {
		return err
	}
	view := lifecycleReadView{token: ceb.token, tokenType: ceb.tokenType,
		supplyOrigin: ceb.supplyOrigin, supplyOriginShard: ceb.supplyOriginShard, closurePlan: ceb.closurePlan}
	supply, positions, err := setupInitialRecords(s.records, view, s.args.Coordinator.SelfId())
	if err != nil {
		return err
	}
	_, expected, err := setupInitializedItem(s.codec, current.token, current.epoch, current.hash, supply, positions)
	if err != nil || !bytes.Equal(raw, expected) {
		return errors.Join(ErrSetupShard, err)
	}
	return nil
}

// SealStateItem is the seal owner's question when this shard is about to
// apply the seal of token under CEB epoch (SetupReadinessSource). It reads the
// SupplyState and PositionTrackingState this shard holds, judges them under
// the shard's current CEB by the rules the metachain applies to the same
// records when the shard's acknowledgement is presented (attestedLocalState),
// and returns the item that commits them, for the seal owner to write in the
// journal of the seal. It writes nothing.
//
// It refuses, and the shard then does not seal: when the PositionTrackingState
// of a preserve-and-close plan is missing, malformed or of another token or
// family, or one exists under burn-and-retire (Part A L2456-2458); and,
// stricter than L2456-2458 at the seal and granted by owner entry 109, when
// on the supply-origin shard the SupplyState is missing, malformed or does
// not match the token, family, origin address or origin shard of the current
// CEB, or a shard that is not the supply origin holds one. A read error
// refuses as well: an unreadable state is not attested.
//
// It reads six items of the shard's system account and verifies nothing the
// seal owner has verified in the same call before it asks (membership, the
// dependency set of the current CEB): what it needs of the token's state it
// reads itself - the Active activation record, the lifecycle record in SETUP
// of this epoch, the current CEB pointer and the body it names, whose hash
// must be the one the seal's binding carries.
//
// The seal's application (LifecycleSeal.Apply) is its only caller, and it
// asks only after its own membership and dependency checks. Asked alone, this
// read accepts states the local-state reader refuses (a token that is no
// member here, a CEB with a dependency missing from the shard's state): any
// other caller needs the reader (withInitializedState), not this.
func (s *SetupShard) SealStateItem(token []byte, epoch uint64, binding []byte) (key, value []byte, err error) {
	if s == nil || epoch == 0 || !vmcommon.ValidateToken(token) || len(token) > s.codec.maxBytes || len(binding) == 0 {
		return nil, nil, ErrSetupShard
	}
	view, err := s.sealView(token, epoch, binding)
	if err != nil {
		return nil, nil, errors.Join(ErrSetupShard, err)
	}
	if s.preSealAdmin != nil {
		if err = s.closeAdminWindow(token, epoch, view.cebHash, true); err != nil {
			return nil, nil, err
		}
	}
	supply, positions, err := s.heldRecords(token)
	if err != nil {
		return nil, nil, errors.Join(ErrSetupShard, err)
	}
	if err = attestedLocalState(s.records, view, s.args.Coordinator.SelfId(), supply, positions); err != nil {
		return nil, nil, errors.Join(ErrSetupShard, err)
	}
	key, value, err = setupSealStateItem(s.codec, token, binding, s.args.Coordinator.SelfId(), supply, positions)
	if err != nil {
		return nil, nil, errors.Join(ErrSetupShard, err)
	}
	return key, value, nil
}

// sealView reads, for the seal of token under epoch and binding, the fields
// of the shard's current CEB that fix what the shard must hold. The token
// must be Active, the shard's lifecycle record SETUP of this epoch, the
// current CEB pointer must name this epoch and the hash the binding carries,
// and the body stored for it must hash to it and be a CEB of this token and
// epoch whose supply origin is an address of the shard it names.
func (s *SetupShard) sealView(token []byte, epoch uint64, binding []byte) (lifecycleReadView, error) {
	var none lifecycleReadView
	c := s.codec
	b, err := decodeConvergenceBinding(c, binding)
	if err != nil {
		return none, err
	}
	if string(b.Family) != ConvergenceFamilySetup || string(b.Phase) != "SETUP_SEALED" || !bytes.Equal(b.Token, token) ||
		b.Version != epoch || len(b.Digest) != c.hasher.Size() {
		return none, ErrSetupShard
	}
	account, err := c.state.systemAccount()
	if err != nil {
		return none, err
	}
	// Each stored value must exist and be no longer than the record bound.
	stored := func(key []byte) ([]byte, error) {
		value, _, e := account.RetrieveValue(key)
		if e != nil {
			return nil, vm.DRWALocalRecordFault("setup seal item", e)
		}
		if len(value) == 0 || len(value) > c.maxBytes {
			return nil, ErrSetupShard
		}
		return value, nil
	}
	activation, err := stored(append([]byte(registrationActivationPrefix), token...))
	if err != nil {
		return none, err
	}
	// An Active record has exactly four fields (decodeActivationParent).
	parent, err := c.decodeActivationParent(activation, token)
	if err != nil {
		return none, activationParentFault(err, ErrSetupShard)
	}
	if string(parent[2]) != "Active" {
		return none, ErrSetupShard
	}
	have, held, lifecycle, err := lifecycleSealRead(c, account, token)
	if err != nil {
		return none, err
	}
	if len(lifecycle) == 0 || len(lifecycle) > c.maxBytes || have != epoch || held != "SETUP" {
		return none, ErrSetupShard
	}
	epochBytes := binary.BigEndian.AppendUint64(nil, epoch)
	tokenKey, err := c.frame(token)
	if err != nil {
		return none, err
	}
	pointer, err := stored(append([]byte(currentLocalPointerPrefix), tokenKey...))
	if err != nil {
		return none, err
	}
	named, err := c.unframe(pointer, 2)
	if err != nil {
		return none, errors.Join(ErrSetupShard, vm.DRWAKeepClass(err, err))
	}
	if !bytes.Equal(named[0], epochBytes) || !bytes.Equal(named[1], b.Digest) {
		return none, ErrSetupShard
	}
	identity, err := c.frame(token, epochBytes)
	if err != nil {
		return none, err
	}
	raw, err := stored(append([]byte(currentLocalBodyPrefix), identity...))
	if err != nil {
		return none, err
	}
	if !bytes.Equal(c.hasher.Compute(string(raw)), b.Digest) {
		return none, ErrSetupShard
	}
	body, err := decodeCEB(c, raw)
	if err != nil {
		return none, err
	}
	coordinator := s.args.Coordinator
	if !bytes.Equal(body.token, token) || body.epoch != epoch ||
		!bytes.Equal(body.closurePlan, []byte("burn-and-retire")) && !bytes.Equal(body.closurePlan, []byte("preserve-and-close")) ||
		len(body.supplyOrigin) != len(core.SystemAccountAddress) || body.supplyOriginShard >= coordinator.NumberOfShards() ||
		coordinator.ComputeId(body.supplyOrigin) != body.supplyOriginShard {
		return none, ErrSetupShard
	}
	return lifecycleReadView{token: bytes.Clone(token), cebHash: bytes.Clone(b.Digest), cebEpoch: epoch, activation: "Active", lifecycle: "SETUP",
		closurePlan: body.closurePlan, supplyOrigin: body.supplyOrigin, supplyOriginShard: body.supplyOriginShard, tokenType: body.tokenType}, nil
}

// localState builds the readers of this shard's current CEB and local state
// over host, with the containment a refused call returns to.
func (s *SetupShard) localState(host setupLocalStateHost) (*RollbackContainment, *currentLifecycleReader, *setupLocalStateReader, error) {
	// The containment of one call only: a journal position to return to when
	// the call is refused. It owns no persistence.
	boundary := &RollbackContainment{stores: []state.AccountsAdapter{s.args.Accounts}, nativeOwned: true}
	return s.localStateInBoundary(boundary, host)
}

// localStateInBoundary borrows the original owner's containment, including
// the read-only ingress verification; no separate supply journal is opened.
func (s *SetupShard) localStateInBoundary(boundary *RollbackContainment, host setupLocalStateHost) (*RollbackContainment, *currentLifecycleReader, *setupLocalStateReader, error) {
	reader, err := s.currentLifecycleInBoundary(boundary)
	if err != nil {
		return nil, nil, nil, err
	}
	local, err := newSetupLocalStateReader(reader, host, s.args.AmountBytes)
	if err != nil {
		return nil, nil, nil, err
	}
	local.setup = s
	return boundary, reader, local, nil
}

// currentLifecycleInBoundary uses the same local current CEB/lifecycle
// decoder for source originals which do not borrow a local position reader.
// It is not a position-continuity, holder-plane or value admission provider.
func (s *SetupShard) currentLifecycleInBoundary(boundary *RollbackContainment) (*currentLifecycleReader, error) {
	if s == nil || boundary == nil || !boundary.nativeOwned || len(boundary.stores) != 1 || boundary.stores[0] != s.args.Accounts {
		return nil, errSetupLocalState
	}
	currentHost, err := newSetupCurrentHost(s.codec, s.source, s.args.Coordinator)
	if err != nil {
		return nil, err
	}
	current, err := newCurrentLocalDependencies(s.args.Accounts, s.codec.marshaller, s.codec.hasher, s.codec.maxBytes, s.codec.maxBytes/2, currentHost)
	if err != nil {
		return nil, err
	}
	return newCurrentLifecycleReader(current, boundary, s.source, s.args.Coordinator)
}

// put writes an item once: the same value again changes nothing, another
// value under the same key is refused.
func (s *SetupShard) put(key, value []byte) error {
	account, old, err := s.item(key)
	if err != nil {
		return err
	}
	if len(old) != 0 {
		if !bytes.Equal(old, value) {
			return ErrSetupShard
		}
		return nil
	}
	if err = account.SaveKeyValue(key, value); err != nil {
		return err
	}
	return s.args.Accounts.SaveAccount(account)
}

// verifyBinding checks the phase binding against what this shard holds: the
// family and the phase, the token, the CEB epoch, the complete configured
// shard set, and the instance, CEB hash, target, lineage and predecessor
// derived from the shard's own current CEB pointer, exactly as the seal owner
// derives them; and the dependency hash, which must be the commitment of the
// CEB's complete dependency set as this shard's own gate holds it. It returns
// the CEB hash and the dependency hash.
func (s *SetupShard) verifyBinding(token []byte, epoch uint64, phase string, binding []byte) (cebHash, dependencies []byte, err error) {
	b, err := decodeConvergenceBinding(s.codec, binding)
	if err != nil {
		return nil, nil, err
	}
	states, known := setupPhaseStates[phase]
	if !known || string(b.Family) != ConvergenceFamilySetup || string(b.Phase) != phase || !bytes.Equal(b.Token, token) ||
		b.Version != epoch || !completeShardSet(b.Shards, s.args.Coordinator.NumberOfShards()) {
		return nil, nil, ErrSetupShard
	}
	ids := make([][]byte, len(b.Shards))
	for i, shard := range b.Shards {
		ids[i] = binary.BigEndian.AppendUint32(nil, shard)
	}
	set, err := s.codec.frame(ids...)
	if err != nil {
		return nil, nil, errors.Join(ErrSetupShard, vm.DRWAKeepClass(err, err))
	}
	if !bytes.Equal(b.RequiredSet, s.codec.hasher.Compute(string(set))) {
		return nil, nil, ErrSetupShard
	}
	cebHash, dependencies, err = s.args.Dependencies.VerifyCurrentEpoch(token, epoch)
	if err != nil {
		return nil, nil, err
	}
	action, digest, target, lineage, predecessor, err := setupPhaseCoordinates(s.codec, token, epoch, cebHash, states)
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(b.Action, action) || !bytes.Equal(b.Digest, digest) || !bytes.Equal(b.Target, target) ||
		!bytes.Equal(b.Lineage, lineage) || !bytes.Equal(b.Predecessor, predecessor) || !bytes.Equal(b.Dependencies, dependencies) {
		return nil, nil, ErrSetupShard
	}
	return cebHash, dependencies, nil
}

// Produce runs one setup phase call on this shard, inside the journal of the
// native call in execution. The shard must be a member, hold a lifecycle
// record of the token of this CEB epoch in the state the phase belongs to
// (SETUP for readiness, SETUP_SEALED for quiescence), and hold the CEB and
// every dependency of it. A phase already acknowledged under this binding
// changes nothing. Every other case is refused and writes nothing.
func (s *SetupShard) Produce(token []byte, epoch uint64, phase string, binding []byte) error {
	if epoch == 0 || !vmcommon.ValidateToken(token) || len(token) > s.codec.maxBytes || len(binding) == 0 ||
		(phase != setupReadinessPhase && phase != setupQuiescencePhase && phase != SetupPreSealAdminPhase) || check.IfNil(s.source) {
		return ErrSetupShard
	}
	if s.requalification != nil {
		if err := s.requalification.verifySetupGeneration(s.codec, token); err != nil {
			return err
		}
	}
	account, member, err := s.item(shardMemberKey(token))
	if err != nil {
		return err
	}
	have, held, raw, err := lifecycleSealRead(s.codec, account, token)
	if err != nil {
		return err
	}
	if !bytes.Equal(member, []byte{1}) || raw == nil || have != epoch || held != setupPhaseStates[phase][0] {
		return ErrSetupShard
	}
	cebHash, dependencies, err := s.verifyBinding(token, epoch, phase, binding)
	if err != nil {
		return err
	}
	if err = s.verifyC7LocalInception(token, epoch, cebHash); err != nil {
		return err
	}
	// A repeat is the same phase instance: its acknowledgement is this
	// shard's item of exactly this binding.
	ackKey, ackValue, err := convergenceAckItem(s.codec, binding, s.args.Coordinator.SelfId())
	if err != nil {
		return err
	}
	_, acknowledged, err := s.item(ackKey)
	if err != nil {
		return err
	}
	if len(acknowledged) != 0 {
		if !bytes.Equal(acknowledged, ackValue) {
			return ErrSetupShard
		}
		if phase == SetupPreSealAdminPhase {
			return s.preSeal(token, epoch, cebHash, binding, true)
		}
		return nil
	}
	// Whatever the phase wrote before a refusal goes with the refusal: the
	// store returns to where this call found it. The native processor reverts
	// a failed call as well; the owner does not rely on it.
	snapshot := s.args.Accounts.JournalLen()
	if phase == setupQuiescencePhase {
		err = s.quiesce(token, epoch, binding)
	} else if phase == SetupPreSealAdminPhase {
		err = s.preSeal(token, epoch, cebHash, binding, false)
	} else {
		err = s.ready(token, epoch, cebHash, dependencies, binding)
	}
	if err != nil {
		if revert := s.args.Accounts.RevertToSnapshot(snapshot); revert != nil {
			return errors.Join(err, revert)
		}
	}
	return err
}

// quiesce writes the shard's commitment to an empty open-effect accumulator
// and the phase's acknowledgement. The seal of this epoch must have been
// acknowledged by this shard (the fence: after it no setup-only effect
// starts here), and the accumulator must be empty.
func (s *SetupShard) quiesce(token []byte, epoch uint64, binding []byte) error {
	if check.IfNil(s.quiescence) {
		return ErrSetupShard
	}
	identity, err := s.codec.frame(token, []byte("SETUP_SEALED"))
	if err != nil {
		return err
	}
	_, sealed, err := s.item(append([]byte(lifecycleSealAckPrefix), identity...))
	if err != nil {
		return err
	}
	fields, err := s.codec.unframe(sealed, 2)
	if err != nil {
		return errors.Join(ErrSetupShard, vm.DRWAKeepClass(err, err))
	}
	if len(fields[0]) != 8 || binary.BigEndian.Uint64(fields[0]) != epoch {
		return ErrSetupShard
	}
	count, root, err := s.quiescence.OpenEffects(bytes.Clone(token))
	if err != nil {
		return err
	}
	if count != 0 || !bytes.Equal(root, common.EmptyTrieHash) {
		return ErrSetupShard
	}
	key, value, err := setupQuiescenceStateItem(s.codec, binding, s.args.Coordinator.SelfId(), token, epoch, 0, root)
	if err != nil {
		return err
	}
	if err = s.put(key, value); err != nil {
		return err
	}
	return s.ack.Acknowledge(binding)
}

// ready initializes the shard's state of the token if this shard has not
// done so under this CEB, reads it back through the local-state reader bound
// to the binding's dependency hash, and writes the shard's commitment to it
// and the phase's acknowledgement.
func (s *SetupShard) ready(token []byte, epoch uint64, cebHash, dependencies, binding []byte) error {
	context, err := s.source.EvaluatedHeaderTimeContext()
	if err != nil {
		return err
	}
	host := &setupShardHost{setup: s, token: bytes.Clone(token), epoch: epoch, cebHash: bytes.Clone(cebHash)}
	boundary, reader, local, err := s.localState(host)
	if err != nil {
		return err
	}
	initialization, err := newSetupInitialization(reader, host, s.args.AmountBytes)
	if err != nil {
		return err
	}
	identity, err := s.codec.frame(token)
	if err != nil {
		return err
	}
	initializedKey := append([]byte(setupInitializedPrefix), identity...)
	return boundary.executeOwned(func(operation *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		_, initialized, e := s.item(initializedKey)
		if e != nil {
			return nil, e
		}
		if len(initialized) == 0 {
			// The initialization's own condition, before any read.
			if e = initialization.eligible(epoch); e != nil {
				return nil, e
			}
		}
		e = operation.withWrite(boundary, s.args.Accounts, func() error {
			// ONE lifecycle read for the whole call (DEFECTS 77), bound to the
			// binding's dependency hash: the initialization, its item, the
			// shard's local state read back, and the commitment and the
			// acknowledgement all run in its consumer, so its checks before
			// and after the consumer cover every write of the call.
			_, inner := local.current.withBoundCurrentAndApply(context, token, epoch, cebHash, dependencies,
				func(view lifecycleReadView) (*vmcommon.VMOutput, error) {
					if len(initialized) == 0 {
						if _, initErr := initialization.initializeView(view); initErr != nil {
							return nil, initErr
						}
						// What initialization just wrote, read back from the store.
						supply, positions, initErr := s.heldRecords(token)
						if initErr != nil {
							return nil, initErr
						}
						_, value, initErr := setupInitializedItem(s.codec, token, epoch, cebHash, supply, positions)
						if initErr != nil {
							return nil, initErr
						}
						if initErr = s.put(initializedKey, value); initErr != nil {
							return nil, initErr
						}
						// The shard's open-effect accumulator of the token begins
						// with its initialization, as explicit state (count 0,
						// empty set).
						if initErr = s.args.Effects.Initialize(token); initErr != nil {
							return nil, initErr
						}
					}
					return local.initializedStateOf(context, view, func(view lifecycleReadView, state localSetupState) (*vmcommon.VMOutput, error) {
						if view.lifecycle != "SETUP" || view.activation != "Active" {
							return nil, ErrSetupShard
						}
						key, value, itemErr := setupReadinessStateItem(s.codec, binding, s.args.Coordinator.SelfId(), state.supplyRaw, state.positionRaw, dependencies)
						if itemErr != nil {
							return nil, itemErr
						}
						if itemErr = s.put(key, value); itemErr != nil {
							return nil, itemErr
						}
						if itemErr = s.ack.Acknowledge(binding); itemErr != nil {
							return nil, itemErr
						}
						return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, nil
					})
				}, nil)
			return inner
		})
		return nil, e
	})
}

// heldRecords returns the SupplyState and PositionTrackingState records this
// shard holds for token, nil for one it does not hold.
func (s *SetupShard) heldRecords(token []byte) (supply, positions []byte, err error) {
	supplyKey, err := s.records.outerKey(supplyStatePrefix, token)
	if err != nil {
		return nil, nil, err
	}
	positionKey, err := s.records.outerKey(positionTrackingPrefix, token)
	if err != nil {
		return nil, nil, err
	}
	if _, supply, err = s.item(supplyKey); err != nil {
		return nil, nil, err
	}
	if _, positions, err = s.item(positionKey); err != nil {
		return nil, nil, err
	}
	return supply, positions, nil
}

// Function returns the protected built-in call of this shard's setup owner.
// It belongs in the shard's processing built-in container only.
func (s *SetupShard) Function() vmcommon.BuiltinFunction {
	return &setupPhaseFunction{setup: s}
}

type setupPhaseFunction struct {
	setup *SetupShard
}

// SetNewGasConfig does nothing: the call uses no schedule entry.
func (f *setupPhaseFunction) SetNewGasConfig(*vmcommon.GasCost) {}

// IsActive returns false: the carrier name is off the user-callable built-in
// surface; the shard's native-carrier classifier classifies its native
// delivery (owner entry 331, option C).
func (f *setupPhaseFunction) IsActive() bool { return false }

// IsDRWANativeCarrier marks the shard carrier (NativeCarrier): its name is off the
// user-callable built-in surface and only its native delivery reaches it.
func (f *setupPhaseFunction) IsDRWANativeCarrier() bool { return true }

// IsInterfaceNil returns true if there is no value under the interface
func (f *setupPhaseFunction) IsInterfaceNil() bool { return f == nil }

// ProcessBuiltinFunction runs one setup phase call. Only the metachain ESDT
// system contract can be its caller, only by an asynchronous call, and only
// this shard's system account address its destination. Its arguments are the
// token, the eight-byte CEB epoch, the phase, the phase binding and, last,
// the eight-byte destination work limit of the effect's retained price
// (DEFECTS 80). The call consumes min(limit, the gas it was given) and is
// never refused for budget: the replication budget is the origin's, reserved
// before the transition (Part A L5456-5462; L5460-5461: "a destination may not silently
// drop an ack because of insufficient DRWA work budget"); a call that brings
// less is applied and acknowledged all the same, and its callback carries
// nothing. Its outcome is what the native processor returns to the
// metachain as the callback of that call, with the rest of the gas: the
// function's name, which is no token identifier and so tells this callback
// from the registry delta's by its first field, then the token, the epoch
// and the phase. A refused call has an error outcome; the native processor
// reverts everything it wrote.
func (f *setupPhaseFunction) ProcessBuiltinFunction(_, _ vmcommon.UserAccountHandler,
	input *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
	s := f.setup
	if input == nil || input.CallValue == nil || input.CallValue.Sign() != 0 ||
		input.CallType != vmData.AsynchronousCall || len(input.Arguments) != 5 || len(input.Arguments[1]) != 8 || len(input.Arguments[4]) != 8 ||
		!bytes.Equal(input.CallerAddr, core.ESDTSCAddress) ||
		!bytes.Equal(input.RecipientAddr, registryDeltaSystemAddress(s.args.Coordinator.SelfId())) {
		return nil, ErrSetupShard
	}
	if err := s.args.Dependencies.requireRegistryHistory(); err != nil {
		return nil, err
	}
	err := s.Produce(input.Arguments[0], binary.BigEndian.Uint64(input.Arguments[1]), string(input.Arguments[2]), input.Arguments[3])
	if err != nil {
		return nil, vm.NewDRWAPublicError(ErrSetupShard.Error(), errors.Join(ErrSetupShard, err))
	}
	consumed := min(binary.BigEndian.Uint64(input.Arguments[4]), input.GasProvided)
	return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: input.GasProvided - consumed,
		ReturnData: [][]byte{[]byte(SetupPhaseFunctionName), bytes.Clone(input.Arguments[0]), bytes.Clone(input.Arguments[1]), bytes.Clone(input.Arguments[2])}}, nil
}
