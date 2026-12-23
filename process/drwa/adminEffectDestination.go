package drwa

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math/big"
	"sync"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
)

// AdminEffectFunctionName is the protected built-in call by which the
// metachain delivers one leg of a protected admin effect to its execution
// shard (Part A 4.5.2, "Cross-shard provenance for protected admin effects").
// Its single argument is the canonical DRWAAdminEffectEnvelope. EXPERIMENTAL
// name and wire form: the approved documents allocate neither (Part B L1217).
const AdminEffectFunctionName = "DRWAAdminEffect"

// ErrInvalidAdminEffect refuses a leg that is not the canonical envelope of a
// protected metachain admin operation for this shard, in its exact binding.
var ErrInvalidAdminEffect = errors.New("invalid DRWA admin effect")

// adminEffectLocus names the native state one inner baseline effect changes.
type adminEffectLocus uint8

const (
	// adminLocusAccountRoles: the target account's role item of the token and
	// its latest-nonce item (ESDTSetRole writes both for the multi-shard
	// create role).
	adminLocusAccountRoles adminEffectLocus = iota + 1
	// adminLocusSystemToken: the token's global item in the system account.
	adminLocusSystemToken
	// adminLocusSystemTransferRole: the token's transfer-role address item in
	// the system account.
	adminLocusSystemTransferRole
	// adminLocusCreatorTransfer: the create role and the latest-nonce item of
	// the creator and of its successor on this shard, and the shard's supply
	// record of the token, whose origin moves with them (Part A E.13, F03).
	adminLocusCreatorTransfer
)

// adminEffectLoci is the closed set of inner baseline effects a leg may
// carry: the built-in calls the upstream ESDT system contract sends to a
// shard for a role, a setting or the token type. Pause, freeze and wipe are
// absent (Part A L3185: "No wrapper can be used to enable freeze/wipe/pause as
// a DRWA control path"), and so is setting burn-for-all, which a regulated
// token never has. Which of these a programme may use, and when, is its
// binding's rule (AdminEffectBindingSource).
var adminEffectLoci = map[string]adminEffectLocus{
	core.BuiltInFunctionSetESDTRole:                       adminLocusAccountRoles,
	core.BuiltInFunctionUnSetESDTRole:                     adminLocusAccountRoles,
	core.BuiltInFunctionESDTSetLimitedTransfer:            adminLocusSystemToken,
	core.BuiltInFunctionESDTUnSetLimitedTransfer:          adminLocusSystemToken,
	vmcommon.BuiltInFunctionESDTUnSetBurnRoleForAll:       adminLocusSystemToken,
	core.ESDTSetTokenType:                                 adminLocusSystemToken,
	vmcommon.BuiltInFunctionESDTTransferRoleAddAddress:    adminLocusSystemTransferRole,
	vmcommon.BuiltInFunctionESDTTransferRoleDeleteAddress: adminLocusSystemTransferRole,
	// The native creator-role transfer, as the upstream ESDT system contract
	// sends it to the creator's shard (owner's ledger decision of 7 October
	// 2026, alternative B; OWNER_DECISIONS.md entry 29.5).
	core.BuiltInFunctionESDTNFTCreateRoleTransfer: adminLocusCreatorTransfer,
}

// AdminEffectSupplyOrigin is the shard's owner of the token's supply record
// as a creator replacement needs it. SupplyOriginRecord returns the key and
// the exact bytes of the record this shard holds for the token; a shard that
// holds none is not the token's supply-origin shard and returns an error.
// ReplaceSupplyOrigin moves the record's origin from the current creator to
// the successor in the journal of the leg in execution and changes nothing
// else of it. There is no default: until the row that installs the supply
// records on a node installs this owner, every creator-transfer leg is
// refused and stays pending at its origin.
type AdminEffectSupplyOrigin interface {
	SupplyOriginRecord(tokenID []byte) (key, record []byte, err error)
	ReplaceSupplyOrigin(tokenID, current, successor []byte) error
	IsInterfaceNil() bool
}

// The native keys of the three loci (vm-common builtInFunctions: roleKeyPrefix,
// noncePrefix, baseESDTKeyPrefix, transferAddressesKeyPrefix).
const (
	adminRolesKeyPrefix        = core.ProtectedKeyPrefix + core.ESDTRoleIdentifier + core.ESDTKeyIdentifier
	adminNonceKeyPrefix        = core.ProtectedKeyPrefix + core.ESDTNFTLatestNonceIdentifier
	adminTokenKeyPrefix        = core.ProtectedKeyPrefix + core.ESDTKeyIdentifier
	adminTransferRoleKeyPrefix = core.ProtectedKeyPrefix + "transfer" + core.ESDTKeyIdentifier
)

// AdminEffect is the decoded envelope of one leg, as the binding source
// receives it. Every slice is a copy.
type AdminEffect struct {
	EffectID, LegID, Origin, OpenCommitment []byte
	Operation, Binding                      string
	TokenID, TokenType                      []byte
	Epoch                                   uint64
	ActionID, PlanDigest                    []byte
	// PlanStep is nil when the leg belongs to no ordered plan.
	PlanStep            *uint64
	Function            string
	Arguments           [][]byte
	TargetShard         uint32
	Target              []byte
	Predecessor, Result []byte
}

// AdminEffectBindingSource is the destination's knowledge of its own locally
// installed binding (Part A L3238-3239, predicates 5 and 6): it answers
// whether the binding the envelope names, of the kind it names, is exactly
// the current, prepared or terminal binding this shard holds for the token,
// and whether that binding allows this inner effect on this target at this
// plan step. It is read-only. There is no default: until the row that owns
// the local binding installs one, every leg is refused and stays pending at
// its origin.
type AdminEffectBindingSource interface {
	VerifyAdminEffect(effect AdminEffect) error
	IsInterfaceNil() bool
}

// ArgsAdminEffectFunction holds the native dependencies of the destination.
// Domain returns the network domain of the deployment; ShardOf is the shard
// coordinator's address rule. No value has a default.
type ArgsAdminEffectFunction struct {
	Accounts    state.AccountsAdapter
	Marshaller  marshal.Marshalizer
	Hasher      hashing.Hasher
	Classifier  TokenClassifier
	BuiltIns    vmcommon.BuiltInFunctionContainer
	Shard       uint32
	ShardOf     func(address []byte) uint32
	Domain      func() []byte
	RecordBytes int
}

// AdminEffectFunction is the destination of protected admin legs on one
// execution shard. It belongs in that shard's processing built-in container
// only. The native inner built-ins stay refused for a regulated token on
// every public path (BuiltInAdmission); they run for one only from here.
type AdminEffectFunction struct {
	args    ArgsAdminEffectFunction
	codec   *registrationRecords
	mut     sync.RWMutex
	binding AdminEffectBindingSource
	// genesis is the source of the legs that name the genesis binding
	// (PREPARED_CEB of the genesis epoch: a registration's legs before the
	// token's activation, owner decision 33.1 A). When installed it alone
	// decides those legs; every other leg is the binding source's.
	genesis AdminEffectBindingSource
	// seal is the shard's lifecycle seal check (SP2-37). It is separate from
	// the binding source so that it holds whichever source is installed.
	seal AdminEffectBindingSource
	// supply is the shard's supply-record owner (SP2-36); only the
	// creator-transfer leg uses it.
	supply                  AdminEffectSupplyOrigin
	roleInventory           *SetupRoleInventory
	registrationApplication *registrationAckShardApplication
}

// NewAdminEffectFunction creates the destination. It reads no state.
func NewAdminEffectFunction(args ArgsAdminEffectFunction) (*AdminEffectFunction, error) {
	if check.IfNil(args.Classifier) || check.IfNil(args.BuiltIns) || args.ShardOf == nil || args.Domain == nil ||
		args.Shard == core.MetachainShardId || args.Shard > maxCarrierLegs {
		return nil, ErrInvalidAdminEffect
	}
	codec, err := newRegistrationRecords(args.Accounts, args.Marshaller, args.Hasher, args.RecordBytes)
	if err != nil {
		return nil, err
	}
	return &AdminEffectFunction{args: args, codec: codec}, nil
}

// SetSetupRoleInventory binds the index to the protected role writer only
// at construction, over the same native store.
func (f *AdminEffectFunction) SetSetupRoleInventory(i *SetupRoleInventory) error {
	if f == nil || i == nil || f.roleInventory != nil || f.args.Accounts != i.codec.state.accounts {
		return ErrInvalidAdminEffect
	}
	f.roleInventory = i
	return nil
}

// SetBindingSource installs the owner of this shard's local bindings, once,
// at node construction.
func (f *AdminEffectFunction) SetBindingSource(source AdminEffectBindingSource) error {
	if check.IfNil(source) {
		return ErrInvalidAdminEffect
	}
	f.mut.Lock()
	defer f.mut.Unlock()
	if f.binding != nil {
		return ErrInvalidAdminEffect
	}
	f.binding = source
	return nil
}

// SetGenesisBindingSource installs, once, at node construction, the source
// that alone decides the legs naming the genesis binding. SP2-32 names three
// rows that each own one of the shard's local bindings; this is the slot of
// the first, the registration's (SP2-38). The other legs stay with the
// binding source.
func (f *AdminEffectFunction) SetGenesisBindingSource(source AdminEffectBindingSource) error {
	if check.IfNil(source) {
		return ErrInvalidAdminEffect
	}
	f.mut.Lock()
	defer f.mut.Unlock()
	if f.genesis != nil {
		return ErrInvalidAdminEffect
	}
	f.genesis = source
	return nil
}

// SetSealGate installs the shard's lifecycle seal check, once, at node
// construction. It is asked before the binding source and can only refuse.
func (f *AdminEffectFunction) SetSealGate(gate AdminEffectBindingSource) error {
	if check.IfNil(gate) {
		return ErrInvalidAdminEffect
	}
	f.mut.Lock()
	defer f.mut.Unlock()
	if f.seal != nil {
		return ErrInvalidAdminEffect
	}
	f.seal = gate
	return nil
}

// SetSupplyOrigin installs the shard's supply-record owner, once, at node
// construction.
func (f *AdminEffectFunction) SetSupplyOrigin(owner AdminEffectSupplyOrigin) error {
	if check.IfNil(owner) {
		return ErrInvalidAdminEffect
	}
	f.mut.Lock()
	defer f.mut.Unlock()
	if f.supply != nil {
		return ErrInvalidAdminEffect
	}
	f.supply = owner
	return nil
}

// SetNewGasConfig does nothing: the work of a leg is the retained destination
// entry its envelope carries, not an entry of the active schedule.
func (f *AdminEffectFunction) SetNewGasConfig(*vmcommon.GasCost) {}

// IsActive returns false: the carrier name is off the user-callable built-in
// surface; the shard's native-carrier classifier classifies its native
// delivery (owner entry 331, option C).
func (f *AdminEffectFunction) IsActive() bool { return false }

// IsDRWANativeCarrier marks the shard carrier (NativeCarrier): its name is off the
// user-callable built-in surface and only its native delivery reaches it.
func (f *AdminEffectFunction) IsDRWANativeCarrier() bool { return true }

// IsInterfaceNil returns true if there is no value under the interface
func (f *AdminEffectFunction) IsInterfaceNil() bool { return f == nil }

// verifiedAdminEffectContext is the protocol-only VerifiedDRWAAdminEffectContext
// of Part A L3242-3246. Only ProcessBuiltinFunction creates one, and only for
// the native call the processor is executing: an asynchronous call whose
// sender is the metachain ESDT system contract and whose destination is this
// shard's system account address. No byte of a transaction, of a contract's
// result or of the envelope can set it; the inner built-in runs only as a
// method of this value.
type verifiedAdminEffectContext struct {
	function *AdminEffectFunction
	carrier  *adminCarrier
	input    *vmcommon.ContractCallInput
}

// ProcessBuiltinFunction applies one leg. It authenticates the call as a
// protected metachain result, then the envelope against this shard's own
// state, and then either applies the exact inner baseline effect once or,
// for a leg this shard already applied, changes nothing. Its outcome is what
// the native processor returns to the metachain: the effect and leg
// identifiers, with the gas the retained destination work did not use. Any
// refusal is an error outcome; the native processor reverts everything the
// call wrote, and the origin's OpenEffect stays open.
func (f *AdminEffectFunction) ProcessBuiltinFunction(_, _ vmcommon.UserAccountHandler,
	input *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
	if input == nil || input.CallValue == nil || input.CallValue.Sign() != 0 ||
		input.CallType != vmData.AsynchronousCall || len(input.Arguments) != 1 ||
		!bytes.Equal(input.CallerAddr, core.ESDTSCAddress) ||
		!bytes.Equal(input.RecipientAddr, registryDeltaSystemAddress(f.args.Shard)) {
		return nil, ErrInvalidAdminEffect
	}
	domain := f.args.Domain()
	if len(domain) == 0 || len(domain) > f.codec.maxBytes {
		return nil, ErrInvalidAdminEffect
	}
	context := &verifiedAdminEffectContext{function: f, input: input}
	context.carrier = &adminCarrier{codec: f.codec, host: context, domain: domain}
	// The result hash is the proof the sequence binds; without one it refuses.
	apply, err := context.carrier.prepareApply(input.Arguments[0], input.CurrentTxHash)
	if err != nil {
		return nil, vm.NewDRWAPublicError(ErrInvalidAdminEffect.Error(), errors.Join(ErrInvalidAdminEffect, err))
	}
	output, err := apply()
	if err != nil {
		return nil, vm.NewDRWAPublicError(ErrInvalidAdminEffect.Error(), errors.Join(ErrInvalidAdminEffect, err))
	}
	return output, nil
}

// IsInterfaceNil returns true if there is no value under the interface
func (c *verifiedAdminEffectContext) IsInterfaceNil() bool { return c == nil }

// VerifyCanonical is predicates 1 to 3: the envelope is the argument of the
// protected result in execution, and that result is addressed to this shard.
func (c *verifiedAdminEffectContext) VerifyCanonical(envelope, proof []byte) error {
	if !bytes.Equal(proof, c.input.CurrentTxHash) || !bytes.Equal(envelope, c.input.Arguments[0]) {
		return errAdminCarrier
	}
	e, err := c.carrier.decode(envelope)
	if err != nil {
		return err
	}
	if e.targetShard != c.function.args.Shard {
		return errAdminCarrier
	}
	return nil
}

func (c *verifiedAdminEffectContext) call(e adminEffectEnvelope) (adminEffectLocus, [][]byte, error) {
	function, arguments, err := parsers.NewCallArgsParser().ParseData(string(e.payload))
	if err != nil {
		return 0, nil, errAdminCarrier
	}
	locus, admitted := adminEffectLoci[function]
	if !admitted || len(arguments) == 0 || !bytes.Equal(arguments[0], e.tokenID) {
		return 0, nil, errAdminCarrier
	}
	return locus, arguments, nil
}

// ValidateLocal is predicates 5 to 7 and the destination's own dependencies:
// the token is regulated in this shard's registry, the inner effect is one of
// the closed set and names the envelope's token, the target is the locus of
// that effect on this shard, the carrier brought the retained destination
// work, and the local binding is exactly the one the envelope names.
func (c *verifiedAdminEffectContext) ValidateLocal(e adminEffectEnvelope) error {
	f := c.function
	if string(e.operation) == "DRWAMetadataMutation" {
		return errAdminCarrier
	}
	regulated, err := f.args.Classifier.ClassifyToken(e.tokenID)
	if err != nil {
		return err
	}
	if !regulated {
		return errAdminCarrier
	}
	locus, arguments, err := c.call(e)
	if err != nil {
		return err
	}
	if err = c.typeMaterialized(e); err != nil {
		return err
	}
	if locus == adminLocusAccountRoles || locus == adminLocusCreatorTransfer {
		if !c.localUser(e.targetKey) {
			return errAdminCarrier
		}
		if locus == adminLocusCreatorTransfer {
			// The successor is another plain account of this shard: the
			// supply-origin shard never changes. The token is of a family that
			// has a creator.
			if len(arguments) != 2 || !c.localUser(arguments[1]) || bytes.Equal(arguments[1], e.targetKey) ||
				string(e.tokenType) == core.FungibleESDT {
				return errAdminCarrier
			}
		}
	} else if !bytes.Equal(e.targetKey, core.SystemAccountAddress) {
		return errAdminCarrier
	}
	if _, err = CarrierDestinationGas(c.input.GasProvided, e.workLimit, e.workLimit); err != nil {
		return err
	}
	f.mut.RLock()
	source, seal := f.binding, f.seal
	if f.genesis != nil && string(e.binding) == registrationGenesisBinding && e.cebEpoch == registrationGenesisEpoch {
		source = f.genesis
	}
	f.mut.RUnlock()
	if source == nil {
		return errAdminCarrier
	}
	effect := AdminEffect{EffectID: e.effectID, LegID: e.legID, Origin: e.origin, OpenCommitment: e.openCommitment,
		Operation: string(e.operation), Binding: string(e.binding), TokenID: e.tokenID, TokenType: e.tokenType,
		Epoch: e.cebEpoch, ActionID: e.actionID, PlanDigest: e.planDigest, Function: string(e.discriminator),
		Arguments: arguments, TargetShard: e.targetShard, Target: e.targetKey, Predecessor: e.predecessor, Result: e.result}
	if len(e.planStep) == 8 {
		step := uint64(0)
		for _, b := range e.planStep {
			step = step<<8 | uint64(b)
		}
		effect.PlanStep = &step
	}
	if seal != nil {
		if err = seal.VerifyAdminEffect(effect); err != nil {
			return err
		}
	}
	return source.VerifyAdminEffect(effect)
}

// typeMaterialized is the type guard of every leg that depends on the token's
// type on this shard (Part A 4.1 step 3: role, supply and setting fan-out;
// "a later ACK cannot retroactively protect an earlier mutation"). The leg
// that sets the type is the one effect that precedes it.
//
// Where the baseline materializes a type on a shard (the native
// ESDTSetTokenType of this node is active, which is DynamicESDTFlag), the
// shard's global item of the token must be positively present with exactly
// the type of the envelope's family. Where the baseline materializes none,
// the item may be absent or typeless. A type of another family is refused in
// both cases, and so is an item that is not the native two bytes.
func (c *verifiedAdminEffectContext) typeMaterialized(e adminEffectEnvelope) error {
	if string(e.discriminator) == core.ESDTSetTokenType {
		return nil
	}
	expected, supported := burnReadinessTypeByte[string(e.tokenType)]
	if !supported {
		return ErrTokenTypeNotMaterialized
	}
	loaded, err := c.function.args.Accounts.LoadAccount(bytes.Clone(core.SystemAccountAddress))
	if err != nil {
		return err
	}
	system, ok := loaded.(vmcommon.UserAccountHandler)
	if !ok || check.IfNil(system) {
		return ErrTokenTypeNotMaterialized
	}
	item, err := shardRegistryValue(system, append([]byte(adminTokenKeyPrefix), e.tokenID...))
	if err != nil {
		return err
	}
	required := false
	if native, getErr := c.function.args.BuiltIns.Get(core.ESDTSetTokenType); getErr == nil {
		required = native.IsActive()
	}
	switch {
	case len(item) == 0 && !required:
		return nil
	case len(item) == 2 && item[1] == expected:
		return nil
	case len(item) == 2 && item[1] == 0 && !required:
		return nil
	}
	return ErrTokenTypeNotMaterialized
}

func (c *verifiedAdminEffectContext) target(e adminEffectEnvelope) (vmcommon.UserAccountHandler, error) {
	return c.user(e.targetKey)
}

func (c *verifiedAdminEffectContext) user(address []byte) (vmcommon.UserAccountHandler, error) {
	loaded, err := c.function.args.Accounts.LoadAccount(bytes.Clone(address))
	if err != nil {
		return nil, err
	}
	account, ok := loaded.(vmcommon.UserAccountHandler)
	if !ok || check.IfNil(account) {
		return nil, errAdminCarrier
	}
	return account, nil
}

// localUser tells whether address is a plain user account address of this
// shard: neither the system account nor a contract.
func (c *verifiedAdminEffectContext) localUser(address []byte) bool {
	f := c.function
	return len(address) == len(core.SystemAccountAddress) && !vmcommon.IsSystemAccountAddress(address) &&
		!core.IsSmartContractAddress(address) && f.args.ShardOf(bytes.Clone(address)) == f.args.Shard
}

// supplyOrigin returns the installed supply-record owner. Where none is
// installed it returns an owner that refuses every read and write, so a
// creator-transfer leg is refused at its first state read, before any effect.
func (c *verifiedAdminEffectContext) supplyOrigin() AdminEffectSupplyOrigin {
	c.function.mut.RLock()
	defer c.function.mut.RUnlock()
	if c.function.supply == nil {
		return noSupplyOrigin{}
	}
	return c.function.supply
}

type noSupplyOrigin struct{}

func (noSupplyOrigin) SupplyOriginRecord([]byte) ([]byte, []byte, error) {
	return nil, nil, errAdminCarrier
}
func (noSupplyOrigin) ReplaceSupplyOrigin(_, _, _ []byte) error { return errAdminCarrier }
func (noSupplyOrigin) IsInterfaceNil() bool                     { return false }

// creatorItems reads the role item and the latest-nonce item of the token on
// one account. A read that fails is an error here, never an absent item: the
// native latest-nonce read takes such a failure for "no nonce yet"
// (G19.H-latest-read), and this read comes first.
func (c *verifiedAdminEffectContext) creatorItems(address, tokenID []byte) (roles, nonce []byte, err error) {
	account, err := c.user(address)
	if err != nil {
		return nil, nil, err
	}
	if roles, err = shardRegistryValue(account, append([]byte(adminRolesKeyPrefix), tokenID...)); err != nil {
		return nil, nil, err
	}
	if nonce, err = shardRegistryValue(account, append([]byte(adminNonceKeyPrefix), tokenID...)); err != nil {
		return nil, nil, err
	}
	if len(roles) > c.function.codec.maxBytes || len(nonce) > 8 {
		return nil, nil, errAdminCarrier
	}
	return roles, nonce, nil
}

// holdsCreateRole decodes a native role item.
func (c *verifiedAdminEffectContext) holdsCreateRole(item []byte) (bool, error) {
	if len(item) == 0 {
		return false, nil
	}
	roles := &esdt.ESDTRoles{}
	if err := c.function.args.Marshaller.Unmarshal(roles, item); err != nil {
		return false, errors.Join(errAdminCarrier, vm.DRWAKeepClass(err, err))
	}
	for _, role := range roles.Roles {
		if string(role) == core.ESDTRoleNFTCreate {
			return true, nil
		}
	}
	return false, nil
}

// creatorTransferState is the state a creator-transfer leg reads and writes:
// the two items of the creator, the two items of the successor, and the
// shard's supply record of the token.
func (c *verifiedAdminEffectContext) creatorTransferState(e adminEffectEnvelope, successor []byte) ([][]byte, error) {
	fields := make([][]byte, 0, 12)
	for _, address := range [][]byte{e.targetKey, successor} {
		roles, nonce, err := c.creatorItems(address, e.tokenID)
		if err != nil {
			return nil, err
		}
		fields = append(fields, address, append([]byte(adminRolesKeyPrefix), e.tokenID...), roles,
			append([]byte(adminNonceKeyPrefix), e.tokenID...), nonce)
	}
	key, record, err := c.supplyOrigin().SupplyOriginRecord(bytes.Clone(e.tokenID))
	if err != nil {
		return nil, err
	}
	if len(key) == 0 || len(record) == 0 || len(record) > c.function.codec.maxBytes {
		return nil, errAdminCarrier
	}
	return append(fields, key, record), nil
}

// StateHash is the hash of the exact native items the inner effect of this
// envelope reads and writes, under the target they belong to. EXPERIMENTAL
// form: the approved documents fix no state-hash grammar.
func (c *verifiedAdminEffectContext) StateHash(e adminEffectEnvelope) ([]byte, error) {
	locus, arguments, err := c.call(e)
	if err != nil {
		return nil, err
	}
	if locus == adminLocusCreatorTransfer {
		// ValidateLocal admitted exactly two arguments; the successor is the last.
		fields, stateErr := c.creatorTransferState(e, arguments[len(arguments)-1])
		if stateErr != nil {
			return nil, stateErr
		}
		return c.carrier.digest("STATE", fields...)
	}
	account, err := c.target(e)
	if err != nil {
		return nil, err
	}
	var keys [][]byte
	switch locus {
	case adminLocusAccountRoles:
		keys = [][]byte{append([]byte(adminRolesKeyPrefix), e.tokenID...), append([]byte(adminNonceKeyPrefix), e.tokenID...)}
	case adminLocusSystemToken:
		keys = [][]byte{append([]byte(adminTokenKeyPrefix), e.tokenID...)}
	default:
		keys = [][]byte{append([]byte(adminTransferRoleKeyPrefix), e.tokenID...)}
	}
	fields := [][]byte{e.targetKey}
	for _, key := range keys {
		value, readErr := shardRegistryValue(account, key)
		if readErr != nil {
			return nil, readErr
		}
		if len(value) > c.function.codec.maxBytes {
			return nil, errAdminCarrier
		}
		fields = append(fields, key, value)
	}
	return c.carrier.digest("STATE", fields...)
}

// ApplyNative runs the one native built-in the envelope carries, with the
// native sender of such a call, the metachain ESDT system contract, which is
// the authenticated sender of the leg itself. An inner effect that would send
// anything onward is not the exact baseline effect and is refused.
func (c *verifiedAdminEffectContext) ApplyNative(e adminEffectEnvelope) (*vmcommon.VMOutput, error) {
	locus, arguments, err := c.call(e)
	if err != nil {
		return nil, err
	}
	builtIn, err := c.function.args.BuiltIns.Get(string(e.discriminator))
	if err != nil {
		return nil, err
	}
	inner := &vmcommon.ContractCallInput{
		VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(core.ESDTSCAddress), CallValue: big.NewInt(0),
			Arguments: arguments, GasProvided: e.workLimit, CurrentTxHash: bytes.Clone(c.input.CurrentTxHash),
			OriginalTxHash: bytes.Clone(c.input.OriginalTxHash), PrevTxHash: bytes.Clone(c.input.PrevTxHash)},
		Function: string(e.discriminator), RecipientAddr: bytes.Clone(c.input.RecipientAddr),
	}
	if index := c.function.roleInventory; index != nil && e.cebEpoch == registrationGenesisEpoch &&
		(string(e.binding) == "CURRENT_CEB" || string(e.binding) == registrationGenesisBinding) {
		switch locus {
		case adminLocusCreatorTransfer:
			if err = index.touch(e.tokenID, e.targetKey, arguments[1]); err != nil {
				return nil, err
			}
		case adminLocusAccountRoles:
			if err = index.touch(e.tokenID, e.targetKey); err != nil {
				return nil, err
			}
		}
	}
	var output *vmcommon.VMOutput
	if locus == adminLocusCreatorTransfer {
		return c.applyCreatorTransfer(e, builtIn, inner)
	}
	if locus == adminLocusAccountRoles {
		inner.RecipientAddr = bytes.Clone(e.targetKey)
		account, loadErr := c.target(e)
		if loadErr != nil {
			return nil, loadErr
		}
		// E.14.3: granting a new privileged role requires current local
		// account suitability. This grant-specific check does not change
		// the existing revocation or terminal-route conditions.
		if inner.Function == core.BuiltInFunctionSetESDTRole {
			codeAccount, ok := account.(interface{ GetCode() []byte })
			if !ok || !c.localUser(e.targetKey) || !bytes.Equal(account.AddressBytes(), e.targetKey) ||
				len(account.GetCodeHash()) != 0 || len(codeAccount.GetCode()) != 0 {
				return nil, ErrInvalidAdminEffect
			}
		}
		if output, err = builtIn.ProcessBuiltinFunction(nil, account, inner); err != nil {
			return nil, err
		}
		if err = c.function.args.Accounts.SaveAccount(account); err != nil {
			return nil, err
		}
	} else if output, err = builtIn.ProcessBuiltinFunction(nil, nil, inner); err != nil {
		return nil, err
	}
	if output == nil || len(output.OutputAccounts) != 0 || len(output.DeletedAccounts) != 0 || len(output.TouchedAccounts) != 0 {
		return nil, errAdminCarrier
	}
	return output, nil
}

// Ack completes the native outcome of the leg. The acknowledgement itself is
// the applied-leg item the sequence wrote in this shard's system account in
// the same journal step (adminCarrier.appliedKey); the metachain reads it as
// canonically final. The outcome returns the carrier's name and the
// identifiers - the name first, as every carrier's answer gives it, so that
// the metachain selects the answer's reader by it (AdminEffects.Answer;
// DEFECTS 67) - and, of the gas the carrier brought, everything but the
// retained destination work. The leg is a native asynchronous call: this
// answer returns to the metachain as its native callback.
func (c *verifiedAdminEffectContext) Ack(e adminEffectEnvelope, _ []byte, output *vmcommon.VMOutput) (*vmcommon.VMOutput, error) {
	remaining, err := CarrierDestinationGas(c.input.GasProvided, e.workLimit, e.workLimit)
	if err != nil {
		return nil, err
	}
	if output == nil {
		output = &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}
	}
	output.GasRemaining = remaining
	output.ReturnData = [][]byte{[]byte(AdminEffectFunctionName), bytes.Clone(e.effectID), bytes.Clone(e.legID)}
	return output, nil
}

// applyCreatorTransfer runs the native creator-role transfer on the creator's
// shard and moves the supply record's origin in the same journal step.
//
// Before the native call: the creator holds the create role; the successor
// holds neither the role nor a latest-nonce item of the token (the native
// same-shard transfer overwrites the successor's item, so a live one is never
// overwritten; an address that was creator before handed its item off and is
// empty again). After it: the creator has neither, the successor has the role
// and exactly the creator's former latest nonce, byte for byte.
//
// The native call always returns one message for the successor carrying the
// nonce. On the creator's own shard the native call has already written the
// successor, and the message has no further effect in the baseline. The leg
// requires exactly that message and does not send it on: a protected leg
// sends nothing onward. This is the one deviation from the native output.
func (c *verifiedAdminEffectContext) applyCreatorTransfer(e adminEffectEnvelope, builtIn vmcommon.BuiltinFunction,
	inner *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
	successor := inner.Arguments[len(inner.Arguments)-1]
	roles, counter, err := c.creatorItems(e.targetKey, e.tokenID)
	if err != nil {
		return nil, err
	}
	// F05 execution-time suitability: the successor must still be a code-free
	// native account when the protected leg actually applies. An admitted
	// earlier binding is not a substitute for this local observation. This
	// does not establish key control or custody approval; the binding source
	// remains responsible for those.
	account, err := c.user(successor)
	if err != nil {
		return nil, err
	}
	codeAccount, hasNativeCode := account.(interface{ GetCode() []byte })
	if !hasNativeCode || len(account.GetCodeHash()) != 0 || len(codeAccount.GetCode()) != 0 {
		return nil, errAdminCarrier
	}
	nextRoles, nextCounter, err := c.creatorItems(successor, e.tokenID)
	if err != nil {
		return nil, err
	}
	holds, err := c.holdsCreateRole(roles)
	if err != nil {
		return nil, err
	}
	nextHolds, err := c.holdsCreateRole(nextRoles)
	if err != nil {
		return nil, err
	}
	if !holds || nextHolds || len(nextCounter) != 0 {
		return nil, errAdminCarrier
	}
	inner.RecipientAddr = bytes.Clone(e.targetKey)
	account, err = c.target(e)
	if err != nil {
		return nil, err
	}
	output, err := builtIn.ProcessBuiltinFunction(nil, account, inner)
	if err != nil {
		return nil, err
	}
	if err = c.function.args.Accounts.SaveAccount(account); err != nil {
		return nil, err
	}
	message := core.BuiltInFunctionESDTNFTCreateRoleTransfer + "@" + hex.EncodeToString(e.tokenID) + "@" + hex.EncodeToString(counter)
	if output == nil || len(output.OutputAccounts) != 1 || len(output.DeletedAccounts) != 0 || len(output.TouchedAccounts) != 0 {
		return nil, errAdminCarrier
	}
	sent := output.OutputAccounts[string(successor)]
	if sent == nil || !bytes.Equal(sent.Address, successor) || len(sent.OutputTransfers) != 1 || len(sent.StorageUpdates) != 0 ||
		len(sent.Code) != 0 || sent.BalanceDelta != nil && sent.BalanceDelta.Sign() != 0 ||
		sent.OutputTransfers[0].Value == nil || sent.OutputTransfers[0].Value.Sign() != 0 ||
		string(sent.OutputTransfers[0].Data) != message {
		return nil, errAdminCarrier
	}
	output.OutputAccounts = nil
	if err = c.afterTransfer(e.targetKey, e.tokenID, counter, false); err != nil {
		return nil, err
	}
	if err = c.afterTransfer(successor, e.tokenID, counter, true); err != nil {
		return nil, err
	}
	if err = c.supplyOrigin().ReplaceSupplyOrigin(bytes.Clone(e.tokenID), bytes.Clone(e.targetKey), bytes.Clone(successor)); err != nil {
		return nil, err
	}
	return output, nil
}

// afterTransfer checks one account after the native transfer: the successor
// holds the role and the carried counter, the former creator neither.
func (c *verifiedAdminEffectContext) afterTransfer(address, tokenID, carried []byte, successor bool) error {
	roles, counter, err := c.creatorItems(address, tokenID)
	if err != nil {
		return err
	}
	holds, err := c.holdsCreateRole(roles)
	if err != nil {
		return err
	}
	if holds != successor || successor && !bytes.Equal(counter, carried) || !successor && len(counter) != 0 {
		return errAdminCarrier
	}
	return nil
}
