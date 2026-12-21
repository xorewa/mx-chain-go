package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// ErrRegistrationEffects refuses a withholding, an acknowledgement or a read
// that is not the exact one of a registered member.
var ErrRegistrationEffects = errors.New("invalid DRWA registration effects")

// registrationEffectsPrefix keys the record of what a registration's native
// creator produced besides the registry delta. EXPERIMENTAL form: the approved
// documents allocate no physical layout for it (Part B L1217).
const registrationEffectsPrefix = core.ProtectedKeyPrefix + "DRWA@registrationEffects@"

// ArgsRegistrationEffects holds the native dependencies of the metachain half
// of an acknowledged registration. Funding is the carrier funding owner over
// the same store; Shards is the number of execution shards; Gas is the
// acknowledgement gas of the gas schedule, used only where no funding owner
// names it. Limits is the chain-global retained budget of SP2-29. No value has
// a default.
type ArgsRegistrationEffects struct {
	Accounts    state.AccountsAdapter
	Marshaller  marshal.Marshalizer
	Hasher      hashing.Hasher
	Block       ConvergenceBlockSource
	Funding     *CarrierFunding
	Gas         func() uint64
	Shards      uint32
	Limits      RegistrationResourceLimits
	RecordBytes int
	// Evidence is the installed metachain canonical-final reader. An isolated
	// component fixture without it can exercise the historical callback codec,
	// but the production receiver credits only a proof at its actual B.
	Evidence          *ConvergenceHost
	CanonicalRequired bool
}

// RegistrationEffectsOwner is the metachain half of the acknowledged
// registration (SP2-22's RegistrationEffects; owner decision of 27 November
// 2026: "acknowledgment from every shard before any other effect of a
// registration").
//
// A registration hands over every result its native creator produced besides
// the registry delta. For a regulated token these are the native burn-for-all
// and token-type messages, which every shard refuses for a regulated token on
// its public dispatch, before and after the acknowledgement. The owner keeps
// them in the registration's journal as the record of what was produced and
// sends none of them: the type and the false burn-for-all state reach the
// shards as protected admin legs (SP2-33, SP2-34), opened by their own
// operations once MemberAcknowledged holds. A result that carries value or
// gas is refused at withholding, so that nothing can be stranded.
//
// The native callback identifies a shard's reported delta result. On an
// installed metachain it is only a trigger: the existing funded outcome bit
// is written when the canonical-final source member and marker are proved at
// the consuming B. Every method runs inside its caller's native journal
// operation and neither commits nor reverts.
type RegistrationEffectsOwner struct {
	args  ArgsRegistrationEffects
	codec *registrationRecords
}

// NewRegistrationEffectsOwner creates the owner. It reads no state. A node
// without execution shards gets an owner that refuses every acknowledgement,
// read of the gate and redrive.
func NewRegistrationEffectsOwner(args ArgsRegistrationEffects) (*RegistrationEffectsOwner, error) {
	if check.IfNil(args.Block) || args.Funding == nil || args.Gas == nil || args.Shards > maxCarrierLegs ||
		args.Limits.Records == 0 || args.Limits.RetainedBytes == 0 || args.Limits.NewRecordsPerEpoch == 0 ||
		(args.CanonicalRequired && args.Evidence == nil) ||
		(args.Evidence != nil && (args.Evidence.args.Block != args.Block || args.Evidence.args.Accounts != args.Accounts)) {
		return nil, ErrRegistrationEffects
	}
	codec, err := newRegistrationRecords(args.Accounts, args.Marshaller, args.Hasher, args.RecordBytes)
	if err != nil {
		return nil, err
	}
	if args.Funding.codec.state.accounts != codec.state.accounts {
		return nil, ErrRegistrationEffects
	}
	owner := &RegistrationEffectsOwner{args: args, codec: codec}
	// A configuration that cannot work refuses to start (owner decision 80,
	// answer 21): the record of a creator's withheld results for this node's
	// shards must fit the record bound for every family, or Withhold would
	// refuse it inside every registration's journal.
	if err = owner.holdsEveryWithheldRecord(); err != nil {
		return nil, err
	}
	return owner, nil
}

// withheldLongestToken is the longest token identifier the native creator
// gives a token: a ticker of ten characters, a hyphen and six characters.
const withheldLongestToken = 17

// withheldFamilies are the token families a registration may request
// (registrationRecords.encodeBody), by the native type name the creator
// sends to the shards.
func withheldFamilies() []string {
	return []string{core.FungibleESDT, core.NonFungibleESDTv2, core.SemiFungibleESDT, core.MetaESDT,
		core.DynamicNFTESDT, core.DynamicSFTESDT, core.DynamicMetaESDT}
}

// creatorResults are the results the native creator produces for a token of
// a family on a node with shards execution shards, AS MEASURED for the seven
// families (TestQualSP238TheWithheldRecordOfEveryFamilyIsTheOnePredicted
// compares this with the creator's own output, family by family): to each
// shard's system account, in this order over all shards, the burn-for-all
// role set, the token type, and the burn-for-all role unset. It is a copy of
// upstream's rule for the purpose of the size relation only; nothing is sent
// from it.
func creatorResults(tokenID []byte, family string, shards uint32) []WithheldEffect {
	token := hex.EncodeToString(tokenID)
	calls := []string{
		vmcommon.BuiltInFunctionESDTSetBurnRoleForAll + "@" + token,
		core.ESDTSetTokenType + "@" + token + "@" + hex.EncodeToString([]byte(family)),
		vmcommon.BuiltInFunctionESDTUnSetBurnRoleForAll + "@" + token,
	}
	effects := make([]WithheldEffect, 0, int(shards)*len(calls))
	index := uint32(1)
	for _, call := range calls {
		for shard := uint32(0); shard < shards; shard++ {
			effects = append(effects, WithheldEffect{Destination: make([]byte, len(core.SystemAccountAddress)),
				Transfer: vmcommon.OutputTransfer{Index: index, Value: big.NewInt(0), Data: []byte(call)}})
			index++
		}
	}
	return effects
}

// holdsEveryWithheldRecord refuses an owner whose record bound cannot hold
// the withheld record of some family for the longest token identifier on
// this node's shards. The size is computed by the same framing Withhold
// uses (withheldRecord).
func (o *RegistrationEffectsOwner) holdsEveryWithheldRecord() error {
	token := bytes.Repeat([]byte{'A'}, withheldLongestToken)
	for _, family := range withheldFamilies() {
		if _, err := o.withheldRecord(0, creatorResults(token, family, o.args.Shards)); err != nil {
			return err
		}
	}
	return nil
}

// withheldRecord is the record of a member's ordinal and its creator's
// results: the one framing of Withhold and of the construction's size
// relation. A result with value or gas, or without data, and a record beyond
// the record bound are refused.
func (o *RegistrationEffectsOwner) withheldRecord(ordinal uint64, effects []WithheldEffect) ([]byte, error) {
	fields := [][]byte{binary.BigEndian.AppendUint64(nil, ordinal)}
	for _, effect := range effects {
		transfer := effect.Transfer
		if len(effect.Destination) != len(core.SystemAccountAddress) || transfer.Value == nil || transfer.Value.Sign() != 0 ||
			transfer.GasLimit != 0 || transfer.GasLocked != 0 || len(transfer.Data) == 0 {
			return nil, ErrRegistrationEffects
		}
		item, frameErr := o.codec.frame(effect.Destination, binary.BigEndian.AppendUint32(nil, transfer.Index), transfer.Data,
			transfer.AsyncData, []byte{byte(transfer.CallType)}, transfer.SenderAddress)
		if frameErr != nil {
			return nil, ErrRegistrationEffects
		}
		fields = append(fields, item)
	}
	record, err := o.codec.frame(fields...)
	if err != nil {
		return nil, ErrRegistrationEffects
	}
	return record, nil
}

// IsInterfaceNil returns true if there is no value under the interface
func (o *RegistrationEffectsOwner) IsInterfaceNil() bool { return o == nil }

// AcknowledgmentGas is the gas a delta carries where no funding owner names it.
func (o *RegistrationEffectsOwner) AcknowledgmentGas() uint64 { return o.args.Gas() }

func (o *RegistrationEffectsOwner) key(tokenID []byte) ([]byte, error) {
	if !vmcommon.ValidateToken(tokenID) {
		return nil, ErrRegistrationEffects
	}
	identity, err := o.codec.frame(tokenID)
	if err != nil {
		return nil, ErrRegistrationEffects
	}
	return append([]byte(registrationEffectsPrefix), identity...), nil
}

// withheldBound is, read-only, the record Withhold will retain for a member
// AT ITS LARGEST: the member's key and a value of the record bound. What the
// creator produces is known only after it ran, and Withhold refuses a record
// beyond the bound, so this is the one size known before the creator runs.
// It is asked with the registration's other records before the lease is
// issued (DEFECTS item 37): a budget that could not hold the record at its
// bound refuses the registration there, an ordinary denial - also when the
// record the creator would have produced is smaller (the price of asking
// before the creator: a registration is refused while less than the record
// bound, but more than it needs, is free). It writes nothing.
func (o *RegistrationEffectsOwner) withheldBound(tokenID []byte) (scopedAdmissionWrite, error) {
	if o == nil {
		return scopedAdmissionWrite{}, ErrRegistrationEffects
	}
	key, err := o.key(tokenID)
	if err != nil {
		return scopedAdmissionWrite{}, err
	}
	return scopedAdmissionWrite{key, make([]byte, o.codec.maxBytes)}, nil
}

// Withhold records the member's ordinal and the results its creator produced,
// in the order given. It is called once for a member, inside the
// registration's journal step; a second record for the same token, a result
// with value or gas, or a record beyond the admitted size refuses, which
// rolls the registration back.
func (o *RegistrationEffectsOwner) Withhold(accounts state.AccountsAdapter, tokenID []byte, ordinal uint64, effects []WithheldEffect) error {
	if accounts != o.codec.state.accounts {
		return ErrRegistrationEffects
	}
	key, err := o.key(tokenID)
	if err != nil {
		return err
	}
	record, err := o.withheldRecord(ordinal, effects)
	if err != nil {
		return err
	}
	account, err := o.codec.state.systemAccount()
	if err != nil {
		return err
	}
	existing, _, err := account.RetrieveValue(key)
	if err != nil {
		return err
	}
	if len(existing) != 0 {
		return ErrRegistrationEffects
	}
	_, _, epoch, err := o.args.Block.ExecutingBlock()
	if err != nil {
		return err
	}
	budget := &scopedAdmissionRecords{codec: o.codec, limits: scopedAdmissionLimits{recordBytes: o.codec.maxBytes,
		records: o.args.Limits.Records, retainedBytes: o.args.Limits.RetainedBytes, newRecordsPerEpoch: o.args.Limits.NewRecordsPerEpoch}}
	return budget.retain(account, epoch, scopedAdmissionWrite{key, record})
}

// Withheld returns the member's ordinal and the withheld results of a
// registered token, as recorded. A token with no record is an error.
func (o *RegistrationEffectsOwner) Withheld(tokenID []byte) (uint64, []WithheldEffect, error) {
	key, err := o.key(tokenID)
	if err != nil {
		return 0, nil, err
	}
	account, err := o.codec.state.systemAccount()
	if err != nil {
		return 0, nil, err
	}
	record, _, err := account.RetrieveValue(key)
	if err != nil {
		return 0, nil, err
	}
	if len(record) == 0 {
		return 0, nil, ErrRegistrationEffects
	}
	fields, err := registrationBoundedFields(o.codec, record, 1, o.codec.maxBytes, o.codec.maxBytes)
	if err != nil || len(fields[0]) != 8 {
		return 0, nil, ErrRegistrationEffects
	}
	effects := make([]WithheldEffect, 0, len(fields)-1)
	for _, item := range fields[1:] {
		f, itemErr := o.codec.unframe(item, 6)
		if itemErr != nil || len(f[1]) != 4 || len(f[4]) != 1 {
			return 0, nil, ErrRegistrationEffects
		}
		effects = append(effects, WithheldEffect{Destination: bytes.Clone(f[0]), Transfer: vmcommon.OutputTransfer{
			Index: binary.BigEndian.Uint32(f[1]), Data: bytes.Clone(f[2]), AsyncData: bytes.Clone(f[3]),
			CallType: vmData.CallType(f[4][0]), SenderAddress: bytes.Clone(f[5])}})
	}
	return binary.BigEndian.Uint64(fields[0]), effects, nil
}

// Acknowledge reads the native callback of one shard's delta at the metachain
// ESDT system contract. On a production owner the callback only triggers the
// later canonical receiving operation; it cannot set the funded bit.
func (o *RegistrationEffectsOwner) Acknowledge(input *vmcommon.ContractCallInput) (*RegistryAcknowledgment, CarrierOutcomeResult, error) {
	acknowledgment, err := ParseRegistryAcknowledgment(input, o.args.Shards)
	if err != nil {
		return nil, CarrierOutcomeResult{}, err
	}
	ordinal, _, err := o.Withheld(acknowledgment.TokenID)
	if err != nil {
		return nil, CarrierOutcomeResult{}, err
	}
	if ordinal != acknowledgment.Ordinal {
		return nil, CarrierOutcomeResult{}, ErrRegistrationEffects
	}
	if o.args.Evidence != nil {
		// A native callback is an arrival trigger. Its sender and return data
		// do not contain the canonical source result/root and cannot set a
		// consensus bit before an independently proved receiving B.
		return acknowledgment, CarrierOutcomeResult{Remaining: input.GasProvided}, nil
	}
	return o.args.Funding.AcknowledgeRegistryDelta(input, o.args.Shards)
}

// CreditCanonicalRegistryDelta consumes a final registry member and marker
// through the metachain's installed S/result/root/H/M/B reader. The direct
// caller pays the retained completion entry; the native callback pays none.
// Both source items must resolve to the same executed shard header. The
// funding bit and its rollback remain in the existing metachain journal.
func (o *RegistrationEffectsOwner) CreditCanonicalRegistryDelta(token []byte, shard uint32,
	memberEvidence, markerEvidence []byte, provided uint64) (CarrierOutcomeResult, error) {
	if o == nil || o.args.Evidence == nil || o.args.CanonicalRequired && o.args.Evidence.link == nil || shard >= o.args.Shards ||
		len(memberEvidence) == 0 || len(markerEvidence) == 0 ||
		len(memberEvidence) > o.args.Evidence.args.EvidenceBytes ||
		len(markerEvidence) > o.args.Evidence.args.EvidenceBytes-len(memberEvidence) {
		return CarrierOutcomeResult{}, ErrRegistrationEffects
	}
	token = bytes.Clone(token)
	ordinal, _, err := o.Withheld(token)
	if err != nil {
		return CarrierOutcomeResult{}, err
	}
	records := &pendingFinalRecords{codec: o.codec}
	key, err := records.key("final", registryFinalKey(token))
	if err != nil {
		return CarrierOutcomeResult{}, err
	}
	origin, raw, err := o.args.Evidence.ReadFinalItem(shard, key, memberEvidence)
	if err != nil {
		return CarrierOutcomeResult{}, err
	}
	fields, err := o.codec.unframe(raw, 5)
	size := o.codec.hasher.Size()
	if err != nil || !bytes.Equal(fields[0], registryFinalKey(token)) || len(fields[1]) != 8 ||
		binary.BigEndian.Uint64(fields[1]) != 0 || len(fields[2]) != 0 ||
		len(fields[3]) != 16+2*size || binary.BigEndian.Uint64(fields[3]) != ordinal ||
		binary.BigEndian.Uint64(fields[3][8:]) == 0 || len(fields[4]) != size ||
		len(origin) != size {
		return CarrierOutcomeResult{}, ErrRegistrationEffects
	}
	markerOrigin, marker, err := o.args.Evidence.ReadFinalItem(shard, shardMemberKey(token), markerEvidence)
	if err != nil || !bytes.Equal(markerOrigin, origin) || !bytes.Equal(marker, []byte{1}) {
		return CarrierOutcomeResult{}, keepNodeLocalFault(err, ErrRegistrationEffects)
	}
	return o.args.Funding.Outcome(RegistryDeltaCarrierClass, registryDeltaEffect(token, ordinal), shard, provided)
}

// MemberAcknowledged tells whether every execution shard acknowledged the
// member of tokenID. It is the gate of every later result the metachain
// produces for the token. A token this owner does not hold is an error, never
// "not yet".
func (o *RegistrationEffectsOwner) MemberAcknowledged(tokenID []byte) (bool, error) {
	ordinal, _, err := o.Withheld(tokenID)
	if err != nil {
		return false, err
	}
	funded, err := o.args.Funding.Read(RegistryDeltaCarrierClass, registryDeltaEffect(tokenID, ordinal))
	if err != nil {
		return false, err
	}
	if funded == nil || funded.Legs != o.args.Shards || o.args.Shards == 0 {
		return false, ErrRegistrationEffects
	}
	return funded.Phase == CarrierTerminal, nil
}

// Redrive adds to output the member's delta for one shard that has not
// acknowledged it, paid from the gas of the operation in execution.
func (o *RegistrationEffectsOwner) Redrive(output *vmcommon.VMOutput, tokenID []byte, shard uint32, available uint64) (uint64, error) {
	ordinal, _, err := o.Withheld(tokenID)
	if err != nil {
		return 0, err
	}
	return o.args.Funding.RedriveRegistryDelta(output, tokenID, ordinal, shard, o.args.Shards, available)
}
