package drwa

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/api"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// ErrRegistrationAckUnavailable is a refusal, not proof of absence or
// settlement. No result from this selection service is an ACK witness.
var ErrRegistrationAckUnavailable = errors.New("current registration ACK selection unavailable")

// RegistrationAckTarget identifies one still-open registration readiness leg
// at a stable native final metachain snapshot. This is an internal read-only
// observation; actual canonical evidence and executing block verification
// are separate mandatory steps.
type RegistrationAckTarget struct {
	EffectID           []byte
	Leg, Shard         uint32
	MetaNonce          uint64
	MetaHash, MetaRoot []byte
}

// RegistrationAckSelection is installed only by the admitted native
// metachain owner. It has no HTTP or wire endpoint. It accepts no roots,
// headers, proofs, authority identity, or serialized values from its caller.
type RegistrationAckSelection struct {
	readiness  *BurnForAllReadiness
	owner      *FinalityImport
	repository state.AccountsRepository
	final      state.BlockInfoProvider
}

func NewRegistrationAckSelection(readiness *BurnForAllReadiness, owner *FinalityImport, repository state.AccountsRepository, final state.BlockInfoProvider) (*RegistrationAckSelection, error) {
	if readiness == nil || readiness.args.Effects == nil || owner == nil || owner.SelfShardID() != core.MetachainShardId ||
		owner.args.Accounts != readiness.codec.state.accounts || owner.metaLink == nil || owner.args.Activation == nil ||
		check.IfNil(repository) || check.IfNil(final) {
		return nil, ErrRegistrationAckUnavailable
	}
	return &RegistrationAckSelection{readiness: readiness, owner: owner, repository: repository, final: final}, nil
}

func registrationAckSnapshot(final state.BlockInfoProvider, size int) (common.BlockInfo, error) {
	info := final.GetBlockInfo()
	if check.IfNil(info) || info.GetNonce() == 0 || len(info.GetHash()) != size || len(info.GetRootHash()) != size {
		return nil, ErrRegistrationAckUnavailable
	}
	return holders.NewBlockInfo(bytes.Clone(info.GetHash()), info.GetNonce(), bytes.Clone(info.GetRootHash())), nil
}

// committedSnapshot verifies the exact native final header and its native
// stored execution-result coordinates against the published final root.
// The read-only observation still does not prove the later consuming B.
func registrationAckCommittedSnapshot(owner *FinalityImport, final state.BlockInfoProvider, size int) (common.BlockInfo, error) {
	info, _, err := registrationAckCommittedRecords(owner, final, size)
	return info, err
}

// registrationAckCommittedRecords returns the exact checked bytes, without accepting caller coordinates.
func registrationAckCommittedRecords(owner *FinalityImport, final state.BlockInfoProvider, size int) (common.BlockInfo, []RegistrationAckRecordSnapshot, error) {
	return registrationAckCommittedRecordsRead(owner, final, size, nil)
}

// registrationAckRecordReads classes the two store reads of the committed
// records for a consumer that maps the class (the terminal observer): the
// final header and its execution result are this node's own records.
type registrationAckRecordReads struct {
	published func() uint64
}

func registrationAckCommittedRecordsRead(owner *FinalityImport, final state.BlockInfoProvider, size int, reads *registrationAckRecordReads) (common.BlockInfo, []RegistrationAckRecordSnapshot, error) {
	info, err := registrationAckSnapshot(final, size)
	if err != nil {
		return nil, nil, err
	}
	shard := owner.SelfShardID()
	header, err := owner.args.Source.Header(shard, info.GetHash())
	if err != nil {
		if reads != nil {
			// The final header was written by its own commit, before any
			// later final tuple could name it (shardblock.go CommitBlock:
			// saveShardHeader precedes updateState).
			return nil, nil, vm.DRWALocalRecordFault("registration ACK final header", ErrFinalityImport, err)
		}
		return nil, nil, err
	}
	if check.IfNil(header) || !header.IsHeaderV3() || header.GetShardID() != shard || header.GetNonce() != info.GetNonce() {
		return nil, nil, ErrRegistrationAckUnavailable
	}
	raw, err := owner.args.Marshaller.Marshal(header)
	if err != nil || !bytes.Equal(owner.args.Hasher.Compute(string(raw)), info.GetHash()) {
		return nil, nil, ErrRegistrationAckUnavailable
	}
	if err = owner.reader.integrity.Verify(header); err != nil {
		return nil, nil, err
	}
	if err = owner.args.Activation(header.GetEpoch(), header.GetRound()); err != nil {
		return nil, nil, err
	}
	readResult := owner.args.Source.ExecutionResult
	if shard == core.MetachainShardId {
		if native, ok := owner.args.Source.(interface {
			RegistrationAckExecutionResult([]byte, uint32) ([]byte, error)
		}); ok {
			readResult = native.RegistrationAckExecutionResult
		}
	}
	resultBytes, err := readResult(info.GetHash(), header.GetEpoch())
	if err != nil {
		if reads != nil {
			return nil, nil, registrationAckWriterRecordFault("registration ACK final execution result", info.GetNonce(), reads.published, err)
		}
		return nil, nil, err
	}
	if len(resultBytes) == 0 {
		return nil, nil, ErrRegistrationAckUnavailable
	}
	var result data.ExecutionResultHandler
	if shard == core.MetachainShardId {
		result, err = process.UnmarshallMetaExecutionResult(owner.args.Marshaller, resultBytes)
	} else {
		result, err = process.UnmarshalShardExecutionResult(owner.args.Marshaller, resultBytes)
	}
	if err != nil || check.IfNil(result) || !bytes.Equal(result.GetHeaderHash(), info.GetHash()) ||
		result.GetHeaderNonce() != info.GetNonce() || result.GetHeaderEpoch() != header.GetEpoch() ||
		result.GetHeaderRound() != header.GetRound() || !bytes.Equal(result.GetRootHash(), info.GetRootHash()) {
		return nil, nil, ErrRegistrationAckUnavailable
	}
	unit := dataRetriever.BlockHeaderUnit
	if shard == core.MetachainShardId {
		unit = dataRetriever.MetaBlockUnit
	}
	return info, []RegistrationAckRecordSnapshot{
		{Unit: unit, Shard: shard, Epoch: header.GetEpoch(), Hash: bytes.Clone(info.GetHash()), Record: bytes.Clone(raw)},
		{Unit: dataRetriever.ExecutionResultsUnit, Shard: shard, Epoch: header.GetEpoch(), Hash: bytes.Clone(info.GetHash()), Record: bytes.Clone(resultBytes)},
	}, nil
}

// Select resolves a single leg from the readiness record and exact open
// effect in the same final native system-account snapshot. Neither ordinary
// API availability nor a caller-supplied identifier grants new authority.
func (s *RegistrationAckSelection) Select(tokenID, effectID []byte, leg uint32) (RegistrationAckTarget, error) {
	selected, err := s.selectOwned(tokenID, effectID, leg)
	return selected.target, err
}

// selectedRegistrationAck belongs only to the native open-effect owner.
// Neither the requested key nor the expected applied value comes from a caller.
type selectedRegistrationAck struct {
	target        RegistrationAckTarget
	account       state.UserAccountHandler
	key, expected []byte
	family        []byte
}

// selectRegisteredOwned is the private witness service's preactivation
// registration source. The prior read-only leg selector alone does not
// identify the registration writer's consumed intent. Recheck the final
// coordinates after reading that exact account's co-committed lineage.
func (s *RegistrationAckSelection) selectRegisteredOwned(tokenID, effectID []byte, leg uint32) (selectedRegistrationAck, error) {
	tokenID = bytes.Clone(tokenID)
	selected, err := s.selectOwned(tokenID, effectID, leg)
	if err != nil {
		return selectedRegistrationAck{}, err
	}
	if err = s.readiness.codec.verifyRegistrationAckSource(selected.account, tokenID, selected.family); err != nil {
		return selectedRegistrationAck{}, errors.Join(ErrRegistrationAckUnavailable, err)
	}
	after, err := registrationAckSnapshot(s.final, s.readiness.codec.hasher.Size())
	if err != nil || after.GetNonce() != selected.target.MetaNonce ||
		!bytes.Equal(after.GetHash(), selected.target.MetaHash) || !bytes.Equal(after.GetRootHash(), selected.target.MetaRoot) {
		return selectedRegistrationAck{}, ErrRegistrationAckUnavailable
	}
	return selected, nil
}

func (s *RegistrationAckSelection) selectOwned(tokenID, effectID []byte, leg uint32) (selectedRegistrationAck, error) {
	var result selectedRegistrationAck
	if s == nil {
		return result, ErrRegistrationAckUnavailable
	}
	tokenID, effectID = bytes.Clone(tokenID), bytes.Clone(effectID)
	before, err := registrationAckCommittedSnapshot(s.owner, s.final, s.readiness.codec.hasher.Size())
	if err != nil {
		return result, err
	}
	raw, info, err := s.repository.GetAccountWithBlockInfo(bytes.Clone(core.SystemAccountAddress), api.AccountQueryOptions{OnFinalBlock: true})
	if err != nil {
		return result, err
	}
	if !before.Equal(info) {
		return result, ErrRegistrationAckUnavailable
	}
	account, _ := raw.(state.UserAccountHandler)
	record, err := s.readiness.loadAccount(account, tokenID)
	if err != nil {
		return result, err
	}
	if record == nil || record.shards == 0 || record.shards != s.readiness.args.Shards ||
		(len(record.typeEffect) != 0 && bytes.Equal(record.typeEffect, record.unsetEffect)) ||
		(!bytes.Equal(effectID, record.typeEffect) && !bytes.Equal(effectID, record.unsetEffect)) {
		return result, ErrRegistrationAckUnavailable
	}
	effects := s.readiness.args.Effects
	_, open, _, err := effects.loadAccount(account, effectID)
	if err != nil {
		return result, err
	}
	if open == nil || !bytes.Equal(open.TokenID, tokenID) || !bytes.Equal(open.TokenType, record.family) ||
		open.Epoch != registrationGenesisEpoch || open.Legs != record.shards || leg >= open.Legs || open.HasAcknowledged(leg) {
		return result, ErrRegistrationAckUnavailable
	}
	envelope, err := effects.leg(account, open, leg)
	if err != nil {
		return result, err
	}
	carrier, err := effects.carrier()
	if err != nil {
		return result, err
	}
	e, err := carrier.decode(envelope)
	expectedFunction := vmcommon.BuiltInFunctionESDTUnSetBurnRoleForAll
	if bytes.Equal(effectID, record.typeEffect) {
		expectedFunction = core.ESDTSetTokenType
	}
	if err != nil || !bytes.Equal(e.effectID, open.EffectID) || !bytes.Equal(e.openCommitment, open.Commitment) ||
		!bytes.Equal(e.tokenID, tokenID) || !bytes.Equal(e.tokenType, record.family) || e.targetShard != leg ||
		string(e.operation) != registrationReadinessOperation || string(e.binding) != registrationGenesisBinding ||
		e.cebEpoch != registrationGenesisEpoch || string(e.discriminator) != expectedFunction ||
		!bytes.Equal(e.targetKey, core.SystemAccountAddress) || len(e.actionID) != 0 || len(e.planDigest) != 0 || len(e.planStep) != 0 {
		return result, ErrRegistrationAckUnavailable
	}
	after, err := registrationAckSnapshot(s.final, s.readiness.codec.hasher.Size())
	if err != nil || !before.Equal(after) {
		return result, ErrRegistrationAckUnavailable
	}
	key, err := carrier.appliedKey(e.effectID, e.legID)
	if err != nil {
		return result, err
	}
	return selectedRegistrationAck{target: RegistrationAckTarget{EffectID: bytes.Clone(open.EffectID), Leg: leg, Shard: e.targetShard,
		MetaNonce: before.GetNonce(), MetaHash: bytes.Clone(before.GetHash()), MetaRoot: bytes.Clone(before.GetRootHash())}, account: account, key: key, expected: bytes.Clone(envelope), family: bytes.Clone(record.family)}, nil
}
