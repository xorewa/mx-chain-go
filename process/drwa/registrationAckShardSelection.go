package drwa

import (
	"bytes"
	"context"
	"encoding/binary"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data/api"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// RegistrationAckShardSelection reads only the admitted local destination's
// committed registration applied-leg item. It does not issue an ACK witness,
// proof, account key or authorization for the metachain consumer.
type RegistrationAckShardSelection struct {
	destination *AdminEffectFunction
	owner       *FinalityImport
	repository  state.AccountsRepository
	final       state.BlockInfoProvider
}

// RegistrationAckShardTarget is internal metadata; absence never proves that
// a leg was not applied or that a registration has settled.
type RegistrationAckShardTarget struct {
	EffectID             []byte
	Shard                uint32
	FinalNonce           uint64
	FinalHash, FinalRoot []byte
}

func NewRegistrationAckShardSelection(destination *AdminEffectFunction, owner *FinalityImport, repository state.AccountsRepository, final state.BlockInfoProvider) (*RegistrationAckShardSelection, error) {
	if destination == nil || owner == nil || owner.SelfShardID() == core.MetachainShardId ||
		owner.SelfShardID() != destination.args.Shard || owner.args.Accounts != destination.args.Accounts ||
		owner.args.Activation == nil || check.IfNil(repository) || check.IfNil(final) {
		return nil, ErrRegistrationAckUnavailable
	}
	return &RegistrationAckShardSelection{destination: destination, owner: owner, repository: repository, final: final}, nil
}

// Select returns coordinates only if this shard's exact native committed
// system account contains the original registration applied-leg item.
// The metachain's open-effect and canonical S/H/M/B tests remain mandatory.
func (s *RegistrationAckShardSelection) Select(tokenID, effectID []byte) (RegistrationAckShardTarget, error) {
	var result RegistrationAckShardTarget
	if s == nil || len(tokenID) == 0 {
		return result, ErrRegistrationAckUnavailable
	}
	tokenID, effectID = bytes.Clone(tokenID), bytes.Clone(effectID)
	destination := s.destination
	carrier, key, err := destination.appliedLegKey(effectID)
	if err != nil {
		return result, err
	}
	size := destination.codec.hasher.Size()
	var reads *registrationAckRecordReads
	if s.owner.registrationApplication != nil {
		reads = s.owner.registrationApplication.recordReads()
	}
	before, _, err := registrationAckCommittedRecordsRead(s.owner, s.final, size, reads)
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
	value, err := carrier.readAppliedAccount(account, key)
	if err != nil || len(value) == 0 {
		return result, keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	e, err := carrier.decode(value)
	if err != nil {
		return result, ErrRegistrationAckUnavailable
	}
	storedKey, err := carrier.appliedKey(e.effectID, e.legID)
	registrationFunction := string(e.discriminator) == core.ESDTSetTokenType || string(e.discriminator) == vmcommon.BuiltInFunctionESDTUnSetBurnRoleForAll
	if err != nil || !bytes.Equal(storedKey, key) || !registrationFunction || !bytes.Equal(e.effectID, effectID) || !bytes.Equal(e.tokenID, tokenID) ||
		e.targetShard != destination.args.Shard || !bytes.Equal(e.targetKey, core.SystemAccountAddress) ||
		string(e.operation) != registrationReadinessOperation || string(e.binding) != registrationGenesisBinding || e.cebEpoch != registrationGenesisEpoch ||
		len(e.actionID) != 0 || len(e.planDigest) != 0 || len(e.planStep) != 0 {
		return result, ErrRegistrationAckUnavailable
	}
	after, err := registrationAckSnapshot(s.final, size)
	if err != nil || !before.Equal(after) {
		return result, ErrRegistrationAckUnavailable
	}
	return RegistrationAckShardTarget{EffectID: bytes.Clone(effectID), Shard: destination.args.Shard, FinalNonce: before.GetNonce(),
		FinalHash: bytes.Clone(before.GetHash()), FinalRoot: bytes.Clone(before.GetRootHash())}, nil
}

// SelectRetained resolves only the original owning shard's already-settled
// first application coordinates for a still observable registration LEG.
// The journal selects the root; neither the caller nor a newer account root
// can select it. Returned coordinates are native DATA, not an ACK, proof,
// admission, remote read capability, or new transport.
func (s *RegistrationAckShardSelection) SelectRetained(ctx context.Context, tokenID, effectID []byte) (RegistrationAckShardTarget, error) {
	var none RegistrationAckShardTarget
	if s == nil || s.owner == nil || ctx == nil || ctx.Err() != nil {
		return none, ErrRegistrationAckUnavailable
	}
	c := s.owner.registrationApplication
	if c == nil || c.authorize == nil {
		return none, ErrRegistrationAckUnavailable
	}
	if err := c.authorize(); err != nil {
		return none, keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	tokenID, effectID = bytes.Clone(tokenID), bytes.Clone(effectID)
	c.mu.Lock()
	defer c.mu.Unlock()

	current, err := s.Select(tokenID, effectID)
	if err != nil {
		return none, err
	}
	carrier, _, err := c.destination.appliedLegKey(effectID)
	if err != nil {
		return none, err
	}
	consumer, err := carrier.digest("LEG", effectID, binary.BigEndian.AppendUint32(nil, current.Shard))
	if err != nil {
		return none, err
	}
	refs, err := c.retention.RegistrationAckReferences()
	if err != nil {
		return none, err
	}
	var selected *RegistrationAckReferenceSnapshot
	for i := range refs {
		ref := &refs[i]
		if !bytes.Equal(ref.Consumer, consumer) {
			continue
		}
		if selected != nil || ref.Leg != current.Shard || ref.Shard != current.Shard ||
			!bytes.Equal(ref.Effect, effectID) || !bytes.Equal(ref.Token, tokenID) {
			return none, ErrRegistrationAckUnavailable
		}
		selected = ref
	}
	if selected == nil {
		return none, ErrRegistrationAckUnavailable
	}
	settled, err := c.readSettledApplication(*selected)
	if err != nil {
		return none, err
	}
	size := s.owner.args.Hasher.Size()
	anchor, records, err := registrationAckCommittedRecordsRead(s.owner, s.final, size, c.recordReads())
	if err != nil || anchor.GetNonce() != current.FinalNonce || !bytes.Equal(anchor.GetHash(), current.FinalHash) ||
		!bytes.Equal(anchor.GetRootHash(), current.FinalRoot) || settled.GetHeaderNonce() > anchor.GetNonce() {
		return none, keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	var observedRaw []byte
	if settled.GetHeaderNonce() == anchor.GetNonce() {
		observedRaw = records[1].Record
	} else {
		history, ok := c.retention.(registrationAckFinalizedHistorySource)
		if !ok {
			return none, ErrRegistrationAckUnavailable
		}
		historicalAnchor, observed, readErr := history.ReadFinalizedRegistrationResult(ctx, *selected)
		if readErr != nil {
			// The reader's class is decided at its source: a node-local
			// fault keeps its stop class, pending history keeps its retry
			// class; only a refusal becomes the unavailable outcome.
			return none, keepNodeLocalFault(readErr, ErrRegistrationAckUnavailable)
		}
		if check.IfNil(historicalAnchor) || !anchor.Equal(historicalAnchor) || check.IfNil(observed) {
			return none, ErrRegistrationAckUnavailable
		}
		observedRaw, err = s.owner.args.Marshaller.Marshal(observed)
		if err != nil {
			return none, err
		}
	}
	raw, err := s.owner.args.Marshaller.Marshal(settled)
	if err != nil || !bytes.Equal(observedRaw, raw) {
		return none, ErrRegistrationAckUnavailable
	}
	// Re-observe the current owner after the historical read. No detached
	// observation grants replay credit or releases the original hold.
	after, err := s.Select(tokenID, effectID)
	if err != nil || after.FinalNonce != current.FinalNonce || !bytes.Equal(after.FinalHash, current.FinalHash) ||
		!bytes.Equal(after.FinalRoot, current.FinalRoot) || ctx.Err() != nil {
		return none, keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	if err = c.authorize(); err != nil {
		return none, keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	return RegistrationAckShardTarget{EffectID: bytes.Clone(effectID), Shard: current.Shard,
		FinalNonce: settled.GetHeaderNonce(), FinalHash: bytes.Clone(settled.GetHeaderHash()), FinalRoot: bytes.Clone(settled.GetRootHash())}, nil
}
