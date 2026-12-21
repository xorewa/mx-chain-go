package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// Native §7.5 carrier observations must come from the actual original
// transaction/miniblock and accounting owner. An SCR, a signature alone,
// a caller-selected role or an ordinary fee sample cannot supply them.
// For remote originals the supplier authenticates canonical source
// membership and source non-execution; for local relays it establishes
// the actual native relay validation and original payment observation.
type nativeHolderDecisionCarrierSource interface {
	ReadVerifiedHolderDecisionCarrier(*HeaderTimeContext, []byte) (holderDecisionCarrierObservation, error)
	IsInterfaceNil() bool
}

type holderDecisionCarrierObservation struct {
	original            *nativeTx.Transaction
	roles               nativeValidation.NativeOriginalSourceFacts
	sourceReceipt       SourceReceipt
	destinationHeader   []byte
	destinationShard    uint32
	destinationGas      uint64
	sourceDidNotExecute bool
}

// Detached metadata for the original destination owner. Never a certificate,
// a finality capability, a reservation, or authority to stage a holder write.
type holderDecisionCarrierRead struct {
	identity                             holderNativeOriginalIdentity
	frame                                nativeHolderDecisionOriginal
	payer                                []byte
	token, holder, cebHash, dependencies []byte
	epoch                                uint64
	roles                                nativeValidation.NativeOriginalSourceFacts
	gas                                  uint64
}

// readHolderDecisionCarrierHandoff is the holder-side read of the §7.5
// carrier, not a new execution entry. The sole writer and native completion
// owner must independently establish their existing journal and resource
// checkpoints. Until the real supplier is installed this read fails closed.
func (o *NativeDirectHolderOwner) readHolderDecisionCarrierHandoff(originalHash []byte) (holderDecisionCarrierRead, error) {
	var result holderDecisionCarrierRead
	if o == nil || o.args.Setup == nil || o.args.Holder == nil || check.IfNil(o.args.HolderDecisionCarrier) ||
		check.IfNil(o.args.Setup.source) || o.args.Setup.args.Accounts != o.args.Holder.args.Accounts ||
		check.IfNil(o.args.Source.Hasher) || check.IfNil(o.args.Source.ProtoMarshalizer) ||
		len(originalHash) != o.args.Source.Hasher.Size() {
		return result, ErrHolderDecisionAdmission
	}
	accounts := o.args.Holder.args.Accounts
	boundary := &RollbackContainment{stores: []state.AccountsAdapter{accounts}, nativeOwned: true}
	err := boundary.Execute(func() (*vmcommon.VMOutput, error) {
		err := verifyReadOnlyNativeState(boundary.stores, func() error {
			header, err := o.args.Setup.source.EvaluatedHeaderTimeContext()
			if err != nil || header == nil {
				return keepNodeLocalFault(err, ErrHolderDecisionAdmission)
			}
			observed, err := o.args.HolderDecisionCarrier.ReadVerifiedHolderDecisionCarrier(header, bytes.Clone(originalHash))
			if err != nil {
				return err
			}
			result, err = o.checkHolderDecisionCarrierObservation(header, originalHash, observed)
			return err
		}, ErrHolderDecisionAdmission)
		if err != nil {
			return nil, err
		}
		return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, nil
	})
	if err != nil {
		return holderDecisionCarrierRead{}, err
	}
	return result, nil
}

func (o *NativeDirectHolderOwner) checkHolderDecisionCarrierObservation(header *HeaderTimeContext, hash []byte,
	observed holderDecisionCarrierObservation) (holderDecisionCarrierRead, error) {
	var none holderDecisionCarrierRead
	tx := observed.original
	coord := o.args.Holder.args.Coordinator
	dest := coord.SelfId()
	id, shard := header.HeaderIdentity()
	if tx == nil || tx.Value == nil || tx.Value.Sign() != 0 || len(tx.SndAddr) != len(core.SystemAccountAddress) ||
		core.IsSmartContractAddress(tx.SndAddr) || core.IsSystemAccountAddress(tx.SndAddr) ||
		len(tx.RcvAddr) != len(core.SystemAccountAddress) || core.IsSmartContractAddress(tx.RcvAddr) ||
		core.IsSystemAccountAddress(tx.RcvAddr) || coord.ComputeId(tx.RcvAddr) != dest || shard != dest ||
		observed.destinationShard != dest || !bytes.Equal(observed.destinationHeader, id) ||
		!observed.sourceDidNotExecute || observed.destinationGas == 0 || observed.destinationGas > tx.GasLimit {
		return none, ErrHolderDecisionAdmission
	}
	roles := observed.roles
	source := coord.ComputeId(tx.SndAddr)
	actualHash, err := core.CalculateHash(o.args.Source.ProtoMarshalizer, o.args.Source.Hasher, tx)
	if err != nil || !bytes.Equal(actualHash, hash) || !bytes.Equal(roles.OriginalHash, hash) ||
		roles.SourceShard != source || source >= coord.NumberOfShards() ||
		!bytes.Equal(roles.Sender, tx.SndAddr) || !bytes.Equal(roles.Guardian, tx.GuardianAddr) ||
		!bytes.Equal(roles.Relayer, tx.RelayerAddr) ||
		roles.Guarded != (len(tx.GuardianAddr) == len(core.SystemAccountAddress)) ||
		roles.Relayed != (len(tx.RelayerAddr) == len(core.SystemAccountAddress)) ||
		(!roles.Guarded && len(tx.GuardianAddr) != 0) || (!roles.Relayed && len(tx.RelayerAddr) != 0) {
		return none, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	payer := tx.SndAddr
	if roles.Relayed {
		payer = tx.RelayerAddr
	}
	if !bytes.Equal(roles.FeePayer, payer) || !sourceReceiptValid(o.args.Holder.codec, observed.sourceReceipt) ||
		!bytes.Equal(observed.sourceReceipt.OriginalHash, hash) || !bytes.Equal(observed.sourceReceipt.Payer, payer) ||
		observed.sourceReceipt.Source.Shard != source || observed.sourceReceipt.Outcome != SourceReceiptPending ||
		observed.sourceReceipt.Completed || (observed.sourceReceipt.RefundedGas != 0 && !bytes.Equal(observed.sourceReceipt.RefundBeneficiary, payer)) {
		return none, ErrHolderDecisionAdmission
	}
	frame, err := o.parseHolderDecisionFrame(tx)
	if err != nil {
		return none, err
	}
	actualHeader, actualShard := frame.header.HeaderIdentity()
	if actualShard != dest || !bytes.Equal(id, actualHeader) {
		return none, ErrHolderDecisionAdmission
	}
	// Reuse the exact selected holder body and local current-CEB reader.
	// Neither the source accounting receipt nor the carrier's producer
	// supplies holder authority, a pending/final head, or current policy.
	codec, err := newHolderRecordCodec(o.args.Holder.codec, holderSyntheticFieldBytes)
	if err != nil {
		return none, err
	}
	record, err := codec.decision(frame.class, frame.body)
	if err != nil || !bytes.Equal(record.identity.holder, tx.RcvAddr) {
		return none, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	cebHash, dependencies, err := o.args.Holder.args.Dependencies.VerifyCurrentEpoch(record.identity.token, record.identity.cebEpoch)
	if err != nil {
		return none, err
	}
	roles.OriginalHash, roles.Sender = bytes.Clone(roles.OriginalHash), bytes.Clone(roles.Sender)
	roles.Guardian, roles.Relayer, roles.FeePayer = bytes.Clone(roles.Guardian), bytes.Clone(roles.Relayer), bytes.Clone(roles.FeePayer)
	return holderDecisionCarrierRead{
		identity: holderNativeOriginalIdentity{hash: bytes.Clone(hash), sourceShard: source, destinationShard: dest},
		frame:    frame, payer: bytes.Clone(payer), roles: roles, gas: observed.destinationGas,
		token: bytes.Clone(record.identity.token), holder: bytes.Clone(record.identity.holder),
		epoch: record.identity.cebEpoch, cebHash: bytes.Clone(cebHash), dependencies: bytes.Clone(dependencies),
	}, nil
}
