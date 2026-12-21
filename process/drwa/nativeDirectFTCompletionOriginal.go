package drwa

import (
	"bytes"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/vm"
)

// readNativeDirectFTCompletionOriginal is the source-local native terminal
// owner's one readback of the exclusive original effect and transaction.
// Source-era bounds remain independently admitted inputs. Storage lookup
// location is not canonical finality or a guarantee of historical retention.
// No current positive holder eligibility is a condition of this read.
func (o *NativeDirectHolderOwner) readNativeDirectFTCompletionOriginal(op *rollbackOperation,
	membership *recipientNativeDirectFTTerminal, limits directFTRecordLimits, originalBytes int,
) (*directFTSourceRecord, *nativeTx.Transaction, error) {
	if o == nil || o.args.Setup == nil || o.args.Holder == nil || check.IfNil(o.args.OriginalStorage) ||
		op == nil || op.owner == nil || membership == nil || membership.owner == nil ||
		membership.member == nil || membership.result == nil || originalBytes <= 0 {
		return nil, nil, errValueEffectCompletion
	}
	setup := o.args.Setup
	inputs := o.args.Holder.inputs()
	codec := setup.codec
	if inputs.finality != membership.owner || inputs.nativeCurrent == nil || codec == nil ||
		codec.state == nil || codec.state.accounts != setup.args.Accounts {
		return nil, nil, errValueEffectCompletion
	}
	originalHash := bytes.Clone(membership.result.OriginalTxHash)
	if !bytes.Equal(originalHash, membership.result.PrevTxHash) || len(originalHash) != codec.hasher.Size() {
		return nil, nil, errValueEffectCompletion
	}
	domain, err := inputs.nativeCurrent.verifiedNetworkDomain(codec.hasher.Size())
	if err != nil {
		return nil, nil, err
	}
	if _, err = boundedDirectFTCodec(codec, limits); err != nil {
		return nil, nil, err
	}
	key, err := directFTSourceRecordKey(codec, originalHash)
	if err != nil {
		return nil, nil, err
	}
	var source *directFTSourceRecord
	err = op.withWrite(op.owner, setup.args.Accounts, func() error {
		account, e := codec.state.systemAccount()
		if e != nil {
			return e
		}
		raw, _, e := account.RetrieveValue(key)
		if e != nil {
			return e
		}
		if len(raw) == 0 || len(raw) > limits.recordBytes {
			return errValueEffectCompletion
		}
		source, e = decodeDirectFTSourceRecord(codec, domain, raw, limits)
		if e != nil {
			return e
		}
		if !bytes.Equal(source.roles.OriginalHash, originalHash) ||
			source.roles.SourceShard != setup.args.Coordinator.SelfId() || source.origin.Shard != source.roles.SourceShard ||
			!bytes.Equal(source.roles.Sender, membership.result.RcvAddr) ||
			!bytes.Equal(source.destination, membership.result.SndAddr) {
			return errValueEffectCompletion
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	// The native source store owns the original transaction unit and
	// source execution epoch. No SearchFirst/current-epoch substitution.
	original, err := readNativeDirectFTOriginalBytes(o.args.OriginalStorage, o.args.Source, source.origin.Epoch, originalHash, originalBytes)
	if err != nil {
		return nil, nil, err
	}
	function, args, err := o.args.Source.ArgsParser.ParseCallData(string(original.Data))
	if err != nil || function != core.BuiltInFunctionESDTTransfer || len(args) != 2 ||
		len(args[1]) == 0 || len(args[1]) > limits.amountBytes ||
		!bytes.Equal(args[0], source.identity.token) || source.quantity.Cmp(new(big.Int).SetBytes(args[1])) != 0 {
		return nil, nil, errValueEffectCompletion
	}
	return source, original, nil
}

// readNativeDirectFTOriginalBytes performs an ordinary bounded immutable
// point-read from the existing native transaction unit. Canonical source
// admission and terminal ownership are independent of this read.
func readNativeDirectFTOriginalBytes(store dataRetriever.StorageService, source nativeValidation.NativeValidationSource,
	epoch uint32, hash []byte, limit int) (*nativeTx.Transaction, error) {
	if check.IfNil(store) || check.IfNil(source.ProtoMarshalizer) || check.IfNil(source.Hasher) ||
		len(hash) != source.Hasher.Size() || limit <= 0 {
		return nil, errValueEffectCompletion
	}
	storer, err := store.GetStorer(dataRetriever.TransactionUnit)
	if err != nil {
		// This node's own transaction unit is not configured.
		return nil, vm.DRWAConfigFault("direct FT original transaction unit", errValueEffectCompletion, err)
	}
	if check.IfNil(storer) {
		return nil, errValueEffectCompletion
	}
	raw, err := storer.GetFromEpoch(bytes.Clone(hash), epoch)
	if err != nil {
		// The only caller admits only this node's own source shard
		// (SourceShard == SelfId above): the original transaction is the
		// record this node wrote when it executed it.
		return nil, vm.DRWALocalRecordFault("direct FT original transaction", errValueEffectCompletion, err)
	}
	if len(raw) == 0 || len(raw) > limit {
		return nil, errValueEffectCompletion
	}
	raw = bytes.Clone(raw)
	if !bytes.Equal(source.Hasher.Compute(string(raw)), hash) {
		return nil, errValueEffectCompletion
	}
	original := &nativeTx.Transaction{}
	if err = source.ProtoMarshalizer.Unmarshal(original, raw); err != nil {
		return nil, err
	}
	if err = original.CheckIntegrity(); err != nil {
		return nil, err
	}
	canonical, err := source.ProtoMarshalizer.Marshal(original)
	if err != nil || !bytes.Equal(canonical, raw) {
		return nil, errValueEffectCompletion
	}
	return original, nil
}
