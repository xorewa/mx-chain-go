package drwa

import (
	"bytes"

	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// nativeOriginalSupplyAction is the action label of the first-supply
// physical record (nativeInitialSupplyPhysical.go).
const nativeOriginalSupplyAction = "DRWA/SUPPLY_ACTION/experimental1"

// RegulatedOriginalCall reports whether a user transaction naming a native
// original (DRWASupplyChange or a synthetic holder decision) names a token
// that this shard's registry holds as a member (owner entry 331, option E).
// The answer comes from the transaction's own payload and the registry the
// shard classifier already trusts (ShardRegistry.ClassifyToken: the committed
// members and the members the block in execution recorded), so it is the same
// on every node executing the same block. A payload that names no token is
// not regulated: the transaction keeps the native classification. An
// unresolved registry answers regulated, so the call reaches the native
// original owner, whose classification fails node-locally
// (SWEEP_S2.tsv row 5); it is never an ordinary success.
func (o *NativeDirectHolderOwner) RegulatedOriginalCall(tx *nativeTx.Transaction) bool {
	if o == nil || tx == nil {
		return true
	}
	token, named := o.originalCallToken(tx.Data)
	if !named {
		return false
	}
	regulated, err := o.args.Classifier.ClassifyToken(token)
	return err != nil || regulated
}

// NamesOriginalToken reports whether the payload of a user transaction
// naming a native original structurally names a token, reading no state
// (the state-free classification of nativeCarrierTxTypes.StateFree). Every
// call RegulatedOriginalCall accepts is one this accepts.
func (o *NativeDirectHolderOwner) NamesOriginalToken(tx *nativeTx.Transaction) bool {
	if o == nil || tx == nil {
		return true
	}
	_, named := o.originalCallToken(tx.Data)
	return named
}

// originalCallToken extracts the token a native original names, structurally
// and no more strictly than its owner later verifies it. ok is false when the
// payload names no token.
func (o *NativeDirectHolderOwner) originalCallToken(data []byte) ([]byte, bool) {
	name, _, _ := bytes.Cut(data, []byte{'@'})
	_, args, err := o.args.Source.ArgsParser.ParseCallData(string(data))
	if err != nil || len(args) != 2 || len(args[0]) == 0 {
		return nil, false
	}
	if string(name) == NativeInitialSupplyFunctionName {
		if o.args.Setup == nil || o.args.Setup.codec == nil {
			return nil, false
		}
		// The owner bounds the record by the selected limits; any record it
		// can accept is within the payload's own length.
		codec := *o.args.Setup.codec
		codec.maxBytes = len(args[0])
		f, unframeErr := codec.unframeBatch(true, args[0], 19)
		if unframeErr != nil || string(f[0]) != nativeOriginalSupplyAction || !vmcommon.ValidateToken(f[3]) {
			return nil, false
		}
		return bytes.Clone(f[3]), true
	}
	class, known := holderDecisionOriginalClass(string(name))
	if !known || o.args.Holder == nil || o.args.Holder.codec == nil {
		return nil, false
	}
	records, err := newHolderRecordCodec(o.args.Holder.codec, holderSyntheticFieldBytes)
	if err != nil {
		return nil, false
	}
	record, err := records.decision(class, args[0])
	if err != nil {
		return nil, false
	}
	return bytes.Clone(record.identity.token), true
}
