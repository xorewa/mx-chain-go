package transaction

import (
	"errors"
	"fmt"

	"github.com/multiversx/mx-chain-core-go/core/check"
	nativeTransaction "github.com/multiversx/mx-chain-core-go/data/transaction"

	"github.com/multiversx/mx-chain-go/process"
)

// ErrNativeValidationNotObserved says that the native cryptographic
// validation of a transaction, run by this node on the object it holds, did
// not succeed, or was asked for a transaction that needs none. It is a
// property of the transaction's own bytes under the node's providers: every
// node reaches the same answer.
var ErrNativeValidationNotObserved = errors.New("native validation of the DRWA lease-bound original not observed")

// neverVerified is the verified-transactions handler of an observation at
// execution: nothing is taken as verified before, and nothing is recorded as
// verified after. The node's own verified cache is neither read nor written.
type neverVerified struct{}

func (neverVerified) Remove([][]byte)                            {}
func (neverVerified) Add([][]byte)                               {}
func (neverVerified) IsWhiteListed(process.InterceptedData) bool { return false }
func (neverVerified) IsWhiteListedAtLeastOne([][]byte) bool      { return false }
func (neverVerified) IsInterfaceNil() bool                       { return false }

// ObservationSource is the source a receipt of ObserveNativeValidation
// verifies against: the node's own providers, with the verified-transactions
// handler that observation ran with — none. A receipt of an interception
// names the node's verified cache and does not verify against it; a receipt
// of an observation at execution does not verify against the node's
// interception source. The two kinds cannot be taken for each other.
func ObservationSource(source NativeValidationSource) NativeValidationSource {
	source.VerifiedTransactions = neverVerified{}
	return source
}

// ObserveNativeValidation gives the executing node the native validation
// observation of a DRWA lease-bound original it holds without one (DEFECTS
// item 25): a pooled original that arrived as the answer to the node's own
// request, after the node's interceptor had seen its hash, carries no
// receipt, because the interceptor did not run CheckValidity on that object.
//
// It runs the SAME native path the interception runs — the transaction's
// integrity, the sender's signature, the guardian's co-signature, the relayed
// forms — on the node's own providers (source), over exactly the bytes of tx,
// with no verified cache consulted and none updated, and returns the receipt
// of that run. Nothing is read from a store, and no receipt is accepted from
// outside: the observation exists only because this call's CheckValidity
// passed on this object.
//
// It serves lease-bound originals only: for every other transaction it
// refuses, and no ordinary path calls it. A refusal is deterministic for the
// transaction's bytes; the caller must treat it as a denial of that
// transaction, never as an execution fault.
func ObserveNativeValidation(source NativeValidationSource, tx *nativeTransaction.Transaction) (*NativeValidationReceipt, error) {
	if tx == nil || !RequiresDRWANativeValidationReceipt(tx) || check.IfNil(source.ProtoMarshalizer) || source.ChainID == "" {
		return nil, ErrNativeValidationNotObserved
	}
	encoded, err := source.ProtoMarshalizer.Marshal(tx)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNativeValidationNotObserved, err)
	}
	observed, err := NewInterceptedTransaction(encoded, source.ProtoMarshalizer, source.SignMarshalizer, source.Hasher, source.KeyGen,
		source.Signer, source.Converter, source.Coordinator, source.FeeHandler, neverVerified{}, source.ArgsParser, []byte(source.ChainID),
		source.EnableSignedTxWithHash, source.TxSignHasher, source.VersionChecker, source.EnableEpochsHandler)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNativeValidationNotObserved, err)
	}
	if err = observed.CheckValidity(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNativeValidationNotObserved, err)
	}
	receipt := observed.NativeValidationReceipt()
	if receipt == nil {
		return nil, ErrNativeValidationNotObserved
	}
	if err = VerifyNativeValidationReceipt(ObservationSource(source), receipt, tx, observed.Hash()); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNativeValidationNotObserved, err)
	}
	return receipt, nil
}
