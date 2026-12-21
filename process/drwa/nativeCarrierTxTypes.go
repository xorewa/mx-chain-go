package drwa

import (
	"bytes"
	"sync"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"

	"github.com/multiversx/mx-chain-go/process"
)

// NativeCarrier marks an execution shard's DRWA carrier built-in. Its only
// admitted caller is the metachain ESDT system contract, through an
// asynchronous-call result, and its function name is therefore kept off the
// user-callable built-in surface: the carrier reports itself inactive, so the
// transaction classifier, the VM's reserved names and the VM's built-in call
// routing treat its name as an ordinary method or data (owner entry 331,
// INV-0). Only the native carrier delivery is classified as its built-in call,
// by NativeCarrierTxTypes.
type NativeCarrier interface {
	IsDRWANativeCarrier() bool
}

// NativeOriginal marks an execution shard's native original entry (the
// first supply and the holder decisions). Its legitimate caller is a
// user-signed original transaction, so its name is off the user-callable
// built-in surface and only a call that names a registered token is
// classified as it (owner entry 331, option E).
type NativeOriginal interface {
	IsDRWANativeOriginal() bool
}

// NativeOriginalSelector answers whether a user transaction naming a native
// original names a token: structurally, from its payload alone
// (NamesOriginalToken), and as a member of the shard's registry
// (RegulatedOriginalCall). A call RegulatedOriginalCall accepts is always one
// NamesOriginalToken accepts.
type NativeOriginalSelector interface {
	NamesOriginalToken(tx *nativeTx.Transaction) bool
	RegulatedOriginalCall(tx *nativeTx.Transaction) bool
}

type nativeOriginalBinding struct {
	mut      sync.RWMutex
	selector NativeOriginalSelector
}

func (b *nativeOriginalBinding) get() NativeOriginalSelector {
	b.mut.RLock()
	defer b.mut.RUnlock()
	return b.selector
}

type nativeCarrierTxTypes struct {
	inner     process.TxTypeHandler
	builtIns  vmcommon.BuiltInFunctionContainer
	originals *nativeOriginalBinding
	// stateFree: the gas and block-verification classification, which reads
	// no registry state (StateFree).
	stateFree bool
}

// NewNativeCarrierTxTypes wraps the execution shard's transaction classifier.
// Every transaction keeps the classifier's own types, except the native
// delivery of a DRWA carrier: a smart-contract result from the metachain ESDT
// system contract, as an asynchronous call, whose function is a carrier
// installed in the same built-in container. That delivery keeps exactly the
// types it had while the carrier name was an active built-in.
func NewNativeCarrierTxTypes(inner process.TxTypeHandler, builtIns vmcommon.BuiltInFunctionContainer) (process.TxTypeHandler, error) {
	if check.IfNil(inner) || check.IfNil(builtIns) {
		return nil, ErrInvalidRegistryDelta
	}
	return &nativeCarrierTxTypes{inner: inner, builtIns: builtIns, originals: &nativeOriginalBinding{}}, nil
}

// BindNativeOriginals installs, once, the selector of the shard's native
// original owner. Until it is bound a call naming an installed original is
// classified as it, so the original owner refuses it; it is never an ordinary
// success.
func (n *nativeCarrierTxTypes) BindNativeOriginals(selector NativeOriginalSelector) error {
	if n == nil || selector == nil {
		return ErrInvalidRegistryDelta
	}
	n.originals.mut.Lock()
	defer n.originals.mut.Unlock()
	if n.originals.selector != nil {
		return ErrInvalidRegistryDelta
	}
	n.originals.selector = selector
	return nil
}

// WithInner returns the same classification over another inner classifier
// (the API's own), sharing the shard's container and original selector.
func (n *nativeCarrierTxTypes) WithInner(inner process.TxTypeHandler) (process.TxTypeHandler, error) {
	if n == nil || check.IfNil(inner) {
		return nil, ErrInvalidRegistryDelta
	}
	return &nativeCarrierTxTypes{inner: inner, builtIns: n.builtIns, originals: n.originals, stateFree: n.stateFree}, nil
}

// StateFree returns the classification for the shard's gas computation, its
// preprocessors and its transaction coordinator. Those also run on a block
// proposal before (and, in V3, independently of) its execution
// (shardblockProposal.go VerifyBlockProposal -> verifyGasLimit), when the
// shard registry holds whatever state this node's execution has reached, so
// they must not read it. A native original is classified as its built-in
// when its payload structurally names a token (or no selector is bound),
// independently of the registry. Execution's classification (this one) is a
// built-in only for a subset of those calls, so the gas the block counts for
// a call is never less than the gas its execution uses.
func (n *nativeCarrierTxTypes) StateFree() process.TxTypeHandler {
	if n == nil {
		return nil
	}
	return &nativeCarrierTxTypes{inner: n.inner, builtIns: n.builtIns, originals: n.originals, stateFree: true}
}

// ComputeTransactionType returns the classifier's types, or the built-in call
// types of a native carrier delivery.
func (n *nativeCarrierTxTypes) ComputeTransactionType(tx data.TransactionHandler) (process.TransactionType, process.TransactionType, bool) {
	sender, destination, relayed := n.inner.ComputeTransactionType(tx)
	if n.nativeCarrierDelivery(tx) || n.regulatedOriginal(tx) {
		return process.BuiltInFunctionCall, process.BuiltInFunctionCall, relayed
	}
	return sender, destination, relayed
}

// ComputeTransactionTypeInEpoch is ComputeTransactionType in a given epoch.
func (n *nativeCarrierTxTypes) ComputeTransactionTypeInEpoch(tx data.TransactionHandler, epoch uint32) (process.TransactionType, process.TransactionType, bool) {
	sender, destination, relayed := n.inner.ComputeTransactionTypeInEpoch(tx, epoch)
	if n.nativeCarrierDelivery(tx) || n.regulatedOriginal(tx) {
		return process.BuiltInFunctionCall, process.BuiltInFunctionCall, relayed
	}
	return sender, destination, relayed
}

func (n *nativeCarrierTxTypes) nativeCarrierDelivery(tx data.TransactionHandler) bool {
	scr, ok := tx.(*smartContractResult.SmartContractResult)
	if !ok || scr == nil || scr.CallType != vmData.AsynchronousCall || !bytes.Equal(scr.SndAddr, core.ESDTSCAddress) {
		return false
	}
	function, _, _ := bytes.Cut(scr.Data, []byte{'@'})
	installed, err := n.builtIns.Get(string(function))
	if err != nil || check.IfNil(installed) {
		return false
	}
	carrier, ok := installed.(NativeCarrier)
	return ok && carrier.IsDRWANativeCarrier()
}

// regulatedOriginal: a user transaction whose function is an installed native
// original and whose payload names a registered token (or whose shard
// registry or original owner cannot answer). On the state-free
// classification: whose payload names a token.
func (n *nativeCarrierTxTypes) regulatedOriginal(tx data.TransactionHandler) bool {
	user, ok := tx.(*nativeTx.Transaction)
	if !ok || user == nil {
		return false
	}
	function, _, _ := bytes.Cut(user.Data, []byte{'@'})
	installed, err := n.builtIns.Get(string(function))
	if err != nil || check.IfNil(installed) {
		return false
	}
	original, ok := installed.(NativeOriginal)
	if !ok || !original.IsDRWANativeOriginal() {
		return false
	}
	selector := n.originals.get()
	if selector == nil {
		return true
	}
	if n.stateFree {
		return selector.NamesOriginalToken(user)
	}
	return selector.RegulatedOriginalCall(user)
}

// IsInterfaceNil returns true if there is no value under the interface
func (n *nativeCarrierTxTypes) IsInterfaceNil() bool { return n == nil }
