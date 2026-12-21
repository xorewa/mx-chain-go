package processing

import (
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
)

// drwaNativeCarrierTxTypes gives an execution shard of a DRWA deployment the
// classifier that keeps the native delivery of its carriers a built-in call
// while their names are off the user-callable built-in surface (owner entry
// 331, option C) and classifies a native original as its built-in only when it
// names a token (option E; the original owner binds its selector in
// newDRWANativeDirectHolderOwner). The returned classifier is the state-free
// one, for the shard's gas computation, preprocessors and transaction
// coordinator, which also run on a block proposal outside its execution. The
// execution classification, which also requires the named token to be a
// registry member, is retained for the transaction and smart-contract
// processors (drwaExecutionTxTypes) and for the API's labels. On any other
// node the classifier is returned unchanged.
func (pcf *processComponentsFactory) drwaNativeCarrierTxTypes(inner process.TxTypeHandler,
	builtIns vmcommon.BuiltInFunctionContainer) (process.TxTypeHandler, error) {
	if !pcf.isDRWADeployment() {
		return inner, nil
	}
	wrapped, err := drwa.NewNativeCarrierTxTypes(inner, builtIns)
	if err != nil {
		return nil, err
	}
	stateFree, ok := wrapped.(interface{ StateFree() process.TxTypeHandler })
	if !ok {
		return nil, drwa.ErrInvalidRegistryDelta
	}
	pcf.drwaNativeCarrierTypes = wrapped
	return stateFree.StateFree(), nil
}

// drwaExecutionTxTypes is the classifier of the shard's transaction and
// smart-contract processors: the retained execution classification on an
// execution shard of a DRWA deployment, the given classifier on any other
// node.
func (pcf *processComponentsFactory) drwaExecutionTxTypes(classifier process.TxTypeHandler) process.TxTypeHandler {
	if check.IfNil(pcf.drwaNativeCarrierTypes) {
		return classifier
	}
	return pcf.drwaNativeCarrierTypes
}

// DRWANativeCarrierTxTypes returns, for the API, the classifier that labels a
// native carrier delivery as the shard's execution classifies it: the given
// shard's native-carrier classification (its container and native original
// selector) over the given classifier on an execution shard of a DRWA
// deployment, and the given classifier unchanged on any other node (owner
// entry 331, options C and E).
func (m *managedProcessComponents) DRWANativeCarrierTxTypes(inner process.TxTypeHandler) (process.TxTypeHandler, error) {
	if m == nil || check.IfNil(inner) {
		return inner, nil
	}
	m.mutProcessComponents.RLock()
	defer m.mutProcessComponents.RUnlock()
	if m.processComponents == nil || check.IfNil(m.processComponents.drwaNativeCarrierTypes) {
		return inner, nil
	}
	shard, ok := m.processComponents.drwaNativeCarrierTypes.(interface {
		WithInner(process.TxTypeHandler) (process.TxTypeHandler, error)
	})
	if !ok {
		return inner, nil
	}
	return shard.WithInner(inner)
}

// drwaBindNativeOriginals gives the shard's native-carrier classifier the
// native original owner's registry-based selector (option E).
func (pcf *processComponentsFactory) drwaBindNativeOriginals(owner *drwa.NativeDirectHolderOwner) error {
	if owner == nil || check.IfNil(pcf.drwaNativeCarrierTypes) {
		return nil
	}
	binder, ok := pcf.drwaNativeCarrierTypes.(interface {
		BindNativeOriginals(drwa.NativeOriginalSelector) error
	})
	if !ok {
		return drwa.ErrInvalidRegistryDelta
	}
	return binder.BindNativeOriginals(owner)
}
