package drwa

import (
	"errors"

	"github.com/multiversx/mx-chain-core-go/core/check"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// ErrCarrierNotExecutableOnMetachain is returned when a carrier function is
// called on the metachain: carriers are executed by execution shards only.
var ErrCarrierNotExecutableOnMetachain = errors.New("DRWA carrier function is not executable on the metachain")

// MetachainCarrierFunctionNames are the functions whose results the metachain
// sends to the execution shards: the registry delta, a protected admin leg, a
// lifecycle seal, the bootstrap state of a registered token, the call for a
// setup phase a shard produces, activation of a token, and a selected root
// replica. A root replica remains refused unless its exact shard owner is
// installed.
func MetachainCarrierFunctionNames() []string {
	return []string{RegistryDeltaFunctionName, AdminEffectFunctionName, LifecycleSealFunctionName, BootstrapStateFunctionName,
		SetupPhaseFunctionName, ActivationStateFunctionName, RootNativeReplicaFunctionName}
}

// metachainCarrierName is the metachain's built-in entry of a carrier
// function. The baseline's result processor keeps a zero-value result to a
// plain address only when its function is a built-in on the sending node
// (processorV2 isInformativeTxHandler; otherwise the result is "informative
// only" and becomes a log). The carrier functions are built-ins on the shards
// that execute them; without an entry here the metachain would drop every
// carrier leg it produces. The entry executes nothing: a call of the name on
// the metachain is an error.
type metachainCarrierName struct{}

func (*metachainCarrierName) ProcessBuiltinFunction(_, _ vmcommon.UserAccountHandler, _ *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
	return nil, ErrCarrierNotExecutableOnMetachain
}
func (*metachainCarrierName) SetNewGasConfig(*vmcommon.GasCost) {}
func (*metachainCarrierName) IsActive() bool                    { return true }
func (n *metachainCarrierName) IsInterfaceNil() bool            { return n == nil }

// InstallMetachainCarrierNames adds the carrier function names to a metachain
// node's built-in container. A name already present is an error: no other
// function may hold a carrier's name.
func InstallMetachainCarrierNames(builtIns vmcommon.BuiltInFunctionContainer) error {
	if check.IfNil(builtIns) {
		return ErrCarrierNotExecutableOnMetachain
	}
	for _, name := range MetachainCarrierFunctionNames() {
		if err := builtIns.Add(name, &metachainCarrierName{}); err != nil {
			return errors.Join(ErrCarrierNotExecutableOnMetachain, err)
		}
	}
	return nil
}

// InstallEmergencyMetachainCarrierName preserves the outbound SCR of the
// admitted emergency route. It is called only when a native source is present;
// a direct call of the carrier on meta remains refused.
func InstallEmergencyMetachainCarrierName(builtIns vmcommon.BuiltInFunctionContainer) error {
	if check.IfNil(builtIns) {
		return ErrCarrierNotExecutableOnMetachain
	}
	if err := builtIns.Add(EmergencyHeadCarrierFunction, &metachainCarrierName{}); err != nil {
		return errors.Join(ErrCarrierNotExecutableOnMetachain, err)
	}
	return nil
}
