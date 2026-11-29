package systemSmartContracts

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core/check"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"

	"github.com/multiversx/mx-chain-go/vm"
)

// ExecuteDRWARegistration is vm.DRWARegistrationContract: the regulated
// registration's entry into the ESDT system contract (SP2-38). The system VM
// enters it instead of Execute for the registration function under a native
// call lease whose node derived the request. It takes the contract's
// exclusive lock in registerDRWATokenEndpoint, so it is never called from
// Execute. A refused registration is a user error with the endpoint's message.
func (e *esdt) ExecuteDRWARegistration(input *vmcommon.ContractCallInput, request *vm.DRWARegistrationRequest) vmcommon.ReturnCode {
	if input == nil || request == nil || check.IfNil(request.Owner) {
		e.eei.AddReturnMessage(errInvalidDRWARegistration.Error())
		return vmcommon.UserError
	}
	creation := drwaTokenCreation{issuer: bytes.Clone(request.Issuer), manager: bytes.Clone(request.Manager),
		name: bytes.Clone(request.Name), ticker: bytes.Clone(request.Ticker), family: bytes.Clone(request.Family), decimals: request.Decimals}
	code, err := e.registerDRWATokenEndpoint(request.Owner, input, creation, bytes.Clone(request.Profile))
	if err != nil {
		e.eei.AddReturnMessage(err.Error())
		if code == vmcommon.Ok {
			code = vmcommon.UserError
		}
	}
	return code
}
