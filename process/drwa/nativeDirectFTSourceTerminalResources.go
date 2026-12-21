package drwa

import "github.com/multiversx/mx-chain-go/vm"

// Source terminal physical bounds are installed with the source carrier,
// before any original can debit. The source result caller never accepts
// widths or gas limits from an incoming SCR.
type nativeDirectFTSourceTerminalResources interface {
	SourceTerminalBounds() (directFTRecordLimits, int, directFTTerminalLimits, error)
	IsInterfaceNil() bool
}

type ArgsNativeDirectFTSourceTerminalResources struct {
	Carrier                                 *NativeDirectFTSourceCarrierOwner
	OriginalBytes, DataBytes, BaselineBytes int
}

type NativeDirectFTSourceTerminalResources struct {
	args ArgsNativeDirectFTSourceTerminalResources
}

func NewNativeDirectFTSourceTerminalResources(args ArgsNativeDirectFTSourceTerminalResources) (*NativeDirectFTSourceTerminalResources, error) {
	if args.Carrier == nil || args.Carrier.args.Setup == nil || args.Carrier.args.Setup.codec == nil || args.OriginalBytes <= 0 ||
		args.DataBytes <= 0 || args.BaselineBytes <= 0 || args.BaselineBytes > args.DataBytes ||
		args.OriginalBytes > args.Carrier.args.Setup.codec.maxBytes || args.DataBytes > args.Carrier.args.Setup.codec.maxBytes {
		return nil, vm.DRWAConfigFault("NewNativeDirectFTSourceTerminalResources")
	}
	return &NativeDirectFTSourceTerminalResources{args: args}, nil
}

func (r *NativeDirectFTSourceTerminalResources) IsInterfaceNil() bool { return r == nil }

func (r *NativeDirectFTSourceTerminalResources) SourceTerminalBounds() (directFTRecordLimits, int, directFTTerminalLimits, error) {
	if r == nil || r.args.Carrier == nil {
		return directFTRecordLimits{}, 0, directFTTerminalLimits{}, vm.DRWAConfigFault("SourceTerminalBounds")
	}
	return r.args.Carrier.limits(), r.args.OriginalBytes,
		directFTTerminalLimits{dataBytes: r.args.DataBytes, baselineBytes: r.args.BaselineBytes}, nil
}
