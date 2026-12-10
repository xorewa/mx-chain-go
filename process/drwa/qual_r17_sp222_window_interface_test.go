package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/stretchr/testify/require"
)

type r17UnavailableWindowOwner struct{ faults []error }

func (*r17UnavailableWindowOwner) PinNativeWindowRecord(dataRetriever.UnitType, data.HeaderHandler, []byte, []byte, data.HeaderHandler, []byte) error {
	return errSP222Fault
}
func (*r17UnavailableWindowOwner) AdvanceNativeWindow(data.HeaderHandler, []byte) error {
	return errSP222Fault
}
func (o *r17UnavailableWindowOwner) RecordNativeWindowFault(err error) {
	o.faults = append(o.faults, err)
}

type r17RetentionSource struct {
	*sp222Source
	owner *r17UnavailableWindowOwner
}

func (s *r17RetentionSource) NativeWindowRetention() process.DRWANativeWindowRetention {
	return s.owner
}

func TestQualR17SP222RegistryNativeWindowBindingPreservesOwner(t *testing.T) {
	n := newSP222Node(t, 0, true)
	require.Nil(t, n.imp.NativeWindowRetention())
	args := n.imp.args
	owner := &r17UnavailableWindowOwner{}
	args.Source = &r17RetentionSource{sp222Source: n.src, owner: owner}
	f, err := NewFinalityImport(args)
	require.NoError(t, err)
	require.Same(t, owner, f.NativeWindowRetention())
	// Supplier is unavailable, not admission or a finality oracle.
	err = f.NativeWindowRetention().AdvanceNativeWindow(n.tip, n.tipHash)
	require.ErrorIs(t, err, errSP222Fault)
	f.NativeWindowRetention().RecordNativeWindowFault(err)
	require.Equal(t, []error{errSP222Fault}, owner.faults)
}
