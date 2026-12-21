package drwa

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// NativeC7CurrentHeads is a detached readback of the genesis CEB and the
// linked P07, P11, GAS and current-fence owners. It is an observation, not an
// appointment, admission, OPEN permission or proof of an authentic source.
type NativeC7CurrentHeads struct {
	Token, CEBHash, CEBBody, PreparedRaw, RecoveryRaw, GASRaw []byte
	CEBEpoch                                                  uint64
	RootLineages                                              [][]byte
}

// ReadNativeC7CurrentHeads reads the same lease-bound owner graph that wrote
// native inception. It fails closed if any head is absent, non-current or not
// linked to the current CEB and exact candidate store. C8 remains the typed
// root/profile owner supplied through the graph; this method cannot create it.
func (i *NativeSetupInception) ReadNativeC7CurrentHeads(boundary *RollbackContainment,
	accounts state.AccountsAdapter, token, hash []byte) (*NativeC7CurrentHeads, error) {
	if i != nil && i.privateSelection != nil && (!bytes.Equal(token, i.privateSelection.TokenID) ||
		!bytes.Equal(hash, i.privateSelection.CEBHash)) {
		return nil, ErrNativeC7Binding
	}
	if i == nil || i.setup == nil || i.owner == nil || boundary == nil || len(boundary.stores) == 0 ||
		check.IfNil(accounts) || !vmcommon.ValidateToken(token) || len(hash) == 0 ||
		i.setup.args.Origin == nil || i.setup.args.Origin.args.Seal == nil ||
		i.setup.args.Origin.codec == nil || i.setup.args.Origin.codec.state == nil ||
		i.setup.args.Origin.args.Seal.args.Dependencies == nil {
		return nil, ErrNativeC7Binding
	}
	var heads *NativeC7CurrentHeads
	err := verifyReadOnlyNativeState(boundary.stores, func() error {
		fences, evidence, err := i.owner(boundary)
		if err != nil || fences == nil || check.IfNil(evidence) ||
			i.setup.verifyNativeOpenFenceOwner(fences) != nil {
			return ErrNativeC7Binding
		}
		owner := fences.reader.(*requalificationRecords) // verified above
		host, ok := owner.host.(*nativeRequalificationHost)
		if !ok || host == nil || host.current != owner.current || owner.current.boundary != boundary ||
			owner.gate.codec.state.accounts != accounts || owner.gas.codec.state.accounts != accounts {
			return ErrNativeC7Binding
		}
		if err = owner.verifyInceptionGAS(token); err != nil {
			return err
		}
		prepared, preparedRaw, err := owner.read(token)
		if err != nil || !bytes.Equal(prepared.token, token) || prepared.phase != "IDLE" ||
			prepared.sourceLRC != "SETUP" ||
			prepared.sourceEpoch != registrationGenesisEpoch ||
			!bytes.Equal(prepared.sourceHash, hash) {
			return keepNodeLocalFault(err, ErrNativeC7Binding)
		}
		recovery, recoveryRaw, err := owner.recovery.read(token)
		if err != nil || !bytes.Equal(recovery.token, token) || recovery.phase != "IDLE" ||
			recovery.sourceLRC != "SETUP" ||
			recovery.sourceEpoch != registrationGenesisEpoch ||
			!bytes.Equal(recovery.sourceHash, hash) {
			return keepNodeLocalFault(err, ErrNativeC7Binding)
		}
		view, err := owner.current.current.resolve(token, registrationGenesisEpoch, hash)
		if err != nil {
			return err
		}
		if err = fences.VerifyNoProhibitedOwnerOrFence(token, registrationGenesisEpoch, hash); err != nil {
			return err
		}
		binding, err := owner.CurrentSetupFenceBinding(token)
		if err != nil || binding == nil || !bytes.Equal(binding.Token, token) ||
			binding.CEBEpoch != registrationGenesisEpoch ||
			!bytes.Equal(binding.CEBHash, hash) {
			return keepNodeLocalFault(err, ErrNativeC7Binding)
		}
		occupancy, err := owner.gas.liveTokenActions(token)
		if err != nil || len(occupancy.raw) == 0 || occupancy.total != 0 {
			return keepNodeLocalFault(err, ErrNativeC7Binding)
		}
		lineages := make([][]byte, len(binding.RootLineages))
		for index, lineage := range binding.RootLineages {
			lineages[index] = bytes.Clone(lineage)
		}
		heads = &NativeC7CurrentHeads{Token: bytes.Clone(token), CEBEpoch: registrationGenesisEpoch,
			CEBHash: bytes.Clone(hash), CEBBody: bytes.Clone(view.body), PreparedRaw: bytes.Clone(preparedRaw),
			RecoveryRaw: bytes.Clone(recoveryRaw), GASRaw: bytes.Clone(occupancy.raw), RootLineages: lineages}
		return nil
	}, ErrNativeC7Binding)
	if err != nil {
		return nil, errors.Join(ErrNativeC7Binding, err)
	}
	return heads, nil
}

// ReadNativeC7CurrentHeadsWithC8 links the C7 owner readback to the C8
// current root owner supplied by the caller. The native C8 writer's reader
// implements RootEffectivityReader; it is kept as a parameter until that
// separately reviewed component is integrated. This read does not activate a
// token or establish an authentic roster or custody source.
func (i *NativeSetupInception) ReadNativeC7CurrentHeadsWithC8(boundary *RollbackContainment,
	accounts state.AccountsAdapter, c8 RootEffectivityReader, token, hash []byte) (*NativeC7CurrentHeads, error) {
	if boundary == nil || len(boundary.stores) == 0 || check.IfNil(c8) {
		return nil, ErrNativeC7Binding
	}
	var heads *NativeC7CurrentHeads
	err := verifyReadOnlyNativeState(boundary.stores, func() error {
		var readErr error
		heads, readErr = i.ReadNativeC7CurrentHeads(boundary, accounts, token, hash)
		if readErr != nil {
			return readErr
		}
		checkC8, readErr := NewRootOpenFenceCheck(c8)
		if readErr != nil {
			return readErr
		}
		return checkC8.VerifyNoBlockingRootFence(token, registrationGenesisEpoch, hash)
	}, ErrNativeC7Binding)
	if err != nil {
		return nil, errors.Join(ErrNativeC7Binding, err)
	}
	return heads, nil
}
