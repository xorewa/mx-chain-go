package processing

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Both the initial startup bind and its later open read this node's retained
// unit. A store failure must remain identifiable at either read boundary.
func TestQualY17R59ProtectedChildStartupStoreCauses(t *testing.T) {
	fault := errors.New("retained checkpoint unit read failed")
	owner := &DRWAFinalityEvidenceRetention{store: testscommon.CreateMemUnit()}
	reads := 0
	service := &storageMock.ChainStorerStub{GetStorerCalled: func(unit dataRetriever.UnitType) (storage.Storer, error) {
		require.Equal(t, dataRetriever.DRWAFinalityEvidenceRetentionUnit, unit)
		reads++
		if reads == 1 {
			return nil, fault
		}
		if reads == 2 {
			return owner.store, nil
		}
		return nil, fault
	}}
	source := func() ([]ProtectedCheckpointClaim, error) { return nil, nil }
	open := func() error {
		_, err := owner.NativeProtectedChildStartup(service, source, nil, nil, 0, 1, 1, 1, 1, 1)
		return err
	}
	t.Run("initial bind", func(t *testing.T) {
		err := open()
		require.ErrorIs(t, err, drwa.ErrFinalityImport)
		require.ErrorIs(t, err, fault)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	})
	t.Run("deferred open", func(t *testing.T) {
		startup, err := owner.NativeProtectedChildStartup(service, source, nil, nil, 0, 1, 1, 1, 1, 1)
		require.NoError(t, err)
		_, err = startup.OpenCheckpoints(service, nil)
		require.ErrorIs(t, err, drwa.ErrFinalityImport)
		require.ErrorIs(t, err, fault)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	})
}

func TestQualY17R59ProtectedCheckpointSourceClass(t *testing.T) {
	hasher := blake2b.NewBlake2b()
	owner := &DRWAFinalityEvidenceRetention{hashBytes: hasher.Size(), maxEntries: 1, maxBytes: 1024}
	for _, tc := range []struct {
		name  string
		cause error
		class vm.DRWAErrorClass
	}{
		{"local", vm.DRWALocalRecordFault("checkpoint source", errors.New("store failed")), vm.DRWANodeLocal},
		{"pending", drwa.NativeWorkPending(errors.New("checkpoint source not settled")), vm.DRWAPending},
	} {
		t.Run(tc.name, func(t *testing.T) {
			read := owner.RetainedProtectedCheckpoints(func() ([]ProtectedCheckpointClaim, error) {
				return nil, tc.cause
			}, &marshal.GogoProtoMarshalizer{}, hasher, 0, 1, 1024)
			roots, err := read()
			require.Nil(t, roots)
			require.ErrorIs(t, err, tc.cause)
			require.Equal(t, tc.class, vm.ClassOfDRWAError(err))
		})
	}
}
