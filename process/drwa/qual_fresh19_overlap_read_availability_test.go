package drwa

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon/hashingMocks"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
)

// TEST ONLY storage service, receiver SP2-45/46/47. Absence and backend
// unavailability are not original inclusion or effect provenance.
func TestQualFresh19OriginalReadUnavailable(t *testing.T) {
	hasher := &hashingMocks.HasherMock{}
	source := nativeValidation.NativeValidationSource{Hasher: hasher, ProtoMarshalizer: &marshal.GogoProtoMarshalizer{}}
	hash := make([]byte, hasher.Size())
	offline := errors.New("test-only archive unavailable")
	absent, err := readNativeDirectFTOriginalBytes(nil, source, 7, hash, 1024)
	require.Nil(t, absent)
	require.ErrorIs(t, err, errValueEffectCompletion)
	for _, tc := range []struct {
		name       string
		storer     storage.Storer
		storeError error
		want       error
	}{
		{"storage lookup unavailable", nil, offline, offline},
		{"storage absent", nil, nil, errValueEffectCompletion},
		{"epoch unavailable", &storageMock.StorerStub{GetFromEpochCalled: func(got []byte, epoch uint32) ([]byte, error) {
			require.Equal(t, hash, got)
			require.Equal(t, uint32(7), epoch)
			return nil, offline
		}}, nil, offline},
		{"empty archive", &storageMock.StorerStub{GetFromEpochCalled: func(got []byte, epoch uint32) ([]byte, error) {
			require.Equal(t, hash, got)
			require.Equal(t, uint32(7), epoch)
			return nil, nil
		}}, nil, errValueEffectCompletion},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			store := &storageMock.ChainStorerStub{GetStorerCalled: func(unit dataRetriever.UnitType) (storage.Storer, error) {
				calls++
				require.Equal(t, dataRetriever.TransactionUnit, unit)
				return tc.storer, tc.storeError
			}, PutCalled: func(dataRetriever.UnitType, []byte, []byte) error {
				t.Fatal("point read attempted a write")
				return nil
			}}
			got, err := readNativeDirectFTOriginalBytes(store, source, 7, hash, 1024)
			require.ErrorIs(t, err, tc.want)
			require.Nil(t, got)
			require.Equal(t, 1, calls)
		})
	}
}

func TestQualFresh19SupplyReadUnavailableWithoutNativeOwners(t *testing.T) {
	// TEST ONLY no selected source or prerequisite supplier (SP2-38/40/58).
	// These zero values cannot represent any appointed or admitted owner.
	var owner *NativeDirectHolderOwner
	source, original, err := owner.readNativeDirectFTCompletionOriginal(nil, nil, directFTRecordLimits{}, 0)
	require.ErrorIs(t, err, errValueEffectCompletion)
	require.Nil(t, source)
	require.Nil(t, original)
	var policy *nativeInitialSupplyCurrentPolicy
	require.True(t, policy.IsInterfaceNil())
	require.False(t, (&nativeInitialSupplyCurrentPolicy{}).IsInterfaceNil())
	result, err := policy.ReadSupplyAction(nil, lifecycleReadView{}, nil)
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Equal(t, supplyActionPolicy{}, result)
	state, err := readNativeRetainedSetupState(nil, nil, nil, lifecycleReadView{}, HolderAppliedPlaneBinding{})
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Equal(t, nativeRetainedSetupState{}, state)
}

// Detached structural data only (SP2-38/40). This observes the codec's
// availability; it supplies no lifecycle, deployment or issuance authority.
func TestQualFresh19RetainedPredecessorCodecUnavailable(t *testing.T) {
	codec := &registrationRecords{marshaller: &marshal.GogoProtoMarshalizer{}, hasher: &hashingMocks.HasherMock{}, maxBytes: 4096}
	records, err := newRootLeafRecords(codec, 32)
	require.NoError(t, err)
	setup := &SetupShard{records: records, args: ArgsSetupShard{Coordinator: sp238SCoordinator(t, 0)}}
	view := lifecycleReadView{token: []byte("TOKEN-abcdef"), tokenType: uint32(core.Fungible), supplyOrigin: bytes.Repeat([]byte{7}, 32),
		supplyOriginShard: 0, cebEpoch: registrationGenesisEpoch, activation: "Active", lifecycle: "SETUP", closurePlan: []byte("preserve-and-close")}
	supply, positions, err := setupInitialRecords(records, view, 0)
	require.NoError(t, err)
	retained := nativeRetainedSetupState{supply: bytes.Clone(supply), positions: bytes.Clone(positions)}
	require.NoError(t, verifyNativeFirstSupplyPredecessor(setup, view, retained))
	// No retained data on a fresh empty store cannot be treated as an
	// initialized record, even when the detached structural view is known.
	require.ErrorIs(t, verifyNativeFirstSupplyPredecessor(setup, view, nativeRetainedSetupState{}), errSupplyAccounting)
	offline := errors.New("test-only record encoder unavailable")
	encoder := &f2CovMarshalFault{Marshalizer: codec.marshaller, err: offline, failAt: 1}
	codec.marshaller = encoder
	require.Error(t, verifyNativeFirstSupplyPredecessor(setup, view, retained))
	require.Equal(t, 1, encoder.calls)
	require.Equal(t, supply, retained.supply)
	require.Equal(t, positions, retained.positions)
}

// TEST ONLY bounded archive input; opaque bytes and a deliberately unavailable
// decoder. No source inclusion, transaction authentication or effect data.
func TestQualFresh19ArchiveDecoderAndBudgetUnavailable(t *testing.T) {
	raw := []byte("ordinary opaque archive observation")
	hasher := &hashingMocks.HasherMock{}
	hash := hasher.Compute(string(raw))
	offline := errors.New("test-only archive decoder unavailable")
	reads, decodes := 0, 0
	store := &storageMock.ChainStorerStub{GetStorerCalled: func(unit dataRetriever.UnitType) (storage.Storer, error) {
		require.Equal(t, dataRetriever.TransactionUnit, unit)
		return &storageMock.StorerStub{GetFromEpochCalled: func(got []byte, epoch uint32) ([]byte, error) {
			reads++
			require.Equal(t, hash, got)
			require.Equal(t, uint32(7), epoch)
			return raw, nil
		}}, nil
	}}
	decoder := &marshallerMock.MarshalizerStub{UnmarshalCalled: func(_ interface{}, got []byte) error {
		decodes++
		require.Equal(t, raw, got)
		return offline
	}}
	source := nativeValidation.NativeValidationSource{Hasher: hasher, ProtoMarshalizer: decoder}
	result, err := readNativeDirectFTOriginalBytes(store, source, 7, hash, len(raw)-1)
	require.ErrorIs(t, err, errValueEffectCompletion)
	require.Nil(t, result)
	require.Equal(t, 1, reads)
	require.Zero(t, decodes)
	result, err = readNativeDirectFTOriginalBytes(store, source, 7, hash, len(raw))
	require.ErrorIs(t, err, offline)
	require.Nil(t, result)
	require.Equal(t, 2, reads)
	require.Equal(t, 1, decodes)
}

// The transaction-unit point reader is a byte-availability observation only.
// TEST ONLY ordinary transfer records, not selected source or effect
// provenance (SP2-45/46/47). No transaction is sent or executed.
func TestQualFresh19OrdinaryArchiveIntegrityAndReserialization(t *testing.T) {
	hasher := &hashingMocks.HasherMock{}
	codec := &marshal.GogoProtoMarshalizer{}
	ordinary := &nativeTx.Transaction{Value: big.NewInt(1), SndAddr: bytes.Repeat([]byte{1}, 32),
		RcvAddr: bytes.Repeat([]byte{2}, 32), Signature: []byte("opaque ordinary fixture"), GasLimit: 50000, GasPrice: 1}
	// CheckIntegrity here is only the existing byte-read structural check.
	// The opaque signature bytes do not provide authentication.
	raw, err := codec.Marshal(ordinary)
	require.NoError(t, err)
	ordinaryHash := hasher.Compute(string(raw))
	archive := func(b []byte) *storageMock.ChainStorerStub {
		return &storageMock.ChainStorerStub{GetStorerCalled: func(unit dataRetriever.UnitType) (storage.Storer, error) {
			require.Equal(t, dataRetriever.TransactionUnit, unit)
			return &storageMock.StorerStub{GetFromEpochCalled: func([]byte, uint32) ([]byte, error) {
				return b, nil
			}}, nil
		}}
	}
	source := nativeValidation.NativeValidationSource{Hasher: hasher, ProtoMarshalizer: codec}
	got, err := readNativeDirectFTOriginalBytes(archive(raw), source, 7, ordinaryHash, len(raw))
	require.NoError(t, err)
	gotRaw, err := codec.Marshal(got)
	require.NoError(t, err)
	require.Equal(t, raw, gotRaw)

	// Accidental archive corruption: a different ordinary record is returned
	// by the storage service. It cannot be substituted for the requested one.
	other := *ordinary
	other.Value = big.NewInt(2)
	otherRaw, err := codec.Marshal(&other)
	require.NoError(t, err)
	got, err = readNativeDirectFTOriginalBytes(archive(otherRaw), source, 7, ordinaryHash, 1024)
	require.ErrorIs(t, err, errValueEffectCompletion)
	require.Nil(t, got)

	// Incomplete ordinary archive record (signature field absent). A
	// successful storage read alone is not a usable transaction record.
	incomplete := *ordinary
	incomplete.Signature = nil
	incompleteRaw, err := codec.Marshal(&incomplete)
	require.NoError(t, err)
	got, err = readNativeDirectFTOriginalBytes(archive(incompleteRaw), source, 7, hasher.Compute(string(incompleteRaw)), 1024)
	require.Error(t, err)
	require.Nil(t, got)

	// The same exact complete fixture cannot be returned when ordinary
	// canonical reserialization is unavailable.
	offline := errors.New("test-only canonical encoder unavailable")
	fault := &f2CovMarshalFault{Marshalizer: codec, err: offline, failAt: 1}
	source.ProtoMarshalizer = fault
	got, err = readNativeDirectFTOriginalBytes(archive(raw), source, 7, ordinaryHash, 1024)
	require.ErrorIs(t, err, errValueEffectCompletion)
	require.Nil(t, got)
	require.Equal(t, 1, fault.calls)
}
