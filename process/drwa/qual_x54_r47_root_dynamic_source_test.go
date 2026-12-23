package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa/headertime"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// This fixture tests the production binding to each evaluated header. It
// cannot authenticate the selected root original.
type x54R47RootTime struct {
	header *HeaderTimeContext
	err    error
}

func (s *x54R47RootTime) EvaluatedHeaderTimeContext() (*HeaderTimeContext, error) {
	return s.header, s.err
}
func (s *x54R47RootTime) IsInterfaceNil() bool { return s == nil }

var _ headertime.HeaderTimeSource = (*x54R47RootTime)(nil)

type x54R47ValueTime struct{ uncomparable []byte }

func (x54R47ValueTime) EvaluatedHeaderTimeContext() (*HeaderTimeContext, error) {
	return nil, ErrRootEffectivity
}
func (x54R47ValueTime) IsInterfaceNil() bool { return false }

type x54R47ValueAccounts struct {
	state.AccountsAdapter
	uncomparable []byte
}

func TestC2JRootR47FinalitySourceFollowsSelectedHeaderAndRefusesWithdrawal(t *testing.T) {
	fixture, history, _, _, done := x54RootContractFixture(t, RootDrwaAuthAdmin)
	defer done()
	clock := &x54R47RootTime{header: fixture.header}
	finality := &FinalityImport{holderPrior: fixture.prior, args: ArgsFinalityImport{Accounts: fixture.prior.codec.state.accounts}}
	_, err := NewRootNativeAuthenticatedSourceForFinality(nil, clock, history)
	require.ErrorIs(t, err, ErrRootEffectivity)
	var absent *x54R47RootTime
	_, err = NewRootNativeAuthenticatedSourceForFinality(finality, absent, history)
	require.ErrorIs(t, err, ErrRootEffectivity)
	_, err = NewRootNativeAuthenticatedSourceForFinality(finality, x54R47ValueTime{uncomparable: []byte{1}}, history)
	require.ErrorIs(t, err, ErrRootEffectivity, "the original evaluated-header owner needs stable identity")
	_, err = NewRootNativeAuthenticatedSourceForFinality(finality, clock, nil)
	require.ErrorIs(t, err, ErrRootEffectivity)
	_, err = NewRootNativeAuthenticatedSourceForFinality(&FinalityImport{holderPrior: fixture.prior}, clock, history)
	require.ErrorIs(t, err, ErrRootEffectivity, "a foreign finality store cannot supply the selected parent")
	foreign := &FinalityImport{holderPrior: fixture.prior, args: ArgsFinalityImport{Accounts: x54R47ValueAccounts{AccountsAdapter: fixture.prior.codec.state.accounts, uncomparable: []byte{1}}}}
	_, err = NewRootNativeAuthenticatedSourceForFinality(foreign, clock, history)
	require.ErrorIs(t, err, ErrRootEffectivity, "a value-wrapped store must refuse without panicking")
	meta := &FinalityImport{metaControlPrior: fixture.prior, args: ArgsFinalityImport{Accounts: fixture.prior.codec.state.accounts, SelfShardID: ^uint32(0)}}
	_, err = NewRootNativeAuthenticatedSourceForFinality(meta, clock, history)
	require.ErrorIs(t, err, ErrRootEffectivity, "a shard prior cannot be reused as a metachain prior")
	adapter, err := NewRootNativeAuthenticatedSourceForFinality(finality, clock, history)
	require.NoError(t, err)
	_, selected, err := adapter.load()
	require.NoError(t, err)
	require.Equal(t, history.selected.TransitionID, selected.TransitionID)
	clock.header = nil
	_, err = adapter.ReadSelectedRoot()
	require.ErrorIs(t, err, ErrRootEffectivity)
	clock.header = fixture.header
	clock.err = errors.New("evaluated header withdrawn")
	_, err = adapter.ReadSelectedRoot()
	require.ErrorIs(t, err, ErrRootEffectivity)
	clock.err = nil
	cause := errors.New("test-only evaluated header withdrawn")
	clock.err = vm.DRWALocalRecordFault("test-only evaluated header", cause)
	_, err = adapter.ReadSelectedRoot()
	require.ErrorIs(t, err, cause)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	clock.err = nil
	history.selectedHook = func() { clock.header = nil }
	_, err = adapter.ReadSelectedRoot()
	require.ErrorIs(t, err, ErrRootEffectivity)
}

func TestC2JRootR47EffectivityReaderUsesSameNativeSourceAndLiveHeader(t *testing.T) {
	fixture, history, _, _, done := x54RootContractFixture(t, RootDrwaAuthAdmin)
	defer done()
	clock := &x54R47RootTime{header: fixture.header}
	finality := &FinalityImport{holderPrior: fixture.prior, args: ArgsFinalityImport{Accounts: fixture.prior.codec.state.accounts}}
	source, err := NewRootNativeAuthenticatedSourceForFinality(finality, clock, history)
	require.NoError(t, err)
	_, err = NewRootNativeEffectivityReaderForFinality(nil, clock, source)
	require.ErrorIs(t, err, ErrRootEffectivity)
	var absent *x54R47RootTime
	_, err = NewRootNativeEffectivityReaderForFinality(finality, absent, source)
	require.ErrorIs(t, err, ErrRootEffectivity)
	meta := &FinalityImport{metaControlPrior: fixture.prior, args: ArgsFinalityImport{Accounts: fixture.prior.codec.state.accounts, SelfShardID: ^uint32(0)}}
	_, err = NewRootNativeEffectivityReaderForFinality(meta, clock, source)
	require.ErrorIs(t, err, ErrRootEffectivity)
	valueTime := x54R47ValueTime{uncomparable: []byte{1}}
	_, err = NewRootNativeEffectivityReaderForFinality(finality, valueTime, source)
	require.ErrorIs(t, err, ErrRootEffectivity, "a nonidentity header supplier must refuse without panicking")
	valueSource := &RootNativeAuthenticatedSource{prior: fixture.prior, time: valueTime, history: history}
	_, err = NewRootNativeEffectivityReaderForFinality(finality, valueTime, valueSource)
	require.ErrorIs(t, err, ErrRootEffectivity, "two uncomparable source values cannot be compared as owners")
	reader, err := NewRootNativeEffectivityReaderForFinality(finality, clock, source)
	require.NoError(t, err)
	maxBytes := fixture.prior.codec.maxBytes
	fixture.prior.codec.maxBytes = 0
	_, err = NewRootNativeEffectivityReaderForFinality(finality, clock, source)
	require.ErrorIs(t, err, ErrRootEffectivity, "an invalid native field bound cannot produce a reader")
	fixture.prior.codec.maxBytes = maxBytes
	actual := reader.(*nativeRootFenceReader)
	_, err = actual.context()
	require.NoError(t, err)
	t.Run("verified root version encoder retains local cause", func(t *testing.T) {
		context, err := actual.context()
		require.NoError(t, err)
		cause := errors.New("test-only root fence version encoder unavailable")
		codec := actual.mapping.codec
		marsh := codec.marshaller
		faulting := &y14R59RootHistoryEncodeFault{Marshalizer: marsh,
			tag: []byte("DRWA/TECHNICAL_ROOT_VERSION/v1"), at: 1,
			fault: vm.DRWALocalRecordFault("test-only root fence version encoder", cause)}
		codec.marshaller = faulting
		defer func() { codec.marshaller = marsh }()
		_, err = actual.read(context, RootDrwaAuthAdmin)
		require.True(t, faulting.hit, "verified selected root reached the version encoder")
		require.ErrorIs(t, err, cause)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	})
	clock.header = nil
	_, err = actual.context()
	require.ErrorIs(t, err, ErrRootEffectivity)
	clock.header = fixture.header
	cause := errors.New("test-only root fence header source unavailable")
	clock.err = vm.DRWALocalRecordFault("test-only root fence header", cause)
	_, err = actual.context()
	require.ErrorIs(t, err, cause)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	clock.err = nil
	clock.header = nil
	_, err = reader.ReadVerifiedRootEffectivity([]byte("TEST-ONLY token"), 1, []byte("TEST-ONLY ceb"))
	require.ErrorIs(t, err, ErrRootEffectivity, "a withdrawn selected header cannot reach root effectivity")
	_, err = NewRootNativeEffectivityReaderForFinality(finality, clock, fixture)
	require.ErrorIs(t, err, ErrRootEffectivity, "foreign source cannot be installed on the native reader")
}
