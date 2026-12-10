package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/stretchr/testify/require"
)

func TestR17OrdinaryShardHasNoInitialProfileReader(t *testing.T) {
	pcf, _ := qualSP222Factory(t)
	accounts := integrationtests.CreateInMemoryShardAccountsDB()
	before, err := accounts.RootHash()
	require.NoError(t, err)
	journal := accounts.JournalLen()
	owner, err := pcf.newDRWAFinalityImport(accounts, &processMocks.HeaderValidatorMock{})
	require.NoError(t, err)
	require.Nil(t, owner)
	require.Nil(t, pcf.drwaFinalityImport)
	require.Nil(t, pcf.drwaShardHeaderTime.source)
	after, err := accounts.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Equal(t, journal, accounts.JournalLen())
}

func TestR17InitialProfileSourceRefusesUnavailableHistory(t *testing.T) {
	for _, source := range []*drwaFinalityEvidence{nil, {}, {initialActiveProfile: func(*drwa.HeaderTimeContext) ([32]byte, error) {
		t.Fatal("unregistered callback must not be invoked")
		return [32]byte{}, nil
	}}} {
		digest, err := source.ReadVerifiedActiveProfileDigestAt(nil)
		require.ErrorIs(t, err, drwa.ErrFinalityImport)
		require.Zero(t, digest)
	}
	source := &drwaFinalityEvidence{}
	pcf := &processComponentsFactory{}
	pcf.bindInitialProfileReader(source, func(header *drwa.HeaderTimeContext) ([32]byte, error) {
		require.Nil(t, header)
		return [32]byte{}, drwa.ErrFinalityImport
	})
	digest, err := source.ReadVerifiedActiveProfileDigestAt(nil)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Zero(t, digest)
}

// These test-only callbacks isolate the actual construction binding. A
// repeated supplier is refused and cannot restore the initial owner.
func TestR17InitialProfileConstructionInvalidators(t *testing.T) {
	pcf := &processComponentsFactory{}
	first, second, third := &drwaFinalityEvidence{}, &drwaFinalityEvidence{}, &drwaFinalityEvidence{}
	calls := 0
	read := func(*drwa.HeaderTimeContext) ([32]byte, error) {
		calls++
		return [32]byte{1}, nil
	}
	pcf.bindInitialProfileReader(first, read)
	digest, err := first.ReadVerifiedActiveProfileDigestAt(nil)
	require.NoError(t, err)
	require.Equal(t, [32]byte{1}, digest)
	pcf.bindInitialProfileReader(second, read)
	pcf.bindInitialProfileReader(third, read)
	for _, source := range []*drwaFinalityEvidence{first, second, third} {
		digest, err = source.ReadVerifiedActiveProfileDigestAt(nil)
		require.ErrorIs(t, err, drwa.ErrFinalityImport)
		require.Zero(t, digest)
	}
	require.Nil(t, second.initialActiveProfile)
	require.Nil(t, third.initialActiveProfile)
	require.Equal(t, 1, calls)
	require.False(t, pcf.initialProfilePermitted())
}

type initialProfileRuntimePlaneTestOwner struct{}

func (*initialProfileRuntimePlaneTestOwner) VerifyHolderDecisionPlane([]byte, uint64) error {
	return drwa.ErrHolderDecisionAdmission
}
func (o *initialProfileRuntimePlaneTestOwner) IsInterfaceNil() bool { return o == nil }

func TestR17InitialProfileMissingConstructionInputs(t *testing.T) {
	read := func(*drwa.HeaderTimeContext) ([32]byte, error) { return [32]byte{1}, nil }
	source := &drwaFinalityEvidence{}
	var missing *processComponentsFactory
	missing.bindInitialProfileReader(source, read)
	require.Nil(t, source.initialActiveProfile)
	pcf := &processComponentsFactory{}
	pcf.bindInitialProfileReader(nil, read)
	pcf.bindInitialProfileReader(source, nil)
	require.Nil(t, source.initialActiveProfile)
	require.Nil(t, pcf.drwaInitialProfileConstruction.source.Load())
}

func TestR17InitialProfileActualPlaneAndSupplierBindings(t *testing.T) {
	read := func(*drwa.HeaderTimeContext) ([32]byte, error) { return [32]byte{1}, nil }
	pcf := &processComponentsFactory{drwaHolderDecisionAdmission: &drwa.HolderDecisionAdmission{}}
	source := &drwaFinalityEvidence{}
	pcf.bindInitialProfileReader(source, read)
	digest, err := source.ReadVerifiedActiveProfileDigestAt(nil)
	require.NoError(t, err)
	require.Equal(t, [32]byte{1}, digest)
	require.NoError(t, pcf.drwaHolderDecisionAdmission.SetPlane(&initialProfileRuntimePlaneTestOwner{}))
	digest, err = source.ReadVerifiedActiveProfileDigestAt(nil)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Zero(t, digest)
	unavailable := &drwaFinalityEvidence{}
	pcf.bindInitialProfileReader(unavailable, read)
	require.Nil(t, unavailable.initialActiveProfile)

	other := &processComponentsFactory{}
	first, second := &drwaFinalityEvidence{}, &drwaFinalityEvidence{}
	other.bindInitialProfileReader(first, read)
	other.bindInitialProfileReader(second, read)
	require.Nil(t, second.initialActiveProfile)
	digest, err = first.ReadVerifiedActiveProfileDigestAt(nil)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Zero(t, digest)

	// Invalidation occurring during the detached evidence read also refuses.
	inflight := &processComponentsFactory{}
	observed := &drwaFinalityEvidence{}
	inflight.bindInitialProfileReader(observed, func(*drwa.HeaderTimeContext) ([32]byte, error) {
		inflight.bindInitialProfileReader(&drwaFinalityEvidence{}, read)
		return [32]byte{1}, nil
	})
	digest, err = observed.ReadVerifiedActiveProfileDigestAt(nil)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Zero(t, digest)
}
