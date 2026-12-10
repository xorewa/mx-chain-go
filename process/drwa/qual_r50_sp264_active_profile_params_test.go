package drwa

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

// TEST ONLY: stands for the canonical active-profile effectivity reader.
// Changes in this supplier represent a separately admitted profile update;
// they do not install a native activation or appointment.
type qualR50ActiveProfilePin struct {
	pin [32]byte
	err error
}

func (s *qualR50ActiveProfilePin) ReadVerifiedActiveProfileDigest() ([32]byte, error) {
	return s.pin, s.err
}
func (s *qualR50ActiveProfilePin) IsInterfaceNil() bool { return s == nil }

func qualR50ProfileInput(t *testing.T, raw []byte) ArgsMetaControlInitial {
	t.Helper()
	pin := sha256.Sum256(raw)
	params, err := config.DecodeDRWAProfileParams(raw, pin)
	require.NoError(t, err)
	return ArgsMetaControlInitial{Minimum: config.DRWAMinimumGenesis{ProfileDigest: pin}, ProfileParams: params}
}

func TestQualR50SP264ActiveParamsSelectedRecoveryWindow(t *testing.T) {
	raw, err := os.ReadFile("../../config/testdata/drwa-sp264-synthetic-params.json")
	require.NoError(t, err)
	input := qualR50ProfileInput(t, raw)
	owner := &qualR50ActiveProfilePin{pin: input.Minimum.ProfileDigest}
	// Exact effective configuration path received by FinalityImport through
	// ArgsMetaControlInitial.Minimum from factory/processing.
	f := &FinalityImport{args: ArgsFinalityImport{MetaControlInitial: &input}}
	p, err := f.ConfiguredActiveProfileParams(owner)
	require.NoError(t, err)
	require.False(t, p.IsInterfaceNil())
	class := "RECOVER_PROGRAM_OPERATIONAL_AUTHORITY"
	v, err := p.MinTimelockForActionClass(class)
	require.NoError(t, err)
	require.Equal(t, HeaderMilliseconds(60000), v)
	b, err := p.HolderWriterP2C01Bounds()
	require.NoError(t, err)
	require.Equal(t, config.DRWAHolderWriterP2C01Bounds{AuthorityRequestBytes: 371, CertificatePreimageBytes: 655, WrappedProofBytes: 486, DecisionBodyBytes: 162, PendingFinalEnvelopeBytes: 353}, b)
	_, err = p.MaxLifetimeForActionClass(class)
	require.ErrorIs(t, err, config.ErrDRWAProfileParams)

	// TEST ONLY alternative stronger value, not an additional owner selection.
	// The downstream recovery-window consumer is not on the base-layer
	// candidate; its original assertions remain on the signed SP2-64 branch.
	next := qualR50ProfileInput(t, bytes.Replace(raw, []byte("60000"), []byte("95000"), 1))
	owner.pin = next.Minimum.ProfileDigest
	_, err = p.MinTimelockForActionClass(class)
	require.ErrorIs(t, err, config.ErrDRWAProfileParams)
	f.args.MetaControlInitial = &next
	current, err := f.ConfiguredActiveProfileParams(owner)
	require.NoError(t, err)
	minimum, err := current.MinTimelockForActionClass(class)
	require.NoError(t, err)
	require.Equal(t, HeaderMilliseconds(95000), minimum)
	owner.err = errors.New("current profile unavailable")
	_, err = current.MinTimelockForActionClass(class)
	require.ErrorIs(t, err, config.ErrDRWAProfileParams)
	_, err = current.MaxLifetimeForActionClass(class)
	require.ErrorIs(t, err, config.ErrDRWAProfileParams)
	_, err = current.HolderWriterP2C01Bounds()
	require.ErrorIs(t, err, config.ErrDRWAProfileParams)
}

func TestQualR50SP264ActiveParamsUnavailable(t *testing.T) {
	input := qualR50ProfileInput(t, []byte(`{"params":{"min_timelock":{"TEST":5},"max_governed_action_lifetime":{"TEST":10}}}`))
	owner := &qualR50ActiveProfilePin{pin: input.Minimum.ProfileDigest}
	_, err := NewActiveProfileParams(input.Minimum, input.ProfileParams, nil)
	require.ErrorIs(t, err, config.ErrDRWAProfileParams)
	_, err = NewActiveProfileParams(config.DRWAMinimumGenesis{}, nil, owner)
	require.ErrorIs(t, err, config.ErrDRWAProfileParams)
	_, err = (*FinalityImport)(nil).ConfiguredActiveProfileParams(owner)
	require.ErrorIs(t, err, config.ErrDRWAProfileParams)
	_, err = (&FinalityImport{}).ConfiguredActiveProfileParams(owner)
	require.ErrorIs(t, err, config.ErrDRWAProfileParams)
	p, err := NewActiveProfileParams(input.Minimum, input.ProfileParams, owner)
	require.NoError(t, err)
	maximum, err := p.MaxLifetimeForActionClass("TEST")
	require.NoError(t, err)
	require.Equal(t, HeaderMilliseconds(10), maximum)
	_, err = p.MinTimelockForActionClass("OTHER")
	require.ErrorIs(t, err, config.ErrDRWAProfileParams)
	_, err = p.HolderWriterP2C01Bounds()
	require.ErrorIs(t, err, config.ErrDRWAProfileParams)
	owner.pin = [32]byte{1}
	_, err = p.MinTimelockForActionClass("TEST")
	require.ErrorIs(t, err, config.ErrDRWAProfileParams)
	var absent *ActiveProfileParams
	require.True(t, absent.IsInterfaceNil())
	_, err = absent.MinTimelockForActionClass("TEST")
	require.ErrorIs(t, err, config.ErrDRWAProfileParams)
	_, err = (&ActiveProfileParams{}).MaxLifetimeForActionClass("TEST")
	require.ErrorIs(t, err, config.ErrDRWAProfileParams)
}
