package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Test-only supplier: observes the existing native read interface. It is not
// a competent programme policy, an admitted factor mapping, or an issuer.
type f1SP248IdentityProbe struct {
	verify func(*HeaderTimeContext, lifecycleReadView, []byte, []byte) (supplyProgrammeObservation, error)
}

func (p *f1SP248IdentityProbe) IsInterfaceNil() bool { return p == nil }

func (p *f1SP248IdentityProbe) VerifySupplyProgramme(header *HeaderTimeContext, view lifecycleReadView, digest, supply []byte) (supplyProgrammeObservation, error) {
	return p.verify(header, view, digest, supply)
}

func TestQualF1SP248NativeProgrammeReadIdentity(t *testing.T) {
	w := qualOwnedSupplyNew(t, core.Fungible)
	w.begin(t)
	var view lifecycleReadView
	require.NoError(t, w.owner.Execute(func() (*vmcommon.VMOutput, error) {
		return w.reader.current.withCurrent(w.setup.context, w.token, 1, w.setup.hash, func(v lifecycleReadView) (*vmcommon.VMOutput, error) {
			view = cloneLifecycleReadView(v)
			return nil, nil
		})
	}))
	original := cloneLifecycleReadView(view)
	key, _ := qualSetupKeys()
	raw := bytes.Clone(w.read(t, key))
	require.NotEmpty(t, raw)
	digest := w.reader.current.current.codec.hasher.Compute("synthetic selected identity observation")
	selected := bytes.Clone(digest)
	root, journal := qualSP224State(t, w.db)
	calls := 0
	probe := &f1SP248IdentityProbe{}
	reader := &nativeSupplyProgrammeReader{reader: w.reader, policy: probe}
	probe.verify = func(header *HeaderTimeContext, got lifecycleReadView, action, supply []byte) (supplyProgrammeObservation, error) {
		calls++
		require.Same(t, w.setup.context, header)
		require.Equal(t, original, got)
		require.Equal(t, selected, action)
		require.Equal(t, raw, supply)
		// The supplier receives detached inputs; local modifications are not
		// a change to the caller's selected identity or the retained record.
		got.token[0] ^= 1
		action[0] ^= 1
		supply[0] ^= 1
		return supplyProgrammeObservation{digest: bytes.Clone(selected)}, nil
	}
	read := func() (supplyProgrammeObservation, error) {
		t.Helper()
		var obs supplyProgrammeObservation
		err := w.owner.Execute(func() (*vmcommon.VMOutput, error) {
			var e error
			obs, e = reader.ReadSupplyProgramme(w.setup.context, view, digest)
			return nil, e
		})
		after, afterJournal := qualSP224State(t, w.db)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
		require.Equal(t, original, view)
		require.Equal(t, selected, digest)
		require.Equal(t, raw, w.read(t, key))
		return obs, err
	}
	obs, err := read()
	require.NoError(t, err)
	require.Equal(t, selected, obs.digest)
	require.Equal(t, 1, calls)
	// Keep the exact native subject and record, change only the observation
	// digest in the synthetic supplier. No implementation or guard is changed.
	intact := probe.verify
	probe.verify = func(h *HeaderTimeContext, v lifecycleReadView, d, s []byte) (supplyProgrammeObservation, error) {
		obs, err := intact(h, v, d, s)
		obs.digest[0] ^= 1
		return obs, err
	}
	obs, err = read()
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Equal(t, supplyProgrammeObservation{}, obs)
	require.Equal(t, 2, calls)
	probe.verify = intact
	obs, err = read()
	require.NoError(t, err)
	require.Equal(t, selected, obs.digest)
	require.Equal(t, 3, calls)
}
