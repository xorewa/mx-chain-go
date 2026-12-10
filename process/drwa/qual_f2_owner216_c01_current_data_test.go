package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// The existing detached dependency fixture carries inert Owner216 bytes.
// It uses no protected operation, profile selection, appointment or plane
// observation: this exercises just F07's independent policy DATA read from
// its ordinary local dependency owner, before any eligibility interpretation.
func TestQualF2Owner216C01BoundCurrentData(t *testing.T) {
	codec := sp238CEBCodec(t)
	fields, err := encodeC01PolicyFields(codec)
	require.NoError(t, err)
	ceb := sp238NewCEB(t, sp238SToken, 1, "preserve-and-close", func(body *cebBody) {
		body.tokenType = uint32(core.Fungible)
		body.transferMode, body.capabilityMatrix, body.eligibilityPolicy = fields.transferMode, fields.capabilityMatrix, fields.eligibilityPolicy
	})
	store := qualRegistrationStore(t, 0)
	gate := sp238Gate(t, store)
	ceb.install(t, gate, -1)
	_, err = store.Commit()
	require.NoError(t, err)
	// Cold local dependency read from the same fixture store. This is not
	// admitted current native CEB or complete independent scope evidence.
	store = qualSP224Reopen(t, store)
	gate = sp238Gate(t, store)
	a, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{
		Accounts: store, Coordinator: sp238SCoordinator(t, 0), RecordBytes: 4096,
		Marshaller: gate.codec.marshaller, Hasher: gate.codec.hasher, Dependencies: gate, Setup: &SetupShard{},
	})
	require.NoError(t, err)
	current, dependency, err := gate.verifiedCurrentEpoch(ceb.body.token, ceb.body.epoch)
	require.NoError(t, err)
	binding := HolderAppliedPlaneBinding{Token: current.token, CEBEpoch: current.epoch, CEBHash: current.hash, DependencyHash: dependency}
	before, journal := qualSP224State(t, store)
	data, err := a.boundC01PolicyData(binding, current)
	require.NoError(t, err)
	require.Equal(t, selectedC01PolicyData(), *data)

	// Distinguish local binding identities independently of the existing
	// epoch and dependency tests. These are detached read-only data checks,
	// not a competent current enrollment or an eligibility decision.
	for _, name := range []string{"token", "CEB hash"} {
		t.Run(name, func(t *testing.T) {
			wrong := binding.clone()
			switch name {
			case "token":
				wrong.Token = []byte("OTHER-abcdef")
			case "CEB hash":
				wrong.CEBHash[0] ^= 1
			}
			bad, readErr := a.boundC01PolicyData(wrong, current)
			require.ErrorIs(t, readErr, ErrHolderDecisionAdmission)
			require.Nil(t, bad)
			after, afterJournal := qualSP224State(t, store)
			require.Equal(t, before, after)
			require.Equal(t, journal, afterJournal)
			good, readErr := a.boundC01PolicyData(binding, current)
			require.NoError(t, readErr)
			require.Equal(t, selectedC01PolicyData(), *good)
			after, afterJournal = qualSP224State(t, store)
			require.Equal(t, before, after)
			require.Equal(t, journal, afterJournal)
		})
	}
	// The local CEB data decoder cannot return a policy if its ordinary
	// serialization service fails after the independent dependency check.
	regular := a.codec.marshaller
	counter := &f2CovMarshalFault{Marshalizer: regular, err: errF2PriorUnavailable}
	a.codec.marshaller = counter
	_, err = a.boundC01PolicyData(binding, current)
	a.codec.marshaller = regular
	require.NoError(t, err)
	require.Positive(t, counter.calls)
	require.Less(t, counter.calls, 128)
	for at := 1; at <= counter.calls; at++ {
		unavailable := &f2CovMarshalFault{Marshalizer: regular, failAt: at, err: errF2PriorUnavailable}
		a.codec.marshaller = unavailable
		failed, e := a.boundC01PolicyData(binding, current)
		a.codec.marshaller = regular
		require.Error(t, e)
		require.Nil(t, failed)
		require.GreaterOrEqual(t, unavailable.calls, at)
	}
	// A normal detached policy decode remains a data read only. Missing
	// current selection or dependency context must be rejected separately.
	_, err = a.boundC01PolicyData(binding, nil)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	wrong := binding
	wrong.CEBEpoch++
	_, err = a.boundC01PolicyData(wrong, current)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	wrong = binding
	wrong.DependencyHash = nil
	_, err = a.boundC01PolicyData(wrong, current)
	require.Error(t, err)
	_, err = a.readCurrentC01HolderPolicy(nil, nil, binding, current, ceb.body)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)

	require.Nil(t, a.NativeHolderPolicy(), "fixture has no installed holder policy")
	require.Nil(t, a.inputs().plane, "fixture has no applied plane")
	after, afterJournal := qualSP224State(t, store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
}
