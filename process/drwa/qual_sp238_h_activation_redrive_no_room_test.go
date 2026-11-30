package drwa

import (
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The activation's producer sends a leg again on a node that has not stored
// the replication's dependency materials yet (it replicated before it had
// its limits) and whose retained-record budget has no room for them: the
// call is refused before its first write - the journal untouched, nothing
// handed on, the whole budget record as before - and likewise with a
// material that is not the reference's. With room, the same call stores the
// three materials and sends the leg.
func TestQualSP238ActivationRedriveThatCannotRetainIsRefusedBeforeItsFirstWrite(t *testing.T) {
	r := sp238RetentionNew(t)
	store := r.e.r.w.store
	// Replicated without limits: no material stored.
	_, err := r.origin.Replicate(&vmcommon.VMOutput{}, r.e.token, r.materials, sp238ActivationTotal)
	require.NoError(t, err)
	for _, reference := range r.others() {
		require.Empty(t, r.e.value(r.key(reference)), "%s: not stored by the replication without limits", reference.Kind)
	}
	_, err = store.Commit()
	require.NoError(t, err)
	count, size := r.budget()
	for label, c := range map[string]struct {
		limits    RegistrationResourceLimits
		materials [][]byte
	}{
		"the record count one short":             {RegistrationResourceLimits{Records: count + 2, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}, r.materials},
		"the retained bytes short":               {RegistrationResourceLimits{Records: 1000, RetainedBytes: size + 100, NewRecordsPerEpoch: 100}, r.materials},
		"a material that is not the reference's": {sp238AmpleRetention, [][]byte{r.materials[0], []byte("another material"), r.materials[2]}},
	} {
		activation, err := NewActivationStateOrigin(r.phase, r.funding)
		require.NoError(t, err, label)
		require.NoError(t, activation.SetDependencyLimits(c.limits), label)
		whole, journal := r.record(), store.JournalLen()
		output := &vmcommon.VMOutput{}
		_, err = activation.Redrive(output, r.e.token, 1, c.materials, sp238ActivationTotal)
		require.ErrorIs(t, err, ErrActivationState, label)
		require.Equal(t, journal, store.JournalLen(), "%s: nothing written", label)
		require.Empty(t, output.OutputAccounts, label)
		require.Equal(t, whole, r.record(), label)
	}
	activation, err := NewActivationStateOrigin(r.phase, r.funding)
	require.NoError(t, err)
	require.NoError(t, activation.SetDependencyLimits(RegistrationResourceLimits{Records: count + 3, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}))
	output := &vmcommon.VMOutput{}
	_, err = activation.Redrive(output, r.e.token, 1, r.materials, sp238ActivationTotal)
	require.NoError(t, err, "exactly room for the three records")
	require.NotEmpty(t, output.OutputAccounts)
	for i, reference := range r.others() {
		require.Equal(t, r.materials[i], r.e.value(r.key(reference)), "%s", reference.Kind)
	}
	after, _ := r.budget()
	require.Equal(t, count+3, after)
}
