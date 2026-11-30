package drwa

import (
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// D1 A makes the original retain its materials, so a lawful redrive does
// not incur a new material charge even with no further retention room. An
// inconsistent material still refuses before its first write.
func TestQualSP238ActivationRedriveThatCannotRetainIsRefusedBeforeItsFirstWrite(t *testing.T) {
	r := sp238RetentionNew(t)
	store := r.e.r.w.store
	require.NoError(t, r.origin.SetDependencyLimits(sp238AmpleRetention))
	r.activate()
	for i, reference := range r.others() {
		require.Equal(t, r.materials[i], r.e.value(r.key(reference)), "%s: stored by the original", reference.Kind)
	}
	_, err := store.Commit()
	require.NoError(t, err)
	count, size := r.budget()
	for label, c := range map[string]struct {
		limits    RegistrationResourceLimits
		materials [][]byte
		refuses   bool
	}{
		"no additional record room":              {RegistrationResourceLimits{Records: count, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}, r.materials, false},
		"no additional retained bytes":           {RegistrationResourceLimits{Records: 1000, RetainedBytes: size, NewRecordsPerEpoch: 100}, r.materials, false},
		"a material that is not the reference's": {sp238AmpleRetention, [][]byte{r.materials[0], []byte("another material"), r.materials[2]}, true},
	} {
		activation, err := NewActivationStateOrigin(r.phase, r.funding)
		require.NoError(t, err, label)
		require.NoError(t, activation.SetDependencyLimits(c.limits), label)
		whole, journal := r.record(), store.JournalLen()
		output := &vmcommon.VMOutput{}
		_, err = activation.Redrive(output, r.e.token, 1, c.materials, sp238ActivationTotal)
		if c.refuses {
			require.ErrorIs(t, err, ErrActivationState, label)
			require.Empty(t, output.OutputAccounts, label)
			require.Equal(t, journal, store.JournalLen(), "%s: nothing written", label)
		} else {
			require.NoError(t, err, label)
			require.Len(t, sp232Transfers(output), 1, label)
			// A redrive may rewrite its existing funding record. It grows
			// no retained material or budget and adds no new record.
			require.Greater(t, store.JournalLen(), journal, label)
		}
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
	require.Equal(t, count, after)
}
