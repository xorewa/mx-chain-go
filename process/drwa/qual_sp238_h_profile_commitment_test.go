package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Owner decision 76: "Include all three existing profile values in the
// authority/profile dependency commitment using their canonical intent
// representations. Demonstrate that changing any one value changes the
// dependency commitment and the completed acknowledgement commitment."
//
// For each of the intent's three profile values — creation profile, public
// schema profile, network profile — two worlds that differ in that one value
// and in nothing else a test controls: the phase bindings' dependency
// commitments differ, every shard acknowledges and is credited in each, both
// phases complete, and their completed commitments differ. And a shard whose
// call carries another value than the binding commits to acknowledges
// nothing, so it cannot be credited. The values are committed, not
// content-verified: the test changes opaque bytes.
func TestQualSP238EachProfileValueChangesTheDependencyAndTheCompletedCommitment(t *testing.T) {
	complete := func(change func(fields [][]byte)) (dependencies, commitment []byte) {
		sp238IntentChange = change
		defer func() { sp238IntentChange = nil }()
		p := sp238PresentedNew(t)
		sp238IntentChange = nil
		require.Equal(t, sp238BootstrapDependencies(t, p.b.w), p.tr.dependencies, "the commitment framed by the test from the intent's values")
		for id := uint32(0); id < 3; id++ {
			a := p.shard(id, 40+uint64(id), nil)
			require.NoError(t, p.present(a, p.extra(a)))
			_, err := p.meta.store.Commit()
			require.NoError(t, err)
		}
		require.NoError(t, p.records.complete(p.tr))
		_, progress, err := p.records.observe(p.tr)
		require.NoError(t, err)
		require.Equal(t, "COMPLETE", progress.status)
		return p.tr.dependencies, progress.commitment
	}
	baseDependencies, baseCommitment := complete(nil)
	sameDependencies, sameCommitment := complete(func([][]byte) {})
	require.Equal(t, baseDependencies, sameDependencies)
	require.Equal(t, baseCommitment, sameCommitment, "the same values give the same commitments")

	values := []struct {
		name  string
		field int
		set   func(b *sp238Bootstrap, value []byte)
	}{
		{"creation profile", 5, func(b *sp238Bootstrap, value []byte) { b.call.profile = value }},
		{"public schema profile", 9, func(b *sp238Bootstrap, value []byte) { b.call.publicSchemaProfile = value }},
		{"network profile", 14, func(b *sp238Bootstrap, value []byte) { b.call.networkProfile = value }},
	}
	seen := map[string]string{string(baseDependencies): "the fixture's"}
	for _, v := range values {
		v := v
		t.Run(v.name, func(t *testing.T) {
			// (No intent has an empty profile value: the intent's own codec
			// refuses an empty field.)
			for _, other := range [][]byte{[]byte("another " + v.name), {0}} {
				dependencies, commitment := complete(func(fields [][]byte) { fields[v.field] = other })
				require.NotEqual(t, baseDependencies, dependencies, "the dependency commitment")
				require.NotEqual(t, baseCommitment, commitment, "the completed acknowledgement commitment")
				// Each value has its own place: no two changes meet.
				previous, met := seen[string(dependencies)]
				require.False(t, met, "the same commitment as %s", previous)
				seen[string(dependencies)] = v.name
			}
			// The same bytes moved to another value's place are another commitment.
			moved, _ := complete(func(fields [][]byte) {
				next := values[(indexOfField(v.field)+1)%3].field
				fields[v.field], fields[next] = fields[next], fields[v.field]
			})
			require.NotEqual(t, baseDependencies, moved)

			// A shard whose call carries another value than the binding's
			// commitment acknowledges nothing.
			b := sp238BootstrapNew(t)
			_, err := b.store.Commit()
			require.NoError(t, err)
			v.set(b, []byte("another "+v.name))
			applied, err := b.owner().Apply(b.call)
			require.ErrorIs(t, err, ErrBootstrapState)
			require.False(t, applied)
			require.Empty(t, b.value(b.stateKey()))
			require.Empty(t, b.value(b.ackKey()))
			// And with the binding's own value it does.
			b = sp238BootstrapNew(t)
			applied, err = b.owner().Apply(b.call)
			require.NoError(t, err)
			require.True(t, applied)
		})
	}
}

func indexOfField(field int) int {
	switch field {
	case 5:
		return 0
	case 9:
		return 1
	}
	return 2
}

// The commitment's own definition and refusals.
func TestQualSP238BootstrapDependencyCommitmentDefinition(t *testing.T) {
	b := sp238BootstrapNew(t)
	c := b.w.x.codec.codec
	authorities := qualA38Hash([]byte("authority commitment"))
	got, err := bootstrapDependencyCommitment(c, authorities, []byte("creation"), []byte("schema"), []byte("network"))
	require.NoError(t, err)
	require.Equal(t, qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_DEPENDENCIES/experimental1"), authorities, []byte("creation"), []byte("schema"),
		[]byte("network"))), got)
	// The framing keeps the three values apart.
	joined, err := bootstrapDependencyCommitment(c, authorities, []byte("creationschema"), nil, []byte("network"))
	require.NoError(t, err)
	require.NotEqual(t, got, joined)
	_, err = bootstrapDependencyCommitment(nil, authorities, nil, nil, nil)
	require.ErrorIs(t, err, errInvalidRegistrationRecord)
	_, err = bootstrapDependencyCommitment(c, authorities[:31], nil, nil, nil)
	require.ErrorIs(t, err, errInvalidRegistrationRecord)
	_, err = bootstrapDependencyCommitment(c, authorities, make([]byte, 8192), nil, nil)
	require.ErrorIs(t, err, errInvalidRegistrationRecord, "beyond the record bound")
}
