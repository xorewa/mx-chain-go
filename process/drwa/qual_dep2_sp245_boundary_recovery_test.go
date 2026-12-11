package drwa

import (
	"bytes"
	"math"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// E.15.6: arithmetic at the representable boundary of a class lifetime,
// including E itself. These are typed unit-test values, not selected policy
// bounds, measurements, a current class authority, or an admission.
func TestQualDep2SP245ClassLifetimeRepresentableEdge(t *testing.T) {
	clock := qualHeaderTimeOwner(t)
	window := &governedActionWindow{math.MaxUint64 - 20, math.MaxUint64 - 10, math.MaxUint64}
	bounds := projectionLifetimeBounds{networkMax: 10, classMin: 1, classMax: 10}
	before := *window

	at := qualGovernedContext(t, clock, core.MetachainShardId, math.MaxUint64-10)
	expiry, err := window.projectionExpiryForClass(at, bounds, nil)
	require.NoError(t, err)
	require.Equal(t, HeaderMilliseconds(math.MaxUint64), expiry)

	minimum := HeaderMilliseconds(1)
	short, err := window.projectionExpiryForClass(at, bounds, &minimum)
	require.NoError(t, err)
	require.Equal(t, HeaderMilliseconds(math.MaxUint64-9), short)

	// The exclusive upper bound means the last representable coordinate
	// is not a source-debit time when it is exactly E.
	for _, tc := range []struct {
		now uint64
		ok  bool
	}{{math.MaxUint64 - 1, true}, {math.MaxUint64, false}} {
		ctx := qualGovernedContext(t, clock, 1, tc.now)
		got, err := sourceProjectionBeforeExpiry(ctx, 1, expiry)
		require.NoError(t, err)
		require.Equal(t, tc.ok, got)
	}

	// A one-millisecond advance of the arm time, still inside the GAS
	// window, makes the same class's default lifetime unrepresentable.
	at = qualGovernedContext(t, clock, core.MetachainShardId, math.MaxUint64-9)
	got, err := window.projectionExpiryForClass(at, bounds, nil)
	require.ErrorIs(t, err, core.ErrAdditionOverflow)
	require.Zero(t, got)
	require.Equal(t, before, *window)

	// Same arm context, admitted earlier bound: arithmetic remains defined.
	got, err = window.projectionExpiryForClass(at, bounds, &minimum)
	require.NoError(t, err)
	require.Equal(t, HeaderMilliseconds(math.MaxUint64-8), got)
	require.Equal(t, before, *window)
}

// E.15.6: unavailable evidence after recreation is not a terminal outcome.
// Reuse the retained F3 native-trie component with its already labelled
// synthetic header/proof fixture. No debit, closure, funding or new supplier
// is installed, and this is not authentic-source or network qualification.
func TestQualDep2SP245PendingReadUnavailableAfterRecreation(t *testing.T) {
	meta, projection, proof, origin, _ := f3SP245CanonicalGrant(t, 1, "OPEN")
	root, journal := bytes.Clone(meta.root()), meta.store.JournalLen()
	unchanged := func() {
		t.Helper()
		require.Equal(t, root, meta.root())
		require.Equal(t, journal, meta.store.JournalLen())
	}
	readPending := func() {
		t.Helper()
		got, err := meta.host.readSourceGrantOutcome(1, projection, proof)
		require.NoError(t, err)
		require.NotNil(t, got)
		require.Equal(t, "OPEN", got.status)
		require.Empty(t, got.reason)
		require.Empty(t, got.effect)
		require.Equal(t, origin, got.origin)
		unchanged()
	}

	readPending()
	meta.restart()
	require.Equal(t, root, meta.root())
	require.Zero(t, meta.store.JournalLen())
	journal = meta.store.JournalLen()
	readPending()

	// Withhold only the existing evidence after recreation. No observation
	// is returned, even though the retained record was readable before.
	got, err := meta.host.readSourceGrantOutcome(1, projection, nil)
	require.ErrorIs(t, err, errSourceGrant)
	require.Nil(t, got)
	unchanged()
	readPending()
}
