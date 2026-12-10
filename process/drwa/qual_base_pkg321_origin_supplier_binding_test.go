package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/stretchr/testify/require"
)

// Package 32.1 exercises construction against the existing SP2-32 component
// suppliers. The fixture price/domain and local binding inputs are synthetic;
// construction and accumulator readback do not admit protected execution.
func TestQualBasePkg321SyntheticOriginSupplierBinding(t *testing.T) {
	w := sp232New(t)
	token := []byte(sp232Token)

	bind := func() (*AdminEffects, *OpenEffects) {
		t.Helper()
		args := w.effects.args
		domainReads := 0
		domain := args.Domain
		args.Domain = func() []byte {
			domainReads++
			return domain()
		}
		before := bytes.Clone(w.metaRoot())
		journal := w.accounts.JournalLen()
		priceReads := w.prices.calls
		owner, err := NewAdminEffects(args)
		require.NoError(t, err)
		require.False(t, owner.IsInterfaceNil())
		require.Same(t, w.funding, owner.args.Funding)
		require.Same(t, w.meta.host, owner.args.Evidence)
		require.Same(t, w.meta.block, owner.args.Block)
		require.Equal(t, w.limits, owner.args.Limits)
		require.Equal(t, uint32(len(w.shards)), owner.args.Shards)
		require.Same(t, w.accounts, owner.codec.state.accounts)

		accumulator, err := NewOpenEffects(ArgsOpenEffects{
			Accounts: args.Accounts, Marshaller: args.Marshaller,
			Hasher: args.Hasher, RecordBytes: args.RecordBytes,
		})
		require.NoError(t, err)
		require.NoError(t, owner.SetOpenEffects(accumulator))
		require.Same(t, accumulator, owner.open)
		require.Same(t, owner, accumulator.adminHistory)
		require.Same(t, w.accounts, accumulator.codec.state.accounts)

		// Owner construction installs no effect and consumes no supplier
		// response, budget, or state mutation.
		require.Zero(t, domainReads)
		require.Equal(t, priceReads, w.prices.calls)
		require.Equal(t, before, w.metaRoot())
		require.Equal(t, journal, w.accounts.JournalLen())

		// Subsequent fixture use must retain the actual configured domain,
		// rather than supplying a new default at construction.
		carrier, err := owner.carrier()
		require.NoError(t, err)
		require.Equal(t, w.domain, carrier.domain)
		require.Equal(t, 1, domainReads)
		require.Equal(t, before, w.metaRoot())
		require.Equal(t, journal, w.accounts.JournalLen())
		return owner, accumulator
	}

	original, accumulator := bind()
	require.NoError(t, accumulator.Initialize(token))
	count, root, err := accumulator.Read(token)
	require.NoError(t, err)
	require.Zero(t, count)
	require.Equal(t, common.EmptyTrieHash, root)

	// A new owner over the committed store must bind to the reconstructed
	// accumulator, not retain an in-memory supplier or reset its contents.
	w.restart()
	reconstructed, restored := bind()
	require.NotSame(t, original, reconstructed)
	require.NotSame(t, accumulator, restored)
	count, root, err = restored.Read(token)
	require.NoError(t, err)
	require.Zero(t, count)
	require.Equal(t, common.EmptyTrieHash, root)
}
