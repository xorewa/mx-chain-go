//go:build drwa_op02_qualification

package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

func TestQualOP02ColdInitialReaderRefusesMissingNativeInputs(t *testing.T) {
	owner, read, err := NewOP02ColdInitialReader(ArgsFinalityImport{})
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Nil(t, owner)
	require.Nil(t, read)
	owner, read, err = NewOP02ColdInitialReader(ArgsFinalityImport{SelfShardID: core.MetachainShardId})
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Nil(t, owner)
	require.Nil(t, read)
}

func TestQualOP02ColdInitialReaderUsesFullNativePredicate(t *testing.T) {
	w := sp238SSetupMetaNew(t, "burn-and-retire")
	shard := w.shard(0, 1, func(*sp238SSetupShard) {})
	x := x53P7NewInitialFixture(t, shard, w.token())
	args := x.owner.args
	readOnly := args.Accounts.(*state.AccountsDB)
	require.NoError(t, readOnly.VerifyDRWANetworkPlaneHeadProtection())
	header := x.owner.header
	x.owner.EndBlock(false)
	owner, read, err := NewOP02ColdInitialReader(args)
	require.NoError(t, err)
	require.NotNil(t, read)
	x.source.owner = owner
	require.NoError(t, owner.BeginOP02ColdRead(header, x.binding.Executing))
	defer owner.EndBlock(false)
	profile, err := read(x.header)
	require.NoError(t, err)
	require.Equal(t, x.minimum.profileDigest, profile)
	// A removed retained metachain record must fail in the same qualification
	// reader, without a fallback to a configured profile digest.
	hash := x.source.metaHashes[0]
	raw := x.source.raw[string(hash)]
	delete(x.source.raw, string(hash))
	_, err = read(x.header)
	require.ErrorIs(t, err, ErrFinalityImport)
	x.source.raw[string(hash)] = raw
}
