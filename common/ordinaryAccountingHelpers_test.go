package common_test

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/stretchr/testify/require"
)

func TestOrdinaryShardStorageKeyRoundTrip(t *testing.T) {
	t.Parallel()
	for _, shard := range []uint32{0, 2, core.MetachainShardId} {
		hash := []byte{0, 1, 0xff, 0xe1}
		hashKey := common.GetEquivalentProofHashShardKey(hash, shard)
		gotHash, gotShard, err := common.GetHashAndShardFromKey([]byte(hashKey))
		require.NoError(t, err)
		require.Equal(t, hash, gotHash)
		require.Equal(t, shard, gotShard)
		nonceKey := common.GetEquivalentProofNonceShardKey(120, shard)
		gotNonce, gotShard, err := common.GetNonceAndShardFromKey([]byte(nonceKey))
		require.NoError(t, err)
		require.EqualValues(t, 120, gotNonce)
		require.Equal(t, shard, gotShard)
	}
}

func TestOrdinaryShardStorageKeyDecodeErrors(t *testing.T) {
	t.Parallel()
	// Unreadable local storage keys must produce a decode error, not a usable key.
	for _, tc := range []struct{ hashKey, nonceKey string }{
		{"", ""},
		{"nothex-2", "notdecimal-2"},
		{"abcd-notdecimal", "123-notdecimal"},
	} {
		hash, shard, err := common.GetHashAndShardFromKey([]byte(tc.hashKey))
		require.Error(t, err)
		require.Nil(t, hash)
		require.Zero(t, shard)
		nonce, shard, err := common.GetNonceAndShardFromKey([]byte(tc.nonceKey))
		require.Error(t, err)
		require.Zero(t, nonce)
		require.Zero(t, shard)
	}
}

func TestOrdinaryFeePayerReporting(t *testing.T) {
	t.Parallel()
	sender, relayer := []byte("sender"), []byte("relayer")
	require.Nil(t, common.GetFeePayer(nil))
	require.Equal(t, sender, common.GetFeePayer(&transaction.Transaction{SndAddr: sender}))
	require.Equal(t, relayer, common.GetFeePayer(&transaction.Transaction{SndAddr: sender, RelayerAddr: relayer}))
	require.Equal(t, sender, common.GetFeePayer(&smartContractResult.SmartContractResult{SndAddr: sender}))
}
