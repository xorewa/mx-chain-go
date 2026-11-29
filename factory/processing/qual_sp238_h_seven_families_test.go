package processing

import (
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// K.13 inventory case K15, on the world in which every node is built by the
// product's factory, for EACH of the seven families a registration admits:
// the registration path (the member's delta to every shard, the readiness
// legs applied by each shard's installed destination, the bootstrap state,
// the phase acknowledged by every shard), then the issuer's activation as a
// transaction, and its replication to every shard
// (activateAndReplicate: the assertions of the one-family test, unchanged).
//
// The creation profile's property for the six non-fungible families is the
// owner's decision entry 98; this world plants the registration's records
// and does not create the token through the native contract, so that
// property is not exercised here.
//
// A family the world cannot carry as it stands is reported by name, not
// skipped: the test fails for it.
func TestQualSP238ActivationOnTheFactoryBuiltWorldForEveryFamily(t *testing.T) {
	families := []string{core.FungibleESDT, core.NonFungibleESDTv2, core.SemiFungibleESDT, core.MetaESDT,
		core.DynamicNFTESDT, core.DynamicSFTESDT, core.DynamicMetaESDT}
	seen := map[byte]string{}
	for _, family := range families {
		t.Run(family, func(t *testing.T) {
			a := qualSP238HActivationNew(t, family)
			want, err := core.ConvertESDTTypeToUint32(family)
			require.NoError(t, err)
			require.Equal(t, want, a.ceb.TokenType, "the genesis CEB names the family")
			a.activateAndReplicate()
			status, _ := a.reached.phaseStatus()
			require.Equal(t, "COMPLETE", status)
			require.False(t, strings.Contains(strings.Join(a.reached.lease.outcome(), "\n"), "signalError"), "no denial on the way")
			// The family is really the one on the path: each shard's native
			// type item, written by the real readiness leg, carries one type
			// byte, the same on the three shards, and (below) a different
			// one for each family. The byte is upstream's stored encoding;
			// this test does not decode it.
			typeKey := append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), a.token...)
			first := a.value(a.reached.shards[0].store, typeKey)
			require.Len(t, first, 2)
			require.NotZero(t, first[1], "typed")
			for i, shard := range a.reached.shards {
				item := a.value(shard.store, typeKey)
				require.Equal(t, first, item, "shard %d", i)
				require.Zero(t, item[0]&4, "shard %d: burn-for-all clear", i)
			}
			seen[first[1]] = family
		})
	}
	t.Logf("SP2-38_SEVEN_FAMILIES stored native type byte per family: %v", seen)
	require.Len(t, seen, len(families), "seven distinct native types: %v", seen)
}
