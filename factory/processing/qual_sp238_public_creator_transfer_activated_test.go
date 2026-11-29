package processing

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/testscommon/drwaBuilders"
)

// Owner decision 98, the second half of
// TestQualSP238ThePublicCreateRoleTransferIsRefusedForARegisteredTokenOfEachOfTheSixFamilies:
// AFTER ACTIVATION. On Lane H's factory-built world, for each of the six
// families with a creator role, the issuer's activation is sent and
// replicated to every shard (activateAndReplicate, its assertions
// unchanged); the token's lifecycle is then SETUP. The PUBLIC
// transferNFTCreateRole from the issuer is still refused with the
// public-call denial, and the token's lifecycle, current-CEB pointer and
// activation record are as before the call.
//
// MEASURED ON THE WAY, and the reason for the rebuild below: on this world
// as the activation leaves it, the same public call is NOT refused by the
// DRWA denial - it reaches the native contract and is refused there ("can be
// called by owner only"), because the world plants the registry member in
// the store while the classification owner, which classifies from its own
// candidate, never saw a registration. That is the world's planting, not a
// node's state: after the node is rebuilt over its committed state the
// classification owner reconstructs the registry and the call is denied.
//
// WHAT THIS IS NOT: (1) not the lifecycle state OPEN - this world reaches
// SETUP; the seal and the open are not run here. (2) This world PLANTS the
// registration's records and does not create the token through the native
// contract, so the denial shown is the classification's - by the token's
// membership of the registry, before the contract runs - and the profile's
// transfer property is not exercised; the before-activation test creates the
// token natively.
func TestQualSP238ThePublicCreateRoleTransferIsRefusedAfterActivationForEachOfTheSixFamilies(t *testing.T) {
	for _, family := range []string{core.NonFungibleESDTv2, core.SemiFungibleESDT, core.MetaESDT,
		core.DynamicNFTESDT, core.DynamicSFTESDT, core.DynamicMetaESDT} {
		t.Run(family, func(t *testing.T) {
			a := qualSP238HActivationNew(t, family)
			a.activateAndReplicate()
			// The node rebuilt by the factory over its committed state (Lane
			// H's restartMetachain): its classification owner then holds the
			// registry as a node's does. On the world before the rebuild the
			// member was PLANTED in the store behind the classification
			// owner's back, which goes on treating the token as ordinary.
			a.restartMetachain()
			w, meta := a.reached.lease, a.reached.lease.node.user
			frame := drwaBuilders.Frame
			keys := map[string][]byte{
				"lifecycle":  append([]byte(core.ProtectedKeyPrefix+"DRWA@lifecycle@"), frame(a.token)...),
				"current":    append([]byte(core.ProtectedKeyPrefix+"DRWA@currentCEB@"), frame(a.token)...),
				"activation": []byte(core.ProtectedKeyPrefix + "DRWA@registration@activation@" + string(a.token)),
			}
			before := map[string][]byte{}
			for name, key := range keys {
				before[name] = a.value(meta, key)
				require.NotEmpty(t, before[name], name)
			}
			require.Equal(t, frame(a.token, drwaBuilders.U64(1), []byte("SETUP")), before["lifecycle"], "activated: the lifecycle is SETUP")

			require.Equal(t, []byte{1}, a.value(meta, []byte(core.ProtectedKeyPrefix+"DRWA@registry@member@"+string(a.token))), "a registry member")
			call := "transferNFTCreateRole@" + hex.EncodeToString(a.token) + "@" + hex.EncodeToString(a.issuer) + "@" + strings.Repeat("22", 32)
			tx, txHash, receipt := w.original(a.key, a.issuer, a.nonce, call)
			a.nonce++
			encoded, err := w.source.ProtoMarshalizer.Marshal(tx)
			require.NoError(t, err)
			w.pool.AddDataWithNativeValidationReceipt(txHash, tx, len(encoded), process.ShardCacherIdentifier(a.shard, core.MetachainShardId), receipt)
			last, err := w.process(&block.MiniBlock{SenderShardID: a.shard, ReceiverShardID: core.MetachainShardId, Type: block.TxBlock, TxHashes: [][]byte{txHash}})
			require.NoError(t, err, "an ordinary failed transaction, not a processing error")
			require.Equal(t, 0, last)
			seen := w.outcome()
			denied := false
			for _, line := range seen {
				if strings.HasPrefix(line, "signalError|") && strings.HasSuffix(line, "|DRWA public operation denied") {
					denied = true
				}
				require.False(t, strings.HasPrefix(line, "ESDTNFTCreateRoleTransfer"), "no role transfer is sent: %q", line)
			}
			require.True(t, denied, "the public-call denial: %q", seen)
			for name, key := range keys {
				require.Equal(t, before[name], a.value(meta, key), name)
			}
		})
	}
}
