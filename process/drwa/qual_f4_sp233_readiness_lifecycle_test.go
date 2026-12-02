package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Combine the existing native type/role materialization and canonical fixture
// acknowledgment owners, preserving the exact native item across setup.
func TestQualF4SP233AllFamiliesLagRestartSetupRole(t *testing.T) {
	for i, family := range sp233Families {
		t.Run(family, func(t *testing.T) {
			w := sp233New(t, true)
			lag := uint32(i % 3)
			twin := sp232ShardNew(t, lag)
			twin.native(core.ESDTSetTokenType, core.SystemAccountAddress, []byte(sp232Token), []byte(family))
			twin.native(vmcommon.BuiltInFunctionESDTUnSetBurnRoleForAll, core.SystemAccountAddress, []byte(sp232Token))
			expected := bytes.Clone(twin.value(core.SystemAccountAddress, sp233ItemKey))
			require.Equal(t, []byte{0, burnReadinessTypeByte[family]}, expected)
			typeLegs, unsetLegs := w.open(family)
			for shard := uint32(0); shard < 3; shard++ {
				if shard == lag {
					continue
				}
				w.apply(shard, typeLegs[shard])
				w.apply(shard, unsetLegs[shard])
				require.Equal(t, expected, w.item(shard))
				w.acknowledge(shard)
			}
			w.restart()
			w.notReady("an expected shard has not materialized")
			w.apply(lag, typeLegs[lag])
			w.apply(lag, unsetLegs[lag])
			require.Equal(t, expected, w.item(lag))
			w.shards[lag].restart()
			require.Equal(t, expected, w.item(lag))
			w.notReady("materialized shard still awaits acknowledgment")
			w.acknowledge(lag)
			require.NoError(t, w.readiness.Verify([]byte(sp232Token)))

			role := core.ESDTRoleNFTCreate
			if family == core.FungibleESDT {
				role = core.ESDTRoleLocalMint
			}
			holder := w.shards[lag].holder
			roleKey := append([]byte(adminRolesKeyPrefix), sp232Token...)
			nonceKey := append([]byte(adminNonceKeyPrefix), sp232Token...)
			twin.native(core.BuiltInFunctionSetESDTRole, twin.holder, []byte(sp232Token), []byte(role))
			roles := twin.value(twin.holder, roleKey)
			nonce := twin.value(twin.holder, nonceKey)
			require.NotEmpty(t, roles)
			req := w.grant(lag, role)
			req.TokenType = []byte(family)
			req.Legs[0].Result = w.stateHash(holder, roleKey, roles, nonceKey, nonce)
			id, legs := w.sp232World.open(req)
			w.apply(lag, legs[0])
			_, err := w.sp232World.acknowledge(w.shards[lag], id, 0)
			require.NoError(t, err)
			w.shards[lag].restart()
			w.restart()
			require.Equal(t, roles, w.shards[lag].value(holder, roleKey))
			require.Equal(t, nonce, w.shards[lag].value(holder, nonceKey))
			for shard := uint32(0); shard < 3; shard++ {
				require.Equal(t, expected, w.item(shard))
			}
			require.NoError(t, w.readiness.Verify([]byte(sp232Token)))
		})
	}
}
