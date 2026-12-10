package drwa

import (
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The existing readiness producer supplies the only genesis admin phase.
// Verify the SP2-32 origin contract for every native family and flag mode,
// using the established synthetic store/pricing fixture. Do not deliver
// any leg or assert native admission, current authority or canonical ACKs.
func TestQualR38SP232ReadinessFamilyOriginContracts(t *testing.T) {
	token := []byte(sp232Token)
	for _, family := range sp233Families {
		for _, dynamic := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/dynamic=%t", family, dynamic), func(t *testing.T) {
				w := sp233New(t, dynamic)
				roots := make([][]byte, len(w.shards))
				for i, shard := range w.shards {
					roots[i] = shard.root()
				}
				request := w.request(family)
				request.Binding, request.Epoch = registrationGenesisBinding, registrationGenesisEpoch

				// Native baseline supplies the expected bytes, not the
				// protected readiness table itself.
				twin := sp232ShardNew(t, 1)
				if dynamic {
					twin.native(core.ESDTSetTokenType, core.SystemAccountAddress, token, []byte(family))
				}
				twin.native(vmcommon.BuiltInFunctionESDTUnSetBurnRoleForAll, core.SystemAccountAddress, token)
				item := twin.value(core.SystemAccountAddress, sp233ItemKey)
				require.Len(t, item, 2)
				require.Zero(t, item[0])
				state := w.stateHash(core.SystemAccountAddress, sp233ItemKey, item)
				absent := w.stateHash(core.SystemAccountAddress, sp233ItemKey, nil)

				wantFunctions := []string{vmcommon.BuiltInFunctionESDTUnSetBurnRoleForAll}
				if dynamic {
					wantFunctions = append([]string{core.ESDTSetTokenType}, wantFunctions...)
				}
				out := &vmcommon.VMOutput{}
				available := uint64(len(wantFunctions)*(100+3*sp232LegGas) + 9)
				left, err := w.readiness.Open(out, request, available)
				require.NoError(t, err)
				require.EqualValues(t, 9, left)
				ids, err := w.readiness.Effects(token)
				require.NoError(t, err)
				require.Len(t, ids, len(wantFunctions))
				transfers := sp232Transfers(out)
				require.Len(t, transfers, len(wantFunctions)*3)
				w.restart()
				after, err := w.readiness.Effects(token)
				require.NoError(t, err)
				require.Equal(t, ids, after)
				for i, function := range wantFunctions {
					open, err := w.effects.Read(ids[i])
					require.NoError(t, err)
					require.NotNil(t, open)
					require.Equal(t, token, open.TokenID)
					require.Equal(t, []byte(family), open.TokenType)
					require.Equal(t, request.Origin, open.Origin)
					require.Equal(t, request.Epoch, open.Epoch)
					require.EqualValues(t, 3, open.Legs)
					require.Equal(t, []byte{0}, open.Acknowledged)
					funding := w.fundingState(ids[i])
					require.Equal(t, CarrierOpen, funding.Phase)
					require.Equal(t, sp232Price(), funding.Price)
					for shard := uint32(0); shard < 3; shard++ {
						transfer := transfers[i*3+int(shard)]
						env := w.envelope(transfer)
						require.Equal(t, ids[i], env.effectID)
						require.Equal(t, open.Commitment, env.openCommitment)
						require.Equal(t, token, env.tokenID)
						require.Equal(t, []byte(family), env.tokenType)
						require.Equal(t, []byte(registrationReadinessOperation), env.operation)
						require.Equal(t, []byte(registrationGenesisBinding), env.binding)
						require.Equal(t, request.Epoch, env.cebEpoch)
						require.Equal(t, request.Origin, env.origin)
						require.Empty(t, env.actionID)
						require.Empty(t, env.planDigest)
						require.Empty(t, env.planStep)
						require.Equal(t, shard, env.targetShard)
						require.Equal(t, core.SystemAccountAddress, env.targetKey)
						args := [][]byte{token}
						if function == core.ESDTSetTokenType {
							args = append(args, []byte(family))
						}
						require.Equal(t, []byte(function), env.discriminator)
						require.Equal(t, sp232Payload(function, args...), env.payload)
						wantPredecessor := absent
						if dynamic && i == 1 {
							wantPredecessor = state
						}
						require.Equal(t, wantPredecessor, env.predecessor)
						require.Equal(t, state, env.result)
						require.Equal(t, funding.Identity, env.gasVersion)
						require.Equal(t, funding.Price.Destination, env.workLimit)
						retained, err := w.effects.Leg(ids[i], shard)
						require.NoError(t, err)
						require.Equal(t, sp232Frame(sp232Domain, env), retained)
					}
				}
				// No supplier has provided the receiving evidence. The
				// origin contract is retained, not completed or admitted.
				require.ErrorIs(t, w.readiness.Verify(token), ErrBurnForAllNotReady)
				for i, shard := range w.shards {
					require.Equal(t, roots[i], shard.root())
					require.Zero(t, shard.store.JournalLen())
				}
			})
		}
	}
}
