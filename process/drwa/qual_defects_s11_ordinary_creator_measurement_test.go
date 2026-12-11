package drwa

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// Ordinary upstream same-shard creator transfer baseline only. This fixture
// has no DRWA registry, authority, supply record, protected handler or carrier.
// It measures one healthy native call and the actual output it emits. The
// emitted continuation is observed, not executed. No DRWA tariff or gas
// schedule can be derived from this baseline alone.
func TestQualDefectsS11OrdinaryCreatorMeasurement(t *testing.T) {
	for _, balanced := range []bool{false, true} {
		for shard := uint32(0); shard < 3; shard++ {
			t.Run(fmt.Sprintf("balanced=%t/shard=%d", balanced, shard), func(t *testing.T) {
				geom := &s11Geometry{balanced: balanced, resources: &s11Resources{backings: make(map[*testscommon.MemDbMock]struct{})}}
				s11Geometries.Store(t, geom)
				defer s11Geometries.Delete(t)
				m := s11Measure{t, "OrdinaryNativeBaseline", "same-shard-creator-role-transfer"}
				args, backing := qualContainmentArgs(t)
				db, err := state.NewAccountsDB(args)
				require.NoError(t, err)
				store := &qualNativeStore{AccountsAdapter: db, backing: backing}
				coordinator, err := sharding.NewMultiShardCoordinator(3, shard)
				require.NoError(t, err)
				creator, successor := sp232Holder(shard, 7), sp232Holder(shard, 8)
				require.Equal(t, shard, coordinator.ComputeId(creator))
				require.Equal(t, shard, coordinator.ComputeId(successor))
				require.NotEqual(t, creator, successor)

				token := []byte("ORDINARY-abcdef")
				roleKey := append([]byte(core.ProtectedKeyPrefix+core.ESDTRoleIdentifier+core.ESDTKeyIdentifier), token...)
				nonceKey := append([]byte(core.ProtectedKeyPrefix+core.ESDTNFTLatestNonceIdentifier), token...)
				otherKey := []byte("ordinary-retained")
				roleBytes := func(roles ...string) []byte {
					item := &esdt.ESDTRoles{}
					for _, role := range roles {
						item.Roles = append(item.Roles, []byte(role))
					}
					raw, e := item.Marshal()
					require.NoError(t, e)
					return raw
				}
				beforeRoles := roleBytes(core.ESDTRoleNFTCreate, core.ESDTRoleNFTAddQuantity)
				// The existing upstream healthy transfer test uses this counter
				// and these two roles; neither is a policy or price.
				nonce := []byte{100}
				seed := func(address []byte, balance int64, roles, latest []byte) {
					a, e := store.LoadAccount(address)
					require.NoError(t, e)
					u := a.(vmcommon.UserAccountHandler)
					require.NoError(t, u.AddToBalance(big.NewInt(balance)))
					require.NoError(t, u.AccountDataHandler().SaveKeyValue(otherKey, address))
					if len(roles) != 0 {
						require.NoError(t, u.AccountDataHandler().SaveKeyValue(roleKey, roles))
						require.NoError(t, u.AccountDataHandler().SaveKeyValue(nonceKey, latest))
					}
					require.NoError(t, store.SaveAccount(u))
				}
				seed(creator, 100, beforeRoles, nonce)
				seed(successor, 100, nil, nil)
				_, err = store.Commit()
				require.NoError(t, err)
				check := func(s *qualNativeStore, address, roles, latest []byte) {
					a, e := s.GetExistingAccount(address)
					require.NoError(t, e)
					u := a.(vmcommon.UserAccountHandler)
					require.Equal(t, big.NewInt(100), u.GetBalance())
					raw, _, e := u.AccountDataHandler().RetrieveValue(otherKey)
					require.NoError(t, e)
					require.Equal(t, address, raw)
					for _, cell := range []struct{ key, value []byte }{{roleKey, roles}, {nonceKey, latest}} {
						v, _, readErr := u.AccountDataHandler().RetrieveValue(cell.key)
						require.NoError(t, readErr)
						if len(cell.value) == 0 {
							require.Empty(t, v)
						} else {
							require.Equal(t, cell.value, v)
						}
					}
				}
				check(store, creator, beforeRoles, nonce)
				check(store, successor, nil, nil)
				builtin, err := nativeBuiltins.NewESDTNFTCreateRoleTransfer(args.Marshaller, store, coordinator)
				require.NoError(t, err)
				function := core.BuiltInFunctionESDTNFTCreateRoleTransfer
				in := &vmcommon.ContractCallInput{
					VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(core.ESDTSCAddress), CallValue: big.NewInt(0),
						Arguments: [][]byte{token, successor}},
					RecipientAddr: creator, Function: function,
				}
				// Upstream's ordinary value guard, not a protected-path case or
				// a reproduction of any reported issue.
				root, journal := qualSP224State(t, store)
				a, err := store.GetExistingAccount(creator)
				require.NoError(t, err)
				refusal := *in
				refusal.CallValue = big.NewInt(10)
				refused, err := builtin.ProcessBuiltinFunction(nil, a.(vmcommon.UserAccountHandler), &refusal)
				require.Equal(t, nativeBuiltins.ErrBuiltInFunctionCalledWithValue, err)
				require.True(t, err == nativeBuiltins.ErrBuiltInFunctionCalledWithValue, "exact native refusal sentinel")
				require.Nil(t, refused)
				gotRoot, gotJournal := qualSP224State(t, store)
				require.Equal(t, root, gotRoot)
				require.Equal(t, journal, gotJournal)
				check(store, creator, beforeRoles, nonce)
				check(store, successor, nil, nil)

				output := m.run(store, "ordinary-native-application", "esdtNFTCreateRoleTransfer.ProcessBuiltinFunction + native SaveAccount", shard, false,
					func() (*vmcommon.VMOutput, error) {
						current, e := store.GetExistingAccount(creator)
						if e != nil {
							return nil, e
						}
						out, e := builtin.ProcessBuiltinFunction(nil, current.(vmcommon.UserAccountHandler), in)
						if e != nil {
							return nil, e
						}
						return out, store.SaveAccount(current)
					})
				message := []byte(function + "@" + hex.EncodeToString(token) + "@" + hex.EncodeToString(nonce))
				logEntry := func(address []byte, grant string) *vmcommon.LogEntry {
					return &vmcommon.LogEntry{Identifier: []byte(function), Address: address, Topics: [][]byte{token, {}, {}, []byte(grant)}}
				}
				want := &vmcommon.VMOutput{
					ReturnCode: vmcommon.Ok,
					OutputAccounts: map[string]*vmcommon.OutputAccount{
						string(successor): {
							Address: successor, Balance: big.NewInt(0), BalanceDelta: big.NewInt(0),
							OutputTransfers: []vmcommon.OutputTransfer{{Index: 1, Value: big.NewInt(0), Data: message,
								SenderAddress: core.ESDTSCAddress}},
						},
					},
					Logs: []*vmcommon.LogEntry{logEntry(creator, "false"), logEntry(successor, "true")},
				}
				require.Equal(t, want, output)
				left := roleBytes(core.ESDTRoleNFTAddQuantity)
				right := roleBytes(core.ESDTRoleNFTCreate)
				check(store, creator, left, nil)
				check(store, successor, right, nonce)
				m.persist(store, "ordinary-native-batch", shard, nil)
				committed, entries := qualSP224State(t, store)
				require.NotEqual(t, root, committed)
				require.Zero(t, entries)
				reopened := qualSP224Reopen(t, store)
				readback, entries := qualSP224State(t, reopened)
				require.Equal(t, committed, readback)
				require.Zero(t, entries)
				check(reopened, creator, left, nil)
				check(reopened, successor, right, nonce)
				require.Equal(t, 2, geom.builds, "native initial and reconstructed trie configuration both used")
				t.Logf("S11_GEOMETRY\tordinary-creator-shard-%d\t%t\t%d", shard, balanced, geom.builds)
			})
		}
	}
}
