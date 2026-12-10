package drwa

import (
	"bytes"
	"fmt"
	"math/big"
	"math/rand"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// S14 preserve profile: actual committed native quantity observations before
// closure, and preservation across an unrelated ordinary account transition.
// The existing positive supply fixture provides every synthetic policy and
// role premise. This is not native retirement, a terminal seal, appointment,
// or actual admission of a programme. No terminal authority is exercised.
func TestQualSP269NominalPreserveNativeHistory(t *testing.T) {
	for _, seed := range []int64{1, 17, 42, 101} {
		t.Run(fmt.Sprintf("seed-%d", seed), func(t *testing.T) {
			rng := rand.New(rand.NewSource(seed))
			w := qualOwnedSupplyNew(t, core.SemiFungible)
			require.NoError(t, qualContainmentBalance(&qualNativeStore{AccountsAdapter: w.db}, 100))
			w.begin(t)
			supplyKey, positionKey := qualSetupKeys()
			nonceKey := qualA19Bytes(t, qualStructuralV1Data(t).NativeNodes["quantity_live5"].Key)
			holderKey := qualRecordFrame(w.token, []byte{0, 0, 0, 0, 0, 0, 0, 1}, w.origin)
			tokenKey := append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), w.token...)
			tokenNonceKey := append(bytes.Clone(tokenKey), 1)
			first, second := int64(rng.Intn(12)+2), int64(rng.Intn(8)+1)
			// Expected history is arithmetic over the planned inputs, before
			// observing any product state. No value is derived from readback.
			type step struct {
				name  string
				delta int64
			}
			plan := []step{{"create", first}, {"add", second}, {"ordinary-storage", 0}}
			issued, live := int64(0), int64(0)
			var supplyVersion uint64
			observe := func(index int, name, outcome string, provided, remaining uint64) (supplyRaw, positionRaw []byte) {
				t.Helper()
				supplyRaw, positionRaw = w.read(t, supplyKey), w.read(t, positionKey)
				supply, err := w.reader.records.decodeSupplyRecord(supplyRaw)
				require.NoError(t, err)
				position, err := w.reader.records.decodePositionRecord(positionRaw)
				require.NoError(t, err)
				require.Equal(t, w.token, supply.token)
				require.Equal(t, w.token, position.token)
				require.Equal(t, core.SemiFungible, supply.family)
				require.Equal(t, core.SemiFungible, position.family)
				require.Equal(t, supplyVersion, supply.accounting.nextSupplyNonce)
				require.Equal(t, supplyVersion, position.version)
				require.Zero(t, supply.accounting.cumulativeIssued.Cmp(big.NewInt(issued)))
				require.Zero(t, supply.accounting.liveSupply.Cmp(big.NewInt(live)))
				require.Zero(t, position.quantity.Cmp(big.NewInt(live)))
				holderAccount, err := w.db.GetExistingAccount(w.origin)
				require.NoError(t, err)
				holder := holderAccount.(state.UserAccountHandler)
				require.Equal(t, big.NewInt(100), holder.GetBalance())
				roleKey := append([]byte(core.ProtectedKeyPrefix+core.ESDTRoleIdentifier+core.ESDTKeyIdentifier), w.token...)
				role, _, err := holder.RetrieveValue(roleKey)
				require.NoError(t, err)
				var roles esdt.ESDTRoles
				require.NoError(t, w.args.Marshalizer.Unmarshal(&roles, role))
				require.Equal(t, [][]byte{[]byte(core.ESDTRoleNFTCreate), []byte(core.ESDTRoleNFTBurn), []byte(core.ESDTRoleNFTAddQuantity)}, roles.Roles)
				nativeHolder := "not-created"
				var nonceLeaf []byte
				if live == 0 {
					require.Equal(t, common.EmptyTrieHash, position.root)
					require.Equal(t, common.EmptyTrieHash, supply.nonceRoot)
					raw, _, err := holder.RetrieveValue(tokenNonceKey)
					require.NoError(t, err)
					require.Empty(t, raw)
				} else {
					nonce, err := w.db.ReadProtectedChildLeaves(core.SystemAccountAddress, supplyKey, supplyRaw, [][]byte{nonceKey})
					require.NoError(t, err)
					// Independently framed numeric leaf: issued and live are
					// independently accumulated from the selected operations.
					nonceLeaf = qualRecordFrame(big.NewInt(issued).Bytes(), big.NewInt(live).Bytes())
					require.Equal(t, []core.TrieData{{Key: nonceKey, Value: nonceLeaf, Version: core.NotSpecified}}, nonce)
					leaves, err := w.db.ReadProtectedChildLeaves(core.SystemAccountAddress, positionKey, positionRaw, [][]byte{holderKey})
					require.NoError(t, err)
					require.Equal(t, []core.TrieData{{Key: holderKey, Value: big.NewInt(live).Bytes(), Version: core.NotSpecified}}, leaves)
					raw, _, err := holder.RetrieveValue(tokenNonceKey)
					require.NoError(t, err)
					var token esdt.ESDigitalToken
					require.NoError(t, w.args.Marshalizer.Unmarshal(&token, raw))
					require.NotNil(t, token.Value)
					require.Zero(t, token.Value.Cmp(big.NewInt(live)))
					nativeHolder = token.Value.String()
				}
				root, err := w.db.RootHash()
				require.NoError(t, err)
				require.Zero(t, w.db.JournalLen())
				t.Logf("S14 seed=%d step=%d operation=%s issued=%s live=%s position=%s native_holder=%s native_egld=%s version=%d gas_provided=%d gas_remaining=%d root=%x position_root=%x outcome=%s fixture_authority=TEST_ONLY token=%x holder=%x roles=%q nonce_root=%x nonce_leaf=%x supply_record=%x position_record=%x",
					seed, index, name, supply.accounting.cumulativeIssued, supply.accounting.liveSupply, position.quantity, nativeHolder, holder.GetBalance(),
					position.version, provided, remaining, root, position.root, outcome, w.token, w.origin, roles.Roles, supply.nonceRoot, nonceLeaf, supplyRaw, positionRaw)
				return supplyRaw, positionRaw
			}
			observe(0, "initial", "initial-read", 0, 0)
			for index, op := range plan {
				if op.name != "ordinary-storage" {
					if index != 0 {
						w.begin(t)
					}
					var input *vmcommon.ContractCallInput
					if op.name == "create" {
						input = w.input(core.BuiltInFunctionESDTNFTCreate, w.origin, w.origin, w.token, big.NewInt(op.delta).Bytes(), []byte("nominal-name"), nil, nil, nil, []byte("nominal-uri"))
					} else {
						input = w.input(core.BuiltInFunctionESDTNFTAddQuantity, w.origin, w.origin, w.token, []byte{1}, big.NewInt(op.delta).Bytes())
					}
					require.NoError(t, w.supply(t, input, supplyVersion, nil))
					roots, outputs, err := w.owner.Commit()
					require.NoError(t, err)
					require.Len(t, roots, 1)
					require.Len(t, outputs, 1)
					require.Equal(t, vmcommon.Ok, outputs[0].ReturnCode)
					require.LessOrEqual(t, outputs[0].GasRemaining, input.GasProvided)
					issued += op.delta
					live += op.delta
					supplyVersion++
					require.NoError(t, w.db.RecreateTrie(holders.NewDefaultRootHashesHolder(roots[0])))
					t.Logf("S14 seed=%d operation=%s return_code=%v gas_refund=%v caller=%x receiver=%x", seed, op.name, outputs[0].ReturnCode, outputs[0].GasRefund, input.CallerAddr, input.RecipientAddr)
					observe(index+1, op.name, "native-OK", input.GasProvided, outputs[0].GasRemaining)
					continue
				}

				// A normal application update at another account changes the
				// native committed root but must leave existing quantities
				// and both supply/position record bytes exactly preserved.
				beforeSupply, beforePosition := w.read(t, supplyKey), w.read(t, positionKey)
				beforeRoot, err := w.db.RootHash()
				require.NoError(t, err)
				beforeRoot = bytes.Clone(beforeRoot)
				other := bytes.Repeat([]byte{0x47}, 32)
				require.NotEqual(t, w.origin, other)
				account, err := w.db.LoadAccount(other)
				require.NoError(t, err)
				require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue([]byte("inventory/label"), []byte("ordinary note")))
				require.NoError(t, w.db.SaveAccount(account))
				nextRoot, err := w.db.Commit()
				require.NoError(t, err)
				require.NotEqual(t, beforeRoot, nextRoot)
				gotSupply, gotPosition := observe(index+1, op.name, "storage-commit", 0, 0)
				require.Equal(t, beforeSupply, gotSupply)
				require.Equal(t, beforePosition, gotPosition)
				require.NoError(t, w.db.RecreateTrie(holders.NewDefaultRootHashesHolder(nextRoot)))
				gotSupply, gotPosition = observe(index+1, "ordinary-storage-reopen", "reopened", 0, 0)
				require.Equal(t, beforeSupply, gotSupply)
				require.Equal(t, beforePosition, gotPosition)
				otherRead, err := w.db.GetExistingAccount(other)
				require.NoError(t, err)
				value, _, err := otherRead.(state.UserAccountHandler).RetrieveValue([]byte("inventory/label"))
				require.NoError(t, err)
				require.Equal(t, []byte("ordinary note"), value)
			}
		})
	}
}
