package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// Ordinary family persistence on the native factory and AccountsDB. The
// existing ordinary fixture supplies initial balances, roles and gas. No
// regulated programme, admission, protected DRWA writer or proof is supplied.
func TestQualR50SP249OrdinaryNativePersistence(t *testing.T) {
	for _, family := range []core.ESDTType{
		core.Fungible, core.NonFungibleV2, core.SemiFungible, core.MetaFungible,
		core.DynamicNFT, core.DynamicSFT, core.DynamicMeta,
	} {
		t.Run(family.String(), func(t *testing.T) {
			function, amount, nonce := core.BuiltInFunctionESDTNFTCreate, int64(7), uint64(4)
			unique := family == core.NonFungibleV2 || family == core.DynamicNFT
			if unique {
				amount = 1
			}
			if family == core.Fungible {
				function, nonce = core.BuiltInFunctionESDTLocalMint, 0
			}
			f, builtin, storage, token := qualOrdinarySupplyFactory(t, family, function, amount, "success")
			initialRoot, err := f.store.RootHash()
			require.NoError(t, err)
			initialRoot = bytes.Clone(initialRoot)
			key := append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), token...)
			check := func(db state.AccountsAdapter, nft vmcommon.ESDTNFTStorageHandler, minted bool) {
				t.Helper()
				total := new(big.Int)
				for i, address := range [][]byte{f.source, f.destination, f.other} {
					account, e := db.GetExistingAccount(address)
					require.NoError(t, e)
					user := account.(vmcommon.UserAccountHandler)
					want := int64(0)
					var value *esdt.ESDigitalToken
					if family == core.Fungible {
						want = []int64{100, 20, 100}[i]
						raw, _, readErr := user.AccountDataHandler().RetrieveValue(key)
						require.NoError(t, readErr)
						value = &esdt.ESDigitalToken{}
						require.NoError(t, f.args.Marshalizer.Unmarshal(value, raw))
					} else {
						value, _, e = nft.GetESDTNFTTokenOnDestination(user, key, nonce)
						require.NoError(t, e)
					}
					if i == 0 && minted {
						want += amount
					}
					require.Equal(t, big.NewInt(want).String(), value.Value.String())
					total.Add(total, value.Value)
				}
				wantTotal := int64(0)
				if family == core.Fungible {
					wantTotal = 220
				}
				if minted {
					wantTotal += amount
				}
				require.Equal(t, big.NewInt(wantTotal), total)
				// The upstream quantity-bearing family ledger tracks local
				// liquidity in the native system account. Unique NFT metadata
				// lives on its holder; there is no parallel liquidity record.
				if family != core.Fungible && !unique && minted {
					liquidity, e := nft.GetMetaDataFromSystemAccount(key, nonce)
					require.NoError(t, e)
					require.NotNil(t, liquidity)
					require.Equal(t, total, liquidity.Value)
				}
			}
			execute := func(owner *RollbackContainment) {
				t.Helper()
				require.NoError(t, owner.Execute(func() (*vmcommon.VMOutput, error) {
					account, e := f.store.GetExistingAccount(f.source)
					if e != nil {
						return nil, e
					}
					user := account.(vmcommon.UserAccountHandler)
					out, e := builtin.ProcessBuiltinFunction(user, nil, f.input)
					if e != nil {
						return nil, e
					}
					require.Equal(t, vmcommon.Ok, out.ReturnCode)
					return out, f.store.SaveAccount(user)
				}))
			}
			check(f.store, storage, false)
			owner, err := NewRollbackContainment(f.store)
			require.NoError(t, err)
			execute(owner)
			check(f.store, storage, true)
			require.NoError(t, owner.Abort())
			rolled, err := f.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, initialRoot, rolled)
			require.Zero(t, f.store.JournalLen())
			check(f.store, storage, false)

			owner, err = NewRollbackContainment(f.store)
			require.NoError(t, err)
			execute(owner)
			roots, outputs, err := owner.Commit()
			require.NoError(t, err)
			require.Len(t, roots, 1)
			require.Len(t, outputs, 1)
			require.NotEqual(t, initialRoot, roots[0])
			require.Zero(t, f.store.JournalLen())
			check(f.store, storage, true)

			// New account and built-in owners over the same committed
			// backing store, not just retained account object references.
			args, _ := qualContainmentArgs(t, f.store.backing)
			reopened, err := state.NewAccountsDB(args)
			require.NoError(t, err)
			require.NoError(t, reopened.RecreateTrie(holders.NewDefaultRootHashesHolder(roots[0])))
			reopenedRoot, err := reopened.RootHash()
			require.NoError(t, err)
			require.Equal(t, roots[0], reopenedRoot)
			require.Zero(t, reopened.JournalLen())
			builtinArgs := f.args
			builtinArgs.Accounts = reopened
			factory, err := nativeBuiltins.NewBuiltInFunctionsCreator(builtinArgs)
			require.NoError(t, err)
			require.NoError(t, factory.CreateBuiltInFunctionContainer())
			check(reopened, factory.NFTStorageHandler().(vmcommon.ESDTNFTStorageHandler), true)
		})
	}
}
