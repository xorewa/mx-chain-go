package vm

import (
	"encoding/hex"
	"math/big"
	"sort"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	dataTransaction "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/integrationTests"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/vm"
)

// SP2-68, Part A L6357-6365 item 17, SQ P17 "raw/public bypass denials":
// every public token built-in as a RAW transaction on the execution-shard
// transaction world of qual_sp218_s_tx_world_test.go (real transaction and
// SC processors, real built-ins, real VMs; DRWA admission on the hook),
// direct and inside each wrapper a user can choose: relayed v1, relayed v2,
// relayed v3 and a guarded transaction of a natively guarded account. Relayed v1/v2 are enabled here
// (RelayedTransactionsV1V2DisableEpoch beyond the test) so their inner
// transaction really runs. For the regulated token: the transaction is an
// ordinary outcome, never the fatal class (owner rule 77 A), and the token
// moves nowhere (every holder's balance key unchanged). The same transaction
// naming the ordinary token gives the node without DRWA's outcome exactly:
// code, error, fees, nonces, EGLD and the committed accounts root.

func qualSP268Tx(t *testing.T, drwaOn bool) *VMTestContext {
	t.Helper()
	return qualSP218STxEpochs(t, drwaOn, nil, config.EnableEpochs{RelayedTransactionsV1V2DisableEpoch: 1000}, nil)
}

func qualSP268World(t *testing.T) *qualSP218SWorld {
	t.Helper()
	w := &qualSP218SWorld{drwa: qualSP268Tx(t, true), native: qualSP268Tx(t, false)}
	qualSP218SWorldSeed(t, w)
	// The sender also holds the native local supply roles of both tokens.
	for _, ctx := range w.both() {
		account, err := ctx.Accounts.LoadAccount(qualSP218SSender)
		require.NoError(t, err)
		for _, token := range []string{qualSP218SRegulated, qualSP218SOrdinary} {
			roles, err := integrationtests.TestMarshalizer.Marshal(&esdt.ESDTRoles{Roles: [][]byte{[]byte(core.ESDTRoleLocalMint), []byte(core.ESDTRoleLocalBurn)}})
			require.NoError(t, err)
			require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue([]byte(core.ProtectedKeyPrefix+core.ESDTRoleIdentifier+core.ESDTKeyIdentifier+token), roles))
		}
		require.NoError(t, ctx.Accounts.SaveAccount(account))
		_, err = ctx.Accounts.Commit()
		require.NoError(t, err)
	}
	return w
}

// qualSP268Guard makes the sender a guarded account on both nodes with the
// native operations (SetGuardian, the activation delay, GuardAccount), as
// SP2-18's G5 sequence does.
func qualSP268Guard(t *testing.T, w *qualSP218SWorld) {
	t.Helper()
	uid := []byte("synthetic-guardian-service")
	w.epoch(1)
	for _, ctx := range w.both() {
		out := qualSP218SRun(t, ctx, qualSP218SGuardianTx(core.BuiltInFunctionSetGuardian, [][]byte{qualSP218SGuardian, uid}, 600_000, nil, false))
		require.Equal(t, vmcommon.Ok, out.code, out.err)
	}
	w.epoch(1 + EpochGuardianDelay)
	for _, ctx := range w.both() {
		out := qualSP218SRun(t, ctx, qualSP218SGuardianTx(core.BuiltInFunctionGuardAccount, nil, 600_000, nil, false))
		require.Equal(t, vmcommon.Ok, out.code, out.err)
	}
}

func qualSP268BuiltinData(function, token string) (toSelf bool, data string) {
	h := func(b []byte) string { return hex.EncodeToString(b) }
	id, ten, nonce := h([]byte(token)), h(big.NewInt(10).Bytes()), "01"
	join := func(parts ...string) string { return strings.Join(append([]string{function}, parts...), "@") }
	switch function {
	case core.BuiltInFunctionESDTTransfer:
		return false, join(id, ten)
	case core.BuiltInFunctionESDTNFTTransfer:
		return true, join(id, nonce, ten, h(qualSP218SReceiver))
	case core.BuiltInFunctionMultiESDTNFTTransfer:
		return true, join(h(qualSP218SReceiver), "01", id, "", ten)
	case core.BuiltInFunctionESDTNFTCreate, core.ESDTMetaDataRecreate, core.ESDTMetaDataUpdate:
		return true, join(id, ten, h([]byte("name")), h(big.NewInt(100).Bytes()), h([]byte("hash")), h([]byte("attributes")), h([]byte("uri")))
	case core.BuiltInFunctionESDTNFTAddQuantity, core.BuiltInFunctionESDTNFTBurn:
		return true, join(id, nonce, ten)
	case core.BuiltInFunctionESDTNFTUpdateAttributes, core.BuiltInFunctionESDTNFTAddURI, core.ESDTSetNewURIs, core.ESDTModifyRoyalties:
		return true, join(id, nonce, h([]byte("value")))
	case core.ESDTModifyCreator:
		return true, join(id, nonce)
	case core.BuiltInFunctionESDTNFTCreateRoleTransfer, vmcommon.BuiltInFunctionESDTTransferRoleAddAddress, vmcommon.BuiltInFunctionESDTTransferRoleDeleteAddress:
		return true, join(id, h(qualSP218SReceiver))
	case core.BuiltInFunctionSetESDTRole, core.BuiltInFunctionUnSetESDTRole:
		return true, join(id, h([]byte(core.ESDTRoleLocalMint)))
	case vmcommon.ESDTDeleteMetadata:
		return true, join(id, "01", "01", "02")
	case vmcommon.ESDTAddMetadata:
		return true, join(id, "01", h([]byte("metadata")))
	case core.ESDTSetTokenType:
		return true, join(id, h([]byte(core.FungibleESDT)))
	case core.BuiltInFunctionESDTLocalMint, core.BuiltInFunctionESDTLocalBurn, core.BuiltInFunctionESDTBurn:
		return true, join(id, ten)
	}
	return true, join(id)
}

type qualSP268Wrapper func(ctx *VMTestContext, inner *dataTransaction.Transaction, relayerNonce uint64) *dataTransaction.Transaction

var qualSP268Wrappers = map[string]qualSP268Wrapper{
	"direct": func(_ *VMTestContext, inner *dataTransaction.Transaction, _ uint64) *dataTransaction.Transaction {
		return inner
	},
	"relayed_v3": func(_ *VMTestContext, inner *dataTransaction.Transaction, _ uint64) *dataTransaction.Transaction {
		inner.RelayerAddr, inner.RelayerSignature = qualSP218SRelayer, []byte("relayer-signature")
		inner.GasLimit += 50_000
		return inner
	},
	"guarded": func(_ *VMTestContext, inner *dataTransaction.Transaction, _ uint64) *dataTransaction.Transaction {
		inner.Version, inner.Options = 2, dataTransaction.MaskGuardedTransaction
		inner.GuardianAddr, inner.GuardianSignature = qualSP218SGuardian, []byte("guardian-signature")
		return inner
	},
	"relayed_v1": func(ctx *VMTestContext, inner *dataTransaction.Transaction, relayerNonce uint64) *dataTransaction.Transaction {
		outer := &dataTransaction.Transaction{Nonce: relayerNonce, Value: big.NewInt(0), SndAddr: qualSP218SRelayer, RcvAddr: inner.SndAddr,
			GasPrice: qualSP218SGasPrice, Data: integrationTests.PrepareRelayedTxDataV1(inner)}
		// The native rule: the inner gas limit is exactly what the outer
		// limit leaves after the outer transaction's own data cost.
		outer.GasLimit = inner.GasLimit + ctx.EconomicsData.ComputeGasLimit(outer)
		return outer
	},
	"relayed_v2": func(_ *VMTestContext, inner *dataTransaction.Transaction, relayerNonce uint64) *dataTransaction.Transaction {
		inner.GasLimit, inner.GasPrice = 0, 0
		return &dataTransaction.Transaction{Nonce: relayerNonce, Value: big.NewInt(0), SndAddr: qualSP218SRelayer, RcvAddr: inner.SndAddr,
			GasPrice: qualSP218SGasPrice, GasLimit: 2_000_000, Data: integrationTests.PrepareRelayedTxDataV2(inner)}
	},
}

func qualSP268TxOf(ctx *VMTestContext, t *testing.T, wrapper qualSP268Wrapper, function, token string) *dataTransaction.Transaction {
	toSelf, data := qualSP268BuiltinData(function, token)
	receiver := qualSP218SReceiver
	if toSelf {
		receiver = qualSP218SSender
	}
	inner := &dataTransaction.Transaction{Nonce: qualSP218SNonce(t, ctx, qualSP218SSender), Value: big.NewInt(0), SndAddr: qualSP218SSender,
		RcvAddr: receiver, GasPrice: qualSP218SGasPrice, GasLimit: 1_000_000, Data: []byte(data)}
	return wrapper(ctx, inner, qualSP218SNonce(t, ctx, qualSP218SRelayer))
}

func qualSP268RunTx(t *testing.T, ctx *VMTestContext, tx *dataTransaction.Transaction) qualSP218SOutcome {
	t.Helper()
	return qualSP218SRun(t, ctx, func(uint64) *dataTransaction.Transaction { return tx })
}

func qualSP268Holdings(t *testing.T, ctx *VMTestContext, token string) [5]int64 {
	t.Helper()
	var out [5]int64
	for i, address := range [][]byte{qualSP218SSender, qualSP218SReceiver, qualSP218SRelayer, qualSP218SGuardian, qualSP218SOther} {
		out[i] = qualSP218SToken(t, ctx, address, token)
	}
	return out
}

func TestQualSP268RawAndWrappedBuiltinsLeaveTheRegulatedTokenUntouched(t *testing.T) {
	probe := qualSP268Tx(t, true)
	accountOnly := map[string]bool{core.BuiltInFunctionClaimDeveloperRewards: true, core.BuiltInFunctionChangeOwnerAddress: true,
		core.BuiltInFunctionSetUserName: true, "DeleteUserName": true, core.BuiltInFunctionSaveKeyValue: true,
		core.BuiltInFunctionSetGuardian: true, core.BuiltInFunctionGuardAccount: true, core.BuiltInFunctionUnGuardAccount: true,
		core.BuiltInFunctionMigrateDataTrie: true}
	var names []string
	for name := range probe.BlockchainHook.(interface {
		GetBuiltinFunctionsContainer() vmcommon.BuiltInFunctionContainer
	}).GetBuiltinFunctionsContainer().Keys() {
		if !accountOnly[name] {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	require.Len(t, names, 33)
	wrappers := make([]string, 0, len(qualSP268Wrappers))
	for name := range qualSP268Wrappers {
		wrappers = append(wrappers, name)
	}
	sort.Strings(wrappers)

	nativeMoves, ordinaryApplied, cases := 0, 0, 0
	moved := map[string][]string{}
	for _, function := range names {
		for _, wrapperName := range wrappers {
			wrapper := qualSP268Wrappers[wrapperName]
			t.Run(function+"/"+wrapperName, func(t *testing.T) {
				cases++
				w := qualSP268World(t)
				if wrapperName == "guarded" {
					qualSP268Guard(t, w)
				}
				before := qualSP268Holdings(t, w.drwa, qualSP218SRegulated)
				refused := qualSP268RunTx(t, w.drwa, qualSP268TxOf(w.drwa, t, wrapper, function, qualSP218SRegulated))
				require.NotContains(t, refused.err, vm.ErrDRWAExecution.Error(), "owner rule 77 A")
				require.NotContains(t, refused.err, "DRWA system operation refused")
				require.NotContains(t, refused.err, "DRWA native operation refused")
				require.Equal(t, before, qualSP268Holdings(t, w.drwa, qualSP218SRegulated), "the regulated token moves nowhere")
				account, err := w.drwa.Accounts.LoadAccount(core.SystemAccountAddress)
				require.NoError(t, err)
				if root := account.(state.UserAccountHandler).GetRootHash(); len(root) != 0 {
					value, _, retrieveErr := account.(state.UserAccountHandler).RetrieveValue([]byte(core.ProtectedKeyPrefix + core.ESDTKeyIdentifier + qualSP218SRegulated))
					require.NoError(t, retrieveErr)
					require.Empty(t, value, "no global setting or metadata written for the token")
				}

				nativeBefore := qualSP268Holdings(t, w.native, qualSP218SRegulated)
				nativeOutcome := qualSP268RunTx(t, w.native, qualSP268TxOf(w.native, t, wrapper, function, qualSP218SRegulated))
				if function == core.BuiltInFunctionESDTTransfer {
					t.Logf("SP2-68 tx %s/%s: DRWA code=%v err=%q; native code=%v err=%q", function, wrapperName, refused.code, refused.err, nativeOutcome.code, nativeOutcome.err)
				}
				if nativeBefore != qualSP268Holdings(t, w.native, qualSP218SRegulated) {
					nativeMoves++
					moved[wrapperName] = append(moved[wrapperName], function)
				}

				// The ordinary twin, from a fresh equal pre-state on both nodes.
				o := qualSP268World(t)
				if wrapperName == "guarded" {
					qualSP268Guard(t, o)
				}
				expected := qualSP268RunTx(t, o.native, qualSP268TxOf(o.native, t, wrapper, function, qualSP218SOrdinary))
				actual := qualSP268RunTx(t, o.drwa, qualSP268TxOf(o.drwa, t, wrapper, function, qualSP218SOrdinary))
				require.Equal(t, expected, actual, "the ordinary transaction is the native one")
				if qualSP268Holdings(t, o.drwa, qualSP218SOrdinary) != [5]int64{100} {
					ordinaryApplied++
				}
			})
		}
	}
	t.Logf("SP2-68 tx: %d raw/wrapped regulated transactions moved nothing; on the node without DRWA %d of them move the token; %d ordinary twins changed a holding",
		cases, nativeMoves, ordinaryApplied)
	t.Logf("SP2-68 tx: moved natively, by wrapper: %v", moved)
	require.Positive(t, nativeMoves, "the refusal is DRWA's: natively some of these move the token")
	for _, wrapperName := range wrappers {
		for _, function := range []string{core.BuiltInFunctionESDTTransfer, core.BuiltInFunctionESDTLocalMint, core.BuiltInFunctionESDTLocalBurn} {
			require.Contains(t, moved[wrapperName], function, "%s really executes its inner call natively", wrapperName)
		}
	}
	require.Positive(t, ordinaryApplied, "the ordinary control really applies")
}
