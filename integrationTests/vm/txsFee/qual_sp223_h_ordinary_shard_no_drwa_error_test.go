package txsFee

import (
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/integrationTests/vm"
	"github.com/multiversx/mx-chain-go/integrationTests/vm/txsFee/utils"
	"github.com/multiversx/mx-chain-go/state"
	drwaVM "github.com/multiversx/mx-chain-go/vm"
)

// The shard-side counterpart of the metachain test in factory/processing
// (TestQualSP223OrdinaryMetachainNodeNeverReturnsTheDRWAExecutionError). The
// smart-contract processors return an error that is vm.ErrDRWAExecution as an
// error instead of a failed transaction; on a node that does not enforce DRWA
// nothing may produce it.
//
// The world is upstream's own: its prepared transaction processor with the
// WASM host, the built-in functions and the blockchain hook, as its fee tests
// build it - no DRWA configuration. On it: an account with a balance and a
// real fungible token, a second account, and a REAL deployed contract (the
// counter of upstream's test data). Transactions of every kind this route
// has - a contract call that succeeds, calls of functions the contract does
// not have (the reserved DRWA names among them), a deploy of corrupt code, a
// token transfer that succeeds, one over the balance, a transfer with
// execution on the contract, built-in functions without their role, the
// reserved DRWA names as data to a plain account and to the ESDT system
// contract's address, a multi-transfer with a malformed argument list.
// For each: whatever the processor answers, it is never an error that is
// vm.ErrDRWAExecution. Some of them succeed and some fail as upstream's do;
// the test does not compare with upstream, it only excludes that error.
func TestQualSP223OrdinaryShardNodeNeverReturnsTheDRWAExecutionError(t *testing.T) {
	testContext, err := vm.CreatePreparedTxProcessorWithVMs(config.EnableEpochs{}, 1)
	require.NoError(t, err)
	defer testContext.Close()

	sender, other := []byte("12345678901234567890123456789012"), []byte("12345678901234567890123456789022")
	token := []byte("miiutoken")
	utils.CreateAccountWithESDTBalance(t, testContext.Accounts, sender, big.NewInt(1_000_000_000), token, 0, big.NewInt(1_000_000), uint32(core.Fungible))
	contract, _ := utils.DoDeployNoChecks(t, testContext, "../wasm/testdata/counter/output/counter.wasm")

	nonce := func() uint64 {
		account, loadErr := testContext.Accounts.LoadAccount(sender)
		require.NoError(t, loadErr)
		return account.(state.UserAccountHandler).GetNonce()
	}
	hexOf := func(b []byte) string { return hex.EncodeToString(b) }
	amount := func(n int64) string { return hexOf(big.NewInt(n).Bytes()) }
	cases := []struct {
		name     string
		receiver []byte
		value    int64
		data     string
	}{
		{"a contract call that succeeds", contract, 0, "increment"},
		{"a function the contract does not have", contract, 0, "noSuchFunction@01"},
		{"a reserved DRWA name on a contract", contract, 0, "DRWARegisterToken@01@02"},
		{"another reserved DRWA name on a contract", contract, 0, "DRWAActivate@01@02@03"},
		{"a contract call with value", contract, 5, "increment"},
		{"a deploy of corrupt code", vm.CreateEmptyAddress(), 0, "00ff00ff@0500@0100"},
		{"a token transfer", other, 0, "ESDTTransfer@" + hexOf(token) + "@" + amount(100)},
		{"a token transfer over the balance", other, 0, "ESDTTransfer@" + hexOf(token) + "@" + amount(9_000_000)},
		{"a transfer of a token the sender does not hold", other, 0, "ESDTTransfer@" + hexOf([]byte("NOTOKEN-abcdef")) + "@" + amount(1)},
		{"a token transfer with execution on the contract", contract, 0, "ESDTTransfer@" + hexOf(token) + "@" + amount(10) + "@" + hexOf([]byte("increment"))},
		{"a token transfer with execution of a missing function", contract, 0, "ESDTTransfer@" + hexOf(token) + "@" + amount(10) + "@" + hexOf([]byte("noSuchFunction"))},
		{"a local mint without the role", sender, 0, "ESDTLocalMint@" + hexOf(token) + "@" + amount(10)},
		{"a local burn without the role", sender, 0, "ESDTLocalBurn@" + hexOf(token) + "@" + amount(10)},
		{"an NFT creation without the role", sender, 0, "ESDTNFTCreate@" + hexOf(token) + "@01@" + hexOf([]byte("name")) + "@00@00@00@" + hexOf([]byte("uri"))},
		{"a multi-transfer with a malformed list", sender, 0, "MultiESDTNFTTransfer@" + hexOf(other) + "@02@" + hexOf(token)},
		{"a reserved DRWA name as data to a plain account", other, 1, "DRWARegisterToken@01@02"},
		{"a reserved DRWA name to the ESDT system contract's address", core.ESDTSCAddress, 0, "DRWARegisterBootstrapIntent@01@02"},
		{"an issue sent to the ESDT system contract's address", core.ESDTSCAddress, 0, "issue@01"},
		{"a key-value save", sender, 0, "SaveKeyValue@6b6579@76616c"},
	}
	succeeded, failed, refused := 0, 0, 0
	for _, c := range cases {
		tx := vm.CreateTransaction(nonce(), big.NewInt(c.value), sender, c.receiver, gasPrice, 500_000, []byte(c.data))
		code, processErr := testContext.TxProcessor.ProcessTransaction(tx)
		require.NotErrorIs(t, processErr, drwaVM.ErrDRWAExecution, c.name)
		switch {
		case processErr != nil:
			refused++
		case code == 0:
			succeeded++
		default:
			failed++
		}
		t.Logf("SP2-23_ORDINARY_SHARD %-58s code=%v err=%v", c.name, code, processErr)
		for _, result := range testContext.GetIntermediateTransactions(t) {
			require.NotContains(t, string(result.GetData()), drwaVM.ErrDRWAExecution.Error(), c.name)
		}
		testContext.CleanIntermediateTransactions(t)
	}
	t.Logf("SP2-23_ORDINARY_SHARD %d transactions: %d succeeded, %d failed, %d refused with an ordinary error", len(cases), succeeded, failed, refused)
	// The world is not inert: something of each kind happened.
	require.NotZero(t, succeeded)
	require.NotZero(t, failed+refused)
}
