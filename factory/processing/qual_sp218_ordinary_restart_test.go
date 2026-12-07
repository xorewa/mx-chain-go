package processing

import (
	"bytes"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Compare ordinary transactions with the classification owner absent, and
// installed, after a cold account-store reopen and factory reconstruction.
// This is the local native consumer interface, not network activation.
func TestQualSP218OrdinaryInstalledColdRestart(t *testing.T) {
	type accountState struct {
		present bool
		balance *big.Int
		nonce   uint64
	}
	readAccount := func(db *state.AccountsDB, address []byte) accountState {
		t.Helper()
		a, err := db.GetExistingAccount(address)
		if err != nil {
			require.ErrorIs(t, err, state.ErrAccNotFound)
			return accountState{}
		}
		user, ok := a.(state.UserAccountHandler)
		require.True(t, ok)
		return accountState{present: true, balance: new(big.Int).Set(user.GetBalance()), nonce: user.GetNonce()}
	}
	type observed struct {
		issueResults, results              []data.TransactionHandler
		issueLogs, logs                    []*vmcommon.LogEntry
		beforeView, view                   *vmcommon.VMOutput
		initial, before, root              []byte
		issuerAfterIssue, issuerAfterPause accountState
		esdtAfterIssue, esdtAfterPause     accountState
	}
	run := func(enabled, restart, reopenedEnabled bool) observed {
		t.Helper()
		path := filepath.Join(t.TempDir(), "state")
		open := func(root []byte) *state.AccountsDB {
			store := integrationtests.CreateStorer(path)
			require.NotNil(t, store)
			db := integrationtests.CreateAccountsDB(store, &enableEpochsHandlerMock.EnableEpochsHandlerStub{})
			require.NotNil(t, db)
			if root != nil {
				require.NoError(t, db.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
			}
			return db
		}
		closeStore := func(db *state.AccountsDB, root []byte) {
			view, err := db.GetTrie(root)
			require.NoError(t, err)
			manager := view.GetStorageManager()
			require.NoError(t, view.Close())
			require.NoError(t, db.Close())
			require.NoError(t, manager.Close())
		}
		db := open(nil)
		records, retainedBytes, perEpoch := qualSP225NodeBudget()
		qualSP225PopulateGenesisStore(t, db, records, retainedBytes, perEpoch, qualSP225Regulated)
		initial, err := db.RootHash()
		require.NoError(t, err)
		node := qualLanetP43MetaNodeOver(t, enabled, db)
		begin := func() {
			if enabled {
				require.NotNil(t, node.owner)
				require.NoError(t, node.owner.BeginExecution())
			} else {
				require.Nil(t, node.owner)
			}
		}
		commit := func() []byte {
			root, err := db.Commit()
			require.NoError(t, err)
			if enabled {
				_, err = node.peer.Commit()
				require.NoError(t, err)
				require.NoError(t, node.owner.Committed())
			}
			return bytes.Clone(root)
		}
		begin()
		send, out := qualLanetP43MetaTxs(t, node)
		issue := qualSP225ESDTCall("issue", []byte("OrdinaryToken"), []byte("ORDCOLD"), big.NewInt(1000).Bytes(), []byte{2}, []byte("canPause"), []byte("true"))
		issue.CallValue = big.NewInt(1000)
		code, err := send(qualLanetP43TxOf(issue, 0))
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
		token := qualLanetP43TokenFromLogs(out.logs, "issue")
		require.NotEmpty(t, token)
		issueResults, issueLogs := out.results, out.logs
		before := commit()
		require.NotEqual(t, initial, before)
		// The sender is ordinarily owned by an execution shard, not this metachain.
		// Distinguish an absent local account from a zero-valued one.
		issuerAfterIssue := readAccount(db, issue.CallerAddr)
		esdtAfterIssue := readAccount(db, issue.RecipientAddr)
		require.True(t, esdtAfterIssue.present)
		beforeView, err := node.system.RunSmartContractCall(qualSP225ESDTCall("getTokenProperties", []byte(token)))
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, beforeView.ReturnCode)
		if restart {
			oldFactory := node.pcf
			require.NoError(t, node.hook.Close())
			closeStore(db, before)
			db = open(before)
			actual, err := db.RootHash()
			require.NoError(t, err)
			require.Equal(t, before, actual)
			enabled = reopenedEnabled
			node = qualLanetP43MetaNodeOver(t, enabled, db)
			require.NotSame(t, oldFactory, node.pcf)
			view, err := node.system.RunSmartContractCall(qualSP225ESDTCall("getTokenProperties", []byte(token)))
			require.NoError(t, err)
			require.Equal(t, beforeView, view)
		}
		begin()
		send, out = qualLanetP43MetaTxs(t, node)
		account, err := db.LoadAccount(issue.CallerAddr)
		require.NoError(t, err)
		code, err = send(qualLanetP43TxOf(qualSP225ESDTCall("pause", []byte(token)), account.GetNonce()))
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
		require.NotEmpty(t, out.logs)
		final := commit()
		require.NotEqual(t, before, final)
		view, err := node.system.RunSmartContractCall(qualSP225ESDTCall("getTokenProperties", []byte(token)))
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, view.ReturnCode)
		require.NotEqual(t, beforeView, view)
		issuerAfterPause := readAccount(db, issue.CallerAddr)
		esdtAfterPause := readAccount(db, issue.RecipientAddr)
		require.True(t, esdtAfterPause.present)
		obs := observed{issuerAfterIssue: issuerAfterIssue, issuerAfterPause: issuerAfterPause, esdtAfterIssue: esdtAfterIssue, esdtAfterPause: esdtAfterPause, issueResults: issueResults, issueLogs: issueLogs, results: out.results, logs: out.logs, beforeView: beforeView, view: view, initial: initial, before: before, root: final}
		require.NoError(t, node.hook.Close())
		closeStore(db, final)
		return obs
	}
	want := run(false, false, false)
	require.Equal(t, want, run(false, true, false), "ordinary restart is equivalent to uninterrupted native operation")
	require.Equal(t, want, run(true, true, true), "ordinary restart with installed classification preserves results, logs and state")
	require.Equal(t, want, run(true, false, true), "ordinary uninterrupted installed classification preserves results, logs and state")
	require.Equal(t, want, run(false, true, true), "ordinary operation survives cold reconstruction with classification installed")
	require.Equal(t, want, run(true, true, false), "ordinary operation survives cold reconstruction without classification")
}
