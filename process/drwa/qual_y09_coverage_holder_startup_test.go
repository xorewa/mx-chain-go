package drwa

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/keyValStorage"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type y09StartupAccounts struct {
	state.AccountsAdapter
	account vmcommon.AccountHandler
	err     error
}

func (a *y09StartupAccounts) GetExistingAccount([]byte) (vmcommon.AccountHandler, error) {
	return a.account, a.err
}

type y09StartupUser struct {
	state.UserAccountHandler
	address, root             []byte
	changeAddress, changeRoot bool
	leavesErr, iteratorErr    error
	malformedThenOther        bool
}

func (a *y09StartupUser) AddressBytes() []byte {
	if a.changeAddress {
		return a.address
	}
	return a.UserAccountHandler.AddressBytes()
}

func (a *y09StartupUser) GetRootHash() []byte {
	if a.changeRoot {
		return a.root
	}
	return a.UserAccountHandler.GetRootHash()
}

func (a *y09StartupUser) GetAllLeaves(channels *common.TrieIteratorChannels, ctx context.Context) error {
	if a.leavesErr != nil {
		return a.leavesErr
	}
	if a.iteratorErr != nil {
		channels.ErrChan.WriteInChanNonBlocking(a.iteratorErr)
		close(channels.LeavesChan)
		return nil
	}
	if a.malformedThenOther {
		channels.LeavesChan <- keyValStorage.NewKeyValStorage(append([]byte(pendingFinalPrefix+"final@"), 0xff), []byte("bad"))
		channels.LeavesChan <- keyValStorage.NewKeyValStorage([]byte("ordinary after malformed"), []byte("ordinary"))
		close(channels.LeavesChan)
		return nil
	}
	return a.UserAccountHandler.GetAllLeaves(channels, ctx)
}

func TestQualY09HolderStartupScanAccountReadOutcomes(t *testing.T) {
	c := newClaudeHolderWorld(t, 0, true)
	_, _, _, b, ctx := c.firstFinal(HolderEligibilityDecision)
	c.clock.End(ctx)
	c.n.commit(b)
	account, err := c.n.store.GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	saved := c.n.imp.args.Accounts
	defer func() { c.n.imp.args.Accounts = saved }()
	set := func(account vmcommon.AccountHandler, err error) {
		c.n.imp.args.Accounts = &y09StartupAccounts{AccountsAdapter: saved, account: account, err: err}
	}
	set(nil, state.ErrAccNotFound)
	require.NoError(t, c.n.imp.verifyHolderStoreRecords(), "no system account has no holder head")
	readFailure := errors.New("account store unavailable")
	set(nil, readFailure)
	require.ErrorIs(t, c.n.imp.verifyHolderStoreRecords(), readFailure)
	set(&y09StartupUser{UserAccountHandler: user, changeAddress: true, address: []byte("other")}, nil)
	require.ErrorIs(t, c.n.imp.verifyHolderStoreRecords(), errHolderStartupScan)
	set(&y09StartupUser{UserAccountHandler: user, changeRoot: true}, nil)
	require.NoError(t, c.n.imp.verifyHolderStoreRecords(), "an empty data trie has no holder head")
	leavesFailure := errors.New("leaf traversal failed")
	set(&y09StartupUser{UserAccountHandler: user, leavesErr: leavesFailure}, nil)
	require.ErrorIs(t, c.n.imp.verifyHolderStoreRecords(), leavesFailure)
	iteratorFailure := errors.New("leaf iterator failed")
	set(&y09StartupUser{UserAccountHandler: user, iteratorErr: iteratorFailure}, nil)
	require.ErrorIs(t, c.n.imp.verifyHolderStoreRecords(), iteratorFailure)
	set(&y09StartupUser{UserAccountHandler: user, malformedThenOther: true}, nil)
	require.ErrorIs(t, c.n.imp.verifyHolderStoreRecords(), errHolderStartupScan,
		"a malformed protected key refuses while the producer channel is drained")
}

// A non-holder FINAL record belongs to another protected class; a malformed
// FINAL key is a damaged store and must fail before the first block executes.
func TestQualY09HolderStartupScanSeparatesOtherHeadsFromCorruption(t *testing.T) {
	for _, tc := range []struct {
		name      string
		key       func(*testing.T, *claudeHolderWorld) []byte
		wantError bool
	}{
		{
			name: "other protected final class",
			key: func(t *testing.T, c *claudeHolderWorld) []byte {
				key, err := (&pendingFinalRecords{codec: c.a.codec}).key("final", []byte("other-class"))
				require.NoError(t, err)
				return key
			},
		},
		{
			name: "malformed final key",
			key: func(_ *testing.T, _ *claudeHolderWorld) []byte {
				return append([]byte(pendingFinalPrefix+"final@"), bytes.Repeat([]byte{0xff}, 7)...)
			},
			wantError: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newClaudeHolderWorld(t, 0, true)
			req, _, _, b, ctx := c.firstFinal(HolderEligibilityDecision)
			require.NotEmpty(t, req.Holder)
			c.clock.End(ctx)
			c.n.commit(b)
			qualRecordPut(t, c.n.store, tc.key(t, c), []byte("unrelated stored value"))
			_, err := c.n.store.Commit()
			require.NoError(t, err)
			c.n.imp.holderStoreChecked = false
			err = c.n.imp.checkHolderStoreAtStartup()
			if tc.wantError {
				require.ErrorIs(t, err, errHolderStartupScan)
				require.False(t, c.n.imp.holderStoreChecked)
			} else {
				require.NoError(t, err)
				require.True(t, c.n.imp.holderStoreChecked)
			}
		})
	}
}
