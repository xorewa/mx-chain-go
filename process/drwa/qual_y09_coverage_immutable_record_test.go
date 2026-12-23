package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type y09RecordFaultAccounts struct {
	state.AccountsAdapter
	getCalls, failGetAt                  int
	getErr, saveValueErr, saveAccountErr error
}

func (a *y09RecordFaultAccounts) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	a.getCalls++
	if a.getCalls == a.failGetAt {
		return nil, a.getErr
	}
	account, err := a.AccountsAdapter.GetExistingAccount(address)
	if err != nil || a.saveValueErr == nil {
		return account, err
	}
	return &y09RecordFaultUser{UserAccountHandler: account.(state.UserAccountHandler), err: a.saveValueErr}, nil
}

func (a *y09RecordFaultAccounts) SaveAccount(account vmcommon.AccountHandler) error {
	if a.saveAccountErr != nil {
		return a.saveAccountErr
	}
	return a.AccountsAdapter.SaveAccount(account)
}

type y09RecordFaultUser struct {
	state.UserAccountHandler
	err error
}

func (a *y09RecordFaultUser) SaveKeyValue([]byte, []byte) error { return a.err }

func TestQualY09ImmutableHolderRecordFaultsRollback(t *testing.T) {
	x, ctx := newClaudeProfileLinkWorld(t)
	defer x.c.clock.End(ctx)
	c, f := x.c, x.c.n.imp
	_, err := c.n.store.Commit()
	require.NoError(t, err)
	root, journal := qualSP224State(t, c.n.store)
	key, err := c.codec.holderProfileBindingKey(bytes.Repeat([]byte{0x99}, 32))
	require.NoError(t, err)
	for _, tc := range []struct {
		name                   string
		failGetAt              int
		saveValue, saveAccount bool
	}{
		{"record absence read", 1, false, false},
		{"system account reload", 2, false, false},
		{"key write", 0, true, false},
		{"account save", 0, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			failure := vm.DRWALocalRecordFault(tc.name, errors.New("synthetic store failure"))
			faults := &y09RecordFaultAccounts{AccountsAdapter: c.n.store, failGetAt: tc.failGetAt, getErr: failure}
			if tc.saveValue {
				faults.saveValueErr = failure
			}
			if tc.saveAccount {
				faults.saveAccountErr = failure
			}
			admissionStore, recordsStore := c.a.codec.state.accounts, f.records.codec.state.accounts
			c.a.codec.state.accounts, f.records.codec.state.accounts = faults, faults
			boundary, e := NewRollbackContainment(c.n.store)
			require.NoError(t, e)
			e = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				return nil, op.withWrite(boundary, c.n.store, func() error {
					return writeImmutableHolderRecord(f, c.a, key, x.link)
				})
			})
			c.a.codec.state.accounts, f.records.codec.state.accounts = admissionStore, recordsStore
			require.ErrorIs(t, e, failure)
			after, at := qualSP224State(t, c.n.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, at)
		})
	}
}
