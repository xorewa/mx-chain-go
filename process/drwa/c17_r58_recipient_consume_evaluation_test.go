package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type c17RecipientConsumeFixture struct {
	f      *qualScopedFixture
	owner  *recipientPendingRecords
	effect []byte
}

// c17RecipientConsumeNew commits one PENDING recipient effect with ten
// retained synthetic units (fixture units only, no tariff) under the same
// OQ4 fixture as the Y08 ready-queue tests.
func c17RecipientConsumeNew(t *testing.T) *c17RecipientConsumeFixture {
	t.Helper()
	f := qualScopedNew(t)
	f.records.EnableOQ4DestinationExemptBudget = true // synthetic fixture only
	qualRecordPut(t, f.store, []byte(scopedDestinationExemptKey), make([]byte, 32))
	account, err := f.records.codec.state.systemAccount()
	require.NoError(t, err)
	budget, _, err := account.RetrieveValue([]byte(scopedAdmissionPrefix + "budget"))
	require.NoError(t, err)
	binary.BigEndian.PutUint64(budget, binary.BigEndian.Uint64(budget)+1)
	binary.BigEndian.PutUint64(budget[8:], binary.BigEndian.Uint64(budget[8:])+uint64(len(scopedDestinationExemptKey)+32))
	qualRecordPut(t, f.store, []byte(scopedAdmissionPrefix+"budget"), budget)
	_, err = f.store.Commit()
	require.NoError(t, err)
	boundary, err := NewRollbackContainment(f.store)
	require.NoError(t, err)
	owner := &recipientPendingRecords{codec: f.records.codec, boundary: boundary, budget: f.records,
		EnableOQ4DestinationExemptBudget: true}
	effect := f.records.codec.hasher.Compute("c17-consume-evaluation-effect")
	err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		return nil, owner.write(op, 10, recipientPendingRecord{effect: effect, envelopeHash: f.records.codec.hasher.Compute("envelope"),
			originalHash: f.records.codec.hasher.Compute("original"), source: bytes.Repeat([]byte{1}, 32),
			destination: bytes.Repeat([]byte{2}, 32), origin: SourceReceiptCoordinates{Shard: 1, Epoch: 10, Nonce: 1, Round: 1},
			gasPrice: 3, retainedUnits: 10,
			dependencies: []recipientDependency{{head: f.records.codec.hasher.Compute("c17-head"), version: 7}},
			reason:       "CLASSIFICATION", phase: recipientEffectPending})
	})
	require.NoError(t, err)
	_, err = f.store.Commit()
	require.NoError(t, err)
	return &c17RecipientConsumeFixture{f: f, owner: owner, effect: effect}
}

func (c *c17RecipientConsumeFixture) record(t *testing.T) *recipientPendingRecord {
	t.Helper()
	account, err := c.owner.codec.state.systemAccount()
	require.NoError(t, err)
	r, err := c.owner.readEffect(account, c.effect)
	require.NoError(t, err)
	return r
}

func (c *c17RecipientConsumeFixture) consume(effect []byte, units uint64, book func(*rollbackOperation, uint64, uint64) error) error {
	return c.owner.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		return nil, c.owner.consumeEvaluation(op, 10, effect, units, book)
	})
}

// C17 R58: one evaluation debits exactly the verified units of a PENDING
// effect and books exactly those units at its own gas price; a refused input
// stops before any debit or booking, each with its own cause and class.
func TestC17R58RecipientConsumeEvaluationDebitsOnlyPendingEffects(t *testing.T) {
	never := func(t *testing.T) func(*rollbackOperation, uint64, uint64) error {
		return func(*rollbackOperation, uint64, uint64) error {
			t.Fatal("a refused evaluation must not book a fee")
			return nil
		}
	}
	t.Run("success debits and books exactly the units", func(t *testing.T) {
		c := c17RecipientConsumeNew(t)
		var price, booked uint64
		require.NoError(t, c.consume(c.effect, 4, func(op *rollbackOperation, p, u uint64) error {
			require.NotNil(t, op)
			price, booked = p, u
			return nil
		}))
		require.Equal(t, uint64(3), price)
		require.Equal(t, uint64(4), booked)
		require.Equal(t, uint64(6), c.record(t).retainedUnits)
	})
	t.Run("ready queue disabled is this node's configuration", func(t *testing.T) {
		c := c17RecipientConsumeNew(t)
		c.owner.EnableOQ4DestinationExemptBudget = false
		err := c.consume(c.effect, 4, never(t))
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		require.ErrorIs(t, err, vm.ErrDRWAExecution)
		require.Contains(t, err.Error(), "recipient ready FIFO")
		c.owner.EnableOQ4DestinationExemptBudget = true
		require.Equal(t, uint64(10), c.record(t).retainedUnits)
	})
	for _, tc := range []struct {
		name  string
		units uint64
		book  bool
	}{
		{"zero units", 0, true},
		{"no fee booker", 4, false},
	} {
		t.Run(tc.name+" is this node's charge configuration", func(t *testing.T) {
			c := c17RecipientConsumeNew(t)
			var book func(*rollbackOperation, uint64, uint64) error
			if tc.book {
				book = never(t)
			}
			err := c.consume(c.effect, tc.units, book)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
			require.Contains(t, err.Error(), "recipient evaluation charge")
			require.Equal(t, uint64(10), c.record(t).retainedUnits)
		})
	}
	t.Run("unavailable system account is a local record fault", func(t *testing.T) {
		c := c17RecipientConsumeNew(t)
		real := c.owner.codec.state.accounts
		missing := core.NewGetNodeFromDBErrWithKey([]byte("system account"), errors.New("selected trie miss"), "selected accounts trie")
		err := c.owner.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			c.owner.codec.state.accounts = &c17FailingExistingAccount{AccountsAdapter: real, err: missing}
			defer func() { c.owner.codec.state.accounts = real }()
			return nil, c.owner.consumeEvaluation(op, 10, c.effect, 4, never(t))
		})
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		require.ErrorIs(t, err, vm.ErrDRWAExecution)
		require.ErrorIs(t, err, missing)
		require.Contains(t, err.Error(), "recipient evaluation account")
		require.Equal(t, uint64(10), c.record(t).retainedUnits)
	})
	t.Run("unknown effect is the deterministic record refusal", func(t *testing.T) {
		c := c17RecipientConsumeNew(t)
		err := c.consume(c.owner.codec.hasher.Compute("c17-never-queued"), 4, never(t))
		require.ErrorIs(t, err, errRecipientPendingRecord)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
		require.Equal(t, uint64(10), c.record(t).retainedUnits)
	})
	t.Run("terminal effect books nothing and keeps its units", func(t *testing.T) {
		c := c17RecipientConsumeNew(t)
		require.NoError(t, c.owner.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			// The writer admits a terminal phase only after every dependency
			// was queued and resolved; record that first, then the outcome.
			resolved := *c.record(t)
			resolved.dependencies = append([]recipientDependency(nil), resolved.dependencies...)
			resolved.dependencies[0].queued, resolved.dependencies[0].resolved = true, true
			if e := c.owner.write(op, 10, resolved); e != nil {
				return nil, e
			}
			terminal := resolved
			terminal.phase, terminal.outcomeHash = recipientEffectApplied, c.owner.codec.hasher.Compute("TEST-ONLY outcome")
			return nil, c.owner.write(op, 10, terminal)
		}))
		require.NoError(t, c.consume(c.effect, 4, never(t)), "a terminal duplicate is the exactly-once barrier")
		after := c.record(t)
		require.Equal(t, recipientEffectApplied, after.phase)
		require.Equal(t, uint64(10), after.retainedUnits)
	})
	for _, units := range []uint64{10, 11} {
		t.Run("units reaching the retained amount are exhausted", func(t *testing.T) {
			c := c17RecipientConsumeNew(t)
			err := c.consume(c.effect, units, never(t))
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
			require.ErrorIs(t, err, errRecipientPendingRecord)
			require.Contains(t, err.Error(), "recipient retained units exhausted")
			require.Equal(t, uint64(10), c.record(t).retainedUnits)
		})
	}
	t.Run("an operation already failed by a refused write books nothing", func(t *testing.T) {
		c := c17RecipientConsumeNew(t)
		err := c.owner.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			// A retained amount may only fall: this earlier write of the same
			// operation is refused and poisons every later write.
			grown := *c.record(t)
			grown.retainedUnits++
			require.ErrorIs(t, c.owner.write(op, 10, grown), errRecipientPendingRecord)
			return nil, c.owner.consumeEvaluation(op, 10, c.effect, 4, never(t))
		})
		require.ErrorIs(t, err, errRecipientPendingRecord)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
		require.Equal(t, uint64(10), c.record(t).retainedUnits)
	})
	t.Run("a refused booking rolls the debit back", func(t *testing.T) {
		c := c17RecipientConsumeNew(t)
		refused := errors.New("selected fee owner refusal")
		err := c.consume(c.effect, 4, func(*rollbackOperation, uint64, uint64) error { return refused })
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		require.ErrorIs(t, err, refused)
		require.Contains(t, err.Error(), "recipient deferred fee booking")
		require.Equal(t, uint64(10), c.record(t).retainedUnits, "the debit and the booking are one rollback operation")
	})
}

// c17FailingExistingAccount reports err (a missing trie node) for every
// account load.
type c17FailingExistingAccount struct {
	state.AccountsAdapter
	err error
}

func (a *c17FailingExistingAccount) GetExistingAccount([]byte) (vmcommon.AccountHandler, error) {
	return nil, a.err
}
