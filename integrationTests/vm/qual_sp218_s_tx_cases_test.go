package vm

import (
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	dataTransaction "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/stretchr/testify/require"
)

// R1 and R3 at transaction level. The regulated token's transfer on the DRWA
// node, direct and relayed v3, is a failed transaction: B does not move, the
// sender's nonce advances and the fee is paid by whoever pays it natively
// (the sender; the relayer for relayed v3). The NATIVE failed transaction it
// is compared with: the same call on the node without DRWA transferring more
// than the balance - a built-in that fails at the same point (before any
// token write). Same nonces, fees and EGLD balances; B unchanged.
func TestQualSP218SRegulatedTransferAtTransactionLevelFailsLikeANativeFailure(t *testing.T) {
	for name, wrap := range map[string]func(func(uint64) *dataTransaction.Transaction) func(uint64) *dataTransaction.Transaction{
		"direct":     func(f func(uint64) *dataTransaction.Transaction) func(uint64) *dataTransaction.Transaction { return f },
		"relayed v3": qualSP218SRelayed,
	} {
		t.Run(name, func(t *testing.T) {
			w := qualSP218SWorldNew(t)
			refused := qualSP218SRun(t, w.drwa, wrap(qualSP218STransfer(qualSP218SRegulated, 10, 600_000)))
			failed := qualSP218SRun(t, w.native, wrap(qualSP218STransfer(qualSP218SRegulated, 1000, 600_000)))
			t.Logf("SP2-18 R1/R3 %s: DRWA code=%v err=%q fees=%s nonces=%v egld=%v; native failure code=%v err=%q fees=%s nonces=%v egld=%v",
				name, refused.code, refused.err, refused.fees, refused.nonces, refused.egld, failed.code, failed.err, failed.fees, failed.nonces, failed.egld)
			require.NotEqual(t, "", refused.err+refused.code.String())
			require.Equal(t, failed.code, refused.code, name)
			require.Equal(t, failed.nonces, refused.nonces, name)
			require.Equal(t, failed.fees, refused.fees, name)
			require.Equal(t, failed.egld, refused.egld, name)
			require.EqualValues(t, 100, qualSP218SToken(t, w.drwa, qualSP218SSender, qualSP218SRegulated))
			require.Zero(t, qualSP218SToken(t, w.drwa, qualSP218SReceiver, qualSP218SRegulated))
			// Control: the ordinary token's transfer applies alike on both nodes.
			a := qualSP218SRun(t, w.drwa, wrap(qualSP218STransfer(qualSP218SOrdinary, 10, 600_000)))
			b := qualSP218SRun(t, w.native, wrap(qualSP218STransfer(qualSP218SOrdinary, 10, 600_000)))
			require.Equal(t, b.code, a.code)
			require.Equal(t, b.err, a.err)
			require.Equal(t, b.fees, a.fees)
			require.EqualValues(t, 10, qualSP218SToken(t, w.drwa, qualSP218SReceiver, qualSP218SOrdinary))
			// And the refusal is the DRWA node's: on the node without DRWA the
			// same 10-unit transfer of B applies.
			native := qualSP218SRun(t, w.native, wrap(qualSP218STransfer(qualSP218SRegulated, 10, 600_000)))
			require.Empty(t, native.err, name)
			require.EqualValues(t, 10, qualSP218SToken(t, w.native, qualSP218SReceiver, qualSP218SRegulated))
		})
	}
}

func qualSP218SGuardianTx(function string, args [][]byte, gasLimit uint64, guardian []byte, relayed bool) func(uint64) *dataTransaction.Transaction {
	return func(nonce uint64) *dataTransaction.Transaction {
		call := function
		for _, a := range args {
			call += "@" + hex.EncodeToString(a)
		}
		tx := &dataTransaction.Transaction{Nonce: nonce, Value: big.NewInt(0), SndAddr: qualSP218SSender, RcvAddr: qualSP218SSender,
			GasPrice: qualSP218SGasPrice, GasLimit: gasLimit, Data: []byte(call), Version: 2}
		if guardian != nil {
			tx.GuardianAddr = guardian
			tx.Options |= dataTransaction.MaskGuardedTransaction
			tx.GuardianSignature = []byte("guardian-signature")
		}
		if relayed {
			tx.RelayerAddr, tx.RelayerSignature = qualSP218SRelayer, []byte("relayer-signature")
			tx.GasLimit += 50_000
		}
		return tx
	}
}

// G5, G6, G8 through the transaction processor: the sender holds the
// regulated token. Each step is applied to both nodes from the same state;
// return code, error, accumulated fees, nonces, EGLD balances and the
// accounts root after commit are equal on the DRWA node and the node without
// DRWA - the root equality says no DRWA record moved either.
func TestQualSP218SGuardianTransactionsAreNativeAtTransactionLevel(t *testing.T) {
	uid := []byte("synthetic-guardian-service")
	transfer := func(guardian []byte) func(uint64) *dataTransaction.Transaction {
		return func(nonce uint64) *dataTransaction.Transaction {
			tx := &dataTransaction.Transaction{Nonce: nonce, Value: big.NewInt(1), SndAddr: qualSP218SSender, RcvAddr: qualSP218SReceiver,
				GasPrice: qualSP218SGasPrice, GasLimit: 600_000, Version: 2}
			if guardian != nil {
				tx.GuardianAddr, tx.GuardianSignature = guardian, []byte("guardian-signature")
				tx.Options |= dataTransaction.MaskGuardedTransaction
			}
			return tx
		}
	}
	steps := []struct {
		name  string
		epoch uint32
		build func(uint64) *dataTransaction.Transaction
	}{
		// In this gas map every built-in costs 1, so gas below a guardian
		// operation's cost cannot be told from gas below the data cost; the
		// failed transaction here is the native argument check's (G7's gas
		// case is shown on the built-in hook, qual_sp218_s_adversarial_test.go).
		{"G8 set guardian with a missing argument (a failed transaction)", 1, qualSP218SGuardianTx(core.BuiltInFunctionSetGuardian, [][]byte{qualSP218SGuardian}, 600_000, nil, false)},
		{"G6 relayed v3 set guardian", 1, qualSP218SGuardianTx(core.BuiltInFunctionSetGuardian, [][]byte{qualSP218SGuardian, uid}, 600_000, nil, true)},
		{"G6 relayed v3 guard before activation", 1, qualSP218SGuardianTx(core.BuiltInFunctionGuardAccount, nil, 600_000, nil, true)},
		{"guard after activation", 1 + EpochGuardianDelay, qualSP218SGuardianTx(core.BuiltInFunctionGuardAccount, nil, 600_000, nil, false)},
		{"G5 guarded account's transfer without the guardian", 1 + EpochGuardianDelay, transfer(nil)},
		{"G5 guarded account's transfer with another guardian", 1 + EpochGuardianDelay, transfer(qualSP218SOther)},
		{"guarded account's transfer co-signed by its guardian", 1 + EpochGuardianDelay, transfer(qualSP218SGuardian)},
		{"G6 relayed v3 by the guardian itself", 1 + EpochGuardianDelay, func(nonce uint64) *dataTransaction.Transaction {
			tx := transfer(qualSP218SGuardian)(nonce)
			tx.RelayerAddr, tx.RelayerSignature = qualSP218SGuardian, []byte("relayer-signature")
			tx.GasLimit += 50_000
			return tx
		}},
		{"G6 relayed v3 co-signed transfer by another relayer", 1 + EpochGuardianDelay, qualSP218SRelayed(transfer(qualSP218SGuardian))},
		{"G5 regulated transfer of the guarded account co-signed by its guardian", 1 + EpochGuardianDelay, func(nonce uint64) *dataTransaction.Transaction {
			tx := qualSP218STransfer(qualSP218SRegulated, 10, 600_000)(nonce)
			tx.Version, tx.GuardianAddr, tx.GuardianSignature = 2, qualSP218SGuardian, []byte("guardian-signature")
			tx.Options |= dataTransaction.MaskGuardedTransaction
			return tx
		}},
		{"unguard co-signed", 1 + EpochGuardianDelay, qualSP218SGuardianTx(core.BuiltInFunctionUnGuardAccount, nil, 600_000, qualSP218SGuardian, false)},
	}
	w := qualSP218SWorldNew(t)
	failed, diverged := 0, false
	for _, s := range steps {
		w.epoch(s.epoch)
		got, want := qualSP218SRun(t, w.drwa, s.build), qualSP218SRun(t, w.native, s.build)
		t.Logf("SP2-18 %s: code=%v err=%q", s.name, got.code, got.err)
		if s.name == "G5 regulated transfer of the guarded account co-signed by its guardian" {
			// The one step where the nodes differ by design: B is regulated
			// on the DRWA node only. It must fail there, not move B.
			require.NotEqual(t, want.code, got.code, s.name)
			require.EqualValues(t, 100, qualSP218SToken(t, w.drwa, qualSP218SSender, qualSP218SRegulated))
			require.Equal(t, want.nonces, got.nonces, s.name)
			// From here B's balance differs by design (it moved on the node
			// without DRWA), so the accounts root is no longer compared; code,
			// error, fees, nonces and EGLD still are.
			diverged = true
			continue
		}
		require.Equal(t, want.code, got.code, s.name)
		require.Equal(t, want.err, got.err, s.name)
		require.Equal(t, want.fees, got.fees, s.name)
		require.Equal(t, want.nonces, got.nonces, s.name)
		require.Equal(t, want.egld, got.egld, s.name)
		if !diverged {
			require.Equal(t, want.root, got.root, "%s: the same accounts root", s.name)
		}
		if got.err != "" {
			failed++
		}
	}
	require.GreaterOrEqual(t, failed, 5, "the sequence exercises the native refusals")
}

// G8, the reverted block: a guardian operation applied and then reverted to
// the snapshot before it leaves the root of before, on both nodes.
func TestQualSP218SRevertedGuardianOperationLeavesNothing(t *testing.T) {
	w := qualSP218SWorldNew(t)
	w.epoch(1)
	for _, ctx := range w.both() {
		before, err := ctx.Accounts.RootHash()
		require.NoError(t, err)
		snapshot := ctx.Accounts.JournalLen()
		tx := qualSP218SGuardianTx(core.BuiltInFunctionSetGuardian, [][]byte{qualSP218SGuardian, []byte("synthetic-guardian-service")}, 600_000, nil, false)(qualSP218SNonce(t, ctx, qualSP218SSender))
		code, err := ctx.TxProcessor.ProcessTransaction(tx)
		require.NoError(t, err)
		require.Equal(t, "ok", code.String())
		require.NotZero(t, ctx.Accounts.JournalLen()-snapshot, "the operation wrote")
		require.NoError(t, ctx.Accounts.RevertToSnapshot(snapshot))
		after, err := ctx.Accounts.RootHash()
		require.NoError(t, err)
		require.Equal(t, before, after)
	}
}
