package processing

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/drwaBuilders"
	"github.com/multiversx/mx-chain-go/vm"
)

// SP2-18, the adversarial half (case list CASE_LIST.md, dca0d106...), group I:
// no issuer-level DRWA flag or inherited compliance state (Part A L6182-6183).
// The world is Lane E's corrected registering metachain
// (qualSP238RegisteringNew, factory-built, real transaction processing); it is
// reused, not edited. The same issuer issues the ordinary token A, registers
// the regulated token B (DRWARegisterBootstrapIntent, DRWARegisterToken), and
// issues the ordinary token C.

func qualSP218SIssue(name, ticker string) string {
	return strings.Join([]string{"issue", hex.EncodeToString([]byte(name)), hex.EncodeToString([]byte(ticker)), "64", "0a"}, "@")
}

func qualSP218SIssued(t *testing.T, seen []string, prefix string) string {
	t.Helper()
	id := ""
	for _, line := range seen {
		require.False(t, strings.HasPrefix(line, "signalError|"), "%q", line)
		if strings.HasPrefix(line, "upgradeProperties|") {
			id = strings.Split(line, "|")[1]
		}
	}
	require.True(t, strings.HasPrefix(id, prefix+"-"), "%q", seen)
	return id
}

func qualSP218SRegister(t *testing.T, r *qualSP238Registering) string {
	t.Helper()
	_, err, seen := r.send(0, r.intentCall())
	require.NoError(t, err)
	for _, line := range seen {
		require.False(t, strings.HasPrefix(line, "signalError|"), "%q", line)
	}
	_, err, seen = r.send(1000, r.registrationCall())
	require.NoError(t, err)
	return qualSP218SIssued(t, seen, "TOKEN")
}

// The outcome lines of a transaction with what differs only by identity
// removed: the transaction hash and a generated token identifier.
func qualSP218SNormalized(seen []string, ids ...string) []string {
	out := make([]string, 0, len(seen))
	for _, line := range seen {
		if strings.HasPrefix(line, "completedTxEvent|") || strings.HasPrefix(line, "signalError|") {
			parts := strings.Split(line, "|")
			line = parts[0] + "|TX"
			if len(parts) > 2 {
				line += "|" + strings.Join(parts[2:], "|")
			}
		}
		for _, id := range ids {
			if id != "" {
				line = strings.ReplaceAll(strings.ReplaceAll(line, id, "ID"), hex.EncodeToString([]byte(id)), "HEXID")
			}
		}
		out = append(out, line)
	}
	return out
}

// I2: after B's registration the node's own classification calls A and C
// ordinary and B regulated; neither A nor C has a registry member, an
// activation record or a lifecycle record.
func TestQualSP218SOrdinaryTokensOfTheIssuerStayUnregulated(t *testing.T) {
	r := qualSP238RegisteringNew(t, core.FungibleESDT)
	_, err, seen := r.send(1000, qualSP218SIssue("OrdinaryA", "ORDA"))
	require.NoError(t, err)
	a := qualSP218SIssued(t, seen, "ORDA")
	b := qualSP218SRegister(t, r)
	_, err, seen = r.send(1000, qualSP218SIssue("OrdinaryC", "ORDC"))
	require.NoError(t, err)
	c := qualSP218SIssued(t, seen, "ORDC")
	for _, id := range []string{a, c} {
		regulated, err := r.w.node.owner.ClassifyToken([]byte(id))
		require.NoError(t, err, id)
		require.False(t, regulated, "%s: ordinary after the issuer registered a regulated token", id)
		for _, key := range []string{"DRWA@registry@member@" + id, "DRWA@registration@activation@" + id, "DRWA@registration@token@" + id} {
			require.Empty(t, r.value(key), "%s: %s", id, key)
		}
	}
	regulated, err := r.w.node.owner.ClassifyToken([]byte(b))
	require.NoError(t, err)
	require.True(t, regulated, "the registered token is regulated")
	require.Equal(t, drwaBuilders.U64(1), r.value("DRWA@registry@count"), "one member: B only")
}

// I3: the DRWA protected calls of a regulated token's lifecycle, made by the
// same issuer naming its ordinary token C, are refused; C's native record and
// the DRWA registry are unchanged by them.
func TestQualSP218SProtectedCallsNamingAnOrdinaryTokenAreRefused(t *testing.T) {
	r := qualSP238RegisteringNew(t, core.FungibleESDT)
	b := qualSP218SRegister(t, r)
	_, err, seen := r.send(1000, qualSP218SIssue("OrdinaryC", "ORDC"))
	require.NoError(t, err)
	c := qualSP218SIssued(t, seen, "ORDC")
	count := r.value("DRWA@registry@count")
	native := func() []byte {
		account, err := r.w.node.user.GetExistingAccount(core.ESDTSCAddress)
		require.NoError(t, err)
		data, _, err := account.(interface {
			RetrieveValue([]byte) ([]byte, uint32, error)
		}).RetrieveValue([]byte(c))
		require.NoError(t, err)
		return data
	}
	before := native()
	require.NotEmpty(t, before)
	hexC := hex.EncodeToString([]byte(c))
	// Each call carries its operation's argument count (setup seal and open
	// two - setupOperations.go advance; activation four -
	// activationIngress.go activate; registration three -
	// registrationIngress.go request), so that no arity check refuses it
	// before the token is read.
	for _, call := range []string{
		vm.DRWASetupSealFunction + "@" + hexC + "@00",
		vm.DRWASetupOpenFunction + "@" + hexC + "@00",
		vm.DRWAActivationFunction + "@" + hexC + "@00@00@00",
		vm.DRWARegistrationFunction + "@" + hexC + "@00@00",
	} {
		_, err, seen := r.send(0, call)
		require.NoError(t, err, "%s: an ordinary failed transaction, not a processing error", call)
		require.NotErrorIs(t, err, vm.ErrDRWAExecution, call)
		refused := false
		for _, line := range seen {
			if strings.HasPrefix(line, "signalError|") {
				refused = true
				t.Logf("SP2-18 I3 %s: %s", strings.Split(call, "@")[0], line)
			}
		}
		require.True(t, refused, "%s: refused (%q)", call, seen)
		require.Equal(t, before, native(), "%s: C's native record unchanged", call)
		require.Equal(t, count, r.value("DRWA@registry@count"), "%s", call)
		require.Empty(t, r.value("DRWA@registry@member@"+c), "%s: C is not made a member", call)
	}

	// The seal's and the open's lifecycle-currency guard
	// (setupOperations.go advance, seal.current) reached on a token every
	// other early check admits: B, registered (its consumed intent names
	// this issuer, so the registration association and the submitter rule
	// pass), sent by its issuer with the operation's argument count, but
	// with no current lifecycle record - B was never activated in this
	// world. Both are refused, and B gets no lifecycle record. The positive
	// control, B with a current lifecycle record, is
	// TestQualSP218SWellFormedSealNamingAnOrdinaryTokenIsRefused's last
	// step: the same seal is accepted there. This outcome does not tell the
	// guard from the phase transition further on in advance
	// (origin.transition), which reads the same record through the same
	// owner again and refuses the same input with the same error.
	hexB := hex.EncodeToString([]byte(b))
	lifecycleKey := "DRWA@lifecycle@" + string(drwaBuilders.Frame([]byte(b)))
	require.Empty(t, r.value(lifecycleKey), "B has no lifecycle record")
	bMember := r.value("DRWA@registry@member@" + b)
	require.NotEmpty(t, bMember, "B is a member")
	for _, call := range []string{vm.DRWASetupSealFunction + "@" + hexB + "@00", vm.DRWASetupOpenFunction + "@" + hexB + "@00"} {
		last, err, seen := r.send(0, call)
		require.NoError(t, err, call)
		require.Equal(t, 0, last, "%s: an ordinary failed transaction", call)
		refused := false
		for _, line := range seen {
			refused = refused || strings.HasSuffix(line, "|DRWA operation refused")
		}
		require.True(t, refused, "%s: refused by the operation (%q)", call, seen)
		require.Empty(t, r.value(lifecycleKey), "%s: B gets no lifecycle record", call)
		require.Equal(t, bMember, r.value("DRWA@registry@member@"+b), "%s: B's membership unchanged", call)
		require.Equal(t, count, r.value("DRWA@registry@count"), "%s", call)
	}
}

// I4, the failing variants: an ordinary issue the native contract refuses (a
// value below the issuing cost) and one that runs out of gas give the same
// outcome before the issuer registers a regulated token as after it, and
// neither moves a DRWA record.
func TestQualSP218SFailingOrdinaryIssueIsTheSameBeforeAndAfterTheRegistration(t *testing.T) {
	r := qualSP238RegisteringNew(t, core.FungibleESDT)
	type failing struct {
		name  string
		value int64
		call  string
	}
	cases := []failing{
		{"a value below the issuing cost", 999, qualSP218SIssue("OrdinaryX", "ORDX")},
		{"no value", 0, qualSP218SIssue("OrdinaryY", "ORDY")},
		{"malformed arguments", 1000, "issue@" + hex.EncodeToString([]byte("OrdinaryZ"))},
	}
	run := func() [][]string {
		var all [][]string
		for _, f := range cases {
			count := r.value("DRWA@registry@count")
			_, err, seen := r.send(f.value, f.call)
			require.NoError(t, err, f.name)
			failed := false
			for _, line := range seen {
				failed = failed || strings.HasPrefix(line, "signalError|")
			}
			require.True(t, failed, "%s: refused natively (%q)", f.name, seen)
			require.Equal(t, count, r.value("DRWA@registry@count"), "%s: no DRWA record moves", f.name)
			all = append(all, qualSP218SNormalized(seen))
		}
		return all
	}
	before := run()
	b := qualSP218SRegister(t, r)
	after := run()
	for i := range cases {
		require.Equal(t, before[i], qualSP218SNormalized(after[i], b), "%s: the same outcome after the registration", cases[i].name)
	}
}

// I3, the well-formed variant: on Lane S's factory setup world with the
// readiness phase full and the token-admin precondition answered by the
// named test stub (qualSP238SAdminStub, as in TestQualSP238SSealOnTheFactory
// BuiltWorld), the same issuer issues the ordinary token C and sends the setup
// seal naming C, signed by the issuer and carrying a Program Administration
// certificate of the programme's set made over C - the call differs from B's
// valid seal in the token alone. It is refused, C gets no lifecycle record,
// and B's record is unchanged; then B's own seal, the control, seals.
func TestQualSP218SWellFormedSealNamingAnOrdinaryTokenIsRefused(t *testing.T) {
	f := qualSP238SFactoryReadiness(t)
	a := f.a
	w, b := a.reached.lease, bytes.Clone(a.token)
	require.NoError(t, w.node.pcf.drwaSetupOperations.SetAdminStateVerifier(&qualSP238SAdminStub{}))
	lifecycle := func(token []byte) []byte {
		account, err := w.node.user.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, err)
		raw, _, err := account.(state.UserAccountHandler).RetrieveValue(append([]byte(core.ProtectedKeyPrefix+"DRWA@lifecycle@"), drwaBuilders.Frame(token)...))
		require.NoError(t, err)
		return raw
	}
	tx, txHash, receipt := w.originalWithValue(a.key, a.issuer, a.nonce, big.NewInt(1000), qualSP218SIssue("OrdinaryC", "ORDC"))
	a.nonce++
	encoded, err := w.source.ProtoMarshalizer.Marshal(tx)
	require.NoError(t, err)
	w.pool.AddDataWithNativeValidationReceipt(txHash, tx, len(encoded), process.ShardCacherIdentifier(a.shard, core.MetachainShardId), receipt)
	_, err = w.process(&block.MiniBlock{SenderShardID: a.shard, ReceiverShardID: core.MetachainShardId, Type: block.TxBlock, TxHashes: [][]byte{txHash}})
	require.NoError(t, err)
	c := qualSP218SIssued(t, w.outcome(), "ORDC")
	regulated, err := w.node.owner.ClassifyToken([]byte(c))
	require.NoError(t, err)
	require.False(t, regulated)
	bBefore := lifecycle(b)
	require.Equal(t, drwaBuilders.Frame(b, drwaBuilders.U64(1), []byte("SETUP")), bBefore)

	a.token = []byte(c)
	last, err, outcome := f.lease(vm.DRWASetupSealFunction, 26, "SETUP_SEALED")
	a.token = b
	require.NoError(t, err)
	require.Equal(t, 0, last, "an ordinary failed transaction")
	require.NoError(t, f.fatal(), "not the fatal class")
	require.Len(t, outcome, 1, "%q", outcome)
	require.True(t, strings.HasSuffix(outcome[0], "|DRWA operation refused"), "%q", outcome[0])
	require.Empty(t, lifecycle([]byte(c)), "C has no lifecycle record")
	require.Equal(t, bBefore, lifecycle(b), "B's record unchanged")

	last, err, outcome = f.lease(vm.DRWASetupSealFunction, 26, "SETUP_SEALED")
	require.NoError(t, err)
	require.Equal(t, 0, last)
	for _, line := range outcome {
		require.False(t, strings.HasPrefix(line, "signalError|"), "the control seals: %q", line)
	}
	require.Equal(t, drwaBuilders.Frame(b, drwaBuilders.U64(1), []byte("SETUP_SEALED")), lifecycle(b))
}
