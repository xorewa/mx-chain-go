package drwa

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math/big"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

// sp238WithdrawalWith is the withdrawal world with the transaction's first
// four arguments written by the case; the certificate is the world's own
// valid one.
func sp238WithdrawalWith(t *testing.T, seed func(w *sp238Withdrawal, accounts state.AccountsAdapter),
	arguments func(owner, programme, issuer, version []byte) [][]byte) *sp238Withdrawal {
	t.Helper()
	w := &sp238Withdrawal{}
	base := &sp238Registration{t: t, supported: true, domain: sp238Domain, value: big.NewInt(0), certificates: &sp238Certificates{}, intentGas: 5000000}
	w.sp238Registration = base
	sp238WorldFrom(t, base, func(r *sp238Registration, accounts state.AccountsAdapter) {
		w.scope = r.ctx.admission.scope
		w.decision = qualA38Split(r.ctx.intentBody)[10]
		w.id = qualScopedHash("DECISION", w.scope, r.ctx.issuer, []byte("decision-1"))
		w.outer = qualScopedHash("VERSION", w.scope, nil, r.ctx.admission.body)
		sp238Put(t, accounts, append([]byte(scopedAdmissionPrefix+"current@"), qualScopedHash("SCOPE", w.scope)...), qualRecordFrame(w.scope, w.outer))
		sp238Put(t, accounts, []byte(genesisPlaneKey), append(append([]byte("NORMAL"), make([]byte, 8)...), make([]byte, 32)...))
		if seed != nil {
			seed(w, accounts)
		}
	}, func(r *sp238Registration) []byte {
		certificate := w.signed(w.request(), "withdrawal", 0, 950, 1040, r.keys["REGISTER_TOKEN_ADMISSION"], 0, 2, 4)
		a := arguments(bytes.Clone(r.ctx.scopeOwner), bytes.Clone(r.ctx.programme), bytes.Clone(r.ctx.issuer), []byte("decision-1"))
		return []byte(fmt.Sprintf("%s@%s@%s@%s@%s@%s", AdmissionWithdrawalFunctionName, hex.EncodeToString(a[0]), hex.EncodeToString(a[1]),
			hex.EncodeToString(a[2]), hex.EncodeToString(a[3]), hex.EncodeToString(certificate)))
	})
	return w
}

// A withdrawal whose own arguments are not a decision's coordinates, or name
// a decision record this node cannot read, is an ordinary denial: nothing is
// withdrawn, and it is never the fatal class. The unchanged arguments
// withdraw (control).
func TestQualSP238AdmissionWithdrawalWithArgumentsThatNameNoDecision(t *testing.T) {
	long := bytes.Repeat([]byte{'v'}, 4000)
	cases := map[string]struct {
		seed      func(w *sp238Withdrawal, accounts state.AccountsAdapter)
		arguments func(owner, programme, issuer, version []byte) [][]byte
		ok        bool
	}{
		"control":                    {arguments: func(o, p, i, v []byte) [][]byte { return [][]byte{o, p, i, v} }, ok: true},
		"an issuer of 31 bytes":      {arguments: func(o, p, i, v []byte) [][]byte { return [][]byte{o, p, i[:31], v} }},
		"an issuer of 33 bytes":      {arguments: func(o, p, i, v []byte) [][]byte { return [][]byte{o, p, append(i, 0), v} }},
		"no version":                 {arguments: func(o, p, i, v []byte) [][]byte { return [][]byte{o, p, i, nil} }},
		"a version of 4,000 bytes":   {arguments: func(o, p, i, v []byte) [][]byte { return [][]byte{o, p, i, long} }},
		"an owner of 4,000 bytes":    {arguments: func(o, p, i, v []byte) [][]byte { return [][]byte{long, p, i, v} }},
		"a programme of 4,000 bytes": {arguments: func(o, p, i, v []byte) [][]byte { return [][]byte{o, long, i, v} }},
		"no owner":                   {arguments: func(o, p, i, v []byte) [][]byte { return [][]byte{nil, p, i, v} }},
		"the stored decision record is not a decision": {
			seed: func(w *sp238Withdrawal, accounts state.AccountsAdapter) {
				sp238Put(t, accounts, append([]byte(scopedAdmissionPrefix+"decision@"), w.id...), qualRecordFrame(w.scope, []byte("x")))
			},
			arguments: func(o, p, i, v []byte) [][]byte { return [][]byte{o, p, i, v} }},
		"the stored decision record is of another issuer": {
			seed: func(w *sp238Withdrawal, accounts state.AccountsAdapter) {
				fields := qualA38Split(w.decision)
				fields[1] = bytes.Repeat([]byte{7}, 32)
				sp238Put(t, accounts, append([]byte(scopedAdmissionPrefix+"decision@"), w.id...), qualRecordFrame(fields...))
			},
			arguments: func(o, p, i, v []byte) [][]byte { return [][]byte{o, p, i, v} }},
	}
	for name, c := range cases {
		w := sp238WithdrawalWith(t, c.seed, c.arguments)
		w.arm(3000000)
		code, err := w.run()
		require.NoError(t, err, name)
		if c.ok {
			require.Equal(t, vmcommon.Ok, code, name)
			require.NotEmpty(t, w.withdrawn(), name)
			continue
		}
		require.Equal(t, vmcommon.UserError, code, name)
		require.Empty(t, w.withdrawn(), name)
	}
}

// A cancellation of an OPEN intent whose stored body names no readable
// admission decision (no ingress of this row stores such an intent; the
// record is planted) is an ordinary denial and the intent stays OPEN as it
// was. The unchanged world cancels (control).
func TestQualSP238CancellationOfAnIntentWithoutAReadableDecision(t *testing.T) {
	control := sp238CancellationNew(t, 0, nil, nil)
	control.armCancellation(3000000)
	code, err := control.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)

	for name, decision := range map[string][]byte{
		"not a frame":      []byte("decision"),
		"a frame of two":   qualRecordFrame([]byte("a"), []byte("b")),
		"a frame of seven": qualRecordFrame([]byte("a"), []byte("b"), []byte("c"), []byte("d"), []byte("e"), []byte("f"), []byte("g")),
	} {
		w := sp238CancellationNew(t, 0, nil, func(w *sp238Withdrawal, accounts state.AccountsAdapter) {
			sp238Reintent(t, w.sp238Registration, accounts, func(intent [][]byte) { intent[10] = decision })
		})
		w.armCancellation(3000000)
		before := w.stored()
		require.NotEmpty(t, before, name)
		code, err := w.run()
		require.NoError(t, err, name)
		require.Equal(t, vmcommon.UserError, code, name)
		require.Equal(t, before, w.stored(), name)
		require.Equal(t, "OPEN", w.status(), name)
	}
}
