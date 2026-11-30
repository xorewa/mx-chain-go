package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

// Tests owed by Lane S's independent refusal model of the activation entry
// (evidence/sp2_17_models_s_20261130/RESULT.md, items 1, 3 and 4), through
// the real processor and the real entry, each an ordinary denial with nothing
// of the activation written (sp238Entry.refused).

// Item 1 (Part A L2243, L2403): the token's Activation record is RetiredDeny
// - an abandoned bootstrap token cancelled to its permanent terminal state.
func TestQualSP238ActivationOfARetiredDenyTokenIsDenied(t *testing.T) {
	var retired []byte
	e := sp238EntryNew(t, &sp238Entry{seed: func(e *sp238Entry, accounts state.AccountsAdapter) {
		retired = qualRecordFrame(e.token, e.r.ctx.intentID, []byte("RetiredDeny"))
		e.put(accounts, append([]byte(registrationActivationPrefix), e.token...), retired)
	}})
	e.activation = retired
	e.refused("a RetiredDeny token")
}

// Item 3 (Part A L2390, L2411): the programme's admission head has been
// superseded by an effective successor version - the same set identifier,
// role, owner and programme, version 2, naming version 1 and its hash as its
// predecessor - while the intent's admission decision names version 1. The
// activation, whose admission certificate the version-1 roster signed, is
// denied. The CONTROL: the successor's version record present but the head
// still at version 1 - the activation takes place, so the refusal is the
// head's move, not the planted record.
func TestQualSP238ActivationAfterTheAdmissionHeadIsSupersededIsDenied(t *testing.T) {
	successor := func(move bool) func(e *sp238Entry, accounts state.AccountsAdapter) {
		return func(e *sp238Entry, accounts state.AccountsAdapter) {
			ctx := e.r.ctx
			scope := ctx.admission.scope
			first := qualA38Split(ctx.admission.body)
			second := append([][]byte(nil), first...)
			second[2] = qualA38U64(2)
			second[7], second[8] = first[2], ctx.admission.bodyHash
			body := qualRecordFrame(second...)
			previous := qualScopedHash("VERSION", scope, nil, ctx.admission.body)
			version := qualScopedHash("VERSION", scope, previous, body)
			e.put(accounts, append([]byte(scopedAdmissionPrefix+"version@"), version...), qualRecordFrame(scope, previous, body))
			if move {
				head := qualScopedHash("SCOPE", scope, []byte("REGISTER_TOKEN_ADMISSION"))
				e.put(accounts, append([]byte(scopedAdmissionPrefix+"current@"), head...), qualRecordFrame(scope, version))
			}
		}
	}
	control := sp238EntryNew(t, &sp238Entry{seed: successor(false)})
	code, err := control.r.run()
	require.NoError(t, err)
	require.EqualValues(t, 0, code, "control: the successor recorded, the head at version 1 - activated")

	moved := sp238EntryNew(t, &sp238Entry{seed: successor(true)})
	moved.refused("the admission head superseded by version 2")
}

// Item 4 (Part A L2394; E.8.4 "Registration completed, activation has not"):
// the issuer's admission decision is withdrawn after the registration and
// before the activation - its permanent withdrawal record, as the withdrawal
// writes it on this candidate - and the activation through the entry is
// denied, nothing written.
func TestQualSP238ActivationAfterTheDecisionsWithdrawalIsDeniedThroughTheEntry(t *testing.T) {
	e := sp238EntryNew(t, &sp238Entry{seed: func(e *sp238Entry, accounts state.AccountsAdapter) {
		ctx := e.r.ctx
		id := qualScopedHash("DECISION", ctx.admission.scope, ctx.issuer, []byte("decision-1"))
		decision := qualA38Split(ctx.intentBody)[10]
		e.put(accounts, append([]byte(scopedAdmissionPrefix+"withdrawn@"), id...), decision)
	}})
	e.refused("the admission decision withdrawn after the registration")
}
