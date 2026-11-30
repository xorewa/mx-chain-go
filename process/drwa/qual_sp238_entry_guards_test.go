package drwa

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

// sp238DirectInput is the call input the world's signed transaction gives the
// system contract: its function and arguments from the transaction's data,
// the sender as caller, a direct call to the ESDT system contract.
func sp238DirectInput(t *testing.T, r *sp238Registration) *vmcommon.ContractCallInput {
	t.Helper()
	parts := strings.Split(string(r.w.tx.Data), "@")
	arguments := make([][]byte, 0, len(parts)-1)
	for _, part := range parts[1:] {
		argument, err := hex.DecodeString(part)
		require.NoError(t, err)
		arguments = append(arguments, argument)
	}
	return &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(r.w.tx.SndAddr), CallValue: big.NewInt(0),
		CallType: vmData.DirectCall, GasProvided: 60000000, Arguments: arguments}, RecipientAddr: bytes.Clone(core.ESDTSCAddress), Function: parts[0]}
}

func sp238DirectLease(t *testing.T, r *sp238Registration) *registrationNativeLease {
	t.Helper()
	context, err := r.w.candidate.native.headers.EvaluatedHeaderTimeContext()
	require.NoError(t, err)
	return &registrationNativeLease{candidate: r.w.candidate, binding: r.w.candidate.native, operation: &rollbackOperation{}, context: context}
}

// Found by the mutation self-audit (block 1, M2): the first check of the
// registration's request has thirteen parts, and removing any one of twelve
// of them changed no test's outcome - a missing part of the lease is never
// passed by a product caller (and without its check the next line would
// dereference nil), and a call with a wrong property was refused by a later
// check as well. Here the request is called directly: the world's own call is
// accepted (control), and the same call with exactly ONE part missing or ONE
// property wrong is refused AT THIS CHECK - the ingress's bare error, which a
// later refusal with a cause would not be.
func TestQualSP238RegistrationRequestRefusesEachEntryConditionAlone(t *testing.T) {
	r := sp238RegistrationNew(t, 1000, nil)
	ingress := r.install()
	request, err := ingress.request(sp238DirectLease(t, r), sp238DirectInput(t, r))
	require.NoError(t, err, "control: the world's own call")
	require.NotNil(t, request)
	require.NotNil(t, request.Owner)

	for label, change := range map[string]func(l *registrationNativeLease, input **vmcommon.ContractCallInput){
		"no candidate": func(l *registrationNativeLease, _ **vmcommon.ContractCallInput) { l.candidate = nil },
		"a candidate without a writer": func(l *registrationNativeLease, _ **vmcommon.ContractCallInput) {
			candidate := *l.candidate
			candidate.writer = nil
			l.candidate = &candidate
		},
		"a writer without a state": func(l *registrationNativeLease, _ **vmcommon.ContractCallInput) {
			candidate, writer := *l.candidate, *l.candidate.writer
			writer.state = nil
			candidate.writer = &writer
			l.candidate = &candidate
		},
		"no binding":   func(l *registrationNativeLease, _ **vmcommon.ContractCallInput) { l.binding = nil },
		"no operation": func(l *registrationNativeLease, _ **vmcommon.ContractCallInput) { l.operation = nil },
		"no context":   func(l *registrationNativeLease, _ **vmcommon.ContractCallInput) { l.context = nil },
		"no input":     func(_ *registrationNativeLease, input **vmcommon.ContractCallInput) { *input = nil },
		"another function": func(_ *registrationNativeLease, input **vmcommon.ContractCallInput) {
			(*input).Function = "DRWARegisterBootstrapIntent"
		},
		"not a direct call": func(_ *registrationNativeLease, input **vmcommon.ContractCallInput) {
			(*input).CallType = vmData.AsynchronousCall
		},
		"another recipient": func(_ *registrationNativeLease, input **vmcommon.ContractCallInput) {
			(*input).RecipientAddr = bytes.Repeat([]byte{9}, 32)
		},
		"two arguments": func(_ *registrationNativeLease, input **vmcommon.ContractCallInput) {
			(*input).Arguments = (*input).Arguments[:2]
		},
		"four arguments": func(_ *registrationNativeLease, input **vmcommon.ContractCallInput) {
			(*input).Arguments = append((*input).Arguments, []byte("more"))
		},
		"a caller of 31 bytes": func(_ *registrationNativeLease, input **vmcommon.ContractCallInput) {
			(*input).CallerAddr = (*input).CallerAddr[:31]
		},
	} {
		lease, input := sp238DirectLease(t, r), sp238DirectInput(t, r)
		change(lease, &input)
		refused, refusal := ingress.request(lease, input)
		require.Nil(t, refused, label)
		require.True(t, refusal == ErrRegistrationIngress, "%s: refused at the entry check with the bare error, got %v", label, refusal)
	}
	refused, refusal := ingress.request(nil, sp238DirectInput(t, r))
	require.Nil(t, refused)
	require.True(t, refusal == ErrRegistrationIngress, "no lease")
	refused, refusal = (*RegistrationIngress)(nil).request(sp238DirectLease(t, r), sp238DirectInput(t, r))
	require.Nil(t, refused)
	require.True(t, refusal == ErrRegistrationIngress, "no ingress")
	// The control again: none of the refused calls left anything behind.
	request, err = ingress.request(sp238DirectLease(t, r), sp238DirectInput(t, r))
	require.NoError(t, err)
	require.NotNil(t, request)
}

// sp238Reissue makes the world's intent an intent of another issuer, with
// that issuer's admission decision stored and the three certificates signed
// over it.
func sp238Reissue(t *testing.T, r *sp238Registration, accounts state.AccountsAdapter, issuer []byte) {
	t.Helper()
	ctx := r.ctx
	scope := ctx.admission.scope
	admissionVersion := qualScopedHash("VERSION", scope, nil, ctx.admission.body)
	decision := qualRecordFrame(scope, issuer, []byte("decision-1"), []byte("off-chain-evidence-commitment"), admissionVersion, qualA38U64(5000))
	sp238Put(t, accounts, append([]byte(scopedAdmissionPrefix+"decision@"), qualScopedHash("DECISION", scope, issuer, []byte("decision-1"))...), decision)
	// Fixture completion (owner decisions 105, 115): the new issuer's standing record.
	sp238Put(t, accounts, append([]byte(scopedAdmissionPrefix+"standing@"), qualScopedHash("STANDING", scope, issuer)...), make([]byte, 8))
	ctx.issuer = bytes.Clone(issuer)
	sp238Reintent(t, r, accounts, func(intent [][]byte) { intent[1], intent[10] = bytes.Clone(issuer), decision })
	r.certificates.admission = r.sign(qualR3Message(ctx, "REGISTER_TOKEN_ADMISSION", 950, 1040), "REGISTER_TOKEN_ADMISSION")
	r.certificates.possession = r.sign(qualR3Message(ctx, "PROGRAM_ADMINISTRATION", 950, 1040), "PROGRAM_ADMINISTRATION")
	r.certificates.independent = r.sign(qualA38Message(t, ctx, 950, 1040), "REGISTER_TOKEN")
}

// Found by the mutation self-audit (block 1, M2; registrationVerifier.go, the
// issuer purpose): the refusal of a caller that is a smart-contract address
// had no test that failed without it. Two intents that differ only in their
// issuer, each with its own decision and certificates, each called by its
// issuer: the plain address is admitted, the smart-contract address is
// refused - by that check, with its record error as the cause.
func TestQualSP238ARegistrationCalledByASmartContractAddressIsRefused(t *testing.T) {
	call := func(issuer []byte) (interface{}, error) {
		r := sp238RegistrationNew(t, 1000, func(r *sp238Registration, accounts state.AccountsAdapter) { sp238Reissue(t, r, accounts, issuer) })
		ingress := r.install()
		input := sp238DirectInput(t, r)
		input.CallerAddr = bytes.Clone(issuer)
		request, err := ingress.request(sp238DirectLease(t, r), input)
		if request == nil {
			return nil, err
		}
		return request, err
	}
	plain := bytes.Repeat([]byte{7}, 32)
	require.False(t, core.IsSmartContractAddress(plain))
	request, err := call(plain)
	require.NoError(t, err, "control: another plain address as issuer and caller")
	require.NotNil(t, request)

	contract := append(make([]byte, 8), bytes.Repeat([]byte{5}, 24)...)
	require.True(t, core.IsSmartContractAddress(contract))
	request, err = call(contract)
	require.Nil(t, request)
	require.ErrorIs(t, err, ErrRegistrationIngress)
	require.ErrorIs(t, err, errInvalidRegistrationRecord)
}
