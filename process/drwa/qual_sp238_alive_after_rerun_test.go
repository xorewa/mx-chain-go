package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

// Mutation self-audit, block 1, after the rerun at 23fe460485: checks whose
// mutants were still alive because the test written for them could not tell
// the check's refusal from a later one (both gave the bare error). Each case
// here removes the later refusal's reason, so that ONLY the check under test
// stands between the call and its success.

// The installation compares the consumed intent's network with the node's.
// A node of another network is given proofs signed over ITS OWN domain's
// message - everything but the intent's network agrees - and refuses.
func TestQualSP238AuthorityInstallationRefusesAnIntentOfAnotherNetworkEvenWithProofsForItsOwn(t *testing.T) {
	w := sp238InstallationNew(t)
	args := w.args()
	args.Domain = func() []byte { return []byte("another-domain") }
	other, err := NewProgrammeAuthorityInstallation(args)
	require.NoError(t, err)
	proofs := make([][]byte, 2)
	for i := range proofs {
		message := qualA38Split(w.message(i, w.token, 950, 1040))
		message[1] = []byte("another-domain")
		proofs[i] = qualA38Envelope(qualRecordFrame(message...), w.keys[i], 0, 2, 4)
	}
	_, err = other.Install(w.token, proofs, 1500)
	require.True(t, err == ErrProgrammeAuthorityInstallation, "got %v", err)
	_, _, _, err = w.installed()
	require.Error(t, err, "nothing is installed")
	// Control: the node of the intent's network installs with its proofs.
	_, err = w.owner.Install(w.token, [][]byte{w.proof(0, 0, 2, 4), w.proof(1, 0, 2, 4)}, 1500)
	require.NoError(t, err)
}

// The reader of installed sets: a record under an identifier that is not a
// token's is not read (planted: the installation writes none); and a read
// that fails WITH its value is a refusal that carries the failure.
func TestQualSP238InstalledAuthoritySetsReaderOnAPlantedIdentifierAndValueFaults(t *testing.T) {
	read := func(w *sp238Installation, token []byte) error {
		_, _, _, err := InstalledProgrammeAuthoritySets(w.w.store, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096, 2048, 64, 8, token)
		return err
	}
	install := func() *sp238Installation {
		w := sp238InstallationNew(t)
		_, err := w.owner.Install(w.token, [][]byte{w.proof(0, 0, 2, 4), w.proof(1, 0, 2, 4)}, 1500)
		require.NoError(t, err)
		require.NoError(t, read(w, w.token), "control")
		return w
	}
	w := install()
	record := w.system(append([]byte(programmeAuthorityTokenPrefix), w.token...))
	require.NotEmpty(t, record)
	for _, identifier := range [][]byte{[]byte("token"), []byte("TOKEN"), append(bytes.Clone(w.token), 'x')} {
		sp238Put(t, w.w.store, append([]byte(programmeAuthorityTokenPrefix), identifier...), record)
		require.True(t, read(w, identifier) == ErrProgrammeAuthorityInstallation, "%q: got %v", identifier, read(w, identifier))
	}

	failure := errors.New("selected store fault with a value")
	probe := install()
	native := probe.w.store.qualNativeStore
	counter := &sp238ValueFaultStore{AccountsAdapter: native.AccountsAdapter, failure: failure}
	native.AccountsAdapter = counter
	require.NoError(t, read(probe, probe.token))
	reads := counter.reads
	require.GreaterOrEqual(t, reads, 3, "the token record and two set bodies")
	for n := 1; n <= reads; n++ {
		w = install()
		native = w.w.store.qualNativeStore
		native.AccountsAdapter = &sp238ValueFaultStore{AccountsAdapter: native.AccountsAdapter, failure: failure, failRead: n}
		err := read(w, w.token)
		require.ErrorIs(t, err, ErrProgrammeAuthorityInstallation, "read %d of %d", n, reads)
		require.ErrorIs(t, err, failure, "read %d of %d", n, reads)
	}
}

// AdmissionFor on no ingress with the lease's full call, and the verifier's
// construction with neither a source nor an admissions codec (two absent
// things are not "the same codec").
func TestQualSP238NoIngressAndNoSourceAreRefusedWithEverythingElsePresent(t *testing.T) {
	r := sp238RegistrationNew(t, 1000, nil)
	ingress := r.install()
	headers := r.w.candidate.native.headers
	admissions, approvals, err := ingress.recordsOver(r.w.candidate.writer, headers, []byte(sp238Domain))
	require.NoError(t, err)
	roles := registrationRoles{ingress.args.AdmissionRole, ingress.args.IndependentRole}
	call := registrationCall{caller: bytes.Repeat([]byte{1}, 32), creation: r.creation, manager: ReservedManagerAddress(), profile: []byte("profile")}
	noSource, noCodec := *approvals, *admissions
	noSource.source, noCodec.codec = nil, nil
	var built *registrationCallVerifier
	require.NotPanics(t, func() {
		built, err = newRegistrationCallVerifier(&noSource, &noCodec, headers, roles, call, func([]byte) bool { return true },
			func() (uint64, uint64, error) { return 0, 8, nil })
	})
	require.Error(t, err)
	require.Nil(t, built)

	context, err := headers.EvaluatedHeaderTimeContext()
	require.NoError(t, err)
	full := LeaseOperationCall{Operation: &rollbackOperation{}, Context: context, Headers: headers, candidate: r.w.candidate}
	var admission *RegistrationAdmission
	require.NotPanics(t, func() { admission, err = (*RegistrationIngress)(nil).AdmissionFor(full, []byte("TOKEN-abcdef")) })
	require.Nil(t, admission)
	require.True(t, err == ErrRegistrationIngress, "got %v", err)
	// The same call on the ingress passes the entry check: it is refused
	// further on, with a cause (no such token is registered in this world).
	_, err = ingress.AdmissionFor(full, []byte("TOKEN-abcdef"))
	require.ErrorIs(t, err, ErrRegistrationIngress)
	require.False(t, err == ErrRegistrationIngress, "the full call is not refused at the entry check")
}

// A withdrawal that names no version, or an issuer that is no address, is
// refused at the arguments - even when a decision record exists under
// exactly those coordinates (planted), so that "no such decision" is not
// what refuses it.
func TestQualSP238WithdrawalWithNoVersionOrNoAddressIsRefusedAtItsArguments(t *testing.T) {
	for label, c := range map[string]struct {
		issuer  func(i []byte) []byte
		version []byte
	}{
		"no version":            {issuer: func(i []byte) []byte { return i }, version: nil},
		"an issuer of 31 bytes": {issuer: func(i []byte) []byte { return i[:31] }, version: []byte("decision-1")},
		"an issuer of 33 bytes": {issuer: func(i []byte) []byte { return append(bytes.Clone(i), 0) }, version: []byte("decision-1")},
	} {
		w := sp238WithdrawalWith(t, func(w *sp238Withdrawal, accounts state.AccountsAdapter) {
			issuer := c.issuer(bytes.Clone(w.ctx.issuer))
			fields := qualA38Split(w.decision)
			fields[1], fields[2] = issuer, c.version
			sp238Put(t, accounts, append([]byte(scopedAdmissionPrefix+"decision@"), qualScopedHash("DECISION", w.scope, issuer, c.version)...),
				qualRecordFrame(fields...))
		}, func(o, p, i, _ []byte) [][]byte { return [][]byte{o, p, c.issuer(i), c.version} })
		w.arm(3000000)
		code, err := sp238Captured(t, w, AdmissionWithdrawalFunctionName)
		require.Equal(t, vmcommon.UserError, code, label)
		require.True(t, err == ErrRegistrationIngress, "%s: refused at the arguments with the bare error, got %v", label, err)
		require.Empty(t, w.withdrawn(), label)
	}
}
