package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

type syntheticFirstHeadSource struct {
	admission *SetupEmergencyInitializationAdmission
	err       error
	chargeErr error
	reads     int
	charges   int
	failRead  int
	flipRead  int
}

func (s *syntheticFirstHeadSource) IsInterfaceNil() bool { return s == nil }
func (s *syntheticFirstHeadSource) FirstTokenHeadAdmission([]byte) (*SetupEmergencyInitializationAdmission, error) {
	s.reads++
	if s.reads == s.failRead {
		return nil, ErrEmergencyHead
	}
	if s.reads == s.flipRead {
		s.admission.SETUPEntitlementAuthenticated = false
	}
	return s.admission, s.err
}
func (s *syntheticFirstHeadSource) ChargeFirstTokenHead([]byte, uint64) error {
	s.charges++
	return s.chargeErr
}

func newSyntheticFirstHeadOwner(t *testing.T) (*f1EmergencyNode, *syntheticFirstHeadSource, *SetupEmergencyInitializer, []byte) {
	t.Helper()
	w := f1EmergencyNew(t, core.MetachainShardId, nil, qualSP227Rosters(t))
	history := &emergencyReplication{owner: w.o, funding: w.funding}
	require.NoError(t, history.bindHistory())
	token := []byte("RWA-abcdef")
	source := &syntheticFirstHeadSource{admission: &SetupEmergencyInitializationAdmission{
		Token: bytes.Clone(token), CEBHash: bytes.Clone(w.p.context.CEBHash), CEBEpoch: 1,
		AuthorityVersion: []byte("synthetic-current"), Authorization: []byte("fixture-inception"),
		NeverEstablished: true, NoPendingSuccessor: true,
		CurrentCEBAuthenticated: true, SETUPEntitlementAuthenticated: true,
	}}
	require.NoError(t, w.o.BindFirstHeadSource(source))
	initializer, err := NewSetupEmergencyInitializer(w.o)
	require.NoError(t, err)
	return w, source, initializer, token
}

func TestR18NativeFirstEmergencyHeadAtomicInitialization(t *testing.T) {
	w, source, initializer, token := newSyntheticFirstHeadOwner(t)
	block := w.n.next(false)
	require.NoError(t, w.n.begin(block))
	require.NoError(t, initializer.Initialize(token, 1, w.p.context.CEBHash))
	require.Positive(t, source.charges)
	require.GreaterOrEqual(t, source.reads, 3, "the native finality admission rechecks the source")
	current, err := w.o.CurrentTokenEmergencyHead(token)
	require.NoError(t, err)
	require.Nil(t, current, "a pending first head is not a current inactive head")
	w.deny(func() error { return initializer.Initialize(token, 1, w.p.context.CEBHash) })
	w.finalize(block)
	current, err = w.o.CurrentTokenEmergencyHead(token)
	require.NoError(t, err)
	require.NotNil(t, current)
	require.False(t, current.Active)
	require.True(t, current.MaskEmpty)
	w.deny(func() error { return initializer.Initialize(token, 1, w.p.context.CEBHash) })
}

func TestR50SelectedNativeFirstHeadRequiresAuthenticatedSource(t *testing.T) {
	w := f1EmergencyNew(t, core.MetachainShardId, nil, qualSP227Rosters(t))
	importer := w.o.importer
	w.o.importer = nil // The factory marks the selected owner before importer binding.
	require.NoError(t, w.o.RequireNativeFirstHeadAdmission())
	w.o.importer = importer
	require.Error(t, w.o.RequireNativeFirstHeadAdmission())
	token := []byte("RWA-abcdef")
	block := w.n.next(false)
	require.NoError(t, w.n.begin(block))
	root, journal := w.n.root(), w.n.store.JournalLen()
	require.ErrorIs(t, w.o.StageToken(w.proposal(EmergencyHeadSubject{Token: token, Subject: token, Scope: EmergencyTokenScope}, EmergencyInitialize, 0), func(uint64) error { return nil }), ErrEmergencyHead)
	require.Equal(t, root, w.n.root())
	require.Equal(t, journal, w.n.store.JournalLen())
}

func TestR18NativeFirstEmergencyHeadSourceAndRollbackRefusals(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*f1EmergencyNode, *syntheticFirstHeadSource)
	}{
		{"missing CEB proof", func(_ *f1EmergencyNode, s *syntheticFirstHeadSource) { s.admission.CurrentCEBAuthenticated = false }},
		{"missing SETUP entitlement", func(_ *f1EmergencyNode, s *syntheticFirstHeadSource) {
			s.admission.SETUPEntitlementAuthenticated = false
		}},
		{"no never-established proof", func(_ *f1EmergencyNode, s *syntheticFirstHeadSource) { s.admission.NeverEstablished = false }},
		{"no pending proof", func(_ *f1EmergencyNode, s *syntheticFirstHeadSource) { s.admission.NoPendingSuccessor = false }},
		{"wrong CEB", func(_ *f1EmergencyNode, s *syntheticFirstHeadSource) { s.admission.CEBHash[0] ^= 1 }},
		{"wrong epoch", func(_ *f1EmergencyNode, s *syntheticFirstHeadSource) { s.admission.CEBEpoch = 2 }},
		{"wrong token", func(_ *f1EmergencyNode, s *syntheticFirstHeadSource) { s.admission.Token = []byte("RWA-other") }},
		{"missing authorization", func(_ *f1EmergencyNode, s *syntheticFirstHeadSource) { s.admission.Authorization = nil }},
		{"missing authority version", func(_ *f1EmergencyNode, s *syntheticFirstHeadSource) { s.admission.AuthorityVersion = nil }},
		{"source read error", func(_ *f1EmergencyNode, s *syntheticFirstHeadSource) { s.err = errors.New("unavailable") }},
		{"wrong lifecycle", func(w *f1EmergencyNode, _ *syntheticFirstHeadSource) { w.p.context.Lifecycle = "OPEN" }},
		{"wrong plane", func(w *f1EmergencyNode, _ *syntheticFirstHeadSource) { w.p.context.Plane = "FAIL_SAFE" }},
		{"wrong first version", func(w *f1EmergencyNode, _ *syntheticFirstHeadSource) { w.p.profile.FirstVersion = 2 }},
		{"final admission recheck", func(_ *f1EmergencyNode, s *syntheticFirstHeadSource) { s.failRead = 3 }},
		{"entitlement revoked before native admission", func(_ *f1EmergencyNode, s *syntheticFirstHeadSource) { s.flipRead = 3 }},
		{"gas debit fails", func(_ *f1EmergencyNode, s *syntheticFirstHeadSource) { s.chargeErr = errors.New("unfunded") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, source, initializer, token := newSyntheticFirstHeadOwner(t)
			block := w.n.next(false)
			require.NoError(t, w.n.begin(block))
			tc.change(w, source)
			root, journal := w.n.root(), w.n.faults.JournalLen()
			require.Error(t, initializer.Initialize(token, 1, w.p.context.CEBHash))
			require.Equal(t, root, w.n.root())
			require.Equal(t, journal, w.n.faults.JournalLen())
			current, err := w.o.CurrentTokenEmergencyHead(token)
			require.NoError(t, err)
			require.Nil(t, current)
		})
	}
}

func TestR18NativeFirstEmergencyHeadRetainedHistoryRefusesReset(t *testing.T) {
	w, _, initializer, token := newSyntheticFirstHeadOwner(t)
	subject := EmergencyHeadSubject{Token: token, Subject: token, Scope: EmergencyTokenScope}
	key, err := w.o.history.historyKey(subject, 1)
	require.NoError(t, err)
	block := w.n.next(false)
	require.NoError(t, w.n.begin(block))
	account, err := w.o.codec.state.systemAccount()
	require.NoError(t, err)
	require.NoError(t, account.SaveKeyValue(key, []byte("retained-first-head")))
	require.NoError(t, w.o.args.Accounts.SaveAccount(account))
	root, journal := w.n.root(), w.n.store.JournalLen()
	require.Error(t, initializer.Initialize(token, 1, w.p.context.CEBHash))
	require.Equal(t, root, w.n.root())
	require.Equal(t, journal, w.n.store.JournalLen())
}

func TestR18NativeFirstEmergencyHeadRequiresNativeHistoryOwner(t *testing.T) {
	w, source, initializer, token := newSyntheticFirstHeadOwner(t)
	require.Error(t, w.o.BindFirstHeadSource(source), "the appointed source cannot be replaced")
	require.Error(t, w.o.BindFirstHeadSource(nil))
	w.o.history = nil
	block := w.n.next(false)
	require.NoError(t, w.n.begin(block))
	root, journal := w.n.root(), w.n.store.JournalLen()
	require.Error(t, initializer.Initialize(token, 1, w.p.context.CEBHash))
	require.Equal(t, root, w.n.root())
	require.Equal(t, journal, w.n.store.JournalLen())
}

func TestR18NativeFirstEmergencyHeadDirectWriterRefusesWrongBinding(t *testing.T) {
	w, _, _, token := newSyntheticFirstHeadOwner(t)
	block := w.n.next(false)
	require.NoError(t, w.n.begin(block))
	root, journal := w.n.root(), w.n.store.JournalLen()
	require.Error(t, w.o.InitializeFirstTokenHead(token, 1, bytes.Repeat([]byte{9}, len(w.p.context.CEBHash))))
	require.Equal(t, root, w.n.root())
	require.Equal(t, journal, w.n.store.JournalLen())
}

func TestR18NativeFirstEmergencyHeadRequiresOriginalFundingOwner(t *testing.T) {
	w, _, initializer, token := newSyntheticFirstHeadOwner(t)
	w.o.history.funding.args.Block = nil
	block := w.n.next(false)
	require.NoError(t, w.n.begin(block))
	root, journal := w.n.root(), w.n.store.JournalLen()
	require.Error(t, initializer.Initialize(token, 1, w.p.context.CEBHash))
	require.Equal(t, root, w.n.root())
	require.Equal(t, journal, w.n.store.JournalLen())
}

func TestR50SelectedNativeFirstHeadCannotBypassPrepaidIngress(t *testing.T) {
	w, _, initializer, token := newSyntheticFirstHeadOwner(t)
	w.o.history.prepaidRequired = true
	block := w.n.next(false)
	require.NoError(t, w.n.begin(block))
	root, journal := w.n.root(), w.n.store.JournalLen()
	require.ErrorIs(t, initializer.Initialize(token, 1, w.p.context.CEBHash), ErrEmergencyHead)
	require.Equal(t, root, w.n.root())
	require.Equal(t, journal, w.n.store.JournalLen())
}

func TestR50SelectedNativeFirstHeadPrepaidOriginal(t *testing.T) {
	w, source, _, token := newSyntheticFirstHeadOwner(t)
	w.o.firstHeadRequired = true
	w.o.history.prepaidRequired = true
	block := w.n.next(false)
	require.NoError(t, w.n.begin(block))
	subject := EmergencyHeadSubject{Token: token, Subject: token, Scope: EmergencyTokenScope}
	proposal := w.proposal(subject, EmergencyInitialize, 0)
	proposal.AuthorityVersion = bytes.Clone(source.admission.AuthorityVersion)
	proposal.Authorization = bytes.Clone(source.admission.Authorization)
	identity := EmergencyFundingIdentity{Payer: bytes.Repeat([]byte{0x50}, len(core.ESDTSCAddress)),
		OriginalHash: w.o.codec.hasher.Compute("TEST ONLY first-head original"), GasPrice: 1}
	out, err := w.o.history.stageTokenPrepaid(identity, proposal, 1000)
	require.NoError(t, err)
	require.NotNil(t, out)
	require.Positive(t, source.reads, "native admission rechecks authenticated source after precommit")
	current, err := w.o.CurrentTokenEmergencyHead(token)
	require.NoError(t, err)
	require.Nil(t, current)
	w.finalize(block)
	current, err = w.o.CurrentTokenEmergencyHead(token)
	require.NoError(t, err)
	require.NotNil(t, current)
	require.False(t, current.Active)
}

func TestR50FirstHeadRejectsDifferentPrecommittedHistory(t *testing.T) {
	w, _, _, token := newSyntheticFirstHeadOwner(t)
	w.o.history.prepaidRequired = true
	subject := EmergencyHeadSubject{Token: token, Subject: token, Scope: EmergencyTokenScope}
	block := w.n.next(false)
	require.NoError(t, w.n.begin(block))
	candidate, predecessor, err := w.o.proposal(w.proposal(subject, EmergencyInitialize, 0))
	require.NoError(t, err)
	other := candidate
	other.authorization = []byte("different-precommit")
	write, _, err := w.o.history.precommitHistoryWrite(subject, &other, predecessor)
	require.NoError(t, err)
	require.NoError(t, w.o.history.retainHistory(write))
	root, journal := w.n.root(), w.n.store.JournalLen()
	_, err = w.o.firstHeadAdmission(token, &candidate)
	require.ErrorIs(t, err, ErrEmergencyHead)
	require.Equal(t, root, w.n.root())
	require.Equal(t, journal, w.n.store.JournalLen())
}

func TestR50FirstHeadRejectsMalformedPrecommittedHistory(t *testing.T) {
	for _, tc := range []struct {
		name string
		body func(*f1EmergencyNode) []byte
	}{
		{"outer record", func(_ *f1EmergencyNode) []byte { return []byte("malformed") }},
		{"candidate", func(w *f1EmergencyNode) []byte {
			raw, err := w.funding.codec.frame([]byte("malformed"), []byte("proofs"), []byte{0})
			require.NoError(t, err)
			return raw
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, _, _, token := newSyntheticFirstHeadOwner(t)
			w.o.history.prepaidRequired = true
			subject := EmergencyHeadSubject{Token: token, Subject: token, Scope: EmergencyTokenScope}
			block := w.n.next(false)
			require.NoError(t, w.n.begin(block))
			candidate, _, err := w.o.proposal(w.proposal(subject, EmergencyInitialize, 0))
			require.NoError(t, err)
			key, err := w.o.history.historyKey(subject, 1)
			require.NoError(t, err)
			account, err := w.o.codec.state.systemAccount()
			require.NoError(t, err)
			require.NoError(t, account.SaveKeyValue(key, tc.body(w)))
			require.NoError(t, w.o.args.Accounts.SaveAccount(account))
			root, journal := w.n.root(), w.n.store.JournalLen()
			_, err = w.o.firstHeadAdmission(token, &candidate)
			require.ErrorIs(t, err, ErrEmergencyHead)
			require.Equal(t, root, w.n.root())
			require.Equal(t, journal, w.n.store.JournalLen())
		})
	}
}

func TestR50EmergencyAdmitRefusesShardWithoutReplicaAuthority(t *testing.T) {
	w := f1EmergencyNew(t, 0, nil, qualSP227Rosters(t))
	o := w.o
	token := []byte("RWA-abcdef")
	subject := EmergencyHeadSubject{Token: token, Scope: EmergencyTokenScope, Subject: token}
	key, err := o.key(subject)
	require.NoError(t, err)
	head := EmergencyHead{EmergencyHeadSubject: subject, Profile: bytes.Clone(w.p.profile.ID),
		Version: 1, AuthorityVersion: []byte("synthetic-current")}
	head.RestrictionID, err = o.restrictionID(key, head)
	require.NoError(t, err)
	candidate := emergencyCandidate{head: head, context: w.p.context, operation: EmergencyInitialize,
		authorization: []byte("synthetic-replica-proof")}
	body, err := o.encodeCandidate(candidate)
	require.NoError(t, err)
	root, journal := w.n.root(), w.n.store.JournalLen()
	require.ErrorIs(t, o.Admit(key, head.Version, nil, body), ErrEmergencyHead)
	require.Equal(t, root, w.n.root())
	require.Equal(t, journal, w.n.store.JournalLen())
}
