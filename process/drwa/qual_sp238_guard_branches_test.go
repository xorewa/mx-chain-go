package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/vm"
)

// SP2-38: the argument and state guards of the row's small owners, each
// called directly with the one thing wrong that its guard names.

func TestQualSP238WithdrawalAuthorityViewAnswersOnlyItsOwnUse(t *testing.T) {
	w := sp238WithdrawalNew(t, 0, nil, nil)
	ingress := w.install()
	headers := w.w.candidate.native.headers
	context, err := headers.EvaluatedHeaderTimeContext()
	require.NoError(t, err)
	admissions, approvals, err := ingress.recordsOver(w.w.candidate.writer, headers, []byte(sp238Domain))
	require.NoError(t, err)
	bodies, err := newAuthorityBodyCodec(approvals.source, authorityBodyBounds{ingress.args.RecordBytes, ingress.args.FieldBytes,
		ingress.args.RoleBytes, ingress.args.MaxMembers})
	require.NoError(t, err)
	view := &withdrawalAuthorityView{records: admissions, bodies: bodies, context: context, role: ingress.args.AdmissionRole}
	require.False(t, view.IsInterfaceNil())
	require.True(t, (*withdrawalAuthorityView)(nil).IsInterfaceNil())

	valid := w.request()
	for label, change := range map[string]func(r *scopedAuthorityRequest){
		"another use":              func(r *scopedAuthorityRequest) { r.use = scopedUnusedIntentCancellation },
		"another phase":            func(r *scopedAuthorityRequest) { r.phase = scopedPropose },
		"another domain":           func(r *scopedAuthorityRequest) { r.domain = []byte("another-domain") },
		"a scope that is no frame": func(r *scopedAuthorityRequest) { r.scope = []byte("scope") },
		"a scope of another domain": func(r *scopedAuthorityRequest) {
			r.scope = qualRecordFrame([]byte("another-domain"), []byte("owner"), []byte("programme"))
		},
		"a scope this node holds no head of": func(r *scopedAuthorityRequest) {
			r.scope = qualRecordFrame([]byte(sp238Domain), []byte("owner"), []byte("programme"))
		},
	} {
		request := valid.clone()
		change(&request)
		_, readErr := view.ReadScopedAuthority(request)
		require.Error(t, readErr, label)
	}
	_, err = (*withdrawalAuthorityView)(nil).ReadScopedAuthority(valid)
	require.ErrorIs(t, err, errInvalidAuthoritySignatures)

	// The cancellation's view: the request must name the view's intent as
	// subject and action, and the node must hold that intent.
	cancel := &withdrawalAuthorityView{records: admissions, bodies: bodies, context: context, role: ingress.args.AdmissionRole, intent: w.ctx.intentID}
	request := w.cancellationRequest()
	_, err = cancel.ReadScopedAuthority(valid)
	require.ErrorIs(t, err, errInvalidAuthoritySignatures, "a withdrawal request to the cancellation's view")
	for label, change := range map[string]func(r *scopedAuthorityRequest){
		"another subject": func(r *scopedAuthorityRequest) { r.subject = qualA38Hash([]byte("other")) },
		"another action":  func(r *scopedAuthorityRequest) { r.action = qualA38Hash([]byte("other")) },
	} {
		changed := request.clone()
		change(&changed)
		_, readErr := cancel.ReadScopedAuthority(changed)
		require.ErrorIs(t, readErr, errInvalidAuthoritySignatures, label)
	}
	unknown := qualA38Hash([]byte("an intent this node does not hold"))
	absent := &withdrawalAuthorityView{records: admissions, bodies: bodies, context: context, role: ingress.args.AdmissionRole, intent: unknown}
	missing := request.clone()
	missing.subject, missing.action = unknown, unknown
	_, err = absent.ReadScopedAuthority(missing)
	require.ErrorIs(t, err, errInvalidAuthoritySignatures)
}

func TestQualSP238ScopedSetOfAnAuthorityBody(t *testing.T) {
	version := func(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }
	body := &authorityBody{id: []byte("set"), hash: qualA38Hash([]byte("set")), version: version(3), threshold: 2, members: [][]byte{{1}, {2}, {3}}}
	set, err := scopedSetOfBody(body)
	require.NoError(t, err)
	require.Equal(t, scopedAuthoritySet{id: []byte("set"), hash: body.hash, version: 3, threshold: 2, members: body.members}, set)
	body.predecessorVersion, body.predecessorHash = version(2), qualA38Hash([]byte("predecessor"))
	set, err = scopedSetOfBody(body)
	require.NoError(t, err)
	require.EqualValues(t, 2, set.predecessorVersion)
	require.Equal(t, body.predecessorHash, set.predecessor)
	for label, bad := range map[string]*authorityBody{
		"no body":                              nil,
		"a version of seven bytes":             {version: version(3)[:7]},
		"a predecessor version of three bytes": {version: version(3), predecessorVersion: []byte{0, 0, 1}},
	} {
		_, err = scopedSetOfBody(bad)
		require.ErrorIs(t, err, errInvalidAuthoritySignatures, label)
	}
}

func TestQualSP238SmallOwnersRefuseWhatTheirGuardsName(t *testing.T) {
	// The call owner of a registration.
	var none *registrationCallOwner
	require.Nil(t, none.DRWARegistrationOutput())
	require.True(t, none.IsInterfaceNil())
	_, err := none.DRWARegistrationCarrierGas()
	require.ErrorIs(t, err, ErrRegistrationIngress)
	_, err = (&registrationCallOwner{}).DRWARegistrationCarrierGas()
	require.ErrorIs(t, err, ErrRegistrationIngress, "no quoting source")
	done := &registrationCallOwner{output: &vmcommon.VMOutput{}}
	require.ErrorIs(t, done.RegisterTokenForAuthenticatedCreation(nil, nil, nil, nil, nil, nil, nil, nil, 0, nil), ErrRegistrationIngress,
		"a call owner registers once")

	// The carriers' quote.
	_, err = (*RegistryRegistration)(nil).carrierGas()
	require.ErrorIs(t, err, ErrInvalidRegistryRegistration)
	_, err = (*CarrierFunding)(nil).Quote(RegistryDeltaCarrierClass, 3)
	require.ErrorIs(t, err, ErrCarrierFunding)
	r := sp238RegistrationNew(t, 1000, nil)
	r.install()
	funding, _ := r.compose()
	total, err := funding.Quote(RegistryDeltaCarrierClass, 3)
	require.NoError(t, err)
	require.Equal(t, sp279Total(sp279Delta, 3), total, "the quote is what Accept takes")
	for label, legs := range map[string]uint32{"no legs": 0, "more legs than a network has shards": 256} {
		_, err = funding.Quote(RegistryDeltaCarrierClass, legs)
		require.ErrorIs(t, err, ErrCarrierFunding, label)
	}
	_, err = funding.Quote("a class without a price", 3)
	require.Error(t, err)
	quoted, err := r.w.candidate.writer.carrierGas()
	require.NoError(t, err)
	require.Equal(t, total, quoted)

	// The lease's services on no lease.
	var lease *registrationNativeLease
	_, err = lease.RunDRWALeaseOperation(&vmcommon.ContractCallInput{})
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	_, err = lease.DRWARegistration(&vmcommon.ContractCallInput{})
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	_, err = lease.RetainDRWABootstrapIntent(&vmcommon.ContractCallInput{})
	require.ErrorIs(t, err, vm.ErrDRWAExecution)

	// The ingress's construction: each required argument.
	base := r.w.candidate.ingress.args
	for label, change := range map[string]func(a *ArgsRegistrationIngress){
		"no marshaller":            func(a *ArgsRegistrationIngress) { a.Marshaller = nil },
		"no hasher":                func(a *ArgsRegistrationIngress) { a.Hasher = nil },
		"no record bound":          func(a *ArgsRegistrationIngress) { a.RecordBytes = 0 },
		"no domain source":         func(a *ArgsRegistrationIngress) { a.Domain = nil },
		"no record limit":          func(a *ArgsRegistrationIngress) { a.Limits.Records = 0 },
		"no byte limit":            func(a *ArgsRegistrationIngress) { a.Limits.RetainedBytes = 0 },
		"no rate limit":            func(a *ArgsRegistrationIngress) { a.Limits.NewRecordsPerEpoch = 0 },
		"no field bound":           func(a *ArgsRegistrationIngress) { a.FieldBytes = 0 },
		"no role bound":            func(a *ArgsRegistrationIngress) { a.RoleBytes = 0 },
		"no family bound":          func(a *ArgsRegistrationIngress) { a.FamilyBytes = 0 },
		"no member bound":          func(a *ArgsRegistrationIngress) { a.MaxMembers = 0 },
		"no validity bound":        func(a *ArgsRegistrationIngress) { a.MaxValidity = 0 },
		"no admission role":        func(a *ArgsRegistrationIngress) { a.AdmissionRole = nil },
		"no independent role":      func(a *ArgsRegistrationIngress) { a.IndependentRole = nil },
		"one role for both":        func(a *ArgsRegistrationIngress) { a.IndependentRole = bytes.Clone(a.AdmissionRole) },
		"no certificate source":    func(a *ArgsRegistrationIngress) { a.Certificates = nil },
		"no family support source": func(a *ArgsRegistrationIngress) { a.Supports = nil },
	} {
		args := base
		change(&args)
		ingress, buildErr := NewRegistrationIngress(args)
		require.ErrorIs(t, buildErr, ErrRegistrationIngress, label)
		require.Nil(t, ingress, label)
	}

	// The admin-state verifier's own decoders.
	verifier, err := NewSetupAdminState(ArgsSetupAdminState{Accounts: r.w.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		RecordBytes: 256, Shards: 3, Reader: &sp238AdminReader{}, OpenEffects: func([]byte) (uint64, []byte, error) { return 0, nil, nil }})
	require.NoError(t, err)
	for label, encoded := range map[string][]byte{
		"nothing":                     nil,
		"longer than a record":        bytes.Repeat([]byte{1}, 257),
		"bytes that are no frame":     {0xff, 0xff, 0xff},
		"a frame of no fields":        {},
		"a frame not in its one form": append(qualRecordFrame([]byte("a")), 0x12, 0x00),
	} {
		_, listErr := verifier.codec.tokenAdminList(encoded)
		require.ErrorIs(t, listErr, ErrSetupAdminState, label)
	}
	tag := []byte("DRWA/TOKEN_ADMIN_ROLE_BINDINGS/experimental1")
	holder := bytes.Repeat([]byte{9}, 32)
	for label, encoded := range map[string][]byte{
		"entries that are no list":           qualRecordFrame(tag, []byte{0xff, 0xff}),
		"an entry that is no frame":          qualRecordFrame(tag, qualRecordFrame([]byte("entry"))),
		"an entry with an empty role":        qualRecordFrame(tag, qualRecordFrame(qualRecordFrame(nil, qualRecordFrame(holder)))),
		"an entry whose holders are no list": qualRecordFrame(tag, qualRecordFrame(qualRecordFrame([]byte(core.ESDTRoleSetNewURI), []byte{0xff, 0xff}))),
	} {
		_, decodeErr := verifier.codec.decodeRoleBindings(encoded)
		require.ErrorIs(t, decodeErr, ErrSetupAdminState, label)
	}
	_, err = verifier.stateHash([]byte("TOKEN-abcdef"), 1, vm.DRWATokenAdminRecord{Owner: holder, TokenType: bytes.Repeat([]byte{1}, 300)}, tag)
	require.ErrorIs(t, err, ErrSetupAdminState, "a state that does not fit a record")
}
