package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/vm"
)

// The enrolment operation of SP2-38 (model page ENROLMENT_INGRESS_MODEL.md,
// section 4 and the tenth addition): the scope owner's own call installs the
// programme's two authority sets from the appointment genesis committed
// (owner decisions 96 and 98). EXPERIMENTAL name and wire shape.
//
// INSTALLED since the commit that adds the constitution's scope-appointment
// row's call (before it: NOT INSTALLED, the name in no lease-bound set, the
// row not called). These tests run the operation's function directly, inside
// an active journal operation of the earlier rows' own fixture
// (qualInitialPair, unchanged, with the genesis plane record the row reads
// planted beside it); qual_sp238_enrolment_installed_test.go runs it through
// the processor.

type sp238Enrolment struct {
	t        *testing.T
	f        *qualScopedFixture
	g        []byte
	args     [][]byte
	bodies   *authorityBodyCodec
	approval *registrationApprovalCodec
	limits   RegistrationResourceLimits
	domain   []byte
}

func sp238EnrolmentNew(t *testing.T) *sp238Enrolment {
	t.Helper()
	e := &sp238Enrolment{t: t, limits: RegistrationResourceLimits{Records: 100, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}, domain: []byte("fixture-domain")}
	e.f, e.g, e.args, _, e.bodies, e.approval = qualInitialPair(t)
	// Fixture completion: the genesis plane record, in its NORMAL form, which
	// the scope-appointment row reads (as the withdrawal and the cancellation
	// do) and the product's genesis writes.
	qualRecordPut(t, e.f.store, []byte(genesisPlaneKey), append(append([]byte("NORMAL"), make([]byte, 8)...), make([]byte, 32)...))
	_, err := e.f.store.Commit()
	require.NoError(t, err)
	return e
}

func (e *sp238Enrolment) operation(gas uint64) LeaseOperation {
	e.t.Helper()
	frame, err := NewRegistrationCertificateFrame(&marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(e.t, err)
	ingress, err := NewRegistrationIngress(ArgsRegistrationIngress{Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		RecordBytes: 4096, Domain: func() []byte { return e.domain }, Limits: e.limits,
		FieldBytes: 2048, RoleBytes: 64, FamilyBytes: 64, MaxMembers: 10, MaxValidity: 100,
		AdmissionRole: []byte("admission\x00opaque"), IndependentRole: []byte("independent\xc3\xa9"), Certificates: frame,
		Supports: func([]byte) bool { return true }})
	require.NoError(e.t, err)
	operation, err := ingress.EnrolmentOperation(gas)
	require.NoError(e.t, err)
	return operation
}

func (e *sp238Enrolment) input(caller []byte, gas uint64) *vmcommon.ContractCallInput {
	return &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(caller), CallValue: big.NewInt(0), CallType: vmData.DirectCall,
		GasProvided: gas, Arguments: [][]byte{e.args[0], e.g, e.args[1], e.args[2]}}, RecipientAddr: bytes.Clone(core.ESDTSCAddress),
		Function: ProgrammeEnrolmentFunctionName}
}

// run runs the operation inside one active journal operation and returns its
// output and error, and the journal's length when the operation returned -
// before anything is reverted.
func (e *sp238Enrolment) run(operation LeaseOperation, input *vmcommon.ContractCallInput, change func(call *LeaseOperationCall)) (*vmcommon.VMOutput, error, int) {
	e.t.Helper()
	var output *vmcommon.VMOutput
	var runErr error
	journal := -1
	_ = e.f.boundary.executeOwned(func(owned *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		call := LeaseOperationCall{Input: input, Operation: owned, Context: e.f.context, Accounts: e.f.store, Boundary: e.f.boundary,
			Headers: qualClockSource(e.f.clock, e.f.store)}
		if change != nil {
			change(&call)
		}
		output, runErr = operation(call)
		journal = e.f.store.JournalLen()
		return nil, runErr
	})
	return output, runErr, journal
}

func TestQualSP238TheEnrolmentOperationInstallsThePairForTheScopeOwnersCall(t *testing.T) {
	e := sp238EnrolmentNew(t)
	operation := e.operation(3_000_000)
	writes := qualInitialWrites(t, e.f)
	for _, w := range writes {
		require.Empty(t, qualRegistryValue(t, e.f.store, string(w.key)))
	}
	output, err, journal := e.run(operation, e.input(e.f.d.owner, 10_000_000), nil)
	require.NoError(t, err)
	require.NotNil(t, output)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.Equal(t, uint64(7_000_000), output.GasRemaining, "the operation's price is charged")
	require.Positive(t, journal)
	for _, w := range writes {
		require.Equal(t, w.value, qualRegistryValue(t, e.f.store, string(w.key)))
	}

	// The exact repeat by the same caller: refused, an ordinary denial,
	// nothing written - the scope-appointment row requires an unappointed
	// scope (Claude A's ruling on the installation, 30 November 2026). Before
	// the row was called this was accepted with nothing written; the writer
	// itself keeps that idempotency for its direct callers
	// (TestQualSP238TheWriterKeepsItsExactRepeatForDirectCallers).
	// The first enrolment committed, as its block would be.
	root, rootErr := e.f.store.Commit()
	require.NoError(t, rootErr)
	output, err, journal = e.run(operation, e.input(e.f.d.owner, 10_000_000), nil)
	require.Nil(t, output)
	require.ErrorIs(t, err, ErrRegistrationIngress)
	require.NotErrorIs(t, err, vm.ErrDRWAExecution)
	require.Zero(t, journal, "refused before its first write")
	after, rootErr := e.f.store.RootHash()
	require.NoError(t, rootErr)
	require.Equal(t, root, after)
}

// The writer's own exact-repeat rule, for its direct callers: the pair
// installed once, the same installation again writes nothing and succeeds.
func TestQualSP238TheWriterKeepsItsExactRepeatForDirectCallers(t *testing.T) {
	f, g, args, proofs, bodies, approval := qualInitialPair(t)
	require.NoError(t, qualInitialInstall(f, g, args, proofs, bodies, approval))
	root, err := f.store.RootHash()
	require.NoError(t, err)
	require.NoError(t, qualInitialInstall(f, g, args, proofs, bodies, approval))
	after, err := f.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
}

func TestQualSP238TheEnrolmentOperationRefusesBeforeItsFirstWrite(t *testing.T) {
	other := bytes.Repeat([]byte{9}, 32)
	contract := append(make([]byte, 8), bytes.Repeat([]byte{7}, 24)...)
	type world struct {
		e      *sp238Enrolment
		input  *vmcommon.ContractCallInput
		change func(call *LeaseOperationCall)
	}
	cases := map[string]func(w *world){
		"a caller who is not the scope's owner": func(w *world) { w.input.CallerAddr = other },
		"a contract address as caller":          func(w *world) { w.input.CallerAddr = contract },
		"another function name":                 func(w *world) { w.input.Function = vm.DRWAAdmissionWithdrawalFunction },
		"not a direct call":                     func(w *world) { w.input.CallType = vmData.AsynchronousCall },
		"another recipient":                     func(w *world) { w.input.RecipientAddr = bytes.Repeat([]byte{3}, 32) },
		"a value attached":                      func(w *world) { w.input.CallValue = big.NewInt(1) },
		"no call value":                         func(w *world) { w.input.CallValue = nil },
		"a token transfer attached":             func(w *world) { w.input.ESDTTransfers = []*vmcommon.ESDTTransfer{{}} },
		"three arguments":                       func(w *world) { w.input.Arguments = w.input.Arguments[:3] },
		"five arguments":                        func(w *world) { w.input.Arguments = append(w.input.Arguments, []byte("more")) },
		"gas below the operation's price":       func(w *world) { w.input.GasProvided = 2_999_999 },
		"another programme":                     func(w *world) { w.input.Arguments[0] = []byte("other") },
		"an appointment genesis did not commit": func(w *world) {
			changed := bytes.Clone(w.input.Arguments[1])
			changed[len(changed)-1] ^= 1
			w.input.Arguments[1] = changed
		},
		"the two possession proofs swapped": func(w *world) {
			w.input.Arguments[2], w.input.Arguments[3] = w.input.Arguments[3], w.input.Arguments[2]
		},
		"a possession proof whose window has ended": func(w *world) { w.input.Arguments[2] = qualInitialEnvelope(t, false, 90, 99) },
		"a possession proof whose window has not begun": func(w *world) {
			w.input.Arguments[3] = qualInitialEnvelope(t, true, 101, 110)
		},
		"a possession proof with a window longer than the node admits": func(w *world) {
			w.input.Arguments[2] = qualInitialEnvelope(t, false, 50, 151)
		},
		"no room in the budget for the four records": func(w *world) { w.e.limits.Records = 5 },
		"no room in the epoch's rate":                func(w *world) { w.e.limits.NewRecordsPerEpoch = 5 },
		"no network domain open":                     func(w *world) { w.e.domain = nil },
		"no journal operation":                       func(w *world) { w.change = func(call *LeaseOperationCall) { call.Operation = nil } },
		"no header context":                          func(w *world) { w.change = func(call *LeaseOperationCall) { call.Context = nil } },
		"no containment":                             func(w *world) { w.change = func(call *LeaseOperationCall) { call.Boundary = nil } },
		"no input":                                   func(w *world) { w.change = func(call *LeaseOperationCall) { call.Input = nil } },
		"no accounts":                                func(w *world) { w.change = func(call *LeaseOperationCall) { call.Accounts = nil } },
		"no header-time source":                      func(w *world) { w.change = func(call *LeaseOperationCall) { call.Headers = nil } },
		// The scope-appointment row's own conditions (with its call).
		"the scope already appointed": func(w *world) {
			qualRecordPut(t, w.e.f.store, append([]byte(scopedAdmissionPrefix+"current@"), qualScopedHash("SCOPE", w.e.f.scope, []byte("REGISTER_TOKEN_ADMISSION"))...),
				qualRecordFrame(w.e.f.scope, bytes.Repeat([]byte{6}, 32)))
			_, err := w.e.f.store.Commit()
			require.NoError(t, err)
		},
		"no genesis plane record": func(w *world) {
			qualRecordPut(t, w.e.f.store, []byte(genesisPlaneKey), nil)
			_, err := w.e.f.store.Commit()
			require.NoError(t, err)
		},
	}
	for name, arrange := range cases {
		e := sp238EnrolmentNew(t)
		w := &world{e: e}
		w.input = e.input(e.f.d.owner, 10_000_000)
		arrange(w)
		operation := e.operation(3_000_000)
		root, err := e.f.store.RootHash()
		require.NoError(t, err)
		planted := map[string][]byte{}
		for _, record := range qualInitialWrites(t, e.f) {
			planted[string(record.key)] = qualRegistryValue(t, e.f.store, string(record.key))
		}
		output, err, journal := e.run(operation, w.input, w.change)
		require.Nil(t, output, name)
		require.ErrorIs(t, err, ErrRegistrationIngress, name)
		require.NotErrorIs(t, err, vm.ErrDRWAExecution, "%s: an ordinary denial, never the fatal class", name)
		require.Zero(t, journal, "%s: no journal entry when the operation returned - refused before its first write, not reverted", name)
		after, rootErr := e.f.store.RootHash()
		require.NoError(t, rootErr)
		require.Equal(t, root, after, name)
		// Each of the pair's records as it was before the call: empty, except
		// the one "the scope already appointed" plants. Before the row's
		// conditions were cases here this was require.Empty for every record.
		for _, record := range qualInitialWrites(t, e.f) {
			require.Equal(t, planted[string(record.key)], qualRegistryValue(t, e.f.store, string(record.key)), name)
			if name != "the scope already appointed" {
				require.Empty(t, planted[string(record.key)], name)
			}
		}
	}

	// The window's edges, admitted: the header time is 100, the node admits a
	// validity of 100.
	for name, window := range map[string][2]uint64{"begins now": {100, 110}, "ends now": {90, 100}, "exactly the longest": {50, 150}} {
		e := sp238EnrolmentNew(t)
		input := e.input(e.f.d.owner, 10_000_000)
		input.Arguments[2] = qualInitialEnvelope(t, false, window[0], window[1])
		output, err, _ := e.run(e.operation(3_000_000), input, nil)
		require.NoError(t, err, name)
		require.Equal(t, vmcommon.Ok, output.ReturnCode, name)
	}

	// Construction.
	_, err := (*RegistrationIngress)(nil).EnrolmentOperation(1)
	require.ErrorIs(t, err, ErrRegistrationIngress)
	e := sp238EnrolmentNew(t)
	frame, err := NewRegistrationCertificateFrame(&marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(t, err)
	ingress, err := NewRegistrationIngress(ArgsRegistrationIngress{Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		RecordBytes: 4096, Domain: func() []byte { return e.domain }, Limits: e.limits, FieldBytes: 2048, RoleBytes: 64, FamilyBytes: 64,
		MaxMembers: 10, MaxValidity: 100, AdmissionRole: []byte("a"), IndependentRole: []byte("i"), Certificates: frame,
		Supports: func([]byte) bool { return true }})
	require.NoError(t, err)
	_, err = ingress.EnrolmentOperation(0)
	require.ErrorIs(t, err, ErrRegistrationIngress, "a price of zero: the operation is not registered")
}

// INSTALLED: the name is lease-bound. Before the installing commit this test
// pinned the opposite (TestQualSP238TheEnrolmentOperationsNameIsNotLeaseBoundYet:
// require.False, and the name in no lease-bound set).
func TestQualSP238TheEnrolmentOperationsNameIsLeaseBound(t *testing.T) {
	require.Equal(t, "DRWAEnrolProgrammeAuthorities", ProgrammeEnrolmentFunctionName)
	require.True(t, vm.IsDRWALeaseOperation(ProgrammeEnrolmentFunctionName))
	require.Contains(t, vm.DRWALeaseOperationFunctions(), ProgrammeEnrolmentFunctionName)
}
