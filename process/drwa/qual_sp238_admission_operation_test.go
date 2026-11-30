package drwa

import (
	"bytes"
	stded "crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// The admission operation of SP2-38 on the NEW EXPERIMENTAL ROW (owner
// decision 114 item 4: "A new experimental row: the programme's current
// admission set alone certifies the decision."; EXPERIMENTAL, initial
// synthetic qualification only), with owner decisions 101 (a) (cases 1 and
// 3 denied at the admission), 102 answer 2 (issuer only) and 102 answer 1
// with its addition (an exact repeat accepted without effect only while in
// force). No re-admission path exists and none is claimed (DEFECTS 60).
//
// The world is the withdrawal's: the sender is the issuer, its decision-1 in
// force under the scope's current admission set (the REGISTER_TOKEN_ADMISSION
// purpose head), the genesis plane record.

// sp238Admission is the admission's transaction parts in the withdrawal's world.
type sp238Admission struct {
	*sp238Withdrawal
	version, commitment []byte
	validUntil          uint64
	// scopeOwner, when set, is the transaction's scope owner (otherwise the
	// world's).
	scopeOwner []byte
}

// body is the decision's body as the records frame it, its authority the
// scope's current admission head as the world planted it.
func (a *sp238Admission) body() []byte {
	return qualRecordFrame(a.scope, a.ctx.issuer, a.version, a.commitment, a.outerAdmission(), qualA38U64(a.validUntil))
}

// outerAdmission is the version id the scope's REGISTER_TOKEN_ADMISSION head names.
func (a *sp238Admission) outerAdmission() []byte {
	return qualScopedHash("VERSION", a.scope, nil, a.ctx.admission.body)
}

func (a *sp238Admission) id() []byte {
	return qualScopedHash("DECISION", a.scope, a.ctx.issuer, a.version)
}

// admissionRequest is the experimental row's request for this decision.
func (a *sp238Admission) admissionRequest() scopedAuthorityRequest {
	return scopedAuthorityRequest{use: scopedAdmissionDecisionRecord, phase: scopedDirect, locus: core.MetachainShardId,
		targetShard: core.MetachainShardId, domain: []byte(sp238Domain), scope: a.scope, subject: a.id(), action: a.id(),
		owner: a.ctx.issuer, digest: qualScopedHash("ADMISSION", a.body())}
}

type sp238AdmissionOptions struct {
	version    string
	validUntil uint64
	// certificate replaces the valid certificate.
	certificate func(a *sp238Admission) []byte
	seed        func(a *sp238Admission, accounts state.AccountsAdapter)
	// arguments changes the six arguments.
	arguments func(a *sp238Admission, arguments [][]byte) [][]byte
	value     int64
}

func sp238AdmissionNew(t *testing.T, o sp238AdmissionOptions) *sp238Admission {
	t.Helper()
	if o.version == "" {
		o.version = "decision-2"
	}
	if o.validUntil == 0 {
		o.validUntil = 5000
	}
	a := &sp238Admission{version: []byte(o.version), commitment: []byte("off-chain-evidence-commitment-2"), validUntil: o.validUntil}
	w := &sp238Withdrawal{}
	a.sp238Withdrawal = w
	base := &sp238Registration{t: t, supported: true, domain: sp238Domain, value: big.NewInt(o.value), certificates: &sp238Certificates{}, intentGas: 5000000}
	w.sp238Registration = base
	sp238WorldFrom(t, base, func(r *sp238Registration, accounts state.AccountsAdapter) {
		w.scope = r.ctx.admission.scope
		w.id = qualScopedHash("DECISION", w.scope, r.ctx.issuer, []byte("decision-1"))
		sp238Put(t, accounts, []byte(genesisPlaneKey), append(append([]byte("NORMAL"), make([]byte, 8)...), make([]byte, 32)...))
		if o.seed != nil {
			o.seed(a, accounts)
		}
	}, func(r *sp238Registration) []byte {
		certificate := func(a *sp238Admission) []byte {
			return a.signed(a.admissionRequest(), "admission", 0, 950, 1040, r.keys["REGISTER_TOKEN_ADMISSION"], 0, 2, 4)
		}
		if o.certificate != nil {
			certificate = o.certificate
		}
		owner := r.ctx.scopeOwner
		if a.scopeOwner != nil {
			owner = a.scopeOwner
		}
		arguments := [][]byte{owner, r.ctx.programme, a.version, a.commitment, qualA38U64(a.validUntil), certificate(a)}
		if o.arguments != nil {
			arguments = o.arguments(a, arguments)
		}
		data := vm.DRWAAdmissionDecisionFunction
		for _, argument := range arguments {
			data += "@" + hex.EncodeToString(argument)
		}
		return []byte(data)
	})
	return a
}

// arm installs the ingress and registers the admission operation.
func (a *sp238Admission) arm(gas uint64) {
	a.t.Helper()
	ingress := a.install()
	operation, err := ingress.AdmissionOperation(gas, 100)
	require.NoError(a.t, err)
	a.w.candidate.operations = &leaseOperations{run: map[string]LeaseOperation{AdmissionDecisionFunctionName: operation}}
}

func (a *sp238Admission) decision() []byte {
	return a.system(append([]byte(scopedAdmissionPrefix+"decision@"), a.id()...))
}

func (a *sp238Admission) budget() []byte { return a.system([]byte(scopedAdmissionPrefix + "budget")) }

func TestQualSP238AnIssuersAdmissionDecisionFromItsTransaction(t *testing.T) {
	a := sp238AdmissionNew(t, sp238AdmissionOptions{})
	a.arm(3000000)
	require.Empty(t, a.decision())
	before := a.budget()
	code, err := a.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.Equal(t, a.body(), a.decision(), "the decision recorded under the scope's current admission head")
	after := a.budget()
	require.Equal(t, binary.BigEndian.Uint64(before)+2, binary.BigEndian.Uint64(after),
		"the decision record and its withdrawal record's reserved room (the standing exists)")
	require.Empty(t, a.w.results())
}

// The issuer's FIRST decision in the scope: the standing record is created
// with it. The world without decision-1, its standing and what they retained.
func TestQualSP238AnIssuersFirstAdmissionDecisionCreatesItsStanding(t *testing.T) {
	a := sp238AdmissionNew(t, sp238AdmissionOptions{seed: func(a *sp238Admission, accounts state.AccountsAdapter) {
		key := func(kind string, id []byte) []byte { return append([]byte(scopedAdmissionPrefix+kind+"@"), id...) }
		decisionKey := key("decision", a.id_1())
		standingKey := key("standing", qualScopedHash("STANDING", a.scope, a.ctx.issuer))
		decision := qualA38Split(a.ctx.intentBody)[10]
		sp238Put(t, accounts, decisionKey, nil)
		sp238Put(t, accounts, standingKey, nil)
		sp238UncountAdmission(t, accounts, decisionKey, standingKey, key("withdrawn", a.id_1()), decision)
	}})
	a.arm(3000000)
	standing := append([]byte(scopedAdmissionPrefix+"standing@"), qualScopedHash("STANDING", a.scope, a.ctx.issuer)...)
	require.Empty(t, a.system(standing))
	before := a.budget()
	code, err := a.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.Equal(t, a.body(), a.decision())
	require.Equal(t, make([]byte, 8), a.system(standing), "the standing record, in force")
	require.Equal(t, binary.BigEndian.Uint64(before)+3, binary.BigEndian.Uint64(a.budget()))
}

func (a *sp238Admission) id_1() []byte {
	return qualScopedHash("DECISION", a.scope, a.ctx.issuer, []byte("decision-1"))
}

// sp238UncountAdmission is sp238CountAdmission undone: the planted budget no
// longer holds what an admitted first decision retained.
func sp238UncountAdmission(t *testing.T, accounts state.AccountsAdapter, decisionKey, standingKey, tombstoneKey, decision []byte) {
	t.Helper()
	account, err := accounts.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	budget, _, err := account.(state.UserAccountHandler).RetrieveValue([]byte(scopedAdmissionPrefix + "budget"))
	require.NoError(t, err)
	budget = bytes.Clone(budget)
	binary.BigEndian.PutUint64(budget, binary.BigEndian.Uint64(budget)-3)
	binary.BigEndian.PutUint64(budget[8:], binary.BigEndian.Uint64(budget[8:])-
		uint64(len(decisionKey)+len(decision)+len(standingKey)+8+len(tombstoneKey)+len(decision)))
	sp238Put(t, accounts, []byte(scopedAdmissionPrefix+"budget"), budget)
}

// Each case: an ordinary denial through the processor, no decision recorded,
// the budget unchanged.
func TestQualSP238TheAdmissionRefusalsThroughTheProcessor(t *testing.T) {
	admission := func(a *sp238Admission) []stded.PrivateKey { return a.keys["REGISTER_TOKEN_ADMISSION"] }
	cases := map[string]sp238AdmissionOptions{
		"two signatures of five": {certificate: func(a *sp238Admission) []byte {
			return a.signed(a.admissionRequest(), "admission", 0, 950, 1040, admission(a), 0, 2)
		}},
		"signed by the independent roster": {certificate: func(a *sp238Admission) []byte {
			return a.signed(a.admissionRequest(), "admission", 0, 950, 1040, a.keys["REGISTER_TOKEN"], 0, 2, 4)
		}},
		"signed by the proposed administration": {certificate: func(a *sp238Admission) []byte {
			return a.signed(a.admissionRequest(), "admission", 0, 950, 1040, a.keys["PROGRAM_ADMINISTRATION"], 0, 2, 4)
		}},
		"a certificate of another kind": {certificate: func(a *sp238Admission) []byte {
			return a.signed(a.admissionRequest(), "withdrawal", 0, 950, 1040, admission(a), 0, 2, 4)
		}},
		"a certificate for another set version": {certificate: func(a *sp238Admission) []byte {
			return a.signed(a.admissionRequest(), "admission", 1, 950, 1040, admission(a), 0, 2, 4)
		}},
		"a certificate of another decision version": {certificate: func(a *sp238Admission) []byte {
			r := a.admissionRequest()
			other := qualScopedHash("DECISION", a.scope, a.ctx.issuer, []byte("decision-3"))
			r.subject, r.action = other, other
			return a.signed(r, "admission", 0, 950, 1040, admission(a), 0, 2, 4)
		}},
		"a certificate over another body": {certificate: func(a *sp238Admission) []byte {
			r := a.admissionRequest()
			r.digest = qualScopedHash("ADMISSION", []byte("another body"))
			return a.signed(r, "admission", 0, 950, 1040, admission(a), 0, 2, 4)
		}},
		"a certificate of the withdrawal's row": {certificate: func(a *sp238Admission) []byte {
			r := a.admissionRequest()
			r.use = scopedAdmissionWithdrawal
			return a.signed(r, "admission", 0, 950, 1040, admission(a), 0, 2, 4)
		}},
		"a certificate expired at the block": {certificate: func(a *sp238Admission) []byte {
			return a.signed(a.admissionRequest(), "admission", 0, 900, 999, admission(a), 0, 2, 4)
		}},
		"a certificate not yet valid at the block": {certificate: func(a *sp238Admission) []byte {
			return a.signed(a.admissionRequest(), "admission", 0, 1001, 1090, admission(a), 0, 2, 4)
		}},
		"a certificate valid for longer than the bound": {certificate: func(a *sp238Admission) []byte {
			return a.signed(a.admissionRequest(), "admission", 0, 950, 1051, admission(a), 0, 2, 4)
		}},
		"a certificate that is no frame":          {certificate: func(*sp238Admission) []byte { return []byte("certificate") }},
		"a decision valid until before the block": {validUntil: 999},
		"five arguments":                          {arguments: func(_ *sp238Admission, a [][]byte) [][]byte { return a[:5] }},
		"seven arguments":                         {arguments: func(_ *sp238Admission, a [][]byte) [][]byte { return append(a, []byte("more")) }},
		"a validity of seven bytes": {arguments: func(_ *sp238Admission, a [][]byte) [][]byte {
			a[4] = a[4][1:]
			return a
		}},
		"no commitment": {arguments: func(_ *sp238Admission, a [][]byte) [][]byte {
			a[3] = nil
			return a
		}},
		"another scope owner": {arguments: func(_ *sp238Admission, a [][]byte) [][]byte {
			a[0] = bytes.Repeat([]byte{4}, 32)
			return a
		}},
		"another programme": {arguments: func(_ *sp238Admission, a [][]byte) [][]byte {
			a[1] = []byte("other")
			return a
		}},
		"attached value": {value: 1},
		"no admission head in the state": {seed: func(a *sp238Admission, accounts state.AccountsAdapter) {
			sp238Put(t, accounts, append([]byte(scopedAdmissionPrefix+"current@"), qualScopedHash("SCOPE", a.scope, []byte("REGISTER_TOKEN_ADMISSION"))...), nil)
		}},
		"no plane record": {seed: func(_ *sp238Admission, accounts state.AccountsAdapter) {
			sp238Put(t, accounts, []byte(genesisPlaneKey), nil)
		}},
		// No re-admission path (DEFECTS 60): after a withdrawal of the
		// issuer in the scope, no decision of it is recorded.
		"the issuer withdrawn in the scope": {seed: func(a *sp238Admission, accounts state.AccountsAdapter) {
			sp238Put(t, accounts, append([]byte(scopedAdmissionPrefix+"standing@"), qualScopedHash("STANDING", a.scope, a.ctx.issuer)...),
				[]byte{0, 0, 0, 0, 0, 0, 0, 1})
		}},
		// An existing version with another body.
		"decision-1 with another body": {version: "decision-1"},
	}
	for label, o := range cases {
		a := sp238AdmissionNew(t, o)
		a.arm(3000000)
		before, budget := a.decision(), a.budget()
		code, err := a.run()
		require.NoError(t, err, label)
		require.False(t, errors.Is(err, vm.ErrDRWAExecution), label)
		require.Equal(t, vmcommon.UserError, code, label)
		require.Equal(t, before, a.decision(), "%s: nothing recorded", label)
		require.Equal(t, budget, a.budget(), "%s: nothing charged", label)
	}

	// More gas than the call has; a node without the operation; construction.
	a := sp238AdmissionNew(t, sp238AdmissionOptions{})
	a.arm(1 << 40)
	code, _ := a.run()
	require.NotEqual(t, vmcommon.Ok, code)
	require.Empty(t, a.decision())
	a = sp238AdmissionNew(t, sp238AdmissionOptions{})
	ingress := a.install()
	code, err := a.run()
	require.NotEqual(t, vmcommon.Ok, code)
	require.False(t, errors.Is(err, vm.ErrDRWAExecution))
	for label, build := range map[string]func() (LeaseOperation, error){
		"no price":          func() (LeaseOperation, error) { return ingress.AdmissionOperation(0, 100) },
		"no validity bound": func() (LeaseOperation, error) { return ingress.AdmissionOperation(1, 0) },
		"no ingress":        func() (LeaseOperation, error) { return (*RegistrationIngress)(nil).AdmissionOperation(1, 100) },
	} {
		operation, buildErr := build()
		require.ErrorIs(t, buildErr, ErrRegistrationIngress, label)
		require.Nil(t, operation, label)
	}
}

// An exact repeat of a decision in force is accepted and writes nothing
// (owner decision 102 answer 1 and its addition: only while in force, with
// the certificate verified again).
func TestQualSP238AnExactRepeatOfAnAdmissionInForceWritesNothing(t *testing.T) {
	a := sp238AdmissionNew(t, sp238AdmissionOptions{version: "decision-1", validUntil: 5000, seed: func(a *sp238Admission, _ state.AccountsAdapter) {
		a.commitment = []byte("off-chain-evidence-commitment")
	}})
	a.arm(3000000)
	before, budget := a.decision(), a.budget()
	require.NotEmpty(t, before)
	require.Equal(t, before, a.body(), "the world's decision-1 is this exact body")
	code, err := a.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.Equal(t, before, a.decision())
	require.Equal(t, budget, a.budget(), "nothing written")
}

// A contract-address caller is refused (DERIVED, not a new rule: owner
// decision 102 answer 2, issuer only, with 101's case 3, needs the caller's
// key, and a contract address has none).
func TestQualSP238TheAdmissionRefusesAContractCaller(t *testing.T) {
	contract := append(make([]byte, 8), bytes.Repeat([]byte{5}, 24)...)
	a := sp238AdmissionNew(t, sp238AdmissionOptions{})
	a.arm(3000000)
	run := a.w.candidate.operations.run[AdmissionDecisionFunctionName]
	refused := false
	a.w.candidate.operations.run[AdmissionDecisionFunctionName] = func(call LeaseOperationCall) (*vmcommon.VMOutput, error) {
		changed := call
		input := *call.Input
		input.CallerAddr = bytes.Clone(contract)
		changed.Input = &input
		output, err := run(changed)
		require.Nil(t, output)
		require.ErrorIs(t, err, ErrRegistrationIngress)
		require.ErrorIs(t, err, errInitialQualificationCaller)
		refused = true
		return run(call)
	}
	code, err := a.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code, "the issuer's own call, after the refused contract caller")
	require.True(t, refused)
}

// The standing no-fatal-class sweeps for the admission: limits and budget
// states.
func TestQualSP238NoLimitOrBudgetStateMakesAnAdmissionFatal(t *testing.T) {
	outcome := func(label string, change func(a *sp238Admission)) vmcommon.ReturnCode {
		a := sp238AdmissionNew(t, sp238AdmissionOptions{})
		a.arm(3000000)
		change(a)
		budget := a.budget()
		code, err := a.run()
		require.NoError(t, err, label)
		require.False(t, errors.Is(err, vm.ErrDRWAExecution), label)
		require.Contains(t, []vmcommon.ReturnCode{vmcommon.Ok, vmcommon.UserError}, code, label)
		if code == vmcommon.UserError {
			require.Equal(t, budget, a.budget(), "%s: nothing retained", label)
			require.Empty(t, a.decision(), label)
		}
		return code
	}
	denied := 0
	for axis, limits := range map[string]func(v uint64) RegistrationResourceLimits{
		"retained records": func(v uint64) RegistrationResourceLimits {
			return RegistrationResourceLimits{Records: v, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}
		},
		"new records per epoch": func(v uint64) RegistrationResourceLimits {
			return RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: v}
		},
		"retained bytes (x256)": func(v uint64) RegistrationResourceLimits {
			return RegistrationResourceLimits{Records: 1000, RetainedBytes: v * 256, NewRecordsPerEpoch: 100}
		},
	} {
		accepted := false
		for v := uint64(1); v <= 16; v++ {
			label := fmt.Sprintf("%s %d", axis, v)
			code := outcome(label, func(a *sp238Admission) { a.w.candidate.ingress.args.Limits = limits(v) })
			if code == vmcommon.Ok {
				accepted = true
				continue
			}
			require.False(t, accepted, "%s: accepted at a smaller limit, denied at a larger one", label)
			denied++
		}
		require.True(t, accepted, "%s: the grid reaches limits that hold the admission", axis)
	}
	require.Positive(t, denied)
	for name, corrupt := range sp238BudgetIntegrityStates() {
		code := outcome("the budget record: "+name, func(a *sp238Admission) {
			key := []byte(scopedAdmissionPrefix + "budget")
			sp238Put(t, a.w.store, key, corrupt(a.system(key), uint64(a.w.header.GetEpoch())))
		})
		require.Equal(t, vmcommon.UserError, code, "the budget record: %s", name)
	}
}

// sp238AdmissionScopeOf plants, for the world's programme under owner, a scope
// whose current admission head names the world's admission set bound to that
// owner (its fields changed first by change, when set) - for the world's own
// owner it replaces the world's head - and makes the admission's transaction
// that scope's, certified by that set.
func sp238AdmissionScopeOf(t *testing.T, a *sp238Admission, accounts state.AccountsAdapter, owner []byte, change func(fields [][]byte)) {
	t.Helper()
	fields := qualA38Split(a.ctx.admission.body)
	binding := qualA38Split(fields[6])
	binding[1] = bytes.Clone(owner)
	fields[6] = qualRecordFrame(binding...)
	if change != nil {
		change(fields)
	}
	set := a.ctx.admission
	set.body = qualRecordFrame(fields...)
	set.bodyHash = qualA38Hash(qualRecordFrame([]byte("DRWA/AUTHORITY_SET_VERSION_HASH/candidate1"), set.body))
	scope := qualRecordFrame([]byte(sp238Domain), owner, a.ctx.programme)
	set.scope = scope
	version := qualScopedHash("VERSION", scope, nil, set.body)
	key := func(kind string, id []byte) []byte { return append([]byte(scopedAdmissionPrefix+kind+"@"), id...) }
	sp238Put(t, accounts, key("version", version), qualRecordFrame(scope, nil, set.body))
	sp238Put(t, accounts, key("current", qualScopedHash("SCOPE", scope, []byte("REGISTER_TOKEN_ADMISSION"))), qualRecordFrame(scope, version))
	a.ctx.admission, a.scope, a.scopeOwner = set, scope, bytes.Clone(owner)
}

// Owner decision 101 (a), at the admission, each isolated by a control that
// differs only in the key or address under test. This checks key equality
// and membership only; it does not establish that the persons behind the keys
// are independent.
func TestQualSP238TheAdmissionDeniesCasesOneAndThreeOfDecision101(t *testing.T) {
	run := func(label string, seed func(a *sp238Admission, accounts state.AccountsAdapter)) vmcommon.ReturnCode {
		a := sp238AdmissionNew(t, sp238AdmissionOptions{seed: seed})
		a.arm(3000000)
		before := a.budget()
		code, err := a.run()
		require.NoError(t, err, label)
		require.False(t, errors.Is(err, vm.ErrDRWAExecution), label)
		if code != vmcommon.Ok {
			require.Equal(t, before, a.budget(), "%s: nothing charged", label)
			require.Empty(t, a.decision(), label)
		}
		return code
	}
	fresh := sp238FreshMember()
	// Case 3: the issuer's key is a member of the certifying admission set.
	require.Equal(t, vmcommon.Ok, run("control: a fresh key as the set's member 1", func(a *sp238Admission, accounts state.AccountsAdapter) {
		sp238AdmissionScopeOf(t, a, accounts, a.ctx.scopeOwner, sp238ReplaceMember(fresh))
	}))
	require.Equal(t, vmcommon.UserError, run("case 3: the issuer's key as the set's member 1", func(a *sp238Admission, accounts state.AccountsAdapter) {
		sp238AdmissionScopeOf(t, a, accounts, a.ctx.scopeOwner, sp238ReplaceMember(a.ctx.issuer))
	}))
	// Case 1: the issuer is the scope's owner (a scope of the same programme
	// owned by the issuer; control: the same scope owned by another address).
	require.Equal(t, vmcommon.Ok, run("control: a scope owned by another address", func(a *sp238Admission, accounts state.AccountsAdapter) {
		sp238AdmissionScopeOf(t, a, accounts, bytes.Repeat([]byte{8}, 32), nil)
	}))
	require.Equal(t, vmcommon.UserError, run("case 1: a scope owned by the issuer", func(a *sp238Admission, accounts state.AccountsAdapter) {
		sp238AdmissionScopeOf(t, a, accounts, a.ctx.issuer, nil)
	}))
}

// The admission's mandate, reader and purpose-head writer forms, called
// directly inside the lease's own call of the operation (so with the block's
// live header context), each refusing what is not its own.
func TestQualSP238TheAdmissionsMandateReaderAndWriterFormsRefuseWhatIsNotTheirs(t *testing.T) {
	m := &admissionDecisionMandate{}
	require.False(t, m.IsInterfaceNil())
	require.True(t, (*admissionDecisionMandate)(nil).IsInterfaceNil())
	require.ErrorIs(t, m.Verify("WITHDRAW", nil, nil, nil, nil), errScopedAdmission, "only the admission's purpose")

	a := sp238AdmissionNew(t, sp238AdmissionOptions{})
	a.arm(3000000)
	run := a.w.candidate.operations.run[AdmissionDecisionFunctionName]
	checked := false
	a.w.candidate.operations.run[AdmissionDecisionFunctionName] = func(call LeaseOperationCall) (*vmcommon.VMOutput, error) {
		g := a.w.candidate.ingress
		records, err := newScopedAdmissionRecords(call.Accounts, call.Boundary, g.args.Marshaller, g.args.Hasher, []byte(sp238Domain),
			scopedAdmissionLimits{recordBytes: g.args.RecordBytes, records: g.args.Limits.Records, retainedBytes: g.args.Limits.RetainedBytes,
				newRecordsPerEpoch: g.args.Limits.NewRecordsPerEpoch}, registrationNoMandate{}, call.Headers)
		require.NoError(t, err)
		bodies, err := newAuthorityBodyCodec(records.codec, authorityBodyBounds{g.args.RecordBytes, g.args.FieldBytes, g.args.RoleBytes, g.args.MaxMembers})
		require.NoError(t, err)
		view := &admissionDecisionView{records: records, bodies: bodies, context: call.Context, role: g.args.AdmissionRole, caller: a.ctx.issuer}
		request := a.admissionRequest()
		_, err = view.ReadScopedAuthority(request)
		require.NoError(t, err, "control")
		require.False(t, view.IsInterfaceNil())
		_, err = (*admissionDecisionView)(nil).ReadScopedAuthority(request)
		require.ErrorIs(t, err, errInvalidAuthoritySignatures)
		for label, change := range map[string]func(r *scopedAuthorityRequest, v *admissionDecisionView){
			"another use":              func(r *scopedAuthorityRequest, _ *admissionDecisionView) { r.use = scopedAdmissionWithdrawal },
			"another phase":            func(r *scopedAuthorityRequest, _ *admissionDecisionView) { r.phase = scopedPropose },
			"another domain":           func(r *scopedAuthorityRequest, _ *admissionDecisionView) { r.domain = []byte("another-domain") },
			"no caller":                func(_ *scopedAuthorityRequest, v *admissionDecisionView) { v.caller = nil },
			"a scope that is no frame": func(r *scopedAuthorityRequest, _ *admissionDecisionView) { r.scope = []byte("scope") },
			"a scope of another network": func(r *scopedAuthorityRequest, _ *admissionDecisionView) {
				fields := qualA38Split(r.scope)
				fields[0] = []byte("another-domain")
				r.scope = qualRecordFrame(fields...)
			},
			"an unappointed scope": func(r *scopedAuthorityRequest, _ *admissionDecisionView) {
				fields := qualA38Split(r.scope)
				fields[2] = []byte("an unappointed programme")
				r.scope = qualRecordFrame(fields...)
			},
		} {
			r, v := request, *view
			change(&r, &v)
			_, readErr := v.ReadScopedAuthority(r)
			require.Error(t, readErr, label)
		}
		// A store whose system-account load fails.
		faulty := *records
		codec := *faulty.codec
		codec.state = &protectedState{accounts: &sp238FaultyAccounts{AccountsAdapter: call.Accounts, load: errors.New("a load that fails")}}
		faulty.codec = &codec
		v := *view
		v.records = &faulty
		_, err = v.ReadScopedAuthority(request)
		require.Error(t, err, "a store fault")

		// The purpose-head writer forms.
		d := scopedAdmissionDecision{owner: a.ctx.scopeOwner, program: a.ctx.programme, issuer: a.ctx.issuer, version: a.version,
			commitment: a.commitment, authority: a.outerAdmission(), validUntil: HeaderMilliseconds(a.validUntil)}
		require.ErrorIs(t, (*scopedAdmissionRecords)(nil).checkAdmitUnderPurposeHead(call.Context, d, []byte("evidence")), errScopedAdmission)
		require.ErrorIs(t, records.checkAdmitUnderPurposeHead(call.Context, d, nil), errScopedAdmission, "no evidence")
		require.ErrorIs(t, records.admitUnderPurposeHeadOwned(nil, call.Context, d, []byte("evidence")), errScopedAdmission, "no journal operation")
		require.ErrorIs(t, (*scopedAdmissionRecords)(nil).admitUnderPurposeHeadOwned(call.Operation, call.Context, d, []byte("evidence")), errScopedAdmission)
		// Not called here with the lease's own journal operation and a refused
		// input: a write refused inside the journal ends the call in the fatal
		// class, which the operation's read-only check (rule A) prevents by
		// refusing the same input first.
		checked = true
		return run(call)
	}
	code, err := a.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code, "the operation itself, after the direct checks")
	require.True(t, checked)

	// A node without a deployment identity: refused before anything.
	b := sp238AdmissionNew(t, sp238AdmissionOptions{})
	b.arm(3000000)
	b.domain = ""
	code, err = b.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.UserError, code)
	require.Empty(t, b.decision())
}
