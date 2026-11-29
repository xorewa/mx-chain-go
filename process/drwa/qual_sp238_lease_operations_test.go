package drwa

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// SP2-38: the registration point for the other lease-bound operations of the
// ESDT system contract (activation, the setup seal, the open: the rows that
// own them register their operation). A registered operation runs from its
// signed original transaction, through the real processor and system VM,
// inside the lease's operation; unregistered, its function is refused before
// any lease, like a registration without the ingress.
func TestQualSP238ARegisteredLeaseOperationRunsUnderItsOriginalsLease(t *testing.T) {
	world := func() *closingLeaseWorld {
		return newClosingLeaseWorldWith(t, "", func([]byte, state.AccountsAdapter) ([]byte, *big.Int, uint64) {
			return []byte(vm.DRWAActivationFunction + "@01@02"), big.NewInt(0), 60000000
		})
	}
	key := []byte(core.ProtectedKeyPrefix + "DRWA@test@leaseOperation")
	read := func(w *closingLeaseWorld) []byte {
		account, err := w.store.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, err)
		value, _, err := account.(state.UserAccountHandler).RetrieveValue(key)
		require.NoError(t, err)
		return value
	}

	// Unregistered: refused before any lease.
	w := world()
	code, err := w.execute(w.target(t))
	require.ErrorIs(t, err, process.ErrTransactionNotExecutable)
	require.Equal(t, vmcommon.UserError, code)

	// Registered: the operation gets the verified call and the lease's own
	// operation, header and store; what it writes through them stays, its
	// results are handed on, its gas is the call's.
	w = world()
	require.NoError(t, InstallMetachainCarrierNames(w.builtIns))
	var seen LeaseOperationCall
	w.candidate.operations = &leaseOperations{run: map[string]LeaseOperation{
		vm.DRWAActivationFunction: func(call LeaseOperationCall) (*vmcommon.VMOutput, error) {
			seen = call
			writeErr := call.Operation.withWrite(call.Boundary, call.Accounts, func() error {
				account, loadErr := call.Accounts.LoadAccount(core.SystemAccountAddress)
				if loadErr != nil {
					return loadErr
				}
				if saveErr := account.(state.UserAccountHandler).SaveKeyValue(key, []byte("written by the operation")); saveErr != nil {
					return saveErr
				}
				return call.Accounts.SaveAccount(account)
			})
			if writeErr != nil {
				return nil, writeErr
			}
			destination := registryDeltaSystemAddress(1)
			return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: call.Input.GasProvided - 70000, GasRefund: big.NewInt(0),
				OutputAccounts: map[string]*vmcommon.OutputAccount{string(destination): {Address: destination, BalanceDelta: big.NewInt(0),
					OutputTransfers: []vmcommon.OutputTransfer{{Index: 1, Value: big.NewInt(0), GasLimit: 60000,
						Data: []byte(RegistryDeltaFunctionName + "@00"), SenderAddress: bytes.Clone(core.ESDTSCAddress)}}}}}, nil
		}}}
	code, err = w.execute(w.target(t))
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.Equal(t, vm.DRWAActivationFunction, seen.Input.Function)
	require.Equal(t, [][]byte{{1}, {2}}, seen.Input.Arguments)
	require.Equal(t, w.tx.SndAddr, seen.Input.CallerAddr)
	require.NotNil(t, seen.Operation)
	require.NotNil(t, seen.Context)
	require.Same(t, w.candidate.writer.boundary, seen.Boundary)
	require.Equal(t, []byte("written by the operation"), read(w))
	results := w.results()
	require.Len(t, results, 1)
	require.EqualValues(t, 60000, results[0].GetGasLimit())
	require.Equal(t, registryDeltaSystemAddress(1), results[0].GetRcvAddr())

	// The operation refuses: the call is not Ok and nothing it wrote remains.
	w = world()
	w.candidate.operations = &leaseOperations{run: map[string]LeaseOperation{
		vm.DRWAActivationFunction: func(call LeaseOperationCall) (*vmcommon.VMOutput, error) {
			_ = call.Operation.withWrite(call.Boundary, call.Accounts, func() error {
				account, _ := call.Accounts.LoadAccount(core.SystemAccountAddress)
				_ = account.(state.UserAccountHandler).SaveKeyValue(key, []byte("must not remain"))
				return call.Accounts.SaveAccount(account)
			})
			return nil, errors.New("refused")
		}}}
	code, _ = w.execute(w.target(t))
	require.NotEqual(t, vmcommon.Ok, code)
	require.Empty(t, read(w))
	require.Empty(t, w.results())

	// An operation that returns no success, or more gas than the call had: an
	// execution failure.
	for label, output := range map[string]*vmcommon.VMOutput{
		"no output":                       nil,
		"an output that is not a success": {ReturnCode: vmcommon.UserError},
		"more gas than the call had":      {ReturnCode: vmcommon.Ok, GasRemaining: 1 << 62},
	} {
		w = world()
		given := output
		w.candidate.operations = &leaseOperations{run: map[string]LeaseOperation{
			vm.DRWAActivationFunction: func(LeaseOperationCall) (*vmcommon.VMOutput, error) { return given, nil }}}
		code, err = w.execute(w.target(t))
		require.Error(t, err, label)
		require.NotEqual(t, vmcommon.Ok, code, label)
	}

	// Another function than the registered one is not admitted by it.
	require.False(t, w.candidate.admitsReserved("DRWAUnknownOperation"))
	require.True(t, w.candidate.admitsReserved(vm.DRWAActivationFunction))
	require.False(t, w.candidate.admitsReserved(vm.DRWARegistrationFunction), "the registration needs its ingress")
	require.False(t, (*registrationCandidate)(nil).admitsReserved(vm.DRWAActivationFunction))
	_, err = (*registrationNativeLease)(nil).RunDRWALeaseOperation(nil)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
}

// The registration point on the classification owner: once per function, only
// for a lease-bound function that is not a registration function, and every
// candidate of the node has the operations.
func TestQualSP238LeaseOperationsAreRegisteredOncePerFunction(t *testing.T) {
	f := qualSP225NewMeta(t, true)
	owner := f.owner
	operation := func(LeaseOperationCall) (*vmcommon.VMOutput, error) { return nil, nil }
	require.ErrorIs(t, owner.SetLeaseOperation(vm.DRWAActivationFunction, nil), ErrInvalidRegistryRegistration)
	require.ErrorIs(t, owner.SetLeaseOperation("issue", operation), ErrInvalidRegistryRegistration, "not a lease-bound function")
	require.ErrorIs(t, owner.SetLeaseOperation(vm.DRWARegistrationFunction, operation), ErrInvalidRegistryRegistration)
	require.ErrorIs(t, owner.SetLeaseOperation(vm.DRWABootstrapIntentFunction, operation), ErrInvalidRegistryRegistration)
	require.NoError(t, owner.SetLeaseOperation(vm.DRWAActivationFunction, operation))
	require.ErrorIs(t, owner.SetLeaseOperation(vm.DRWAActivationFunction, operation), ErrInvalidRegistryRegistration, "once")
	// Registered before any candidate exists: the first candidate and every
	// later one have the node's operations.
	require.NoError(t, owner.BeginExecution())
	require.True(t, owner.current.admitsReserved(vm.DRWAActivationFunction))
	f.commit(t)
	require.NoError(t, owner.BeginExecution())
	require.True(t, owner.current.admitsReserved(vm.DRWAActivationFunction), "every later candidate")
	// Registered while a candidate is open: that candidate has them too.
	late := qualSP225NewMeta(t, true)
	require.NoError(t, late.owner.BeginExecution())
	require.False(t, late.owner.current.admitsReserved(vm.DRWAActivationFunction))
	require.NoError(t, late.owner.SetLeaseOperation(vm.DRWAActivationFunction, operation))
	require.True(t, late.owner.current.admitsReserved(vm.DRWAActivationFunction), "the open candidate")
	require.True(t, vm.IsDRWALeaseOperation(vm.DRWAActivationFunction))
	require.True(t, vm.IsDRWALeaseOperation(vm.DRWARegistrationFunction))
	require.True(t, vm.IsDRWALeaseOperation(vm.DRWABootstrapIntentFunction))
	require.False(t, vm.IsDRWALeaseOperation("issue"))
	require.False(t, vm.IsDRWALeaseOperation(""))
}

// AdmissionFor: inside a lease-bound operation, the admission bound to the
// consumed intent of a registered token, on the lease's own candidate writer.
// The world's store holds a registered token as a registration leaves it
// (association, activation record, CONSUMED intent); the transaction is an
// activation-named call whose fixture operation asks for the admission.
func TestQualSP238AdmissionOfARegisteredTokenInsideALeaseOperation(t *testing.T) {
	token := []byte("TOKEN-abcdef")
	build := func(seed func(r *sp238Registration, accounts state.AccountsAdapter), arrange func(r *sp238Registration)) (*RegistrationAdmission, error, *sp238Registration, vmcommon.ReturnCode) {
		base := &sp238Registration{t: t, supported: true, domain: sp238Domain, value: big.NewInt(0), certificates: &sp238Certificates{}, intentGas: 5000000}
		r := sp238WorldFrom(t, base, func(r *sp238Registration, accounts state.AccountsAdapter) {
			manager := ReservedManagerAddress()
			sp238Put(t, accounts, append([]byte(registrationIntentPrefix), r.ctx.intentID...), qualRecordFrame(r.ctx.intentBody, []byte("CONSUMED"), token))
			sp238Put(t, accounts, append([]byte(registrationAssociationPrefix), token...),
				qualRecordFrame(token, r.ctx.intentID, r.ctx.intentHash, r.ctx.intentBody, manager))
			sp238Put(t, accounts, append([]byte(registrationActivationPrefix), token...), qualRecordFrame(token, r.ctx.intentID, []byte("BootstrapDeny")))
			if seed != nil {
				seed(r, accounts)
			}
		}, func(*sp238Registration) []byte { return []byte(vm.DRWAActivationFunction + "@" + hexEncode(token)) })
		ingress := r.install()
		if arrange != nil {
			arrange(r)
		}
		var admission *RegistrationAdmission
		var admissionErr error
		r.w.candidate.operations = &leaseOperations{run: map[string]LeaseOperation{
			vm.DRWAActivationFunction: func(call LeaseOperationCall) (*vmcommon.VMOutput, error) {
				admission, admissionErr = ingress.AdmissionFor(call, call.Input.Arguments[0])
				if admissionErr != nil {
					return nil, admissionErr
				}
				// The covered-transition check of the bound admission, at the
				// lease's evaluated header: the decision is current here.
				if covered := admission.coveredAdmission(call.Context, admission.owner.records.mustBody(t, r.ctx.intentBody)); covered != nil {
					admissionErr = covered
					return nil, covered
				}
				return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: call.Input.GasProvided}, nil
			}}}
		code, _ := r.run()
		return admission, admissionErr, r, code
	}

	// reconsume replaces the token's consumed intent by one whose body
	// differs as change says, with its hash and identifier derived again.
	reconsume := func(r *sp238Registration, accounts state.AccountsAdapter, change func(intent [][]byte)) {
		sp238Reintent(t, r, accounts, change)
		manager := ReservedManagerAddress()
		sp238Put(t, accounts, append([]byte(registrationIntentPrefix), r.ctx.intentID...), qualRecordFrame(r.ctx.intentBody, []byte("CONSUMED"), token))
		sp238Put(t, accounts, append([]byte(registrationAssociationPrefix), token...),
			qualRecordFrame(token, r.ctx.intentID, r.ctx.intentHash, r.ctx.intentBody, manager))
		sp238Put(t, accounts, append([]byte(registrationActivationPrefix), token...), qualRecordFrame(token, r.ctx.intentID, []byte("BootstrapDeny")))
	}

	admission, err, r, code := build(nil, nil)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.Equal(t, r.ctx.intentID, admission.owner.id)
	require.Equal(t, r.ctx.intentHash, admission.owner.digest)
	require.Equal(t, ReservedManagerAddress(), admission.owner.manager)
	require.EqualValues(t, 3, admission.owner.shards, "the node's execution shards, for the readiness phase")
	require.Equal(t, []byte(sp238Domain), admission.domain)
	require.NotNil(t, admission.admission, "the withdrawal binding")
	require.Same(t, r.w.candidate.writer.boundary, admission.owner.boundary, "on the lease's own writer")
	// It cannot register or retain: its verifier refuses every purpose.
	require.ErrorIs(t, admission.verifier.VerifyRegistration("REGISTER_TOKEN", nil, nil, nil, nil, []byte{1}, 0, 0), ErrRegistrationIngress)
	require.False(t, registrationNoVerifier{}.IsInterfaceNil())
	// Outside the lease that bound it, and for another call, the admission's
	// own entries refuse before reading anything.
	context, contextErr := r.w.candidate.native.headers.EvaluatedHeaderTimeContext()
	require.NoError(t, contextErr)
	creation := []byte("a creation body")
	require.ErrorIs(t, admission.checkAuthenticatedCreation(nil, r.ctx.intentID, creation, ReservedManagerAddress(), []byte("TOKEN")), errInvalidMetaContext)
	require.ErrorIs(t, admission.checkAuthenticatedCreation(context, r.ctx.intentHash, creation, ReservedManagerAddress(), []byte("TOKEN")),
		errInvalidRegistrationRecord, "another intent")
	require.ErrorIs(t, admission.checkAuthenticatedCreation(context, r.ctx.intentID, nil, ReservedManagerAddress(), []byte("TOKEN")),
		errInvalidRegistrationRecord, "no creation body")
	require.ErrorIs(t, admission.checkAuthenticatedCreation(context, r.ctx.intentID, creation, ReservedManagerAddress(), []byte("TOKEN")),
		errInvalidRegistrationRecord, "three proofs where a creation needs eight")
	_, ownedErr := admission.registerTokenForAuthenticatedCreationOwned(nil, context, r.ctx.intentID, creation, nil, nil, nil, nil, nil, nil, 0, nil)
	require.ErrorIs(t, ownedErr, errInvalidMetaContext, "no operation")
	require.ErrorIs(t, (*RegistrationAdmission)(nil).retainBootstrapIntentArgumentsOwned(nil, context, nil, nil), errInvalidRegistrationRecord)
	require.ErrorIs(t, admission.bootstrapIntentRetention(context, [][]byte{r.ctx.intentBody}, nil, false), errInvalidRegistrationRecord, "one argument")
	require.Error(t, admission.bootstrapIntentRetention(context, [][]byte{nil, nil}, nil, false), "empty arguments")
	require.Error(t, admission.bootstrapIntentRetention(nil, [][]byte{r.ctx.intentBody, []byte("proof")}, nil, false), "no header-time context")

	for label, c := range map[string]struct {
		seed    func(r *sp238Registration, accounts state.AccountsAdapter)
		arrange func(r *sp238Registration)
	}{
		// The token's consumed intent carries an admission decision that is
		// not the six-field decision, or a scope that is not the three-field
		// scope: an intent body's fields are opaque to the record codec.
		"a consumed intent whose admission decision is no frame": {seed: func(r *sp238Registration, accounts state.AccountsAdapter) {
			reconsume(r, accounts, func(intent [][]byte) { intent[10] = []byte("decision") })
		}},
		"a consumed intent whose decision names a scope that is no frame": {seed: func(r *sp238Registration, accounts state.AccountsAdapter) {
			reconsume(r, accounts, func(intent [][]byte) {
				decision := qualA38Split(intent[10])
				decision[0] = []byte("scope")
				intent[10] = qualRecordFrame(decision...)
			})
		}},
		"the node's member bound is below a set's five members": {arrange: func(r *sp238Registration) { r.w.candidate.ingress.args.MaxMembers = 4 }},
		"a token without an association": {seed: func(_ *sp238Registration, accounts state.AccountsAdapter) {
			sp238Put(t, accounts, append([]byte(registrationAssociationPrefix), token...), nil)
		}},
		"an association under another manager": {seed: func(r *sp238Registration, accounts state.AccountsAdapter) {
			sp238Put(t, accounts, append([]byte(registrationAssociationPrefix), token...),
				qualRecordFrame(token, r.ctx.intentID, r.ctx.intentHash, r.ctx.intentBody, bytes.Repeat([]byte{9}, 32)))
		}},
		"an intent that is still OPEN": {seed: func(r *sp238Registration, accounts state.AccountsAdapter) {
			sp238Put(t, accounts, append([]byte(registrationIntentPrefix), r.ctx.intentID...), qualRecordFrame(r.ctx.intentBody, []byte("OPEN"), nil))
		}},
		"an intent consumed for another token": {seed: func(r *sp238Registration, accounts state.AccountsAdapter) {
			sp238Put(t, accounts, append([]byte(registrationIntentPrefix), r.ctx.intentID...),
				qualRecordFrame(r.ctx.intentBody, []byte("CONSUMED"), []byte("OTHER-abcdef")))
		}},
		"the genesis committed no reserved manager": {seed: func(_ *sp238Registration, accounts state.AccountsAdapter) {
			sp238Put(t, accounts, []byte(reservedManagerKey), nil)
		}},
		"the admission decision is withdrawn": {seed: func(r *sp238Registration, accounts state.AccountsAdapter) {
			id := qualScopedHash("DECISION", r.ctx.admission.scope, r.ctx.issuer, []byte("decision-1"))
			sp238Put(t, accounts, append([]byte(scopedAdmissionPrefix+"withdrawn@"), id...), qualA38Split(r.ctx.intentBody)[10])
		}},
		// Planted: a registration refuses such an intent, so no token is
		// registered under one.
		"a consumed intent whose scope owner is no address": {seed: func(r *sp238Registration, accounts state.AccountsAdapter) {
			reconsume(r, accounts, func(intent [][]byte) {
				decision := qualA38Split(intent[10])
				scope := qualA38Split(decision[0])
				scope[1] = scope[1][:31]
				decision[0] = qualRecordFrame(scope...)
				intent[10] = qualRecordFrame(decision...)
			})
		}},
		"the node has no deployment identity":    {arrange: func(r *sp238Registration) { r.domain = "" }},
		"the node's domain is another network's": {arrange: func(r *sp238Registration) { r.domain = "another-domain" }},
	} {
		_, refusal, _, refusedCode := build(c.seed, c.arrange)
		require.Error(t, refusal, label)
		if label == "the node's domain is another network's" {
			// Found by the mutation self-audit (block 1, M2): refused at the
			// service's own comparison of the intent's network with the
			// node's - its bare error - not by a later check with a cause.
			require.True(t, refusal == ErrRegistrationIngress, "%s: got %v", label, refusal)
		}
		require.Equal(t, vmcommon.UserError, refusedCode, label)
	}

	// Outside a lease operation there is no candidate: refused.
	_, err = r.w.candidate.ingress.AdmissionFor(LeaseOperationCall{}, token)
	require.ErrorIs(t, err, ErrRegistrationIngress)
	_, err = (*RegistrationIngress)(nil).AdmissionFor(LeaseOperationCall{}, token)
	require.ErrorIs(t, err, ErrRegistrationIngress)
}

// mustBody decodes an intent body for a test.
func (s *registrationRecords) mustBody(t *testing.T, encoded []byte) bootstrapIntentBody {
	t.Helper()
	body, err := s.decodeBody(encoded)
	require.NoError(t, err)
	return body
}
