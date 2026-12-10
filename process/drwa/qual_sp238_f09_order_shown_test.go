package drwa

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	integrationtests "github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// F09 (Part A L3131-3134) for the operations owner entry 204 integrated as
// experimental P1 (plain gated-direct FT) and P3 (origin-only SETUP supply).
// Real account store, the real pinned native built-ins, the supply writer
// and the position route that the five product call sites construct. The
// CEB, authorization and programme providers are the supply rows'
// qualification fixtures; they admit nothing in production. Every refusal is
// checked to leave the store, the journal, the published outputs and both
// DRWA records exactly as they were.

var errF09Probe = errors.New("f09 probe: guard passed")

// f09World is one regulated FT in SETUP after its setup initialization, with
// the supply origin and a second account on the origin's shard.
func f09World(t *testing.T) (*sp235World, []byte) {
	t.Helper()
	w := sp235New(t, core.Fungible)
	holder := w.holder()
	account, err := w.db.LoadAccount(holder)
	require.NoError(t, err)
	// The holder also carries the native local-mint role, so a supply that
	// names it is refused by the DRWA origin guard, not by the native role
	// check.
	raw, err := w.args.Marshalizer.Marshal(&esdt.ESDTRoles{Roles: [][]byte{[]byte(core.ESDTRoleLocalMint)}})
	require.NoError(t, err)
	require.NoError(t, account.(vmcommon.UserAccountHandler).AccountDataHandler().SaveKeyValue(
		append([]byte(core.ProtectedKeyPrefix+core.ESDTRoleIdentifier+core.ESDTKeyIdentifier), w.token...), raw))
	require.NoError(t, w.db.SaveAccount(account))
	w.begin(t)
	require.Equal(t, qualRecordFrame(w.token, certificateNumber(1), []byte("SETUP")),
		w.read(t, append([]byte(lifecycleRecordPrefix), qualRecordFrame(w.token)...)))
	return w, holder
}

func f09Balance(t *testing.T, w *sp235World, address []byte) int64 {
	t.Helper()
	return f6MeasuredToken(t, w.db, address, w.token, w.args.Marshalizer).Int64()
}

// f09Remote is an account address of another shard.
func f09Remote(t *testing.T, w *sp235World) []byte {
	t.Helper()
	remote := bytes.Repeat([]byte{0x44}, len(w.origin))
	for w.args.ShardCoordinator.ComputeId(remote) == w.args.ShardCoordinator.SelfId() {
		remote[len(remote)-1]++
	}
	return remote
}

// f09Transfer runs one ESDTTransfer through executeOwnedPositionRoute, the
// shared position route of the same-shard route (directHolderNativeOwner.go,
// "plain"), the FT source half (nativeDirectFTSource.go, sourceOnly) and the
// FT recipient credit (nativeDirectFTRecipientCredit.go, destinationOnly).
// reached reports whether the call got past the route's lifecycle guard: the
// source half's before-debit hook or the native transfer gate was consulted.
func f09Transfer(t *testing.T, w *sp235World, holder []byte, quantity byte, mode string) (reached bool, err error) {
	t.Helper()
	// Each half has its own shape: the source half debits a local origin
	// toward another shard, the recipient half credits a local holder from
	// another shard, and the same-shard route moves origin -> holder.
	from, to := w.origin, holder
	switch mode {
	case "source":
		to = f09Remote(t, w)
	case "destination":
		from = f09Remote(t, w)
	}
	input := w.input(core.BuiltInFunctionESDTTransfer, from, to, w.token, []byte{quantity})
	op, err := newRouteNativeOperation(w.args, input.Function, func(vmcommon.AccountsAdapter) (vmcommon.PayableHandler, error) {
		return &routeOperationTestPayable{}, nil
	})
	require.NoError(t, err)
	resolver := &routeOperationTestFixture{args: w.args}
	gate := &routeOperationTestGate{check: func(string, []byte, *vmcommon.ParsedESDTTransfers, *vmcommon.ContractCallInput) error {
		reached = true
		if mode == "plain" {
			return nil
		}
		return errF09Probe
	}}
	var beforeDebit func() error
	if mode == "source" {
		beforeDebit = func() error {
			reached = true
			return errF09Probe
		}
	}
	err = w.owner.executeOwned(func(owner *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		out, parsed, runErr := op.executeOwnedPositionRoute(owner, w.reader, w.setup.context, input, gate, resolver.resolve,
			positionTransferBinding{token: w.token, cebHash: w.setup.hash, epoch: 1, maxLegs: 1, maxKeys: 2, leafVersion: &w.leafVersion},
			mode == "source", mode == "destination", beforeDebit)
		if runErr != nil {
			require.Nil(t, out)
			require.Nil(t, parsed)
			return nil, runErr
		}
		require.Equal(t, vmcommon.Ok, out.ReturnCode)
		return []*vmcommon.VMOutput{out}, nil
	})
	return reached, err
}

func f09Unchanged(t *testing.T, w *sp235World, invoke func() error) error {
	t.Helper()
	root, err := w.db.RootHash()
	require.NoError(t, err)
	root = bytes.Clone(root)
	supplyKey, positionKey := qualSetupKeys()
	journal, outputs := w.db.JournalLen(), len(w.owner.outputs)
	supply, positions := w.read(t, supplyKey), w.read(t, positionKey)
	failure := invoke()
	require.Error(t, failure)
	w.refresh(t)
	require.Equal(t, supply, w.read(t, supplyKey))
	require.Equal(t, positions, w.read(t, positionKey))
	require.Equal(t, journal, w.db.JournalLen())
	require.Len(t, w.owner.outputs, outputs)
	after, err := w.db.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	return failure
}

// F09 in order, on one token: the first protected mint (the operation
// nativeInitialSupplyOwner.go constructs, newSupplyNativeOperation with
// executeProgrammeSupply) credits only the designated supply origin and a
// supply naming any other account is refused; during SETUP and SETUP_SEALED
// a forward transfer origin->holder is refused on every position route mode;
// only after OPEN does a separate transfer deliver units, and that delivery
// creates none.
func TestQualF09SetupSupplyOriginOnlyThenOpenThenSeparateDelivery(t *testing.T) {
	w, holder := f09World(t)
	supply := qualF1SupplyBody(t, w.qualOwnedSupplyWriter, supplyOrdinaryIncrease, core.BuiltInFunctionESDTLocalMint, 0, 0, 5)
	mint := w.input(supply.function, w.origin, w.origin, w.token, []byte{5})
	p, programme, pa, sa := sp248Prepare(t, w.qualOwnedSupplyWriter, supply, mint)

	// (a) The exactly approved first mint redirected to the holder, from the
	// origin or from the holder itself, is refused and leaves nothing.
	for name, input := range map[string]*vmcommon.ContractCallInput{
		"origin mints to the holder": w.input(supply.function, w.origin, holder, w.token, []byte{5}),
		"holder mints to itself":     w.input(supply.function, holder, holder, w.token, []byte{5}),
	} {
		err := f09Unchanged(t, w, func() error { return sp248Execute(t, w.qualOwnedSupplyWriter, supply, input, p, programme, pa, sa) })
		require.ErrorIs(t, err, errSupplyAccounting, name)
	}
	// (a) A body that names the holder as its origin, with its own exact
	// approval, is refused: the origin is the CEB's, not the body's.
	other := supply
	other.origin = bytes.Clone(holder)
	toHolder := w.input(other.function, holder, holder, w.token, []byte{5})
	op, oprogramme, opa, osa := sp248Prepare(t, w.qualOwnedSupplyWriter, other, toHolder)
	require.ErrorIs(t, f09Unchanged(t, w, func() error {
		return sp248Execute(t, w.qualOwnedSupplyWriter, other, toHolder, op, oprogramme, opa, osa)
	}), errSupplyAccounting)
	require.Zero(t, f09Balance(t, w, w.origin))
	require.Zero(t, f09Balance(t, w, holder))

	// (a)(d) The first mint credits the origin and only the origin.
	outputs := len(w.owner.outputs)
	require.NoError(t, sp248Execute(t, w.qualOwnedSupplyWriter, supply, mint, p, programme, pa, sa))
	w.refresh(t)
	require.Len(t, w.owner.outputs, outputs+1)
	for address := range w.owner.outputs[outputs].OutputAccounts {
		require.NotEqual(t, string(holder), address, "the supply output names no holder")
	}
	require.EqualValues(t, 5, f09Balance(t, w, w.origin))
	require.Zero(t, f09Balance(t, w, holder))
	require.EqualValues(t, 5, w.position(0, w.origin))
	require.Zero(t, w.position(0, holder))
	require.EqualValues(t, 5, w.recordsSupply(t).accounting.cumulativeIssued.Uint64())
	require.EqualValues(t, 5, w.recordsSupply(t).accounting.liveSupply.Uint64())
	w.positions(t, 1, 5)

	// (b)(c) During SETUP, and after the seal but before OPEN, no position
	// route mode can forward a unit: the lifecycle guard refuses before the
	// native transfer gate or the source half's debit hook is consulted.
	for _, phase := range []string{"SETUP", "SETUP_SEALED"} {
		sp248Phase(t, w.qualOwnedSupplyWriter, "Active", phase)
		for _, mode := range []string{"plain", "source", "destination"} {
			var reached bool
			err := f09Unchanged(t, w, func() error {
				var e error
				reached, e = f09Transfer(t, w, holder, 2, mode)
				return e
			})
			require.ErrorIs(t, err, errSetupLocalState, "%s %s", phase, mode)
			require.False(t, reached, "%s %s", phase, mode)
		}
		require.EqualValues(t, 5, f09Balance(t, w, w.origin))
		require.Zero(t, f09Balance(t, w, holder))
	}

	// (c) OPEN: the same calls pass the lifecycle guard. The source and
	// destination halves stop at the probe and leave nothing.
	sp248Phase(t, w.qualOwnedSupplyWriter, "Active", "OPEN")
	for _, mode := range []string{"source", "destination"} {
		var reached bool
		err := f09Unchanged(t, w, func() error {
			var e error
			reached, e = f09Transfer(t, w, holder, 2, mode)
			return e
		})
		require.ErrorIs(t, err, errF09Probe, mode)
		require.True(t, reached, mode)
	}
	// (c)(d) The separate ordinary transfer delivers to the holder and
	// creates no unit: issued and live supply stay as the mint left them.
	outputs = len(w.owner.outputs)
	reached, err := f09Transfer(t, w, holder, 2, "plain")
	require.NoError(t, err)
	require.True(t, reached)
	w.refresh(t)
	require.Len(t, w.owner.outputs, outputs+1)
	require.EqualValues(t, 3, f09Balance(t, w, w.origin))
	require.EqualValues(t, 2, f09Balance(t, w, holder))
	require.EqualValues(t, 3, w.position(0, w.origin))
	require.EqualValues(t, 2, w.position(0, holder))
	require.EqualValues(t, 5, w.recordsSupply(t).accounting.cumulativeIssued.Uint64())
	require.EqualValues(t, 5, w.recordsSupply(t).accounting.liveSupply.Uint64())
	require.EqualValues(t, 1, w.recordsSupply(t).accounting.nextSupplyNonce)
}

// (d) Issuance and delivery are separate operations by construction: the
// protected supply operation exists only for supply functions and the
// protected route only for transfer functions, so neither call site can be
// given the other's function.
func TestQualF09SupplyAndRouteOperationsAreDisjoint(t *testing.T) {
	w, _ := f09World(t)
	payable := func(vmcommon.AccountsAdapter) (vmcommon.PayableHandler, error) {
		return &routeOperationTestPayable{}, nil
	}
	supply := []string{core.BuiltInFunctionESDTLocalMint, core.BuiltInFunctionESDTLocalBurn,
		core.BuiltInFunctionESDTNFTCreate, core.BuiltInFunctionESDTNFTAddQuantity, core.BuiltInFunctionESDTNFTBurn}
	route := []string{core.BuiltInFunctionESDTTransfer, core.BuiltInFunctionESDTNFTTransfer, core.BuiltInFunctionMultiESDTNFTTransfer}
	for _, name := range supply {
		_, err := newSupplyNativeOperation(w.args, name)
		require.NoError(t, err, name)
		_, err = newRouteNativeOperation(w.args, name, payable)
		require.ErrorIs(t, err, errRouteNativeGuard, name)
	}
	for _, name := range route {
		_, err := newRouteNativeOperation(w.args, name, payable)
		require.NoError(t, err, name)
		_, err = newSupplyNativeOperation(w.args, name)
		require.ErrorIs(t, err, errRouteNativeGuard, name)
	}
}

// (b)(c) The same-shard P1 route (directHolderNativeOwner.go, through
// directHolderRoute.executeInNativeJournal) refuses in SETUP before its
// prelude, price or forward check, and leaves nothing. SETUP_SEALED is
// TestSP250DirectHolderRefusals/closed; OPEN is TestSP250DirectHolderRoute.
func TestQualF09DirectHolderRouteRefusesInSetup(t *testing.T) {
	f := directRouteWorld(t)
	w := f.w
	w.lifecyclePhase("SETUP")
	root, err := w.db.RootHash()
	require.NoError(t, err)
	root = bytes.Clone(root)
	journal, outputs := w.db.JournalLen(), len(w.owner.outputs)
	out, gas, err := f.run(t)
	require.ErrorIs(t, err, errDirectHolderRoute)
	require.Nil(t, out)
	require.Zero(t, gas)
	require.Zero(t, f.host.preludes)
	require.Zero(t, f.host.quotes)
	require.Zero(t, f.host.checks)
	after, err := w.db.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, w.db.JournalLen())
	require.Len(t, w.owner.outputs, outputs)
	require.EqualValues(t, 12, w.position(0, f.tx.SndAddr))
	require.EqualValues(t, 0, w.position(0, f.tx.RcvAddr))
}

// (b)(c) The ordered-batch route (directHolderNativeOwner.go,
// executeOriginalBatch) constructs its operation only after
// withNativeValueOpen: SETUP and SETUP_SEALED refuse and leave nothing, OPEN
// passes. SETUP after readiness on a shard node is
// TestQualF6NativeBatchCurrentRejectsReadySetup.
func TestQualF09BatchRouteNeedsOpen(t *testing.T) {
	w, _ := f09World(t)
	open := func() error {
		return w.owner.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			return nil, op.withWrite(w.owner, w.db, func() error {
				return verifyReadOnlyNativeState(w.owner.stores, func() error {
					return withNativeValueOpen(w.reader.current, w.setup.context, w.token, 1, w.setup.hash)
				}, errOrderedBatch)
			})
		})
	}
	for _, phase := range []string{"SETUP", "SETUP_SEALED"} {
		sp248Phase(t, w.qualOwnedSupplyWriter, "Active", phase)
		require.ErrorIs(t, f09Unchanged(t, w, open), errLifecycleClosed, phase)
	}
	sp248Phase(t, w.qualOwnedSupplyWriter, "Active", "OPEN")
	require.NoError(t, open())
}

// (c) OPEN is reachable only through the seal: from SETUP the lifecycle
// owner refuses OPEN and leaves the record at SETUP.
func TestQualF09SetupCannotOpenWithoutTheSeal(t *testing.T) {
	x := qualSetupLifecycleNew(t)
	before := x.lrc(t)
	require.Equal(t, qualRecordFrame([]byte("TOKEN-abcdef"), certificateNumber(1), []byte("SETUP")), before)
	require.ErrorIs(t, x.advance("OPEN", "SEALED", "QUIESCENCE"), errSetupLifecycle)
	require.Equal(t, before, x.lrc(t))
	require.NoError(t, x.advance("SETUP_SEALED", "READY"))
	require.NoError(t, x.advance("OPEN", "SEALED", "QUIESCENCE"))
	require.Equal(t, qualRecordFrame([]byte("TOKEN-abcdef"), certificateNumber(1), []byte("OPEN")), x.lrc(t))
}

type f09ResourceOwner struct{ calls int }

func (o *f09ResourceOwner) IsInterfaceNil() bool { return o == nil }
func (o *f09ResourceOwner) InitialSupplyResources(*HeaderTimeContext, *nativeValidation.NativeOriginalSourceAuthorization, [2]int) (nativeInitialSupplyResources, error) {
	o.calls++
	return nativeInitialSupplyResources{}, errF09Probe
}

type f09ProgrammeOwner struct{}

func (*f09ProgrammeOwner) IsInterfaceNil() bool { return false }
func (*f09ProgrammeOwner) VerifySupplyProgramme(*HeaderTimeContext, lifecycleReadView, []byte, []byte) (supplyProgrammeObservation, error) {
	return supplyProgrammeObservation{}, errF09Probe
}

// (c) The supply ingress the node factory binds for P3
// (factory/processing/drwaDirectHolderOwner.go,
// NewClassifiedNativeInitialSupplyIngress) has no resource, action-policy or
// programme owner, so it refuses every first supply before any of them is
// consulted. The control attaches the three and shows the refusal is that
// absence.
func TestQualF09ProductInitialSupplyIngressRefusesWhileClosed(t *testing.T) {
	_, _, shards := sp238SShards(t, "preserve-and-close")
	n := shards[0]
	setup := n.withSetup()
	holder, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{Accounts: n.store, Marshaller: setup.args.Marshaller,
		Hasher: setup.args.Hasher, Coordinator: n.coord, RecordBytes: 4096, Dependencies: n.gate, Setup: setup})
	require.NoError(t, err)
	ingress, err := NewClassifiedNativeInitialSupplyIngress(setup, holder)
	require.NoError(t, err)
	auth := &nativeValidation.NativeOriginalSourceAuthorization{}
	root, journal := qualSP224State(t, n.store)
	unchanged := func(t *testing.T) {
		t.Helper()
		after, afterJournal := qualSP224State(t, n.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
	}
	_, err = ingress.InitialSupplyResources(n.context, auth, [2]int{1, 1})
	require.ErrorIs(t, err, errSupplyAccounting)
	unchanged(t)
	_, err = ingress.VerifiedInitialSupply(n.context, nil, auth, nil, initialSupplyPhysicalLimits{})
	require.ErrorIs(t, err, errSupplyAccounting)
	unchanged(t)

	// Existing labelled refusal-only resource/policy/programme probes.
	// They distinguish an absent attachment from a reached but refusing
	// resource owner; no original or value operation is executed.
	resources := &f09ResourceOwner{}
	policy := &qualF1SupplyPolicy{}
	programme := &f09ProgrammeOwner{}
	ingress.resources = resources
	ingress.policy = policy
	ingress.programme = programme
	_, err = ingress.InitialSupplyResources(n.context, auth, [2]int{1, 1})
	require.ErrorIs(t, err, errF09Probe)
	require.Equal(t, 1, resources.calls)
	unchanged(t)

	for _, tc := range []struct {
		name    string
		remove  func()
		restore func()
	}{
		{"resource", func() { ingress.resources = nil }, func() { ingress.resources = resources }},
		{"policy", func() { ingress.policy = nil }, func() { ingress.policy = policy }},
		{"programme", func() { ingress.programme = nil }, func() { ingress.programme = programme }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := resources.calls
			tc.remove()
			defer tc.restore()
			result, err := ingress.InitialSupplyResources(n.context, auth, [2]int{1, 1})
			require.ErrorIs(t, err, errSupplyAccounting)
			require.Equal(t, nativeInitialSupplyResources{}, result)
			require.Equal(t, before, resources.calls)
			unchanged(t)
			tc.restore()
			_, err = ingress.InitialSupplyResources(n.context, auth, [2]int{1, 1})
			require.ErrorIs(t, err, errF09Probe)
			require.Equal(t, before+1, resources.calls)
			unchanged(t)
		})
	}
}

// (a)(d) The reserved supply original addressed to another account, through
// the real native transaction processor and the installed value owner (the
// same owner and native container the node factory binds): it is not
// selected as the P3 supply original, the generic built-in refuses it, and no
// unit is created at the sender or delivered to the recipient.
func TestQualF09SupplyOriginalToAnotherAccountIsNotADelivery(t *testing.T) {
	qualNativeDirectHolderOwnerRefusesUnavailableCurrent(t, false, false, qualValueInitialSupplyToAnotherAccount)
}

func qualF09SupplyToAnotherAccountRefused(t *testing.T, owner *NativeDirectHolderOwner, tx *nativeTx.Transaction,
	execution *qualNativeProcessorResult, db *state.AccountsDB, fees interface{ GetAccumulatedFees() *big.Int },
	sender, recipient, token []byte, nonce uint64, before *big.Int, systemRoot, recipientRoot []byte) {
	t.Helper()
	require.False(t, bytes.Equal(sender, recipient))
	require.False(t, owner.selectInitialSetupSupply(tx), "only a self-addressed original can be the supply original")
	require.False(t, owner.SelectOriginal(tx), "nor is it a holder value original")
	marshalizer := integrationtests.TestMarshalizer
	code, err := execution.TxProc.ProcessTransaction(tx)
	// The ordinary paid failure of a refused built-in call: the generic
	// reserved entry refuses, gas is consumed, the nonce advances.
	require.ErrorIs(t, err, process.ErrFailedTransaction)
	require.Equal(t, vmcommon.UserError, code)
	account := func(address []byte) state.UserAccountHandler {
		t.Helper()
		a, e := db.GetExistingAccount(address)
		require.NoError(t, e)
		return a.(state.UserAccountHandler)
	}
	require.Equal(t, nonce+1, account(sender).GetNonce())
	require.Equal(t, fees.GetAccumulatedFees(), new(big.Int).Sub(before, account(sender).GetBalance()))
	// No unit is created at the sender (its 20 are the fixture's ordinary
	// balance) and none is delivered: the recipient and the system account,
	// which holds the DRWA records, are unchanged.
	require.Equal(t, big.NewInt(20), f6MeasuredToken(t, db, sender, token, marshalizer))
	require.Zero(t, f6MeasuredToken(t, db, recipient, token, marshalizer).Sign())
	require.Equal(t, recipientRoot, account(recipient).GetRootHash())
	require.Equal(t, systemRoot, account(core.SystemAccountAddress).GetRootHash())
	results := execution.IntermediateTxProc.(interface {
		GetIntermediateTransactions() []data.TransactionHandler
	}).GetIntermediateTransactions()
	require.Len(t, results, 1)
	bad, ok := results[0].(*nativeTx.Transaction)
	require.True(t, ok, "only the unchanged failed original is recorded")
	require.Zero(t, bad.GetValue().Sign())
	require.Equal(t, tx.Data, bad.GetData())
	require.Equal(t, recipient, bad.GetRcvAddr())
}
