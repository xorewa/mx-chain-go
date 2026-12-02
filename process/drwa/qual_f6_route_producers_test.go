package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// These are interface-contract observations only. No holder or programme
// record is written, and no positive public route or price is installed.
type f6CurrentRoutePolicy struct {
	errProfile, errFactors, errRestrictions error
	observation                             directHolderFactorObservation
}

func (p *f6CurrentRoutePolicy) IsInterfaceNil() bool { return p == nil }
func (p *f6CurrentRoutePolicy) VerifyDirectHolderProfile(*HeaderTimeContext, positionTransferBinding, directHolderRouteProfile) error {
	return p.errProfile
}
func (p *f6CurrentRoutePolicy) CurrentDirectHolderFactors(*HeaderTimeContext, positionTransferBinding, []byte, []byte, directHolderHeads, directHolderHeads) (directHolderFactorObservation, error) {
	return p.observation, p.errFactors
}
func (p *f6CurrentRoutePolicy) VerifyDirectHolderRestrictions(*HeaderTimeContext, positionTransferBinding, []byte, []byte) error {
	return p.errRestrictions
}

type f6NativePreludeProbe struct {
	calls int
	err   error
}

func (p *f6NativePreludeProbe) IsInterfaceNil() bool { return p == nil }
func (p *f6NativePreludeProbe) CheckDRWADirectHolderPrelude(*state.AccountsDB, *nativeTx.Transaction, *vmcommon.ContractCallInput) error {
	p.calls++
	return p.err
}

func TestQualF6RouteHostInterfaceContracts(t *testing.T) {
	f := directRouteWorld(t)
	header := f.w.setup.context
	pending := f1PendingProfile(t)
	require.Zero(t, pending.PositiveAmountBytes)
	require.Zero(t, pending.DirectHolderTransferGas)
	policy := &f6CurrentRoutePolicy{}
	probe := &f6NativePreludeProbe{}
	prelude := &nativeDirectHolderPrelude{store: f.w.db, owner: probe}
	h := &nativeDirectHolderHost{prelude: prelude, policy: policy,
		profile: directHolderRouteProfile{pending.PositiveAmountBytes, pending.DirectHolderTransferGas}}
	require.False(t, h.IsInterfaceNil())
	require.True(t, (*nativeDirectHolderHost)(nil).IsInterfaceNil())
	require.ErrorIs(t, h.NativePrelude(f.tx, f.input, header), errDirectHolderRoute)
	_, err := h.GateGas(f.binding, header)
	require.ErrorIs(t, err, errDirectHolderRoute)
	require.Zero(t, probe.calls)
	// Reuse the existing parser-test width (32) and direct-route unit
	// price (19) solely as inert interface-test parameters through a
	// separately pinned test overlay. These are NOT measured values,
	// and are never added to the programme's proposal or node config.
	testOnly := f1PendingProfile(t, "\nPositiveAmountBytes = 32\nDirectHolderTransferGas = 19\n")
	h.profile = directHolderRouteProfile{testOnly.PositiveAmountBytes, testOnly.DirectHolderTransferGas}
	require.NoError(t, h.NativePrelude(f.tx, f.input, header))
	require.Equal(t, 1, probe.calls)
	probe.err = directFixtureDenial
	require.ErrorIs(t, h.NativePrelude(f.tx, f.input, header), directFixtureDenial)
	probe.err = nil
	for _, value := range [][]byte{nil, {0}, bytes.Repeat([]byte{1}, int(testOnly.PositiveAmountBytes)+1)} {
		input := cloneDirectInput(f.input)
		input.Arguments[1] = value
		require.ErrorIs(t, h.NativePrelude(f.tx, input, header), errDirectHolderRoute)
	}
	require.Equal(t, 2, probe.calls)
	require.ErrorIs(t, h.NativePrelude(f.tx, nil, header), errDirectHolderRoute)
	require.ErrorIs(t, (*nativeDirectHolderPrelude)(nil).NativePrelude(f.tx, f.input, header), errDirectHolderRoute)
	require.ErrorIs(t, (&nativeDirectHolderPrelude{}).NativePrelude(f.tx, f.input, header), errDirectHolderRoute)
	require.ErrorIs(t, prelude.NativePrelude(f.tx, f.input, nil), errDirectHolderRoute)

	gas, err := h.GateGas(f.binding, header)
	require.NoError(t, err)
	require.Equal(t, testOnly.DirectHolderTransferGas, gas)
	policy.errProfile = directFixtureDenial
	gas, err = h.GateGas(f.binding, header)
	require.ErrorIs(t, err, directFixtureDenial)
	require.Zero(t, gas)
	policy.errProfile = nil
	_, err = h.GateGas(f.binding, nil)
	require.ErrorIs(t, err, errDirectHolderRoute)

	at, err := header.Milliseconds()
	require.NoError(t, err)
	s, d := holderFactorIdentity{f.binding.token, f.tx.SndAddr, f.binding.epoch, 1}, holderFactorIdentity{f.binding.token, f.tx.RcvAddr, f.binding.epoch, 1}
	eligibility := func(id holderFactorIdentity) *holderEligibilityFact {
		return &holderEligibilityFact{identity: id, canonicalFinal: true, mayHold: true, mayReceive: true, maySend: true, validFrom: uint64(at), validUntil: uint64(at)}
	}
	crime := func(id holderFactorIdentity) *holderFinancialCrimeFact {
		return &holderFinancialCrimeFact{identity: id, canonicalFinal: true, cleared: true, clearanceValidUntil: uint64(at)}
	}
	mustHold := true
	policy.observation = directHolderFactorObservation{s, d, &mustHold, eligibility(s), eligibility(d), crime(s), crime(d)}
	verify := func(want error) {
		t.Helper()
		err := h.VerifyForward(f.binding, f.tx.SndAddr, f.tx.RcvAddr, f.host.heads[string(f.tx.SndAddr)], f.host.heads[string(f.tx.RcvAddr)], header)
		if want == nil {
			require.NoError(t, err)
		} else {
			require.ErrorIs(t, err, want)
		}
	}
	verify(nil)
	policy.errRestrictions = directFixtureDenial
	verify(directFixtureDenial)
	policy.errRestrictions = nil
	policy.errFactors = directFixtureDenial
	verify(directFixtureDenial)
	policy.errFactors = nil
	policy.observation.destination = s
	verify(errDirectHolderRoute)
	policy.observation.destination = d
	policy.observation.destinationCrime = nil
	verify(errForwardComplianceFactor)
	require.ErrorIs(t, h.VerifyForward(f.binding, f.tx.SndAddr, f.tx.RcvAddr, directHolderHeads{}, f.host.heads[string(f.tx.RcvAddr)], header), errDirectHolderRoute)
	require.ErrorIs(t, h.VerifyForward(f.binding, f.tx.SndAddr, f.tx.RcvAddr, f.host.heads[string(f.tx.SndAddr)], f.host.heads[string(f.tx.RcvAddr)], nil), errDirectHolderRoute)
}

func TestQualF6DirectRouteExistingAccountsResolver(t *testing.T) {
	f := routeOperationFixture(t)
	guard, accounts, err := newRouteNativeGuard(f.store)
	require.NoError(t, err)
	root, journal := qualSP224State(t, f.store)
	s, d, err := resolveExistingDirectHolderAccounts(accounts, f.input)
	require.NoError(t, err)
	require.Equal(t, f.input.CallerAddr, s.AddressBytes())
	require.Equal(t, f.input.RecipientAddr, d.AddressBytes())
	require.False(t, guard.admitted)
	same := *f.input
	same.RecipientAddr = same.CallerAddr
	s, d, err = resolveExistingDirectHolderAccounts(accounts, &same)
	require.NoError(t, err)
	require.Same(t, s, d)
	s, d, err = resolveExistingDirectHolderAccounts(f.store, f.input)
	require.ErrorIs(t, err, errRouteNativeGuard)
	require.Nil(t, s)
	require.Nil(t, d)
	_, _, err = resolveExistingDirectHolderAccounts(accounts, nil)
	require.ErrorIs(t, err, errRouteNativeGuard)
	bad := *f.input
	bad.CallerAddr = nil
	_, _, err = resolveExistingDirectHolderAccounts(accounts, &bad)
	require.ErrorIs(t, err, errRouteNativeGuard)
	bad = *f.input
	bad.RecipientAddr = bytes.Repeat([]byte{9}, 32)
	_, _, err = resolveExistingDirectHolderAccounts(accounts, &bad)
	require.ErrorIs(t, err, state.ErrAccNotFound)
	after, afterJournal := qualSP224State(t, f.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

type f6SupplyPolicyProbe struct {
	t           *testing.T
	raw, digest []byte
	err         error
}

func (p *f6SupplyPolicyProbe) IsInterfaceNil() bool { return p == nil }
func (p *f6SupplyPolicyProbe) VerifySupplyProgramme(_ *HeaderTimeContext, _ lifecycleReadView, digest, supply []byte) (supplyProgrammeObservation, error) {
	require.Equal(p.t, p.raw, supply)
	require.Equal(p.t, p.digest, digest)
	return supplyProgrammeObservation{digest: bytes.Clone(p.digest)}, p.err
}

func TestQualF6SupplyProgrammeReadsActualOriginState(t *testing.T) {
	w := qualOwnedSupplyNew(t, core.Fungible)
	w.begin(t)
	// Existing component native-mint fixture; not admitted programme issuance.
	mint := w.input(core.BuiltInFunctionESDTLocalMint, w.origin, w.origin, w.token, []byte{5})
	require.NoError(t, w.supply(t, mint, 0, nil))
	w.refresh(t)
	require.EqualValues(t, 5, w.recordsSupply(t).accounting.liveSupply.Uint64())
	key, _ := qualSetupKeys()
	var view lifecycleReadView
	require.NoError(t, w.owner.Execute(func() (*vmcommon.VMOutput, error) {
		return w.reader.current.withCurrent(w.setup.context, w.token, 1, w.setup.hash, func(v lifecycleReadView) (*vmcommon.VMOutput, error) {
			view = cloneLifecycleReadView(v)
			return nil, nil
		})
	}))
	root, journal := qualSP224State(t, w.db)
	digest := w.reader.current.current.codec.hasher.Compute("inert supply reader interface check")
	policy := &f6SupplyPolicyProbe{t: t, raw: w.read(t, key), digest: digest}
	reader := &nativeSupplyProgrammeReader{reader: w.reader, policy: policy}
	require.True(t, (*nativeSupplyProgrammeReader)(nil).IsInterfaceNil())
	require.False(t, reader.IsInterfaceNil())
	run := func(requested lifecycleReadView, expected error) {
		t.Helper()
		err := w.owner.Execute(func() (*vmcommon.VMOutput, error) {
			obs, e := reader.ReadSupplyProgramme(w.setup.context, requested, digest)
			if e == nil {
				require.Equal(t, digest, obs.digest)
			}
			return nil, e
		})
		if expected == nil {
			require.NoError(t, err)
		} else {
			require.ErrorIs(t, err, expected)
		}
	}
	run(view, nil)
	policy.err = directFixtureDenial
	run(view, directFixtureDenial)
	policy.err = nil
	reader.policy = nil
	run(view, errSupplyAccounting)
	reader.policy = policy
	wrong := cloneLifecycleReadView(view)
	wrong.supplyOriginShard = (wrong.supplyOriginShard + 1) % 3
	run(wrong, errSupplyAccounting)
	wrong = cloneLifecycleReadView(view)
	wrong.lifecycle = "OPEN"
	run(wrong, errSupplyAccounting)
	_, err := w.reader.readNativeSupplyProgrammeState(nil, view)
	require.ErrorIs(t, err, errSupplyAccounting)
	_, err = w.reader.readNativeSupplyProgrammeState(w.setup.context, view)
	require.Error(t, err, "read outside original boundary")
	after, afterJournal := qualSP224State(t, w.db)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

// Measure representability on the existing native FT/position component,
// independently of a positive programme policy. Structural width is NOT
// approval of PositiveAmountBytes or a measurement of the public gate.
func TestQualF6MeasureFTStructuralAmountWidth(t *testing.T) {
	w := sp235Open(t, core.Fungible)
	width := w.reader.records.maxAmountBytes
	require.Positive(t, width)
	// Maximal magnitude representable by the existing structural codec.
	q := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), uint(width*8)), big.NewInt(1))
	require.Len(t, q.Bytes(), width)
	excess := new(big.Int).Add(q, big.NewInt(1))
	require.Len(t, excess.Bytes(), width+1)
	w.unchanged("one byte outside structural width", func() error {
		return w.supply(t, w.input(core.BuiltInFunctionESDTLocalMint, w.origin, w.origin, w.token, excess.Bytes()), 0, nil)
	})
	require.NoError(t, w.supply(t, w.input(core.BuiltInFunctionESDTLocalMint, w.origin, w.origin, w.token, q.Bytes()), 0, q))
	w.refresh(t)
	require.NoError(t, w.move(w.input(core.BuiltInFunctionESDTTransfer, w.origin, w.holder(), w.token, q.Bytes())))
	w.refresh(t)
	require.Equal(t, q, w.recordsSupply(t).accounting.liveSupply)
	_, positionKey := qualSetupKeys()
	key, err := w.reader.records.positionKey(w.token, core.Fungible, 0, w.holder())
	require.NoError(t, err)
	leaves, err := w.db.ReadProtectedChildLeaves(core.SystemAccountAddress, positionKey, w.read(t, positionKey), [][]byte{key})
	require.NoError(t, err)
	require.Len(t, leaves, 1)
	require.Equal(t, q.Bytes(), leaves[0].Value)
	holder, err := w.db.GetExistingAccount(w.holder())
	require.NoError(t, err)
	raw, _, err := holder.(state.UserAccountHandler).RetrieveValue(append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), w.token...))
	require.NoError(t, err)
	var token esdt.ESDigitalToken
	require.NoError(t, w.args.Marshalizer.Unmarshal(&token, raw))
	require.Equal(t, q, token.Value)
	t.Logf("FT structural component measured magnitude width %d bytes; %d-byte mint refused, exact native balance/position at limit. No positive programme bound or public price approved.", width, width+1)
}
