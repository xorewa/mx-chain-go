package drwa

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// errClaudeDirectFT is the SYNTHETIC owner refusal of these coverage tests.
var errClaudeDirectFT = errors.New("labelled synthetic direct FT owner refusal")

// claudeDirectFTSourceOwner is a SYNTHETIC nativeDirectFTSourceOwner. It
// stands in for the outstanding source-effect, physical-context, P4 resource
// and owner215 terminal owners only inside these labelled coverage tests: it
// records what the native code hands it and returns test-selected answers.
// It is not an admitted source effect, price, record budget or terminal.
type claudeDirectFTSourceOwner struct {
	identity                                                             valueEffectIdentity
	verifyErr, physicalErr, readinessErr, reserveErr, finishErr, readErr error
	limits                                                               directFTRecordLimits
	payload                                                              []byte
	read                                                                 *valueEffectIdentity
	onReadiness, onReserve, onFinish, onRead                             func() error

	verifyCalls, physicalCalls, readinessCalls, reserveCalls, finishCalls, readCalls int

	gotDestination        []byte
	gotQuantity           *big.Int
	gotHeads              directHolderHeads
	gotBinding            positionTransferBinding
	gotAuth               *nativeValidation.NativeOriginalSourceAuthorization
	gotKey                []byte
	gotSize               uint64
	gotReadiness          CarrierReservation
	gotReadinessIdentity  valueEffectIdentity
	gotReserveIdentity    valueEffectIdentity
	gotFinishReservation  CarrierReservation
	gotRemaining          uint64
	gotOriginal           *nativeTx.Transaction
	gotFinishIdentity     valueEffectIdentity
	gotReadIdentity       valueEffectIdentity
	gotPhysicalBindingTok []byte
}

var _ nativeDirectFTSourceOwner = (*claudeDirectFTSourceOwner)(nil)

func (o *claudeDirectFTSourceOwner) IsInterfaceNil() bool { return o == nil }

func (o *claudeDirectFTSourceOwner) VerifyNativeDirectFTSource(_ *HeaderTimeContext, binding positionTransferBinding,
	auth *nativeValidation.NativeOriginalSourceAuthorization, _ *nativeOriginalHolderPolicy, destination []byte,
	quantity *big.Int, heads directHolderHeads) (valueEffectIdentity, error) {
	o.verifyCalls++
	o.gotBinding, o.gotAuth, o.gotDestination, o.gotQuantity, o.gotHeads = binding, auth, destination, quantity, heads
	if o.verifyErr != nil {
		return valueEffectIdentity{}, o.verifyErr
	}
	return o.identity, nil
}

func (o *claudeDirectFTSourceOwner) NativeDirectFTPhysicalContext(_ *HeaderTimeContext, binding positionTransferBinding,
	_ *nativeValidation.NativeOriginalSourceAuthorization) (directFTRecordLimits, []byte, error) {
	o.physicalCalls++
	o.gotPhysicalBindingTok = binding.token
	if o.physicalErr != nil {
		return directFTRecordLimits{}, nil, o.physicalErr
	}
	return o.limits, o.payload, nil
}

func (o *claudeDirectFTSourceOwner) ReserveNativeDirectFTRecord(_ *HeaderTimeContext, _ *nativeValidation.NativeOriginalSourceAuthorization,
	identity valueEffectIdentity, key []byte, size uint64) error {
	o.reserveCalls++
	o.gotReserveIdentity, o.gotKey, o.gotSize = identity, key, size
	if o.onReserve != nil {
		if err := o.onReserve(); err != nil {
			return err
		}
	}
	return o.reserveErr
}

// The synthetic source specimen preserves its historical direct record
// write. Production uses NativeDirectFTSourceCarrierOwner's budgeted writer.
func (o *claudeDirectFTSourceOwner) PersistNativeDirectFTRecord(_ *HeaderTimeContext,
	_ *nativeValidation.NativeOriginalSourceAuthorization, _ valueEffectIdentity,
	codec *registrationRecords, key, raw []byte) error {
	account, err := codec.state.systemAccount()
	if err != nil {
		return err
	}
	if err = account.SaveKeyValue(key, bytes.Clone(raw)); err != nil {
		return err
	}
	return codec.state.accounts.SaveAccount(account)
}

func (o *claudeDirectFTSourceOwner) VerifyNativeDirectFTTerminalReadiness(_ *HeaderTimeContext, _ *nativeValidation.NativeOriginalSourceAuthorization,
	identity valueEffectIdentity, reservation CarrierReservation) error {
	o.readinessCalls++
	o.gotReadinessIdentity, o.gotReadiness = identity, reservation
	if o.onReadiness != nil {
		if err := o.onReadiness(); err != nil {
			return err
		}
	}
	return o.readinessErr
}

func (o *claudeDirectFTSourceOwner) FinishNativeDirectFTSource(_ *HeaderTimeContext, tx *nativeTx.Transaction,
	_ *nativeValidation.NativeOriginalSourceAuthorization, identity valueEffectIdentity, reservation CarrierReservation, remaining uint64) error {
	o.finishCalls++
	o.gotOriginal, o.gotFinishIdentity, o.gotFinishReservation, o.gotRemaining = tx, identity, reservation, remaining
	if o.onFinish != nil {
		if err := o.onFinish(); err != nil {
			return err
		}
	}
	return o.finishErr
}

func (o *claudeDirectFTSourceOwner) ReadNativeDirectFTSource(_ *HeaderTimeContext, _ *nativeValidation.NativeOriginalSourceAuthorization,
	identity valueEffectIdentity) (valueEffectIdentity, error) {
	o.readCalls++
	o.gotReadIdentity = identity
	if o.onRead != nil {
		if err := o.onRead(); err != nil {
			return valueEffectIdentity{}, err
		}
	}
	if o.readErr != nil {
		return valueEffectIdentity{}, o.readErr
	}
	if o.read != nil {
		return detachNativeValueEffect(*o.read), nil
	}
	return detachNativeValueEffect(identity), nil
}

// claudeDirectFTLimits are the labelled SYNTHETIC owner204 physical limits
// of these tests (record and amount widths). Not selected P2/P4 values.
var claudeDirectFTLimits = directFTRecordLimits{recordBytes: 4096, amountBytes: 32}

// claudeDirectFTGateWorld is the synthetic holder world of
// qual_claude_holder_synthetic_test.go with both decisions of the holder
// FINAL, and the original lifecycle reader and policy adapter of
// TestQualClaudeHolderSyntheticBothClassesFinal (L1395-1410).
type claudeDirectFTGateWorld struct {
	c                          *claudeHolderWorld
	ctx                        *HeaderTimeContext
	token, holder, destination []byte
	heads                      directHolderHeads
	original                   *RollbackContainment
	reader                     *setupLocalStateReader
	policy                     *nativeOriginalHolderPolicy
	binding                    positionTransferBinding
	parser                     vmcommon.ESDTTransferParser
	quantity                   *big.Int
	effectHash, commitmentHash []byte
}

func newClaudeDirectFTGateWorld(t *testing.T) *claudeDirectFTGateWorld {
	t.Helper()
	c := newClaudeHolderWorld(t, 0, true)
	views, ctx := c.bothFinal()
	t.Cleanup(func() { c.clock.End(ctx) })
	token, holder := views[HolderEligibilityDecision].Token, views[HolderEligibilityDecision].Holder
	p := c.a.NativeHolderPolicy()
	require.NotNil(t, p)
	in := c.a.inputs()
	currentHost, err := newSetupCurrentHost(c.a.codec, in.source, c.a.args.Coordinator)
	require.NoError(t, err)
	current, err := newCurrentLocalDependencies(c.a.args.Accounts, c.a.codec.marshaller, c.a.codec.hasher, c.a.codec.maxBytes, c.a.codec.maxBytes/2, currentHost)
	require.NoError(t, err)
	original := &RollbackContainment{stores: []state.AccountsAdapter{c.a.args.Accounts}, nativeOwned: true}
	lifecycle, err := newCurrentLifecycleReader(current, original, in.source, c.a.args.Coordinator)
	require.NoError(t, err)
	borrowed, err := p.directPolicyForOriginal(lifecycle)
	require.NoError(t, err)
	var heads directHolderHeads
	heads.eligibility, _, err = c.n.imp.Final(views[HolderEligibilityDecision].Key)
	require.NoError(t, err)
	heads.financialCrime, _, err = c.n.imp.Final(views[HolderFinancialCrimeDecision].Key)
	require.NoError(t, err)
	parser, err := parsers.NewESDTTransferParser(c.a.codec.marshaller)
	require.NoError(t, err)
	return &claudeDirectFTGateWorld{c: c, ctx: ctx, token: bytes.Clone(token), holder: bytes.Clone(holder), destination: bytes.Clone(c.second),
		heads: heads, original: original, reader: &setupLocalStateReader{current: lifecycle}, policy: borrowed,
		binding: positionTransferBinding{token: bytes.Clone(token), epoch: 1, cebHash: bytes.Clone(c.w.ceb.hash)},
		parser:  parser, quantity: big.NewInt(7), // labelled synthetic amount
		effectHash:     c.a.codec.hasher.Compute("labelled synthetic direct FT effect"),
		commitmentHash: c.a.codec.hasher.Compute("labelled synthetic direct FT commitment")}
}

// owner returns an accepting synthetic owner with the labelled identity,
// limits and a native-width payload digest.
func (g *claudeDirectFTGateWorld) owner() *claudeDirectFTSourceOwner {
	return &claudeDirectFTSourceOwner{
		identity: valueEffectIdentity{class: directFTKind, token: bytes.Clone(g.token), effect: bytes.Clone(g.effectHash), commitment: bytes.Clone(g.commitmentHash)},
		limits:   claudeDirectFTLimits, payload: g.c.a.codec.hasher.Compute("labelled synthetic native payload"),
	}
}

func (g *claudeDirectFTGateWorld) gate(owner *claudeDirectFTSourceOwner) *nativeDirectFTSourceGate {
	return &nativeDirectFTSourceGate{owner: owner, policy: g.policy, reader: g.reader, header: g.ctx,
		binding:    cloneDirectBinding(g.binding),
		accounting: &nativeValueSourceAccounting{token: bytes.Clone(g.token), source: bytes.Clone(g.holder), destination: bytes.Clone(g.destination)},
		quantity:   new(big.Int).Set(g.quantity)}
}

func (g *claudeDirectFTGateWorld) parsed(t *testing.T, source []byte) *vmcommon.ParsedESDTTransfers {
	t.Helper()
	parsed, err := g.parser.ParseESDTTransfers(source, g.destination, core.BuiltInFunctionESDTTransfer, [][]byte{bytes.Clone(g.token), g.quantity.Bytes()})
	require.NoError(t, err)
	require.Len(t, parsed.ESDTTransfers, 1)
	return parsed
}

// check runs the gate inside the original operation's one write scope and
// compares the store root and journal before and after that operation,
// whatever the gate's answer. This measures net state only: a refused
// operation is rolled back by the containment.
func (g *claudeDirectFTGateWorld) check(t *testing.T, gate *nativeDirectFTSourceGate, source []byte, parsed *vmcommon.ParsedESDTTransfers) error {
	t.Helper()
	root, journal := qualSP224State(t, g.c.n.store)
	err := g.original.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		return nil, op.withWrite(g.original, g.c.a.args.Accounts, func() error {
			return gate.CheckTransfer(core.BuiltInFunctionESDTTransfer, source, parsed, nil)
		})
	})
	after, at := qualSP224State(t, g.c.n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
	return err
}

// With both synthetic decisions FINAL, the source gate reads the actual
// FINAL heads and the actual F07 source factors, hands the exact native
// facts to the synthetic source owner, and binds the owner's physical
// context only when it fits the native codec. Its identity is detached.
func TestQualClaudeCovDirectFTGateCheckTransferAccepted(t *testing.T) {
	g := newClaudeDirectFTGateWorld(t)
	owner := g.owner()
	gate := g.gate(owner)
	require.NoError(t, g.check(t, gate, g.holder, g.parsed(t, g.holder)))
	require.Equal(t, 1, owner.verifyCalls)
	require.Equal(t, 1, owner.physicalCalls)
	require.Equal(t, g.destination, owner.gotDestination)
	require.Zero(t, g.quantity.Cmp(owner.gotQuantity))
	require.Equal(t, g.heads, owner.gotHeads)
	require.Equal(t, g.token, owner.gotBinding.token)
	require.Equal(t, g.token, owner.gotPhysicalBindingTok)
	require.NotNil(t, gate.identity)
	require.True(t, sameNativeValueEffect(owner.identity, *gate.identity))
	require.Equal(t, claudeDirectFTLimits, gate.physicalLimits)
	require.Equal(t, owner.payload, gate.payloadDigest)

	// The owner's later changes to what it returned cannot reach the gate.
	owner.identity.effect[0] ^= 0xff
	owner.payload[0] ^= 0xff
	owner.gotQuantity.SetInt64(1)
	require.Equal(t, g.effectHash, gate.identity.effect)
	require.NotEqual(t, owner.payload, gate.payloadDigest)
	require.Zero(t, g.quantity.Cmp(gate.quantity))

	// An admitted gate admits once: a repeated check is refused before any
	// further native read or owner call, and keeps the first identity.
	first := *gate.identity
	require.ErrorIs(t, g.check(t, gate, g.holder, g.parsed(t, g.holder)), errDirectHolderRoute)
	require.Equal(t, 1, owner.verifyCalls)
	require.Equal(t, 1, owner.physicalCalls)
	require.True(t, sameNativeValueEffect(first, *gate.identity))
}

// Each case changes one owner answer or one native fact of the accepted
// check above. The gate refuses with the exact cause, binds no identity or
// physical context, and calls no later owner.
func TestQualClaudeCovDirectFTGateCheckTransferRefusals(t *testing.T) {
	g := newClaudeDirectFTGateWorld(t)
	other := sp226Hash([]byte("labelled synthetic other CEB"))
	for _, tc := range []struct {
		name                      string
		change                    func(*claudeDirectFTSourceOwner, *nativeDirectFTSourceGate)
		source                    []byte
		want                      error
		verifyCalls, physicalCall int
	}{
		{name: "source owner refuses", change: func(o *claudeDirectFTSourceOwner, _ *nativeDirectFTSourceGate) { o.verifyErr = errClaudeDirectFT },
			want: errClaudeDirectFT, verifyCalls: 1},
		{name: "physical context unavailable", change: func(o *claudeDirectFTSourceOwner, _ *nativeDirectFTSourceGate) { o.physicalErr = errClaudeDirectFT },
			want: errClaudeDirectFT, verifyCalls: 1, physicalCall: 1},
		// Each physical bound of the accepted answer {4096, 32} changes
		// alone (nativeDirectFTPhysical.go:38). recordBytes <= 0 cannot be
		// violated alone: with the accepted positive amountBytes it also
		// violates amountBytes > recordBytes; the case still changes only
		// recordBytes.
		{name: "no record bound", change: func(o *claudeDirectFTSourceOwner, _ *nativeDirectFTSourceGate) { o.limits.recordBytes = 0 },
			want: errDirectHolderRoute, verifyCalls: 1, physicalCall: 1},
		{name: "no amount bound", change: func(o *claudeDirectFTSourceOwner, _ *nativeDirectFTSourceGate) { o.limits.amountBytes = 0 },
			want: errDirectHolderRoute, verifyCalls: 1, physicalCall: 1},
		{name: "negative amount bound", change: func(o *claudeDirectFTSourceOwner, _ *nativeDirectFTSourceGate) { o.limits.amountBytes = -1 },
			want: errDirectHolderRoute, verifyCalls: 1, physicalCall: 1},
		{name: "record bound below the amount bound", change: func(o *claudeDirectFTSourceOwner, _ *nativeDirectFTSourceGate) {
			o.limits.recordBytes = o.limits.amountBytes - 1
		}, want: errDirectHolderRoute, verifyCalls: 1, physicalCall: 1},
		{name: "payload digest not native width", change: func(o *claudeDirectFTSourceOwner, _ *nativeDirectFTSourceGate) { o.payload = o.payload[1:] },
			want: errDirectHolderRoute, verifyCalls: 1, physicalCall: 1},
		{name: "no payload digest", change: func(o *claudeDirectFTSourceOwner, _ *nativeDirectFTSourceGate) { o.payload = nil },
			want: errDirectHolderRoute, verifyCalls: 1, physicalCall: 1},
		{name: "other current CEB commitment", change: func(_ *claudeDirectFTSourceOwner, gate *nativeDirectFTSourceGate) {
			gate.binding.cebHash = bytes.Clone(other)
		}, want: errDirectHolderRoute},
		{name: "source factors of another lifecycle reader", change: func(_ *claudeDirectFTSourceOwner, gate *nativeDirectFTSourceGate) {
			gate.policy = &nativeOriginalHolderPolicy{}
		}, want: errDirectHolderRoute},
		{name: "source without FINAL decisions", source: g.destination, change: func(_ *claudeDirectFTSourceOwner, gate *nativeDirectFTSourceGate) {
			gate.accounting.source = bytes.Clone(g.destination)
		}, want: errDirectHolderRoute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			owner := g.owner()
			gate := g.gate(owner)
			tc.change(owner, gate)
			source := g.holder
			if tc.source != nil {
				source = tc.source
			}
			parsed, err := g.parser.ParseESDTTransfers(source, g.destination, core.BuiltInFunctionESDTTransfer, [][]byte{bytes.Clone(g.token), g.quantity.Bytes()})
			require.NoError(t, err)
			err = g.check(t, gate, source, parsed)
			require.ErrorIs(t, err, tc.want)
			require.Equal(t, tc.verifyCalls, owner.verifyCalls)
			require.Equal(t, tc.physicalCall, owner.physicalCalls)
			require.Nil(t, gate.identity)
			require.Empty(t, gate.payloadDigest)
			require.Equal(t, directFTRecordLimits{}, gate.physicalLimits)
			require.Zero(t, owner.readinessCalls+owner.reserveCalls+owner.finishCalls+owner.readCalls)
		})
	}
	// The same world still admits the unchanged check: the refusals above
	// were caused by the single change, not by a broken fixture.
	owner := g.owner()
	gate := g.gate(owner)
	require.NoError(t, g.check(t, gate, g.holder, g.parsed(t, g.holder)))
	require.NotNil(t, gate.identity)
	// Boundary control of the bound cases: equal record and amount bounds
	// are admitted and bound as answered.
	owner = g.owner()
	owner.limits = directFTRecordLimits{recordBytes: 32, amountBytes: 32}
	gate = g.gate(owner)
	require.NoError(t, g.check(t, gate, g.holder, g.parsed(t, g.holder)))
	require.Equal(t, owner.limits, gate.physicalLimits)
}
