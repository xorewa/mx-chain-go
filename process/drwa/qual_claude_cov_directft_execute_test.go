package drwa

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// claudeDirectFTCurrent is a SYNTHETIC directHolderExecutionContext: the
// outstanding continuing position owner. It returns a test-selected
// position binding and accepts the local setup state; it is not a position
// map, leaf version or admitted continuing state.
type claudeDirectFTCurrent struct {
	binding               positionTransferBinding
	err                   error
	onBinding             func() error
	bindings, localStates int
	gotToken              []byte
	gotHeader             *HeaderTimeContext
}

func (c *claudeDirectFTCurrent) IsInterfaceNil() bool { return c == nil }
func (c *claudeDirectFTCurrent) VerifyLocalSetupState(*HeaderTimeContext, lifecycleReadView, []byte, []byte) error {
	c.localStates++
	return nil
}
func (c *claudeDirectFTCurrent) CurrentDirectPositionBinding(header *HeaderTimeContext, token []byte) (positionTransferBinding, error) {
	c.bindings++
	c.gotHeader, c.gotToken = header, token
	if c.onBinding != nil {
		if err := c.onBinding(); err != nil {
			return positionTransferBinding{}, err
		}
	}
	if c.err != nil {
		return positionTransferBinding{}, c.err
	}
	return cloneDirectBinding(c.binding), nil
}

// claudeDirectFTPayable is a SYNTHETIC native payability answer; the
// source-only route never credits a local recipient.
type claudeDirectFTPayable struct{}

func (claudeDirectFTPayable) IsPayable([]byte, []byte) (bool, error) { return true, nil }
func (claudeDirectFTPayable) IsInterfaceNil() bool                   { return false }

// executeArgs installs on the source world the synthetic source, position
// and value owners next to the actual SetupShard, F07 admission, funding
// and accumulator of the shard.
func (w *claudeDirectFTSourceWorld) executeOwner(current *claudeDirectFTCurrent, source *claudeDirectFTSourceOwner) *NativeDirectHolderOwner {
	builtins := routeBuiltinArgs(w.store, w.source.Coordinator, w.sender)
	return &NativeDirectHolderOwner{args: ArgsNativeDirectHolderOwner{Setup: w.setup, Holder: w.c.a, Source: w.source,
		Builtins: builtins, GasSchedule: qualNativeCreateMockGasScheduleNotifier(), Payable: claudeDirectFTPayable{},
		PositiveAmountBytes: 32, // labelled synthetic width, not a resource grant
		Current:             current, ValueFunding: w.funding, DirectSource: source}}
}

func (w *claudeDirectFTSourceWorld) selected() nativeValueOriginal {
	return nativeValueOriginal{header: w.ctx, function: core.BuiltInFunctionESDTTransfer,
		arguments: [][]byte{bytes.Clone(w.token), w.quantity.Bytes()}, destination: bytes.Clone(w.destination), token: bytes.Clone(w.token)}
}

func (w *claudeDirectFTSourceWorld) input() *vmcommon.ContractCallInput {
	return &vmcommon.ContractCallInput{Function: core.BuiltInFunctionESDTTransfer, RecipientAddr: bytes.Clone(w.tx.RcvAddr),
		VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(w.tx.SndAddr), Arguments: [][]byte{bytes.Clone(w.token), w.quantity.Bytes()},
			CallValue: big.NewInt(0), GasPrice: w.tx.GasPrice, GasProvided: w.tx.GasLimit}}
}

// The genuine authenticated remote-source original reaches the actual
// shard lifecycle reader, F07 policy adapter, source accounting readiness,
// the synthetic position owner and the native domain, then the actual
// native position route. That route requires the native AccountsDB and an
// initialized OPEN position state, which no existing fixture supplies; it
// refuses before any source owner, reservation or debit. Every earlier
// single change refuses at its own check with no owner call.
func TestQualClaudeCovDirectFTExecuteOriginalSource(t *testing.T) {
	w := newClaudeDirectFTSourceWorld(t)
	_, identity := w.identity(t)
	type call struct {
		owner    *NativeDirectHolderOwner
		input    *vmcommon.ContractCallInput
		selected nativeValueOriginal
		tx       *nativeTx.Transaction
	}
	for _, tc := range []struct {
		name     string
		change   func(*call, *claudeDirectFTCurrent)
		want     error
		bindings int
	}{
		{name: "native position route unavailable", want: errSetupLocalState, bindings: 1},
		{name: "no position owner", want: errDirectHolderRoute,
			change: func(c *call, _ *claudeDirectFTCurrent) { c.owner.args.Current = nil }},
		{name: "no source owner", want: errDirectHolderRoute,
			change: func(c *call, _ *claudeDirectFTCurrent) { c.owner.args.DirectSource = nil }},
		{name: "no positive amount width", want: errDirectHolderRoute,
			change: func(c *call, _ *claudeDirectFTCurrent) { c.owner.args.PositiveAmountBytes = 0 }},
		{name: "additional argument", want: errDirectHolderRoute,
			change: func(c *call, _ *claudeDirectFTCurrent) { c.input.Arguments = append(c.input.Arguments, []byte{1}) }},
		// Only the amount bytes change: the same value 7 framed in one byte
		// more than the configured positive width 32.
		{name: "amount wider than the positive width", want: errDirectHolderRoute,
			change: func(c *call, _ *claudeDirectFTCurrent) {
				c.input.Arguments[1] = append(make([]byte, 32), 7)
			}},
		{name: "zero amount", want: errDirectHolderRoute,
			change: func(c *call, _ *claudeDirectFTCurrent) { c.input.Arguments[1] = []byte{0} }},
		{name: "no installed holder policy", want: errDirectHolderRoute,
			change: func(c *call, _ *claudeDirectFTCurrent) { c.owner.args.Holder = &HolderDecisionAdmission{} }},
		{name: "holder policy of another shard store", want: errDirectHolderRoute,
			change: func(c *call, _ *claudeDirectFTCurrent) { c.owner.args.Holder = newClaudeHolderWorld(t, 0, true).a }},
		{name: "funding of no native store", want: errDirectHolderRoute,
			change: func(c *call, _ *claudeDirectFTCurrent) { c.owner.args.ValueFunding = &CarrierFunding{} }},
		{name: "position owner refuses", want: errClaudeDirectFT, bindings: 1,
			change: func(_ *call, cur *claudeDirectFTCurrent) { cur.err = errClaudeDirectFT }},
		{name: "position binding of another token", want: errDirectHolderRoute, bindings: 1,
			change: func(_ *call, cur *claudeDirectFTCurrent) { cur.binding.token = []byte("OTHER-abcdef") }},
		{name: "position owner writes", want: errDirectHolderRoute, bindings: 1,
			change: func(_ *call, cur *claudeDirectFTCurrent) {
				cur.onBinding = func() error {
					w.putSystem(t, []byte("labelled synthetic position write"), []byte{1})
					return nil
				}
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current := &claudeDirectFTCurrent{binding: positionTransferBinding{token: bytes.Clone(w.token), epoch: 1}}
			source := &claudeDirectFTSourceOwner{identity: identity, limits: claudeDirectFTLimits, payload: bytes.Clone(w.payload)}
			c := &call{owner: w.executeOwner(current, source), input: w.input(), selected: w.selected(), tx: w.tx}
			if tc.change != nil {
				tc.change(c, current)
			}
			root, journal := qualSP224State(t, w.store)
			out, err := c.owner.executeOriginalDirectFTSource(c.tx, c.input, c.selected, w.auth)
			require.ErrorIs(t, err, tc.want)
			require.Nil(t, out)
			after, at := qualSP224State(t, w.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, at)
			require.Equal(t, tc.bindings, current.bindings)
			if tc.bindings != 0 {
				require.Same(t, w.ctx, current.gotHeader)
				require.Equal(t, w.token, current.gotToken)
			}
			require.Zero(t, source.verifyCalls+source.physicalCalls+source.readinessCalls+source.reserveCalls+source.finishCalls+source.readCalls)
			w.absent(t, identity)
		})
	}
	// A missing source authorization is refused before any owner.
	current := &claudeDirectFTCurrent{binding: positionTransferBinding{token: bytes.Clone(w.token), epoch: 1}}
	source := &claudeDirectFTSourceOwner{}
	root, journal := qualSP224State(t, w.store)
	out, err := w.executeOwner(current, source).executeOriginalDirectFTSource(w.tx, w.input(), w.selected(), nil)
	require.ErrorIs(t, err, errDirectHolderRoute)
	require.Nil(t, out)
	after, at := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
	require.Zero(t, current.bindings)
	require.Zero(t, source.verifyCalls+source.physicalCalls+source.readinessCalls+source.reserveCalls+source.finishCalls+source.readCalls)
	w.absent(t, identity)
}

// advance commits the source block of the retained records and opens the
// next native block over it: the source block becomes the selected local
// execution parent S of the next block.
func (r *claudeDirectFTRetained) advance(t *testing.T) *HeaderTimeContext {
	t.Helper()
	c := r.w.c
	c.clock.End(r.w.ctx)
	c.n.commit(c.header)
	c.header = c.n.next(false, c.n.meta(nil, nil))
	r.w.ctx = c.open(c.header)
	ctx := r.w.ctx
	t.Cleanup(func() { c.clock.End(ctx) })
	return ctx
}

// The source-local readback at the selected execution parent: the four
// protected items written by the actual writers in the source block are
// read through the native prior reader, bound to the genuine original.
// Each single change refuses with the exact cause and no state change.
func TestQualClaudeCovDirectFTReadSelectedLocalSource(t *testing.T) {
	r := newClaudeDirectFTRetained(t)
	w := r.w
	owner := r.owner()

	// In the source block itself the parent does not yet hold the items.
	root, journal := qualSP224State(t, w.store)
	held, err := owner.readSelectedLocalDirectFTSource(w.ctx, w.tx, w.auth, claudeDirectFTLimits, w.payload)
	require.ErrorIs(t, err, errDirectHolderRoute)
	require.Nil(t, held)
	after, at := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)

	ctx := r.advance(t)
	root, journal = qualSP224State(t, w.store)
	held, err = owner.readSelectedLocalDirectFTSource(ctx, w.tx, w.auth, claudeDirectFTLimits, w.payload)
	require.NoError(t, err)
	require.True(t, sameNativeValueEffect(r.identity, held.record.identity))
	require.Equal(t, r.raw, held.source)
	require.Equal(t, r.identity.commitment, held.member)
	require.NotEmpty(t, held.funding)
	require.NotEmpty(t, held.receipt)
	after, at = qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)

	other := *w.tx
	other.Nonce++
	for _, tc := range []struct {
		name    string
		tx      *nativeTx.Transaction
		limits  directFTRecordLimits
		payload []byte
		owner   *NativeDirectHolderOwner
		want    error
	}{
		{name: "another original than the authenticated one", tx: &other, want: errDirectHolderRoute},
		{name: "no physical limits", limits: directFTRecordLimits{}, want: errDirectHolderRoute},
		{name: "payload digest not native width", payload: w.payload[1:], want: errDirectHolderRoute},
		{name: "payload digest of another native payload", payload: w.codec.hasher.Compute("labelled synthetic other payload"), want: errDirectHolderRoute},
		{name: "source record over the record bound", limits: directFTRecordLimits{recordBytes: len(r.raw) - 1, amountBytes: 32}, want: errDirectHolderRoute},
		{name: "no amount bound", limits: directFTRecordLimits{recordBytes: 4096, amountBytes: 0}, want: errDirectHolderRoute},
		{name: "holder admission without native current control", owner: &NativeDirectHolderOwner{args: ArgsNativeDirectHolderOwner{
			Setup: w.setup, Holder: &HolderDecisionAdmission{}, Source: w.source}}, want: errDirectHolderRoute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, limits, payload, o := w.tx, claudeDirectFTLimits, w.payload, owner
			if tc.tx != nil {
				tx = tc.tx
			}
			if tc.limits != (directFTRecordLimits{}) || tc.name == "no physical limits" {
				limits = tc.limits
			}
			if tc.payload != nil {
				payload = tc.payload
			}
			if tc.owner != nil {
				o = tc.owner
			}
			held, err := o.readSelectedLocalDirectFTSource(ctx, tx, w.auth, limits, payload)
			require.ErrorIs(t, err, tc.want)
			require.Nil(t, held)
			after, at := qualSP224State(t, w.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, at)
		})
	}

	// The network domain answered by the native current control no longer
	// is the one the control was bound to: the readback refuses with the
	// control's own error before any read. Only that answer changes.
	control := w.c.a.inputs().nativeCurrent
	require.NotNil(t, control)
	bound := control.domainSource
	control.domainSource = func() []byte { return w.codec.hasher.Compute("labelled synthetic other network domain") }
	held, err = owner.readSelectedLocalDirectFTSource(ctx, w.tx, w.auth, claudeDirectFTLimits, w.payload)
	control.domainSource = bound
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.NotErrorIs(t, err, errDirectHolderRoute)
	require.Nil(t, held)
	after, at = qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
	held, err = owner.readSelectedLocalDirectFTSource(ctx, w.tx, w.auth, claudeDirectFTLimits, w.payload)
	require.NoError(t, err)
	require.NotNil(t, held)
}

// claudeDirectFTWideAmount signs the remote FT source original with its
// amount framed in two bytes (labelled synthetic 0x0007, the same value 7).
func claudeDirectFTWideAmount(t *testing.T) claudeDirectFTShape {
	return func(_ *claudeHolderWorld, _ *HeaderTimeContext, _, token []byte, quantity *big.Int) ([]byte, []byte, string) {
		require.EqualValues(t, 7, quantity.Int64())
		destination := sp241SHolder(t, 1)
		return destination, destination, core.BuiltInFunctionESDTTransfer + "@" + hex.EncodeToString(token) + "@0007"
	}
}

// The readback's own amount bound is a positive configured width: the
// original's two-byte amount is read back under a two-byte bound and is
// refused under a one-byte bound, with no state change. Only the bound
// changes between the two calls.
func TestQualClaudeCovDirectFTReadSelectedLocalSourceAmountBound(t *testing.T) {
	r := newClaudeDirectFTRetainedShaped(t, claudeDirectFTWideAmount(t))
	w := r.w
	name, args, err := w.source.ArgsParser.ParseCallData(string(w.tx.Data))
	require.NoError(t, err)
	require.Equal(t, core.BuiltInFunctionESDTTransfer, name)
	require.Equal(t, []byte{0, 7}, args[1])
	ctx := r.advance(t)
	root, journal := qualSP224State(t, w.store)
	held, err := r.owner().readSelectedLocalDirectFTSource(ctx, w.tx, w.auth, directFTRecordLimits{recordBytes: 4096, amountBytes: 2}, w.payload)
	require.NoError(t, err)
	require.NotNil(t, held)
	require.True(t, sameNativeValueEffect(r.identity, held.record.identity))
	after, at := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
	held, err = r.owner().readSelectedLocalDirectFTSource(ctx, w.tx, w.auth, directFTRecordLimits{recordBytes: 4096, amountBytes: 1}, w.payload)
	require.ErrorIs(t, err, errDirectHolderRoute)
	require.Nil(t, held)
	after, at = qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
}

// commitInSource applies change to the retained items in the source block
// in one committed native operation, before that block becomes S.
func (r *claudeDirectFTRetained) commitInSource(t *testing.T, change func(*testing.T, *rollbackOperation)) {
	t.Helper()
	boundary, err := NewRollbackContainment(r.w.store)
	require.NoError(t, err)
	err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		change(t, op)
		return []*vmcommon.VMOutput{{ReturnCode: vmcommon.Ok}}, nil
	})
	require.NoError(t, err)
	_, _, err = boundary.Commit()
	require.NoError(t, err)
}

// Each case retains the four protected items in the source block, then
// changes exactly one of them there with the actual writers, so that the
// selected parent S holds an item that no longer belongs to the open
// source effect. The readback refuses; nothing is written.
func TestQualClaudeCovDirectFTReadSelectedLocalSourceItemsAtS(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*testing.T, *claudeDirectFTRetained, *rollbackOperation)
	}{
		{name: "funding terminal at S", change: func(t *testing.T, r *claudeDirectFTRetained, op *rollbackOperation) {
			require.NoError(t, op.withWrite(op.owner, r.w.store, func() error {
				out, e := r.w.funding.Outcome(directFTKind, r.identity.effect, 0, r.w.price.Completion)
				require.True(t, out.Terminal)
				return e
			}))
		}},
		{name: "accumulator member removed at S", change: func(t *testing.T, r *claudeDirectFTRetained, op *rollbackOperation) {
			require.NoError(t, op.withWrite(op.owner, r.w.store, func() error {
				return r.w.effects.Remove(r.w.token, r.identity.effect, r.identity.commitment)
			}))
		}},
		{name: "funding record absent at S", change: func(t *testing.T, r *claudeDirectFTRetained, op *rollbackOperation) {
			binding, err := r.w.funding.binding(directFTKind, r.identity.effect)
			require.NoError(t, err)
			require.NoError(t, op.withWrite(op.owner, r.w.store, func() error {
				r.w.putSystem(t, append([]byte(carrierFundingPrefix), binding...), nil)
				return nil
			}))
		}},
		{name: "original receipt absent at S", change: func(t *testing.T, r *claudeDirectFTRetained, op *rollbackOperation) {
			key, err := sourceReceiptKey(r.w.codec, r.w.facts.OriginalHash)
			require.NoError(t, err)
			require.NoError(t, op.withWrite(op.owner, r.w.store, func() error {
				r.w.putSystem(t, key, nil)
				return nil
			}))
		}},
		{name: "original receipt completed at S", change: func(t *testing.T, r *claudeDirectFTRetained, op *rollbackOperation) {
			receipts, err := newSourceReceiptRecords(r.w.codec, r.w.funding.args.Limits, op.owner)
			require.NoError(t, err)
			next := *r.receipt(t)
			next.Outcome, next.Completed = SourceReceiptSettled, true
			require.NoError(t, receipts.write(op, next))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newClaudeDirectFTRetained(t)
			w := r.w
			r.commitInSource(t, func(t *testing.T, op *rollbackOperation) { tc.change(t, r, op) })
			ctx := r.advance(t)
			root, journal := qualSP224State(t, w.store)
			held, err := r.owner().readSelectedLocalDirectFTSource(ctx, w.tx, w.auth, claudeDirectFTLimits, w.payload)
			require.ErrorIs(t, err, errDirectHolderRoute)
			require.Nil(t, held)
			after, at := qualSP224State(t, w.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, at)
		})
	}
	// A parent whose recorded execution result is not the prior reader's
	// selected S is not the source block.
	r := newClaudeDirectFTRetained(t)
	w := r.w
	ctx := r.advance(t)
	held, err := r.owner().readSelectedLocalDirectFTSource(ctx, w.tx, w.auth, claudeDirectFTLimits, w.payload)
	require.NoError(t, err)
	require.NotNil(t, held)
	root, journal := qualSP224State(t, w.store)
	w.c.selectParent(w.codec.hasher.Compute("labelled synthetic other root"))
	held, err = r.owner().readSelectedLocalDirectFTSource(ctx, w.tx, w.auth, claudeDirectFTLimits, w.payload)
	require.ErrorIs(t, err, errDirectHolderRoute)
	require.Nil(t, held)
	after, at := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
	w.c.selectParent(root)
	held, err = r.owner().readSelectedLocalDirectFTSource(ctx, w.tx, w.auth, claudeDirectFTLimits, w.payload)
	require.NoError(t, err)
	require.NotNil(t, held)
}
