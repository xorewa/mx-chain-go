package drwa

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/marshal"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// claudeDirectFTRegistry is a SYNTHETIC shard registry source: exactly the
// test-selected identifier is regulated. It is not the installed registry.
type claudeDirectFTRegistry struct{ regulated []byte }

func (r claudeDirectFTRegistry) ClassifyToken(id []byte) (bool, error) {
	return bytes.Equal(id, r.regulated), nil
}
func (r claudeDirectFTRegistry) IsInterfaceNil() bool { return false }

// claudeDirectFTBatchBinder is a SYNTHETIC per-original batch source binder
// (SP2-47 is not installed). It returns the test-selected host or refusal
// and records what the owner hands it; it grants no OPEN lifecycle, current
// binding, funding or native transfer.
type claudeDirectFTBatchBinder struct {
	host      orderedBatchSourceHost
	err       error
	onBind    func()
	calls     int
	gotHeader *HeaderTimeContext
	gotFacts  []byte
}

func (b *claudeDirectFTBatchBinder) IsInterfaceNil() bool { return b == nil }
func (b *claudeDirectFTBatchBinder) BindNativeSourceOriginal(header *HeaderTimeContext,
	auth *nativeValidation.NativeOriginalSourceAuthorization) (orderedBatchSourceHost, error) {
	b.calls++
	b.gotHeader = header
	b.gotFacts = bytes.Clone(auth.Snapshot().OriginalHash)
	if b.onBind != nil {
		b.onBind()
	}
	return b.host, b.err
}

type claudeDirectFTBatch struct {
	w       *claudeDirectFTSourceWorld
	funding *CarrierFunding
	carrier *claudeAcceptCarrier
	binder  *claudeDirectFTBatchBinder
	owner   *NativeDirectHolderOwner
	input   *vmcommon.ContractCallInput
	sel     nativeValueOriginal
}

func claudeDirectFTTokenKey(token []byte) []byte {
	return []byte(core.ProtectedKeyPrefix + core.ESDTKeyIdentifier + string(token))
}

func newClaudeDirectFTBatch(t *testing.T) *claudeDirectFTBatch {
	t.Helper()
	w := newClaudeDirectFTSourceWorld(t)
	// Labelled synthetic native ESDT balance of the authenticated sender.
	account, err := w.store.LoadAccount(w.sender)
	require.NoError(t, err)
	user := account.(vmcommon.UserAccountHandler)
	raw, err := (&marshal.GogoProtoMarshalizer{}).Marshal(&esdt.ESDigitalToken{Type: uint32(core.Fungible), Value: big.NewInt(50)})
	require.NoError(t, err)
	require.NoError(t, user.AccountDataHandler().SaveKeyValue(claudeDirectFTTokenKey(w.token), raw))
	require.NoError(t, w.store.SaveAccount(user))
	w.c.w.commit()
	_, epoch, _, _, err := w.ctx.ExecutionCoordinates()
	require.NoError(t, err)
	prices, err := NewGasScheduleCarrierPricing(&sp279Notifier{schedule: sp279Schedule(map[string]CarrierPrice{"DIRECT_BATCH": w.price})})
	require.NoError(t, err)
	funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: w.store, Marshaller: w.codec.marshaller, Hasher: w.codec.hasher,
		Block:  &sp223Block{epoch: epoch, hash: []byte("labelled synthetic block"), header: []byte("labelled synthetic header")},
		Prices: prices, Limits: sp223Ample(), RecordBytes: w.codec.maxBytes})
	require.NoError(t, err)
	carrier := &claudeAcceptCarrier{sp247Host: &sp247Host{t: t, regulated: map[string]bool{string(w.token): true}, deny: -1},
		identity: valueEffectIdentity{class: "DIRECT_BATCH", token: bytes.Clone(w.token),
			effect: w.codec.hasher.Compute("labelled synthetic batch effect"), commitment: w.codec.hasher.Compute("labelled synthetic batch commitment")}}
	binder := &claudeDirectFTBatchBinder{host: &claudeDirectFTBatchCarrier{claudeAcceptCarrier: carrier, bindGas: true}}
	owner := w.executeOwner(&claudeDirectFTCurrent{}, &claudeDirectFTSourceOwner{})
	owner.args.ValueFunding = funding
	owner.args.BatchSource = binder
	owner.args.BatchMaxLegs, owner.args.BatchMaxAmountBytes = 1, 32 // labelled synthetic bounds
	owner.args.Classifier = NewShardClassification(claudeDirectFTRegistry{regulated: bytes.Clone(w.token)})
	input := &vmcommon.ContractCallInput{Function: core.BuiltInFunctionMultiESDTNFTTransfer, RecipientAddr: bytes.Clone(w.sender),
		VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(w.sender), CallValue: big.NewInt(0), GasPrice: 1, GasProvided: w.tx.GasLimit,
			Arguments: [][]byte{bytes.Clone(w.destination), {1}, bytes.Clone(w.token), {0}, w.quantity.Bytes()}}}
	sel := nativeValueOriginal{header: w.ctx, function: core.BuiltInFunctionMultiESDTNFTTransfer, arguments: input.Arguments,
		destination: bytes.Clone(w.destination), token: bytes.Clone(w.token)}
	return &claudeDirectFTBatch{w: w, funding: funding, carrier: carrier, binder: binder, owner: owner, input: input, sel: sel}
}

// claudeDirectFTBatchCarrier is a SYNTHETIC stand-in for the SP2-47
// carrier owner. On finish it copies the reservation's leg gas and
// remaining gas into the output (bindGas), or leaves the output as the
// built-in produced it. It computes no carrier gas; tests using it qualify
// only the consumer's check of the published output against the
// reservation (directHolderNativeOwner.go:700-701), not carrier gas
// correctness.
type claudeDirectFTBatchCarrier struct {
	*claudeAcceptCarrier
	bindGas  bool
	onFinish func(*vmcommon.VMOutput)
}

func (c *claudeDirectFTBatchCarrier) FinishNativeBatchEffect(b orderedBatch, identity valueEffectIdentity, reservation CarrierReservation, out *vmcommon.VMOutput) error {
	if c.bindGas {
		for _, account := range out.OutputAccounts {
			for i := range account.OutputTransfers {
				account.OutputTransfers[i].GasLimit = reservation.LegGas
			}
		}
		out.GasRemaining = reservation.Remaining
	}
	if c.onFinish != nil {
		c.onFinish(out)
	}
	return c.claudeAcceptCarrier.FinishNativeBatchEffect(b, identity, reservation, out)
}

func (b *claudeDirectFTBatch) esdtBalance(t *testing.T) *big.Int {
	t.Helper()
	account, err := b.w.store.GetExistingAccount(b.w.sender)
	require.NoError(t, err)
	raw, _, err := account.(vmcommon.UserAccountHandler).AccountDataHandler().RetrieveValue(claudeDirectFTTokenKey(b.w.token))
	require.NoError(t, err)
	value := &esdt.ESDigitalToken{}
	require.NoError(t, (&marshal.GogoProtoMarshalizer{}).Unmarshal(value, raw))
	return value.Value
}

func (b *claudeDirectFTBatch) receipt(t *testing.T) *SourceReceipt {
	t.Helper()
	boundary, err := NewRollbackContainment(b.w.store)
	require.NoError(t, err)
	receipts, err := newSourceReceiptRecords(b.w.codec, b.funding.args.Limits, boundary)
	require.NoError(t, err)
	held, err := receipts.readLocal(b.w.facts.OriginalHash)
	if errors.Is(err, ErrSourceReceiptNotFound) {
		return nil
	}
	require.NoError(t, err)
	return held
}

// nothing asserts that no reservation, open effect, receipt or debit is
// left and that the store root and journal are unchanged.
func (b *claudeDirectFTBatch) nothing(t *testing.T, root []byte, journal int) {
	t.Helper()
	after, at := qualSP224State(t, b.w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
	held, err := b.funding.Read("DIRECT_BATCH", b.carrier.identity.effect)
	require.NoError(t, err)
	require.Nil(t, held)
	count, _, err := b.w.effects.Read(b.w.token)
	require.NoError(t, err)
	require.Zero(t, count)
	require.Nil(t, b.receipt(t))
	require.EqualValues(t, 50, b.esdtBalance(t).Int64())
}

// Consumer qualification of the ordered-batch original on the genuine
// authenticated source: the synthetic SP2-47 binder returns a synthetic
// carrier double, the actual shard lifecycle is OPEN for the token, and the
// actual native MultiESDTNFTTransfer built-in debits the sender through the
// ordered-batch gate. The real funding and open-effect writers reserve
// before the debit, the consumer admits the output whose gas fields the
// double copied from the reservation and returns it unchanged, and the real
// pending source receipt is written. A second run of the same original is
// refused by the retained receipt with no change. Carrier gas correctness is
// not established here.
func TestQualClaudeCovDirectFTBatchOriginalAccepted(t *testing.T) {
	b := newClaudeDirectFTBatch(t)
	out, err := b.owner.executeOriginalBatch(b.w.tx, b.input, b.sel, b.w.auth)
	require.NoError(t, err)
	require.NotNil(t, out)
	require.Equal(t, vmcommon.Ok, out.ReturnCode)
	require.Equal(t, 1, b.binder.calls)
	require.Same(t, b.w.ctx, b.binder.gotHeader)
	require.Equal(t, b.w.facts.OriginalHash, b.binder.gotFacts)
	require.Equal(t, 1, b.carrier.prepares)
	require.Same(t, b.w.auth, b.carrier.preparedAuth)
	require.Equal(t, 1, b.carrier.finishes)
	require.Equal(t, 1, b.carrier.reads)
	require.True(t, sameNativeValueEffect(b.carrier.identity, b.carrier.finishedIdentity))
	reservation := b.carrier.finishedReservation
	require.EqualValues(t, 1, reservation.Legs)
	// The consumer returns the output it checked, as the double left it.
	require.Equal(t, reservation.Remaining, out.GasRemaining)
	destination := out.OutputAccounts[string(b.w.destination)]
	require.NotNil(t, destination)
	require.Len(t, destination.OutputTransfers, 1)
	require.Equal(t, reservation.LegGas, destination.OutputTransfers[0].GasLimit)
	// The original stays in the block journal; the block commits it.
	require.NotZero(t, b.w.store.JournalLen())
	b.w.c.w.commit()
	held, err := b.funding.Read("DIRECT_BATCH", b.carrier.identity.effect)
	require.NoError(t, err)
	require.NotNil(t, held)
	count, _, err := b.w.effects.Read(b.w.token)
	require.NoError(t, err)
	require.EqualValues(t, 1, count)
	receipt := b.receipt(t)
	require.NotNil(t, receipt)
	require.Equal(t, SourceReceiptPending, receipt.Outcome)
	require.Equal(t, b.w.facts.FeePayer, receipt.Payer)
	require.EqualValues(t, 43, b.esdtBalance(t).Int64())

	root, journal := qualSP224State(t, b.w.store)
	again, err := b.owner.executeOriginalBatch(b.w.tx, b.input, b.sel, b.w.auth)
	require.ErrorIs(t, err, errOrderedBatch)
	require.Nil(t, again)
	after, at := qualSP224State(t, b.w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
	require.EqualValues(t, 43, b.esdtBalance(t).Int64())
	require.Equal(t, 1, b.carrier.finishes)
}

// Each single change of an input or owner answer refuses at the batch
// original's own check with the exact cause: nothing reserved, opened,
// received or debited, and the store root and journal unchanged.
func TestQualClaudeCovDirectFTBatchOriginalRefusals(t *testing.T) {
	for _, tc := range []struct {
		name     string
		change   func(*testing.T, *claudeDirectFTBatch)
		nilAuth  bool
		want     error
		binds    int
		prepares int
	}{
		{name: "no batch source", want: errOrderedBatch,
			change: func(_ *testing.T, b *claudeDirectFTBatch) { b.owner.args.BatchSource = nil }},
		{name: "no leg bound", want: errOrderedBatch,
			change: func(_ *testing.T, b *claudeDirectFTBatch) { b.owner.args.BatchMaxLegs = 0 }},
		{name: "no amount bound", want: errOrderedBatch,
			change: func(_ *testing.T, b *claudeDirectFTBatch) { b.owner.args.BatchMaxAmountBytes = 0 }},
		{name: "no source authorization", want: errOrderedBatch, nilAuth: true},
		{name: "binder refuses", want: errClaudeDirectFT, binds: 1,
			change: func(_ *testing.T, b *claudeDirectFTBatch) { b.binder.err = errClaudeDirectFT }},
		{name: "binder returns no host", want: errOrderedBatch, binds: 1,
			change: func(_ *testing.T, b *claudeDirectFTBatch) { b.binder.host = nil }},
		{name: "binder writes", want: errOrderedBatch, binds: 1,
			change: func(t *testing.T, b *claudeDirectFTBatch) {
				b.binder.onBind = func() { b.w.putSystem(t, []byte("labelled synthetic binder write"), []byte{1}) }
			}},
		{name: "token without a current binding", want: errCurrentLocalDependency, binds: 1,
			change: func(_ *testing.T, b *claudeDirectFTBatch) { b.sel.token = []byte("OTHER-abcdef") }},
		{name: "function not a native transfer", want: errRouteNativeGuard, binds: 1,
			change: func(_ *testing.T, b *claudeDirectFTBatch) { b.sel.function = "labelled synthetic function" }},
		{name: "single transfer is not an ordered batch", want: errOrderedBatch, binds: 1,
			change: func(_ *testing.T, b *claudeDirectFTBatch) { b.sel.function = core.BuiltInFunctionESDTTransfer }},
		{name: "no classifier", want: ErrClassificationUnresolved, binds: 1,
			change: func(_ *testing.T, b *claudeDirectFTBatch) { b.owner.args.Classifier = nil }},
		{name: "carrier owner refuses to prepare", want: errClaudeDirectFT, binds: 1, prepares: 1,
			change: func(_ *testing.T, b *claudeDirectFTBatch) { b.carrier.prepareErr = errClaudeDirectFT }},
		// The double leaves the built-in's gas fields: the consumer's own
		// reservation check refuses the output.
		{name: "carrier double copies no reservation gas", want: errOrderedBatch, binds: 1, prepares: 1,
			change: func(_ *testing.T, b *claudeDirectFTBatch) {
				b.binder.host.(*claudeDirectFTBatchCarrier).bindGas = false
			}},
		{name: "carrier owner reads another effect", want: errOrderedBatch, binds: 1, prepares: 1,
			change: func(_ *testing.T, b *claudeDirectFTBatch) {
				other := detachNativeValueEffect(b.carrier.identity)
				other.commitment = b.w.codec.hasher.Compute("labelled synthetic other commitment")
				b.carrier.readIdentity = &other
			}},
		{name: "carrier owner leaves a competing receipt", want: ErrSourceReceiptInvalid, binds: 1, prepares: 1,
			change: func(t *testing.T, b *claudeDirectFTBatch) {
				key, err := sourceReceiptKey(b.funding.codec, b.w.facts.OriginalHash)
				require.NoError(t, err)
				b.binder.host.(*claudeDirectFTBatchCarrier).onFinish = func(*vmcommon.VMOutput) {
					b.w.putSystem(t, key, []byte("labelled synthetic competing receipt"))
				}
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newClaudeDirectFTBatch(t)
			if tc.change != nil {
				tc.change(t, b)
			}
			auth := b.w.auth
			if tc.nilAuth {
				auth = nil
			}
			root, journal := qualSP224State(t, b.w.store)
			out, err := b.owner.executeOriginalBatch(b.w.tx, b.input, b.sel, auth)
			require.ErrorIs(t, err, tc.want)
			require.Nil(t, out)
			require.Equal(t, tc.binds, b.binder.calls)
			require.Equal(t, tc.prepares, b.carrier.prepares)
			b.nothing(t, root, journal)
		})
	}
}
