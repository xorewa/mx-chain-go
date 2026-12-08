package drwa

// SYNTHETIC test fixtures (owner entry 264). Every collaborator that would
// supply protected authority, funding, source evidence or a DRWA effect is an
// in-test fake declared in this file or an existing labelled qual fixture.
// The native transaction processor, signatures, trie accounts, rollback
// containment, carrier funding and open-effect writers are the real
// components. Nothing here claims a qualification result, a live-network run
// or real DRWA authority.

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	integrationtests "github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// claudeAcceptCodec is a synthetic fault injector around a real codec.
type claudeAcceptCodec struct {
	marshal.Marshalizer
	marshals, unmarshals int
	failMarshal          int
	failUnmarshal        int
	fault                error
}

func (c *claudeAcceptCodec) Marshal(v interface{}) ([]byte, error) {
	c.marshals++
	if c.marshals == c.failMarshal {
		return nil, c.fault
	}
	return c.Marshalizer.Marshal(v)
}

func (c *claudeAcceptCodec) Unmarshal(v interface{}, raw []byte) error {
	c.unmarshals++
	if c.unmarshals == c.failUnmarshal {
		return c.fault
	}
	return c.Marshalizer.Unmarshal(v, raw)
}

func (c *claudeAcceptCodec) IsInterfaceNil() bool { return c == nil }

// The authenticated direct route's own original freeze: an authentication
// refusal and each synthetic codec fault while freezing the authenticated
// original stop before the native prelude, the gate charge and any write.
func TestQualClaudeAcceptSyntheticDirectRouteExecuteOriginalFreeze(t *testing.T) {
	fault := errors.New("synthetic codec fault")
	for _, tc := range []struct {
		name  string
		codec func(*directRouteFixture) *claudeAcceptCodec
		tx    func(*directRouteFixture) *nativeTx.Transaction
		want  error
	}{
		{name: "authentication refused", tx: func(f *directRouteFixture) *nativeTx.Transaction {
			unsigned := *f.tx
			unsigned.Signature = bytes.Repeat([]byte{1}, len(f.tx.Signature))
			return &unsigned
		}},
		{name: "freeze encoder fault", codec: func(f *directRouteFixture) *claudeAcceptCodec {
			return &claudeAcceptCodec{Marshalizer: f.source.ProtoMarshalizer, fault: fault}
		}, want: fault},
		{name: "freeze decoder fault", codec: func(f *directRouteFixture) *claudeAcceptCodec {
			return &claudeAcceptCodec{Marshalizer: f.source.ProtoMarshalizer, fault: fault}
		}, want: fault},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := directRouteWorld(t)
			w := f.w
			tx := f.tx
			if tc.tx != nil {
				tx = tc.tx(f)
			}
			source := f.source
			var codec *claudeAcceptCodec
			if tc.codec != nil {
				// Count the authentication's own codec use first, then fail
				// precisely the next (freeze) call.
				probe := &claudeAcceptCodec{Marshalizer: f.source.ProtoMarshalizer}
				probeSource := f.source
				probeSource.ProtoMarshalizer = probe
				op, e := newRouteNativeOperation(w.args, f.input.Function, func(vmcommon.AccountsAdapter) (vmcommon.PayableHandler, error) {
					return &routeOperationTestPayable{}, nil
				})
				require.NoError(t, e)
				probeRoute, e := newDirectHolderRoute(w.reader, op, probeSource, f.host)
				require.NoError(t, e)
				require.NoError(t, probeRoute.authenticate(tx, f.input))
				codec = tc.codec(f)
				if tc.name == "freeze encoder fault" {
					codec.failMarshal = probe.marshals + 1
				} else {
					codec.failUnmarshal = probe.unmarshals + 1
				}
				source.ProtoMarshalizer = codec
			}
			op, err := newRouteNativeOperation(w.args, f.input.Function, func(vmcommon.AccountsAdapter) (vmcommon.PayableHandler, error) {
				return &routeOperationTestPayable{}, nil
			})
			require.NoError(t, err)
			route, err := newDirectHolderRoute(w.reader, op, source, f.host)
			require.NoError(t, err)
			root, err := w.db.RootHash()
			require.NoError(t, err)
			journal, outputs := w.db.JournalLen(), len(w.owner.outputs)
			var gas uint64
			err = w.owner.executeOwned(func(owner *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				out, g, e := route.execute(owner, w.setup.context, tx, f.input, f.binding, resolveExistingDirectHolderAccounts)
				gas = g
				require.Nil(t, out)
				return nil, e
			})
			require.Error(t, err)
			if tc.want != nil {
				require.ErrorIs(t, err, tc.want)
			}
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
		})
	}
}

// claudeAcceptCurrent is a SYNTHETIC continuing-position supplier. It keeps
// the real native position context for the local-state verification and
// replaces only the current binding with a test-selected value. It is not a
// holder decision, a CEB or a position owner.
type claudeAcceptCurrent struct {
	*nativeDirectPositionContext
	binding positionTransferBinding
	calls   int
	tokens  [][]byte
}

func (c *claudeAcceptCurrent) CurrentDirectPositionBinding(_ *HeaderTimeContext, token []byte) (positionTransferBinding, error) {
	c.calls++
	c.tokens = append(c.tokens, bytes.Clone(token))
	return cloneDirectBinding(c.binding), nil
}

// The genuine signed local FT original reaches the installed owner through
// the real native processor. A synthetic current binding is supplied; the
// original then fails closed at the binding's token check or at the real
// current lifecycle (no CEB is installed in this fixture). The fixture's own
// continuation asserts the paid public refusal, unchanged token balances and
// unchanged protected system state.
func TestQualClaudeAcceptSyntheticNativeOwnerCurrentBindingContinuation(t *testing.T) {
	for _, tc := range []struct {
		name     string
		mismatch bool
	}{
		{name: "binding for another token", mismatch: true},
		{name: "binding without current lifecycle"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var current *claudeAcceptCurrent
			qualNativeDirectHolderOwnerRefusesUnavailable(t, false, false, qualValueLocalFT, false, func(owner *NativeDirectHolderOwner, tx *nativeTx.Transaction) {
				require.NoError(t, owner.args.Holder.BindNativeCurrentControl(owner.args.Setup))
				real, err := NewNativeDirectPositionContext(owner.args.Setup, owner.args.Holder)
				require.NoError(t, err)
				selected, err := owner.selectedOriginal(tx)
				require.NoError(t, err)
				version := core.NotSpecified
				binding := positionTransferBinding{token: bytes.Clone(selected.token), epoch: 1,
					cebHash: owner.args.Setup.codec.hasher.Compute("synthetic binding"), maxLegs: 1, maxKeys: 2, leafVersion: &version}
				if tc.mismatch {
					binding.token = []byte("OTHER-abcdef")
				}
				current = &claudeAcceptCurrent{nativeDirectPositionContext: real, binding: binding}
				owner.args.Current = current
				owner.args.PositiveAmountBytes = 32 // labelled synthetic width, not a resource grant
				owner.args.DirectHolderGas = 7      // labelled synthetic gas, not a tariff
			})
			require.NotNil(t, current)
			require.Equal(t, 1, current.calls, "the authenticated original requested exactly one current binding")
			require.Equal(t, [][]byte{[]byte("TOKEN-abcdef")}, current.tokens)
		})
	}
}

// claudeAcceptCarrier is the SYNTHETIC per-original native batch carrier
// owner. It returns a test-selected effect identity, records what the bound
// source hands it and can refuse or misbehave at each step. It is not a
// transport, a canonical identity or a funding owner.
type claudeAcceptCarrier struct {
	*sp247Host
	identity                       valueEffectIdentity
	prepareErr, finishErr, readErr error
	readIdentity                   *valueEffectIdentity
	prepareWrite                   func()
	prepares, finishes, reads      int
	finishedIdentity               valueEffectIdentity
	finishedReservation            CarrierReservation
	preparedAuth, readAuth         *nativeValidation.NativeOriginalSourceAuthorization
}

func (c *claudeAcceptCarrier) PrepareNativeBatchEffect(_ orderedBatch, auth *nativeValidation.NativeOriginalSourceAuthorization) (valueEffectIdentity, error) {
	c.prepares++
	c.preparedAuth = auth
	if c.prepareWrite != nil {
		c.prepareWrite()
	}
	if c.prepareErr != nil {
		return valueEffectIdentity{}, c.prepareErr
	}
	return detachNativeValueEffect(c.identity), nil
}

func (c *claudeAcceptCarrier) FinishNativeBatchEffect(_ orderedBatch, identity valueEffectIdentity, reservation CarrierReservation, _ *vmcommon.VMOutput) error {
	c.finishes++
	c.finishedIdentity, c.finishedReservation = identity, reservation
	return c.finishErr
}

func (c *claudeAcceptCarrier) ReadNativeBatchEffect(_ orderedBatch, auth *nativeValidation.NativeOriginalSourceAuthorization, identity valueEffectIdentity) (valueEffectIdentity, error) {
	c.reads++
	c.readAuth = auth
	if c.readErr != nil {
		return valueEffectIdentity{}, c.readErr
	}
	if c.readIdentity != nil {
		return detachNativeValueEffect(*c.readIdentity), nil
	}
	return identity, nil
}

// The bound remote batch source drives the per-original synthetic carrier
// with the genuine native source observation produced by the real native
// processor for a signed, guarded and relayed original. Reservation writes
// the real funding and open-effect records; finish reads them back and
// checks the single native carrier against the reservation.
func TestQualClaudeAcceptSyntheticBoundBatchSourceReserveAndFinish(t *testing.T) {
	calls := 0
	qualNativeDirectHolderOwnerRefusesUnavailable(t, true, true, qualValueRemoteBatchSourceUnavailable, false, func(owner *NativeDirectHolderOwner, tx *nativeTx.Transaction) {
		unavailable := owner.args.BatchSource.(*qualF6UnavailableBatchSource)
		selected, err := owner.selectedOriginal(tx)
		require.NoError(t, err)
		unavailable.observe = func(header *HeaderTimeContext, auth *nativeValidation.NativeOriginalSourceAuthorization) {
			calls++
			require.True(t, auth.MatchesOriginal(tx, owner.args.Setup.args.Coordinator.SelfId()))
			claudeAcceptBoundBatchSource(t, header, auth, selected.token, selected.destination)
		}
	})
	require.Equal(t, 1, calls)
}

func claudeAcceptBoundBatchSource(t *testing.T, header *HeaderTimeContext, auth *nativeValidation.NativeOriginalSourceAuthorization, token, destination []byte) {
	t.Helper()
	_, epoch, _, _, err := header.ExecutionCoordinates()
	require.NoError(t, err)
	facts := auth.Snapshot()
	// Separate synthetic component store, as in the R22 accounting fixture.
	args := qualReaderArgs(false)
	db := &sp222FaultStore{qualNativeStore: &qualNativeStore{AccountsAdapter: qualGenesisAccountsFromArgs(t, args)}}
	input, limits := qualStageAData(t)
	require.NoError(t, InitializeProgrammeGenesis(db, input, limits, args.Marshaller, args.Hasher, epoch))
	_, err = db.Commit()
	require.NoError(t, err)
	class := "DIRECT_BATCH"
	price := sp279Old // existing synthetic fixture tariff, not adopted
	prices, err := NewGasScheduleCarrierPricing(&sp279Notifier{schedule: sp279Schedule(map[string]CarrierPrice{class: price})})
	require.NoError(t, err)
	resource := RegistrationResourceLimits{Records: limits.Records, RetainedBytes: limits.RetainedBytes, NewRecordsPerEpoch: limits.NewRecordsPerEpoch}
	funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: db, Marshaller: args.Marshaller, Hasher: args.Hasher,
		Block:  &sp223Block{epoch: epoch, hash: []byte("synthetic component block"), header: []byte("synthetic component header")},
		Prices: prices, Limits: resource, RecordBytes: limits.RecordBytes})
	require.NoError(t, err)
	effects, err := NewOpenEffects(ArgsOpenEffects{Accounts: db, Marshaller: args.Marshaller, Hasher: args.Hasher, RecordBytes: limits.RecordBytes})
	require.NoError(t, err)
	require.NoError(t, effects.Initialize(token))
	root, err := db.Commit()
	require.NoError(t, err)
	identity := valueEffectIdentity{class: class, token: bytes.Clone(token),
		effect: args.Hasher.Compute("synthetic batch effect"), commitment: args.Hasher.Compute("synthetic batch commitment")}
	total := sp279Total(price, 1)
	batch := orderedBatch{token: bytes.Clone(token), source: bytes.Clone(facts.Sender), destination: bytes.Clone(destination)}
	newBound := func(carrier *claudeAcceptCarrier) *boundNativeBatchSource {
		return &boundNativeBatchSource{orderedBatchSourceHost: carrier, nativeValueSourceAccounting: nativeValueSourceAccounting{
			token: bytes.Clone(token), source: bytes.Clone(facts.Sender), destination: bytes.Clone(destination),
			sourceAuth: auth, funding: funding, effects: effects, available: total, remote: true, stores: []state.AccountsAdapter{db}}}
	}
	carrierOutput := func(reservation CarrierReservation) *vmcommon.VMOutput {
		return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: reservation.Remaining, OutputAccounts: map[string]*vmcommon.OutputAccount{
			string(destination): {Address: bytes.Clone(destination), OutputTransfers: []vmcommon.OutputTransfer{{GasLimit: reservation.LegGas, Value: big.NewInt(0)}}}}}
	}
	absent := func(boundary *RollbackContainment) {
		t.Helper()
		held, e := funding.Read(class, identity.effect)
		require.NoError(t, e)
		require.Nil(t, held)
		count, _, e := effects.Read(token)
		require.NoError(t, e)
		require.Zero(t, count)
		current, e := db.RootHash()
		require.NoError(t, e)
		require.Equal(t, root, current)
		require.Zero(t, db.JournalLen())
	}
	run := func(bound *boundNativeBatchSource, finish func(*boundNativeBatchSource) error) (*RollbackContainment, error) {
		boundary, e := NewRollbackContainment(db)
		require.NoError(t, e)
		e = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			if e := op.withWrite(boundary, db, func() error { return bound.ReserveSourceBatch(batch) }); e != nil {
				return nil, e
			}
			if finish != nil {
				if e := op.withWrite(boundary, db, func() error { return finish(bound) }); e != nil {
					return nil, e
				}
			}
			return []*vmcommon.VMOutput{{ReturnCode: vmcommon.Ok}}, nil
		})
		return boundary, e
	}
	fault := errors.New("synthetic carrier owner unavailable")
	other := detachNativeValueEffect(identity)
	other.commitment = args.Hasher.Compute("another synthetic commitment")

	// Reservation refusals: nothing is retained.
	for _, tc := range []struct {
		name    string
		carrier func(*claudeAcceptCarrier)
		want    error
	}{
		{"prepare refused", func(c *claudeAcceptCarrier) { c.prepareErr = fault }, fault},
		{"prepare wrote native state", func(c *claudeAcceptCarrier) {
			c.prepareWrite = func() { qualRecordPut(t, db.qualNativeStore, []byte("synthetic carrier write"), []byte{1}) }
		}, errOrderedBatch},
		{"prepared identity of another class", func(c *claudeAcceptCarrier) { c.identity.class = "DIRECT_TRANSFER" }, errOrderedBatch},
	} {
		t.Run("reserve/"+tc.name, func(t *testing.T) {
			carrier := &claudeAcceptCarrier{sp247Host: &sp247Host{t: t}, identity: detachNativeValueEffect(identity)}
			tc.carrier(carrier)
			bound := newBound(carrier)
			_, e := run(bound, nil)
			require.ErrorIs(t, e, tc.want)
			require.Equal(t, 1, carrier.prepares)
			require.Same(t, auth, carrier.preparedAuth)
			require.Zero(t, carrier.finishes)
			absent(nil)
		})
	}

	// Finish refusals: the whole original, including the reservation, reverts.
	for _, tc := range []struct {
		name    string
		carrier func(*claudeAcceptCarrier)
		output  func(CarrierReservation) *vmcommon.VMOutput
		before  func()
		want    error
		reads   int
	}{
		{name: "carrier finish refused", carrier: func(c *claudeAcceptCarrier) { c.finishErr = fault }, want: fault},
		{name: "carrier readback unavailable", carrier: func(c *claudeAcceptCarrier) { c.readErr = fault }, want: fault, reads: 1},
		{name: "carrier reads back another effect", carrier: func(c *claudeAcceptCarrier) { c.readIdentity = &other }, want: errOrderedBatch, reads: 1},
		{name: "funding no longer open", before: func() {
			out, e := funding.Outcome(class, identity.effect, 0, price.Completion)
			require.NoError(t, e)
			require.True(t, out.Terminal)
		}, want: errOrderedBatch, reads: 1},
		{name: "two native carriers", output: func(r CarrierReservation) *vmcommon.VMOutput {
			out := carrierOutput(r)
			leg := out.OutputAccounts[string(destination)]
			leg.OutputTransfers = append(leg.OutputTransfers, leg.OutputTransfers[0])
			return out
		}, want: errOrderedBatch, reads: 1},
		{name: "carrier to another receiver", output: func(r CarrierReservation) *vmcommon.VMOutput {
			out := carrierOutput(r)
			leg := out.OutputAccounts[string(destination)]
			leg.Address = bytes.Clone(facts.Sender)
			out.OutputAccounts = map[string]*vmcommon.OutputAccount{string(facts.Sender): leg}
			return out
		}, want: errOrderedBatch, reads: 1},
		{name: "carrier gas differs from reserved leg", output: func(r CarrierReservation) *vmcommon.VMOutput {
			out := carrierOutput(r)
			out.OutputAccounts[string(destination)].OutputTransfers[0].GasLimit++
			return out
		}, want: errOrderedBatch, reads: 1},
		{name: "remaining gas above reservation", output: func(r CarrierReservation) *vmcommon.VMOutput {
			out := carrierOutput(r)
			out.GasRemaining = r.Remaining + 1
			return out
		}, want: errOrderedBatch, reads: 1},
	} {
		t.Run("finish/"+tc.name, func(t *testing.T) {
			carrier := &claudeAcceptCarrier{sp247Host: &sp247Host{t: t}, identity: detachNativeValueEffect(identity)}
			if tc.carrier != nil {
				tc.carrier(carrier)
			}
			bound := newBound(carrier)
			_, e := run(bound, func(b *boundNativeBatchSource) error {
				if tc.before != nil {
					tc.before()
				}
				output := carrierOutput(*b.reservation)
				if tc.output != nil {
					output = tc.output(*b.reservation)
				}
				return b.FinishSourceBatch(batch, output)
			})
			require.ErrorIs(t, e, tc.want)
			require.Equal(t, 1, carrier.finishes)
			require.Equal(t, tc.reads, carrier.reads)
			absent(nil)
		})
	}

	// The accepted synthetic original: one funding record and one open
	// effect retained, the carrier saw the exact reservation and identity.
	carrier := &claudeAcceptCarrier{sp247Host: &sp247Host{t: t}, identity: detachNativeValueEffect(identity)}
	bound := newBound(carrier)
	var reservation CarrierReservation
	boundary, err := run(bound, func(b *boundNativeBatchSource) error {
		reservation = *b.reservation
		return b.FinishSourceBatch(batch, carrierOutput(reservation))
	})
	require.NoError(t, err)
	roots, outputs, err := boundary.Commit()
	require.NoError(t, err)
	require.Len(t, roots, 1)
	require.Len(t, outputs, 1)
	require.NotEqual(t, root, roots[0])
	require.Equal(t, 1, carrier.prepares)
	require.Equal(t, 1, carrier.finishes)
	require.Equal(t, 1, carrier.reads)
	require.Same(t, auth, carrier.readAuth)
	require.True(t, sameNativeValueEffect(identity, carrier.finishedIdentity))
	require.Equal(t, reservation, carrier.finishedReservation)
	require.Equal(t, total, reservation.Total)
	require.Equal(t, sp279Leg(price), reservation.LegGas)
	retained, err := funding.Read(class, identity.effect)
	require.NoError(t, err)
	require.Equal(t, CarrierOpen, retained.Phase)
	require.Equal(t, price, retained.Price)
	count, _, err := effects.Read(token)
	require.NoError(t, err)
	require.EqualValues(t, 1, count)
	require.NoError(t, bound.verifyOpen())
}

// claudeAcceptBatchSource is a SYNTHETIC per-original batch source binder.
// It returns the test-selected host (possibly none) for the genuine native
// observation; it grants no OPEN lifecycle, current binding or funding.
type claudeAcceptBatchSource struct {
	inner *qualF6UnavailableBatchSource
	host  orderedBatchSourceHost
	calls int
	facts nativeValidation.NativeOriginalSourceFacts
}

func (s *claudeAcceptBatchSource) IsInterfaceNil() bool { return s == nil }

func (s *claudeAcceptBatchSource) BindNativeSourceOriginal(header *HeaderTimeContext, auth *nativeValidation.NativeOriginalSourceAuthorization) (orderedBatchSourceHost, error) {
	s.calls++
	s.facts = auth.Snapshot()
	// The fixture's own read-only observer still records the observation.
	_, err := s.inner.BindNativeSourceOriginal(header, auth)
	if !errors.Is(err, errOrderedBatch) {
		return nil, err
	}
	return s.host, nil
}

// A genuine signed remote batch original reaches the installed owner. When
// the synthetic binder returns no host, or a host but the token has no
// current local binding in this fixture, the original refuses before any
// native operation is built. The fixture's continuation asserts the paid
// public refusal and the unchanged balances and protected state.
func TestQualClaudeAcceptSyntheticNativeBatchBinderWithoutCurrentOpen(t *testing.T) {
	for _, tc := range []struct {
		name     string
		withHost bool
	}{
		{"binder returns no host", false},
		{"bound host but no current binding", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binder := &claudeAcceptBatchSource{}
			var sender []byte
			qualNativeDirectHolderOwnerRefusesUnavailable(t, true, true, qualValueRemoteBatchSourceUnavailable, false, func(owner *NativeDirectHolderOwner, tx *nativeTx.Transaction) {
				if tc.withHost {
					binder.host = &claudeAcceptCarrier{sp247Host: &sp247Host{t: t}}
				}
				binder.inner = owner.args.BatchSource.(*qualF6UnavailableBatchSource)
				owner.args.BatchSource = binder
				sender = bytes.Clone(tx.SndAddr)
			})
			require.Equal(t, 1, binder.calls)
			require.Equal(t, sender, binder.facts.Sender)
			require.True(t, binder.facts.Guarded && binder.facts.Relayed)
			if tc.withHost {
				carrier := binder.host.(*claudeAcceptCarrier)
				require.Zero(t, carrier.prepares)
				require.Zero(t, carrier.finishes)
			}
		})
	}
}

// NewSetupShard accepts a one-byte record bound, but the current local
// dependency reader needs room for at least one reference. The batch
// original then fails closed when it opens its current lifecycle reader,
// before the binder, a native operation or any write. The tiny bound is a
// labelled synthetic configuration value, not a programme resource profile.
func TestQualClaudeAcceptSyntheticBatchOriginalCurrentReaderUnavailable(t *testing.T) {
	store := qualContainmentStore(t)
	db := store.AccountsAdapter
	coord, err := sharding.NewMultiShardCoordinator(3, 0)
	require.NoError(t, err)
	marshaller, hasher := integrationtests.TestMarshalizer, integrationtests.TestHasher
	dependencies, err := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: db, Marshaller: marshaller, Hasher: hasher, RecordBytes: 4096})
	require.NoError(t, err)
	effects, err := NewOpenEffects(ArgsOpenEffects{Accounts: db, Marshaller: marshaller, Hasher: hasher, RecordBytes: 4096})
	require.NoError(t, err)
	setup, err := NewSetupShard(ArgsSetupShard{Accounts: db, Marshaller: marshaller, Hasher: hasher, Coordinator: coord,
		RecordBytes: 1, AmountBytes: 1, Dependencies: dependencies, Effects: effects})
	require.NoError(t, err)
	hook, _ := qualT42Hook(t, db, coord.SelfId(), true)
	require.NoError(t, setup.SetHeaderTimeSource(hook))
	binder := &claudeAcceptBatchSource{inner: &qualF6UnavailableBatchSource{}}
	owner := &NativeDirectHolderOwner{args: ArgsNativeDirectHolderOwner{Setup: setup, BatchSource: binder, BatchMaxLegs: 1, BatchMaxAmountBytes: 32}}
	root, err := db.RootHash()
	require.NoError(t, err)
	journal := db.JournalLen()
	sender, destination := bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{6}, 32)
	tx := &nativeTx.Transaction{SndAddr: sender, RcvAddr: sender, Value: big.NewInt(0)}
	input := &vmcommon.ContractCallInput{Function: core.BuiltInFunctionMultiESDTNFTTransfer, VMInput: vmcommon.VMInput{GasProvided: 100}}
	selected := nativeValueOriginal{function: core.BuiltInFunctionMultiESDTNFTTransfer, token: []byte("TOKEN-abcdef"), destination: destination}
	out, err := owner.executeOriginalBatch(tx, input, selected, &nativeValidation.NativeOriginalSourceAuthorization{})
	require.ErrorIs(t, err, errCurrentLocalDependency)
	require.Nil(t, out)
	require.Zero(t, binder.calls)
	after, err := db.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, db.JournalLen())
}

// claudeAcceptSecondSetup builds a SYNTHETIC second shard setup owner over
// the fixture's own store, dependency gate, open effects and header-time
// source, with a test-selected record bound. It is not an installed node
// owner or a programme resource profile.
func claudeAcceptSecondSetup(t *testing.T, owner *NativeDirectHolderOwner, recordBytes int) *SetupShard {
	t.Helper()
	args := owner.args.Setup.args
	args.RecordBytes, args.AmountBytes = recordBytes, recordBytes
	second, err := NewSetupShard(args)
	require.NoError(t, err)
	require.NoError(t, second.SetHeaderTimeSource(owner.args.Setup.source))
	return second
}

// The genuine signed local FT original reaches the installed owner through
// the real native processor (F6 fixture). Each synthetic case changes one
// owner input inside the inspection hook; the original then fails closed
// before the current binding is requested. The fixture continuation asserts
// the paid public refusal, unchanged token balances and unchanged protected
// system state.
func TestQualClaudeAcceptSyntheticNativeOwnerOriginalEarlyRefusals(t *testing.T) {
	for _, tc := range []struct {
		name  string
		apply func(t *testing.T, owner *NativeDirectHolderOwner) func(*testing.T)
	}{
		{name: "selection no longer enforced at execution", apply: func(t *testing.T, owner *NativeDirectHolderOwner) func(*testing.T) {
			enforced := owner.args.EnforcedAt
			calls := 0
			owner.args.EnforcedAt = func(epoch uint32, round uint64) bool {
				calls++
				// The native selector's evaluation admits; the owner's own
				// re-selection at execution is refused (synthetic flip).
				return enforced(epoch, round) && calls < claudeAcceptEnforcedFlipAt
			}
			return func(t *testing.T) { require.GreaterOrEqual(t, calls, claudeAcceptEnforcedFlipAt) }
		}},
		{name: "current local reader cannot be opened", apply: func(t *testing.T, owner *NativeDirectHolderOwner) func(*testing.T) {
			owner.args.Setup = claudeAcceptSecondSetup(t, owner, 1)
			return func(*testing.T) {}
		}},
		{name: "holder policy does not own the reader", apply: func(t *testing.T, owner *NativeDirectHolderOwner) func(*testing.T) {
			owner.args.Setup = claudeAcceptSecondSetup(t, owner, 2048)
			return func(*testing.T) {}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var current *claudeAcceptCurrent
			var after func(*testing.T)
			qualNativeDirectHolderOwnerRefusesUnavailable(t, false, false, qualValueLocalFT, false, func(owner *NativeDirectHolderOwner, tx *nativeTx.Transaction) {
				require.NoError(t, owner.args.Holder.BindNativeCurrentControl(owner.args.Setup))
				real, err := NewNativeDirectPositionContext(owner.args.Setup, owner.args.Holder)
				require.NoError(t, err)
				current = &claudeAcceptCurrent{nativeDirectPositionContext: real}
				owner.args.Current = current
				owner.args.PositiveAmountBytes = 32 // labelled synthetic width, not a resource grant
				owner.args.DirectHolderGas = 7      // labelled synthetic gas, not a tariff
				after = tc.apply(t, owner)
			})
			require.NotNil(t, current)
			require.Zero(t, current.calls, "the refusal precedes any current binding request")
			after(t)
		})
	}
}

// claudeAcceptEnforcedFlipAt is the synthetic evaluation index at which the
// owner's execution-time re-selection is refused: the native selector's
// SelectOriginal is the first evaluation after the fixture's inspection.
const claudeAcceptEnforcedFlipAt = 2
