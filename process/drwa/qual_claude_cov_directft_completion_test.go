package drwa

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmdata "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/storage"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// claudeDirectFTCompletionHost is a SYNTHETIC valueCompletionHost standing
// in for the outstanding owner215 result and source application owner. It
// returns test-selected answers and records what the native completion
// hands it; it verifies no canonical result and applies no native refund.
// Tests using it qualify only the consumer, completeNativeDirectFTSourceEffect:
// none of them establishes canonical settlement, a native refund or result
// membership.
type claudeDirectFTCompletionHost struct {
	open                     bool
	verifyErr, applyErr      error
	output                   *vmcommon.VMOutput
	staysOpen                bool
	verifies, opens, applies int
	gotEvidence              []byte
	gotCompletionGas         uint64
	gotIdentity              valueEffectIdentity
	onApply                  func() error
	onReopen                 func()
}

func (h *claudeDirectFTCompletionHost) IsInterfaceNil() bool { return h == nil }
func (h *claudeDirectFTCompletionHost) Verify(identity valueEffectIdentity, evidence []byte) error {
	h.verifies++
	h.gotIdentity, h.gotEvidence = identity, evidence
	return h.verifyErr
}
func (h *claudeDirectFTCompletionHost) Open(valueEffectIdentity) (bool, error) {
	h.opens++
	if h.applies > 0 && h.onReopen != nil {
		h.onReopen()
	}
	return h.open, nil
}
func (h *claudeDirectFTCompletionHost) Apply(_ valueEffectIdentity, _ []byte, completionGas uint64) (*vmcommon.VMOutput, error) {
	h.applies++
	h.gotCompletionGas = completionGas
	if h.onApply != nil {
		if err := h.onApply(); err != nil {
			return nil, err
		}
	}
	if h.applyErr != nil {
		return nil, h.applyErr
	}
	if !h.staysOpen {
		h.open = false
	}
	return h.output, nil
}

// claudeDirectFTRetained is the committed source side of one admitted
// synthetic original: the gate's reserved and persisted record, the real
// funding and accumulator reservation and the pending original receipt,
// all written by the actual native writers in one operation.
type claudeDirectFTRetained struct {
	w        *claudeDirectFTSourceWorld
	record   *directFTSourceRecord
	identity valueEffectIdentity
	raw      []byte
	executed *block.HeaderV3
	storage  *storageMock.ChainStorerStub
	original []byte
	limits   directFTTerminalLimits
}

// claudeDirectFTTerminalLimits are labelled SYNTHETIC owner215 data and
// baseline widths. Not selected P4/P6 values.
var claudeDirectFTTerminalLimits = directFTTerminalLimits{dataBytes: 1024, baselineBytes: 256}

func newClaudeDirectFTRetained(t *testing.T) *claudeDirectFTRetained {
	t.Helper()
	return newClaudeDirectFTRetainedShaped(t, nil)
}

func newClaudeDirectFTRetainedShaped(t *testing.T, shape claudeDirectFTShape) *claudeDirectFTRetained {
	t.Helper()
	w := newClaudeDirectFTSourceWorldShaped(t, shape)
	owner := &claudeDirectFTSourceOwner{}
	gate := w.gate(t, owner)
	boundary, err := NewRollbackContainment(w.store)
	require.NoError(t, err)
	err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		if e := op.withWrite(boundary, w.store, gate.reserve); e != nil {
			return nil, e
		}
		if e := gate.persistRecord(op, boundary); e != nil {
			return nil, e
		}
		if e := gate.accounting.recordPendingSourceReceipt(op, boundary, w.ctx); e != nil {
			return nil, e
		}
		return []*vmcommon.VMOutput{{ReturnCode: vmcommon.Ok}}, nil
	})
	require.NoError(t, err)
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	require.Zero(t, w.store.JournalLen())
	raw := w.systemValue(t, w.recordKey(t))
	record, err := decodeDirectFTSourceRecord(w.codec, w.c.domain, raw, claudeDirectFTLimits)
	require.NoError(t, err)
	original, err := w.source.ProtoMarshalizer.Marshal(w.tx)
	require.NoError(t, err)
	_, epoch, nonce, round, err := w.ctx.ExecutionCoordinates()
	require.NoError(t, err)
	r := &claudeDirectFTRetained{w: w, record: record, identity: *gate.identity, raw: raw, original: original, limits: claudeDirectFTTerminalLimits,
		executed: &block.HeaderV3{ShardID: 1, Epoch: epoch, Nonce: nonce, Round: round}} // labelled synthetic destination block
	r.storage = r.store(func(key []byte, at uint32) ([]byte, error) {
		if !bytes.Equal(key, w.facts.OriginalHash) || at != record.origin.Epoch {
			return nil, storage.ErrKeyNotFound
		}
		return bytes.Clone(original), nil
	})
	return r
}

// store is the native transaction unit, as a storer stub over the exact
// original bytes the processor authenticated.
func (r *claudeDirectFTRetained) store(get func([]byte, uint32) ([]byte, error)) *storageMock.ChainStorerStub {
	return &storageMock.ChainStorerStub{GetStorerCalled: func(unit dataRetriever.UnitType) (storage.Storer, error) {
		if unit != dataRetriever.TransactionUnit {
			return nil, storage.ErrKeyNotFound
		}
		return &storageMock.StorerStub{GetFromEpochCalled: get}, nil
	}}
}

func (r *claudeDirectFTRetained) owner() *NativeDirectHolderOwner {
	w := r.w
	return &NativeDirectHolderOwner{args: ArgsNativeDirectHolderOwner{Setup: w.setup, Holder: w.c.a, OriginalStorage: r.storage,
		Source: w.source, ValueFunding: w.funding}}
}

// result is a labelled synthetic destination SCR returning the terminal
// result of kind to the source, encoded with the actual terminal encoder.
// It is a test-selected input to the consumer; that it is the canonical
// result the outstanding owner215 membership reader would select is not
// established.
func (r *claudeDirectFTRetained) result(t *testing.T, kind string) *smartContractResult.SmartContractResult {
	t.Helper()
	w := r.w
	terminal := directFTTerminalRecord{kind: kind, effect: bytes.Clone(r.identity.effect), context: bytes.Clone(r.record.contextHash),
		destination: receiptCoordinatesOf(r.executed)}
	nonce := w.tx.Nonce + 1
	if kind == directFTRefundResult {
		terminal.baseline, terminal.refundTo, nonce = []byte("labelled synthetic baseline"), bytes.Clone(w.sender), w.tx.Nonce
	}
	data, err := encodeDirectFTTerminal(w.codec, terminal, r.limits)
	require.NoError(t, err)
	return &smartContractResult.SmartContractResult{Nonce: nonce, Value: big.NewInt(0), SndAddr: bytes.Clone(w.destination),
		RcvAddr: bytes.Clone(w.sender), Data: data, PrevTxHash: bytes.Clone(w.facts.OriginalHash),
		OriginalTxHash: bytes.Clone(w.facts.OriginalHash), GasPrice: w.tx.GasPrice, CallType: vmdata.DirectCall}
}

// membership is the SYNTHETIC canonical membership of result in the
// executing block: the fields the actual reader fills, consistent with the
// opened native block and the labelled destination block.
func (r *claudeDirectFTRetained) membership(t *testing.T, result *smartContractResult.SmartContractResult) *recipientNativeDirectFTTerminal {
	t.Helper()
	w := r.w
	raw, err := w.source.ProtoMarshalizer.Marshal(result)
	require.NoError(t, err)
	executing, _, _, err := w.c.n.imp.ExecutingBlock()
	require.NoError(t, err)
	return &recipientNativeDirectFTTerminal{owner: w.c.n.imp, result: result, destination: receiptCoordinatesOf(r.executed),
		member: &recipientNativeMember{projection: &canonicalResultProjection{consumerHeader: w.c.header, executedHeader: r.executed},
			memberHash: w.source.Hasher.Compute(string(raw)), memberRaw: raw, consumerHash: executing, consumer: 0, producer: 1}}
}

func (r *claudeDirectFTRetained) receipt(t *testing.T) *SourceReceipt {
	t.Helper()
	boundary, err := NewRollbackContainment(r.w.store)
	require.NoError(t, err)
	receipts, err := newSourceReceiptRecords(r.w.codec, r.w.funding.args.Limits, boundary)
	require.NoError(t, err)
	held, err := receipts.readLocal(r.w.facts.OriginalHash)
	require.NoError(t, err)
	return held
}

// inOperation runs body in one native operation and rolls it back.
func (r *claudeDirectFTRetained) inOperation(t *testing.T, body func(*rollbackOperation)) {
	t.Helper()
	r.w.inOperation(t, func(_ *RollbackContainment, op *rollbackOperation) { body(op) })
}

// errClaudeDirectFTWrite is the labelled synthetic save result the native
// store returns, after the underlying save, while a readback runs.
var errClaudeDirectFTWrite = errors.New("labelled synthetic write during a read-only readback")

// claudeDirectFTArchive is a SYNTHETIC native transaction unit: it counts
// every read and records its key and epoch, and answers the retained
// original or the test-selected refusal.
type claudeDirectFTArchive struct {
	original []byte
	err      error
	calls    int
	gotKey   []byte
	gotEpoch uint32
}

func (a *claudeDirectFTArchive) get(key []byte, epoch uint32) ([]byte, error) {
	a.calls++
	a.gotKey, a.gotEpoch = bytes.Clone(key), epoch
	if a.err != nil {
		return nil, a.err
	}
	return bytes.Clone(a.original), nil
}

// readOnly runs read inside op with the store's save result set to
// errClaudeDirectFTWrite and measures two things: the root and journal
// immediately before and after read are identical (no net state change
// inside the operation), and read does not return errClaudeDirectFTWrite.
// It does not count save calls: qualNativeStore.SaveAccount performs the
// underlying save before returning saveErr, so a save whose error read
// swallowed, or a write reverted within read, is not excluded.
func (r *claudeDirectFTRetained) readOnly(t *testing.T, read func() error) error {
	t.Helper()
	store := r.w.store
	root, journal := qualSP224State(t, store)
	store.saveErr = errClaudeDirectFTWrite
	err := read()
	store.saveErr = nil
	require.NotErrorIs(t, err, errClaudeDirectFTWrite)
	after, at := qualSP224State(t, store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
	return err
}

// The terminal owner's one source-local readback: the retained record of
// the original selected by the result, and the exact authenticated original
// read once from the native transaction unit at its source epoch. The
// readback leaves root and journal unchanged, measured inside the
// operation immediately around the call, not inferred from its rollback.
func TestQualClaudeCovDirectFTCompletionOriginalRead(t *testing.T) {
	// Every subtest builds its own retained world: a fatal assertion inside
	// one forced operation stops that operation before its rollback, so a
	// shared world could carry its writes into the next subtest.
	var (
		r     *claudeDirectFTRetained
		w     *claudeDirectFTSourceWorld
		other *smartContractResult.SmartContractResult
	)
	fresh := func(t *testing.T) {
		t.Helper()
		r = newClaudeDirectFTRetained(t)
		w = r.w
		other = r.result(t, directFTSettlementResult)
		other.OriginalTxHash = w.codec.hasher.Compute("labelled synthetic other original")
		other.PrevTxHash = bytes.Clone(other.OriginalTxHash)
	}
	fresh(t)
	result := r.result(t, directFTSettlementResult)
	r.inOperation(t, func(op *rollbackOperation) {
		owner := r.owner()
		archive := &claudeDirectFTArchive{original: r.original}
		owner.args.OriginalStorage = r.store(archive.get)
		var source *directFTSourceRecord
		var original *nativeTx.Transaction
		err := r.readOnly(t, func() error {
			var e error
			source, original, e = owner.readNativeDirectFTCompletionOriginal(op, r.membership(t, result), claudeDirectFTLimits, len(r.original))
			return e
		})
		require.NoError(t, err)
		require.True(t, sameNativeValueEffect(r.identity, source.identity))
		require.Equal(t, w.facts.OriginalHash, source.roles.OriginalHash)
		require.Equal(t, w.tx, original)
		require.Equal(t, 1, archive.calls)
		require.Equal(t, w.facts.OriginalHash, archive.gotKey)
		require.Equal(t, r.record.origin.Epoch, archive.gotEpoch)
	})
	for _, tc := range []struct {
		name          string
		change        func(*testing.T, *NativeDirectHolderOwner, *recipientNativeDirectFTTerminal, *rollbackOperation) (directFTRecordLimits, int)
		want          error
		archiveCalled bool
		archiveErr    error
	}{
		{name: "no native transaction unit", want: errValueEffectCompletion,
			change: func(_ *testing.T, o *NativeDirectHolderOwner, _ *recipientNativeDirectFTTerminal, _ *rollbackOperation) (directFTRecordLimits, int) {
				o.args.OriginalStorage = nil
				return claudeDirectFTLimits, len(r.original)
			}},
		{name: "no original size bound", want: errValueEffectCompletion,
			change: func(*testing.T, *NativeDirectHolderOwner, *recipientNativeDirectFTTerminal, *rollbackOperation) (directFTRecordLimits, int) {
				return claudeDirectFTLimits, 0
			}},
		{name: "membership of another importer", want: errValueEffectCompletion,
			change: func(_ *testing.T, _ *NativeDirectHolderOwner, m *recipientNativeDirectFTTerminal, _ *rollbackOperation) (directFTRecordLimits, int) {
				m.owner = &FinalityImport{}
				return claudeDirectFTLimits, len(r.original)
			}},
		{name: "result chained to another transaction", want: errValueEffectCompletion,
			change: func(_ *testing.T, _ *NativeDirectHolderOwner, m *recipientNativeDirectFTTerminal, _ *rollbackOperation) (directFTRecordLimits, int) {
				m.result.PrevTxHash = w.codec.hasher.Compute("labelled synthetic previous")
				return claudeDirectFTLimits, len(r.original)
			}},
		{name: "original identifier not native width", want: errValueEffectCompletion,
			change: func(_ *testing.T, _ *NativeDirectHolderOwner, m *recipientNativeDirectFTTerminal, _ *rollbackOperation) (directFTRecordLimits, int) {
				m.result.OriginalTxHash, m.result.PrevTxHash = []byte("short"), []byte("short")
				return claudeDirectFTLimits, len(r.original)
			}},
		{name: "no physical limits", want: errDirectHolderRoute,
			change: func(*testing.T, *NativeDirectHolderOwner, *recipientNativeDirectFTTerminal, *rollbackOperation) (directFTRecordLimits, int) {
				return directFTRecordLimits{}, len(r.original)
			}},
		{name: "no source record of the selected original", want: errValueEffectCompletion,
			change: func(_ *testing.T, _ *NativeDirectHolderOwner, m *recipientNativeDirectFTTerminal, _ *rollbackOperation) (directFTRecordLimits, int) {
				m.result = other
				return claudeDirectFTLimits, len(r.original)
			}},
		{name: "source record over the record bound", want: errValueEffectCompletion,
			change: func(*testing.T, *NativeDirectHolderOwner, *recipientNativeDirectFTTerminal, *rollbackOperation) (directFTRecordLimits, int) {
				return directFTRecordLimits{recordBytes: len(r.raw) - 1, amountBytes: 32}, len(r.original)
			}},
		{name: "damaged source record", want: errDirectHolderRoute,
			change: func(t *testing.T, _ *NativeDirectHolderOwner, _ *recipientNativeDirectFTTerminal, op *rollbackOperation) (directFTRecordLimits, int) {
				damaged := bytes.Clone(r.raw)
				damaged[len(damaged)-1] ^= 0x01
				require.NoError(t, op.withWrite(op.owner, w.store, func() error {
					w.putSystem(t, w.recordKey(t), damaged)
					return nil
				}))
				return claudeDirectFTLimits, len(r.original)
			}},
		{name: "result not returned to the source sender", want: errValueEffectCompletion,
			change: func(_ *testing.T, _ *NativeDirectHolderOwner, m *recipientNativeDirectFTTerminal, _ *rollbackOperation) (directFTRecordLimits, int) {
				m.result.RcvAddr = bytes.Clone(w.destination)
				return claudeDirectFTLimits, len(r.original)
			}},
		{name: "result not from the source destination", want: errValueEffectCompletion,
			change: func(_ *testing.T, _ *NativeDirectHolderOwner, m *recipientNativeDirectFTTerminal, _ *rollbackOperation) (directFTRecordLimits, int) {
				m.result.SndAddr = bytes.Clone(w.sender)
				return claudeDirectFTLimits, len(r.original)
			}},
		{name: "retained record of another quantity", want: errValueEffectCompletion, archiveCalled: true,
			change: func(t *testing.T, _ *NativeDirectHolderOwner, _ *recipientNativeDirectFTTerminal, op *rollbackOperation) (directFTRecordLimits, int) {
				changed := *r.record
				changed.quantity = new(big.Int).Add(r.record.quantity, big.NewInt(1))
				raw, _, err := encodeDirectFTSourceRecord(w.codec, w.c.domain, &changed, claudeDirectFTLimits)
				require.NoError(t, err)
				require.NoError(t, op.withWrite(op.owner, w.store, func() error {
					w.putSystem(t, w.recordKey(t), raw)
					return nil
				}))
				return claudeDirectFTLimits, len(r.original)
			}},
		{name: "original unavailable at its source epoch", want: storage.ErrKeyNotFound, archiveCalled: true, archiveErr: storage.ErrKeyNotFound,
			change: func(*testing.T, *NativeDirectHolderOwner, *recipientNativeDirectFTTerminal, *rollbackOperation) (directFTRecordLimits, int) {
				return claudeDirectFTLimits, len(r.original)
			}},
		{name: "original over its size bound", want: errValueEffectCompletion, archiveCalled: true,
			change: func(*testing.T, *NativeDirectHolderOwner, *recipientNativeDirectFTTerminal, *rollbackOperation) (directFTRecordLimits, int) {
				return claudeDirectFTLimits, len(r.original) - 1
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fresh(t)
			r.inOperation(t, func(op *rollbackOperation) {
				owner := r.owner()
				archive := &claudeDirectFTArchive{original: r.original, err: tc.archiveErr}
				owner.args.OriginalStorage = r.store(archive.get)
				m := r.membership(t, r.result(t, directFTSettlementResult))
				limits, size := tc.change(t, owner, m, op)
				var source *directFTSourceRecord
				var original *nativeTx.Transaction
				err := r.readOnly(t, func() error {
					var e error
					source, original, e = owner.readNativeDirectFTCompletionOriginal(op, m, limits, size)
					return e
				})
				require.ErrorIs(t, err, tc.want)
				require.Nil(t, source)
				require.Nil(t, original)
				if !tc.archiveCalled {
					require.Zero(t, archive.calls)
					return
				}
				// The one archive read is of the selected original at the
				// retained record's source epoch.
				require.Equal(t, 1, archive.calls)
				require.Equal(t, w.facts.OriginalHash, archive.gotKey)
				require.Equal(t, r.record.origin.Epoch, archive.gotEpoch)
			})
			require.Equal(t, r.raw, w.systemValue(t, w.recordKey(t)))
		})
	}
}

// Consumer qualification only. With the synthetic host answering
// "verified" and "applied", the native completion closes what it owns: the
// retained funding terminalizes, the accumulator member is removed and the
// original receipt completes with the outcome named by the result kind. A
// repeated delivery is verified again and changes nothing. No canonical
// settlement or native refund is established here.
func TestQualClaudeCovDirectFTCompletionConsumerCloses(t *testing.T) {
	for _, tc := range []struct {
		kind    string
		outcome SourceReceiptOutcome
	}{
		{directFTSettlementResult, SourceReceiptSettled},
		{directFTRefundResult, SourceReceiptReturned},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			r := newClaudeDirectFTRetained(t)
			w := r.w
			result := r.result(t, tc.kind)
			host := &claudeDirectFTCompletionHost{open: true, output: &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}}
			pending := r.receipt(t)
			require.Equal(t, SourceReceiptPending, pending.Outcome)
			provided := w.price.Completion
			boundary, err := NewRollbackContainment(w.store)
			require.NoError(t, err)
			var output *vmcommon.VMOutput
			err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				var e error
				output, e = r.owner().completeNativeDirectFTSourceEffect(op, w.ctx, r.membership(t, result), claudeDirectFTLimits,
					len(r.original), r.limits, host, provided)
				if e != nil {
					return nil, e
				}
				return []*vmcommon.VMOutput{output}, nil
			})
			require.NoError(t, err)
			_, _, err = boundary.Commit()
			require.NoError(t, err)
			require.Same(t, host.output, output)
			require.Equal(t, 1, host.verifies)
			require.Equal(t, 1, host.applies)
			require.True(t, sameNativeValueEffect(r.identity, host.gotIdentity))
			require.Equal(t, w.price.Completion, host.gotCompletionGas)
			raw, err := w.source.ProtoMarshalizer.Marshal(result)
			require.NoError(t, err)
			require.Equal(t, raw, host.gotEvidence)
			completed := r.receipt(t)
			require.True(t, completed.Completed)
			require.Equal(t, tc.outcome, completed.Outcome)
			require.Equal(t, pending.Source, completed.Source)
			require.Equal(t, pending.Payer, completed.Payer)
			require.Equal(t, pending.GasFinal, completed.GasFinal)
			require.Equal(t, pending.RefundKnown, completed.RefundKnown)
			retained, err := w.funding.Read(directFTKind, r.identity.effect)
			require.NoError(t, err)
			require.Equal(t, CarrierTerminal, retained.Phase)
			count, _, err := w.effects.Read(w.token)
			require.NoError(t, err)
			require.Zero(t, count)

			// Duplicate delivery: verified again, no second application or
			// receipt/accounting write.
			root, journal := qualSP224State(t, w.store)
			again, err := NewRollbackContainment(w.store)
			require.NoError(t, err)
			err = again.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				out, e := r.owner().completeNativeDirectFTSourceEffect(op, w.ctx, r.membership(t, result), claudeDirectFTLimits,
					len(r.original), r.limits, host, provided)
				require.Nil(t, out)
				return nil, e
			})
			require.NoError(t, err)
			after, at := qualSP224State(t, w.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, at)
			require.Equal(t, 2, host.verifies)
			require.Equal(t, 1, host.applies)
			require.Equal(t, completed, r.receipt(t))

			// The other terminal of the same original is a conflicting
			// definitive outcome and is refused before verification.
			otherKind := directFTRefundResult
			if tc.kind == directFTRefundResult {
				otherKind = directFTSettlementResult
			}
			conflicting := r.result(t, otherKind)
			r.inOperation(t, func(op *rollbackOperation) {
				out, e := r.owner().completeNativeDirectFTSourceEffect(op, w.ctx, r.membership(t, conflicting), claudeDirectFTLimits,
					len(r.original), r.limits, host, provided)
				require.ErrorIs(t, e, ErrSourceReceiptInvalid)
				require.Nil(t, out)
			})
			require.Equal(t, 2, host.verifies)
			require.Equal(t, completed, r.receipt(t))
		})
	}
}

// Each case changes one owner answer or one input of the accepted
// completion. The completion refuses with the exact cause; the pending
// receipt, open funding and accumulator member are unchanged.
func TestQualClaudeCovDirectFTCompletionRefusals(t *testing.T) {
	// Every subtest builds its own retained world: a fatal assertion inside
	// one forced operation stops that operation before its rollback, so a
	// shared world could carry its writes into the next subtest.
	var (
		r          *claudeDirectFTRetained
		w          *claudeDirectFTSourceWorld
		pending    *SourceReceipt
		otherShard *HeaderTimeContext
		receiptKey []byte
	)
	fresh := func(t *testing.T) {
		t.Helper()
		r = newClaudeDirectFTRetained(t)
		w = r.w
		pending = r.receipt(t)
		shard, _, nonce, round, err := w.ctx.ExecutionCoordinates()
		require.NoError(t, err)
		clock := qualHeaderTimeOwner(t)
		begun, err := clock.Begin(&block.HeaderV3{ShardID: shard + 1, Epoch: 10, Nonce: nonce, Round: round, TimestampMs: 20, ChainID: []byte("synthetic")})
		require.NoError(t, err)
		t.Cleanup(func() { clock.End(begun) })
		otherShard = begun
		receiptKey, err = sourceReceiptKey(w.codec, w.facts.OriginalHash)
		require.NoError(t, err)
	}
	type input struct {
		owner    *NativeDirectHolderOwner
		header   *HeaderTimeContext
		m        *recipientNativeDirectFTTerminal
		host     *claudeDirectFTCompletionHost
		provided uint64
		limits   directFTTerminalLimits
		prepare  func(*testing.T, *rollbackOperation)
	}
	removeReceipt := func(t *testing.T) {
		w.putSystem(t, receiptKey, nil)
	}
	writeReceipt := func(t *testing.T, op *rollbackOperation, next SourceReceipt) {
		receipts, e := newSourceReceiptRecords(w.codec, w.funding.args.Limits, op.owner)
		require.NoError(t, e)
		require.NoError(t, receipts.write(op, next))
	}
	for _, tc := range []struct {
		name            string
		change          func(*testing.T, *input)
		want            error
		verifies, apply int
	}{
		{name: "no completion host", want: vm.ErrDRWAExecution,
			change: func(_ *testing.T, in *input) { in.host = nil }},
		{name: "membership of another importer", want: errValueEffectCompletion,
			change: func(_ *testing.T, in *input) { in.m.owner = &FinalityImport{} }},
		{name: "funding codec of no native store", want: errValueEffectCompletion,
			change: func(_ *testing.T, in *input) { in.owner.args.ValueFunding = &CarrierFunding{} }},
		{name: "header of another shard", want: errValueEffectCompletion,
			change: func(_ *testing.T, in *input) { in.header = otherShard }},
		{name: "result not consumed by the executing block", want: ErrFinalityImport,
			change: func(_ *testing.T, in *input) {
				in.m.member.consumerHash = w.codec.hasher.Compute("labelled synthetic other block")
			}},
		{name: "original unavailable", want: storage.ErrKeyNotFound,
			change: func(_ *testing.T, in *input) {
				in.owner.args.OriginalStorage = r.store(func([]byte, uint32) ([]byte, error) { return nil, storage.ErrKeyNotFound })
			}},
		{name: "executed on a shard other than the destination's", want: errValueEffectCompletion,
			change: func(t *testing.T, in *input) {
				executed := *r.executed
				executed.ShardID = 2
				in.m.destination = receiptCoordinatesOf(&executed)
				in.m.member.projection.executedHeader = &executed
				in.m.member.producer = 2
			}},
		{name: "membership bytes of another result", want: errValueEffectCompletion,
			change: func(_ *testing.T, in *input) { in.m.member.memberRaw = append(bytes.Clone(in.m.member.memberRaw), 0) }},
		{name: "membership hash of another result", want: errValueEffectCompletion,
			change: func(_ *testing.T, in *input) {
				in.m.member.memberHash = w.codec.hasher.Compute("labelled synthetic other member")
			}},
		{name: "terminal over the data bound", want: errValueEffectCompletion,
			change: func(_ *testing.T, in *input) { in.limits = directFTTerminalLimits{dataBytes: 16, baselineBytes: 8} }},
		{name: "terminal of another effect", want: errValueEffectCompletion,
			change: func(t *testing.T, in *input) {
				terminal := directFTTerminalRecord{kind: directFTSettlementResult, effect: w.codec.hasher.Compute("labelled synthetic other effect"),
					context: bytes.Clone(r.record.contextHash), destination: receiptCoordinatesOf(r.executed)}
				data, err := encodeDirectFTTerminal(w.codec, terminal, r.limits)
				require.NoError(t, err)
				result := r.result(t, directFTSettlementResult)
				result.Data = data
				*in.m = *r.membership(t, result)
			}},
		{name: "result host refuses verification", want: errClaudeDirectFT, verifies: 1,
			change: func(_ *testing.T, in *input) { in.host.verifyErr = errClaudeDirectFT }},
		{name: "underfunded completion", want: ErrCarrierUnderfunded, verifies: 1,
			change: func(_ *testing.T, in *input) { in.provided = w.price.Completion - 1 }},
		{name: "native completion failed", want: errValueEffectCompletion, verifies: 1, apply: 1,
			change: func(_ *testing.T, in *input) { in.host.output = &vmcommon.VMOutput{ReturnCode: vmcommon.UserError} }},
		// The host contract does not make its returned output immutable: an
		// Ok output turned non-Ok after valueEffectCompletion.go:123 checked
		// it is refused by the consumer's own re-check
		// (nativeDirectFTSourceCompletion.go:141) and no receipt completes.
		{name: "application output changed after its check", want: ErrSourceReceiptInvalid, verifies: 1, apply: 1,
			change: func(_ *testing.T, in *input) {
				host := in.host
				host.onReopen = func() { host.output.ReturnCode = vmcommon.UserError }
			}},
		{name: "effect still open after completion", want: errValueEffectCompletion, verifies: 1, apply: 1,
			change: func(_ *testing.T, in *input) { in.host.staysOpen = true }},
		{name: "no retained receipt limits", want: ErrSourceReceiptInvalid,
			change: func(_ *testing.T, in *input) {
				funding := *w.funding
				funding.args.Limits = RegistrationResourceLimits{}
				in.owner.args.ValueFunding = &funding
			}},
		{name: "no pending receipt of the original", want: ErrSourceReceiptNotFound,
			change: func(_ *testing.T, in *input) {
				in.prepare = func(t *testing.T, op *rollbackOperation) {
					require.NoError(t, op.withWrite(op.owner, w.store, func() error {
						removeReceipt(t)
						return nil
					}))
				}
			}},
		{name: "receipt completed while funding is open", want: ErrSourceReceiptInvalid,
			change: func(_ *testing.T, in *input) {
				in.prepare = func(t *testing.T, op *rollbackOperation) {
					next := *pending
					next.Outcome, next.Completed = SourceReceiptSettled, true
					writeReceipt(t, op, next)
				}
			}},
		{name: "source accounting closed without its receipt", want: ErrSourceReceiptInvalid, verifies: 1,
			change: func(_ *testing.T, in *input) {
				in.host.open = false
				in.prepare = func(t *testing.T, op *rollbackOperation) {
					require.NoError(t, op.withWrite(op.owner, w.store, func() error {
						out, e := w.funding.Outcome(directFTKind, r.identity.effect, 0, w.price.Completion)
						require.NoError(t, e)
						require.True(t, out.Terminal)
						return w.effects.Remove(w.token, r.identity.effect, r.identity.commitment)
					}))
				}
			}},
		{name: "application removed the original receipt", want: ErrSourceReceiptNotFound, verifies: 1, apply: 1,
			change: func(t *testing.T, in *input) {
				in.host.onApply = func() error {
					removeReceipt(t)
					return nil
				}
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fresh(t)
			host := &claudeDirectFTCompletionHost{open: true, output: &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}}
			in := &input{owner: r.owner(), header: w.ctx, m: r.membership(t, r.result(t, directFTSettlementResult)), host: host,
				provided: w.price.Completion, limits: r.limits}
			tc.change(t, in)
			r.inOperation(t, func(op *rollbackOperation) {
				if in.prepare != nil {
					in.prepare(t, op)
				}
				var completion valueCompletionHost
				if in.host != nil {
					completion = in.host
				}
				out, err := in.owner.completeNativeDirectFTSourceEffect(op, in.header, in.m, claudeDirectFTLimits, len(r.original), in.limits, completion, in.provided)
				require.ErrorIs(t, err, tc.want)
				require.Nil(t, out)
			})
			require.Equal(t, tc.verifies, host.verifies)
			require.Equal(t, tc.apply, host.applies)
			require.Equal(t, pending, r.receipt(t))
			retained, err := w.funding.Read(directFTKind, r.identity.effect)
			require.NoError(t, err)
			require.Equal(t, CarrierOpen, retained.Phase)
			count, _, err := w.effects.Read(w.token)
			require.NoError(t, err)
			require.EqualValues(t, 1, count)
		})
	}
}
