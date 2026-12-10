package drwa

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/receipt"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/storage/cache"
	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type sp280AllocationFunc func([]byte, []byte, uint64, SourceReceiptCoordinates) (NativeReceiptClaim, error)

func (f sp280AllocationFunc) IsInterfaceNil() bool { return f == nil }
func (f sp280AllocationFunc) CheckPreFundedNativeReceipt([]byte, []byte, uint64, SourceReceiptCoordinates) (bool, error) {
	return true, nil
}
func (f sp280AllocationFunc) ClaimPreFundedNativeReceipt(original, payer []byte, n uint64, c SourceReceiptCoordinates) (NativeReceiptClaim, error) {
	return f(original, payer, n, c)
}

type sp280AllocationWithCheck struct {
	sp280AllocationFunc
	check func([]byte, []byte, uint64, SourceReceiptCoordinates) (bool, error)
}

func (a sp280AllocationWithCheck) CheckPreFundedNativeReceipt(original, payer []byte, n uint64, c SourceReceiptCoordinates) (bool, error) {
	return a.check(original, payer, n, c)
}

type sp280ForwardFunc func([]data.TransactionHandler, []byte) error

func (f sp280ForwardFunc) IsInterfaceNil() bool { return f == nil }
func (f sp280ForwardFunc) AddIntermediateTransactions(txs []data.TransactionHandler, key []byte) error {
	return f(txs, key)
}

func TestQualSP280NativeReceiptPreflight(t *testing.T) {
	w := sp223New(t, sp223Ample())
	r := sp280LifecycleFixture(w.hasher.Compute("native-original"))
	sentinel := errors.New("allocation read fault")
	var checkErr error
	admitted := true
	calls := 0
	allocation := sp280AllocationWithCheck{
		sp280AllocationFunc: func([]byte, []byte, uint64, SourceReceiptCoordinates) (NativeReceiptClaim, error) {
			t.Fatal("read-only preflight claimed capacity")
			return 0, nil
		},
		check: func(original, payer []byte, n uint64, c SourceReceiptCoordinates) (bool, error) {
			calls++
			require.Equal(t, r.OriginalHash, original)
			require.Equal(t, r.Payer, payer)
			require.Equal(t, uint64(4096), n)
			require.Equal(t, r.Coordinates, c)
			original[0] ^= 0xff
			payer[0] ^= 0xff
			return admitted, checkErr
		},
	}
	forward := sp280ForwardFunc(func([]data.TransactionHandler, []byte) error {
		t.Fatal("read-only preflight forwarded a receipt")
		return nil
	})
	j, err := NewNativeLifecycleReceiptForwarder(&marshal.GogoProtoMarshalizer{}, w.hasher, 4096, allocation, forward)
	require.NoError(t, err)
	var nilJournal *NativeLifecycleReceiptForwarder
	_, err = nilJournal.CheckNativeLifecycleReceipt(r.OriginalHash, r.Payer, r.Coordinates)
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	for _, bad := range []NativeLifecycleReceipt{{Payer: r.Payer, Coordinates: r.Coordinates}, {OriginalHash: r.OriginalHash, Coordinates: r.Coordinates}, {OriginalHash: r.OriginalHash, Payer: r.Payer}} {
		_, err = j.CheckNativeLifecycleReceipt(bad.OriginalHash, bad.Payer, bad.Coordinates)
		require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	}
	require.Zero(t, calls)
	ok, err := j.CheckNativeLifecycleReceipt(r.OriginalHash, r.Payer, r.Coordinates)
	require.NoError(t, err)
	require.True(t, ok)
	admitted = false
	ok, err = j.CheckNativeLifecycleReceipt(r.OriginalHash, r.Payer, r.Coordinates)
	require.NoError(t, err)
	require.False(t, ok)
	checkErr = sentinel
	ok, err = j.CheckNativeLifecycleReceipt(r.OriginalHash, r.Payer, r.Coordinates)
	require.ErrorIs(t, err, sentinel)
	require.False(t, ok)
	require.Equal(t, 3, calls)
}

func TestQualSP280NativeReceiptForwarder(t *testing.T) {
	w := sp223New(t, sp223Ample())
	m := &marshal.GogoProtoMarshalizer{}
	r := sp280LifecycleFixture(w.hasher.Compute("native-original"))
	sentinel := errors.New("fixture refusal")
	var allocErr, forwardErr error
	claim := NativeReceiptClaimReserved
	var wire []byte
	allocations, forwards := 0, 0
	allocation := sp280AllocationFunc(func(original, payer []byte, n uint64, c SourceReceiptCoordinates) (NativeReceiptClaim, error) {
		require.Equal(t, r.OriginalHash, original)
		require.Equal(t, r.Payer, payer)
		require.Equal(t, r.Coordinates, c)
		require.Positive(t, n)
		allocations++
		return claim, allocErr
	})
	forward := sp280ForwardFunc(func(txs []data.TransactionHandler, key []byte) error {
		require.Len(t, txs, 1)
		require.Equal(t, r.OriginalHash, key)
		var err error
		wire, err = m.Marshal(txs[0])
		require.NoError(t, err)
		forwards++
		return forwardErr
	})
	_, err := NewNativeLifecycleReceiptForwarder(nil, w.hasher, 4096, allocation, forward)
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	_, err = NewNativeLifecycleReceiptForwarder(m, w.hasher, 0, allocation, forward)
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	j, err := NewNativeLifecycleReceiptForwarder(m, w.hasher, 4096, allocation, forward)
	require.NoError(t, err)
	var nilJournal *NativeLifecycleReceiptForwarder
	require.ErrorIs(t, nilJournal.RecordNativeLifecycleReceipt(r), ErrSourceReceiptInvalid)
	_, err = nilJournal.DecodeNativeLifecycleReceipt(nil)
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	bad := r
	bad.OriginalHash = nil
	require.ErrorIs(t, j.RecordNativeLifecycleReceipt(bad), ErrSourceReceiptInvalid)
	allocErr = sentinel
	require.ErrorIs(t, j.RecordNativeLifecycleReceipt(r), sentinel)
	require.Zero(t, forwards)
	allocErr = nil
	forwardErr = sentinel
	require.ErrorIs(t, j.RecordNativeLifecycleReceipt(r), sentinel)
	forwardErr = nil
	require.NoError(t, j.RecordNativeLifecycleReceipt(r))
	require.Equal(t, 3, allocations)
	require.Equal(t, 2, forwards)
	claim = NativeReceiptClaimAlreadyRecorded
	require.ErrorIs(t, j.RecordNativeLifecycleReceipt(r), ErrSourceReceiptInvalid)
	replayed := r
	replayed.Refused, replayed.NativeCompleted, replayed.LocalRefund = true, false, false
	replayed.RefundGas, replayed.RefundAtomic, replayed.RefundBeneficiary = 0, big.NewInt(0), nil
	beforeRefusal := allocations
	// Native refusals (including replay) consume no allocation even when the
	// allocation owner would fail a claim. Malformed accounting still fails.
	allocErr = sentinel
	require.NoError(t, j.RecordNativeLifecycleReceipt(replayed))
	require.Equal(t, beforeRefusal, allocations, "refusal did not claim a slot")
	require.Equal(t, 2, forwards, "replay did not add a receipt")
	malformedRefusal := replayed
	malformedRefusal.RefundAtomic = big.NewInt(1)
	require.ErrorIs(t, j.RecordNativeLifecycleReceipt(malformedRefusal), ErrSourceReceiptInvalid)
	allocErr = nil
	claim = 0
	require.ErrorIs(t, j.RecordNativeLifecycleReceipt(r), ErrSourceReceiptInvalid)
	claim = NativeReceiptClaimReserved
	decoded, err := j.DecodeNativeLifecycleReceipt(wire)
	require.NoError(t, err)
	require.Equal(t, r, *decoded)
	_, err = j.DecodeNativeLifecycleReceipt(nil)
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	_, err = j.DecodeNativeLifecycleReceipt(wire[:len(wire)-1])
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	e := &receipt.Receipt{}
	require.NoError(t, m.Unmarshal(e, wire))
	e.Value = big.NewInt(1)
	badWire, err := m.Marshal(e)
	require.NoError(t, err)
	_, err = j.DecodeNativeLifecycleReceipt(badWire)
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	e.Value = big.NewInt(0)
	e.SndAddr = bytes.Repeat([]byte{9}, 32)
	badWire, err = m.Marshal(e)
	require.NoError(t, err)
	_, err = j.DecodeNativeLifecycleReceipt(badWire)
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	_, err = j.DecodeNativeLifecycleReceipt(append(bytes.Clone(wire), 0x48, 0x01))
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	// Frame fits, but the entire native envelope must also fit.
	raw, err := encodeNativeLifecycleReceipt(j.codec, r)
	require.NoError(t, err)
	short, err := NewNativeLifecycleReceiptForwarder(m, w.hasher, len(raw), allocation, forward)
	require.NoError(t, err)
	require.ErrorIs(t, short.RecordNativeLifecycleReceipt(r), ErrSourceReceiptInvalid)
	var ingress *RegistrationIngress
	require.ErrorIs(t, ingress.SetNativeLifecycleReceiptJournal(j), ErrRegistrationIngress)
	ingress = &RegistrationIngress{}
	require.ErrorIs(t, ingress.SetNativeLifecycleReceiptJournal(nil), ErrRegistrationIngress)
	require.NoError(t, ingress.SetNativeLifecycleReceiptJournal(j))
	require.ErrorIs(t, ingress.SetNativeLifecycleReceiptJournal(j), ErrRegistrationIngress)
}

func TestQualSP280NativeReceiptStorageCompleteOrError(t *testing.T) {
	w := sp223New(t, sp223Ample())
	m := &marshal.GogoProtoMarshalizer{}
	h := w.hasher
	c, err := cache.NewLRUCache(32)
	require.NoError(t, err)
	unit, err := storageunit.NewStorageUnit(c, database.NewMemDB())
	require.NoError(t, err)
	store := dataRetriever.NewChainStorer()
	store.AddStorer(dataRetriever.ReceiptsUnit, unit)
	t.Cleanup(func() { _ = store.CloseAll() })
	put := func(key, raw []byte) { require.NoError(t, unit.Put(key, raw)) }
	encode := func(x any) []byte { raw, e := m.Marshal(x); require.NoError(t, e); return raw }
	load := func(hash []byte, limit int) (NativeLifecycleReceiptEvidence, error) {
		return LoadNativeLifecycleReceiptEvidence(store, m, h, 3, hash, limit)
	}
	_, err = load(nil, 100)
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	empty, err := core.CalculateHash(m, h, &batch.Batch{})
	require.NoError(t, err)
	got, err := load(empty, 100)
	require.NoError(t, err)
	require.Empty(t, got.Miniblocks)
	missing := h.Compute("missing")
	_, err = load(missing, 100)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrSourceReceiptNotFound)
	_, err = LoadNativeLifecycleReceiptEvidence(dataRetriever.NewChainStorer(), m, h, 3, missing, 100)
	require.Error(t, err)
	// All holders must be canonical and nonempty for a nonempty hash.
	put(missing, []byte{1})
	_, err = load(missing, 100)
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	raw := []byte("independently retained payload")
	hash := h.Compute(string(raw))
	mb := encode(&block.MiniBlock{Type: block.ReceiptBlock, SenderShardID: core.MetachainShardId, ReceiverShardID: core.MetachainShardId, TxHashes: [][]byte{hash}})
	holder := encode(&batch.Batch{Data: [][]byte{mb}})
	key := h.Compute(string(encode(&batch.Batch{Data: [][]byte{h.Compute(string(mb))}})))
	put(key, holder)
	_, err = load(key, 1000)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrSourceReceiptNotFound)
	put(hash, raw)
	got, err = load(key, 1000)
	require.NoError(t, err)
	require.Equal(t, [][]byte{mb}, got.Miniblocks)
	require.Equal(t, [][]byte{raw}, got.ReceiptPayloads)
	_, err = load(key, len(holder)-1)
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	_, err = load(key, len(holder))
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	_, err = load(key, len(holder)+len(raw)-1)
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	put(hash, []byte("mismatch"))
	_, err = load(key, 1000)
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	put(missing, holder)
	_, err = load(missing, 1000)
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	for _, bad := range [][][]byte{{mb, mb}, {[]byte{1}}, {nil}} {
		put(missing, encode(&batch.Batch{Data: bad}))
		_, err = load(missing, 1000)
		require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	}
}

type sp280LifecycleJournalFunc func(NativeLifecycleReceipt) error

func (f sp280LifecycleJournalFunc) IsInterfaceNil() bool { return f == nil }
func (f sp280LifecycleJournalFunc) CheckNativeLifecycleReceipt([]byte, []byte, SourceReceiptCoordinates) (bool, error) {
	return true, nil
}
func (f sp280LifecycleJournalFunc) RecordNativeLifecycleReceipt(r NativeLifecycleReceipt) error {
	return f(r)
}

type sp280LifecyclePreflightJournal struct {
	sp280LifecycleJournalFunc
	check func([]byte, []byte, SourceReceiptCoordinates) (bool, error)
}

func (j sp280LifecyclePreflightJournal) CheckNativeLifecycleReceipt(original, payer []byte, c SourceReceiptCoordinates) (bool, error) {
	return j.check(original, payer, c)
}

func TestQualSP280NativeReceiptLeasePreflight(t *testing.T) {
	for _, fault := range []bool{false, true} {
		t.Run(map[bool]string{false: "exhausted", true: "read-fault"}[fault], func(t *testing.T) {
			r := sp238RegistrationNew(t, 1000, nil)
			ingress := r.install()
			w := r.w
			w.confirmEpoch()
			sentinel := errors.New("reservation unavailable")
			checks := 0
			journal := sp280LifecyclePreflightJournal{
				sp280LifecycleJournalFunc: func(NativeLifecycleReceipt) error {
					t.Fatal("denied lease recorded receipt")
					return nil
				},
				check: func(original, payer []byte, c SourceReceiptCoordinates) (bool, error) {
					checks++
					require.Equal(t, w.hash, original)
					require.Equal(t, w.tx.SndAddr, payer)
					require.Equal(t, receiptCoordinatesOf(w.header), c)
					if fault {
						return false, sentinel
					}
					return false, nil
				},
			}
			require.NoError(t, ingress.SetNativeLifecycleReceiptJournal(journal))
			stale := &registrationNativeLease{candidate: w.candidate, frozen: w.tx}
			admitted, err := stale.checkNativeReceiptAdmission()
			require.ErrorIs(t, err, ErrInactiveHeaderTime)
			require.False(t, admitted)
			require.Zero(t, checks)
			before, err := w.store.RootHash()
			require.NoError(t, err)
			journalLen := w.store.JournalLen()
			code, err := w.candidate.WithDRWANativeCall(w.tx, w.receipt, w.store, w.runtime, func(vm.DRWANativeCallLease) (vmcommon.ReturnCode, error) {
				t.Fatal("denied lease entered native execution")
				return vmcommon.ExecutionFailed, nil
			})
			if fault {
				require.ErrorIs(t, err, sentinel)
				require.Equal(t, vmcommon.ExecutionFailed, code)
			} else {
				require.ErrorIs(t, err, process.ErrTransactionNotExecutable)
				require.Equal(t, vmcommon.UserError, code)
			}
			after, err := w.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, before, after)
			require.Equal(t, journalLen, w.store.JournalLen())
			require.Equal(t, 1, checks)
		})
	}
}

func TestQualSP280NativeReceiptLeaseAuthenticatesOriginal(t *testing.T) {
	for _, mode := range []string{"unconfigured", "unverified", "foreign", "nil-fee", "nil-refund", "exact", "writer-fault"} {
		t.Run(mode, func(t *testing.T) {
			r := sp238RegistrationNew(t, 1000, nil)
			ingress := r.install()
			w := r.w
			w.confirmEpoch()
			writes := 0
			sentinel := errors.New("fixture native journal fault")
			if mode != "unconfigured" {
				require.NoError(t, ingress.SetNativeLifecycleReceiptJournal(sp280LifecycleJournalFunc(func(got NativeLifecycleReceipt) error {
					writes++
					require.Equal(t, w.hash, got.OriginalHash)
					require.Equal(t, w.tx.SndAddr, got.Payer)
					require.Equal(t, uint64(17), got.ChargedGas)
					require.Equal(t, big.NewInt(23), got.FeeAtomic)
					require.Equal(t, big.NewInt(0), got.RefundAtomic)
					require.True(t, got.Refused)
					require.Equal(t, receiptCoordinatesOf(w.header), got.Coordinates)
					if mode == "writer-fault" {
						return sentinel
					}
					return nil
				})))
			}
			root, journal := qualSP224State(t, w.store)
			var refusedAccounting vm.DRWANativeAccounting
			code, err := w.candidate.WithDRWANativeCall(w.tx, w.receipt, w.store, w.runtime, func(lease vm.DRWANativeCallLease) (vmcommon.ReturnCode, error) {
				l := lease.(*registrationNativeLease)
				require.Equal(t, mode != "unconfigured", l.DRWANativeAccountingEnabled())
				if mode != "unverified" {
					require.NoError(t, l.VerifyTransaction(w.tx, w.store, nil, w.target(t)))
				}
				a := vm.DRWANativeAccounting{OriginalHash: w.hash, ChargedGas: 17, FeeAtomic: big.NewInt(23), RefundAtomic: big.NewInt(0), Refused: true}
				if mode == "foreign" {
					a.OriginalHash = bytes.Repeat([]byte{9}, 32)
				}
				if mode == "nil-fee" {
					a.FeeAtomic = nil
				}
				if mode == "nil-refund" {
					a.RefundAtomic = nil
					refusedAccounting = a
				}
				return vmcommon.UserError, l.RecordDRWANativeAccounting(a)
			})
			if mode == "exact" {
				require.NoError(t, err)
				require.Equal(t, vmcommon.UserError, code)
				require.Equal(t, 1, writes)
			} else if mode == "writer-fault" {
				require.ErrorIs(t, err, sentinel)
				require.Equal(t, 1, writes)
			} else {
				require.ErrorIs(t, err, ErrSourceReceiptInvalid, "mode %s", mode)
				require.Zero(t, writes)
			}
			if mode != "exact" {
				after, at := qualSP224State(t, w.store)
				require.Equal(t, root, after)
				require.Equal(t, journal, at)
			}
			if mode == "nil-refund" {
				// The original refusal has returned and rolled back. Use
				// the same fixture and a fresh native lease; the only
				// accounting input changed is the missing refund amount.
				control := refusedAccounting
				require.Nil(t, control.RefundAtomic)
				control.RefundAtomic = big.NewInt(0)
				code, err := w.candidate.WithDRWANativeCall(w.tx, w.receipt, w.store, w.runtime, func(lease vm.DRWANativeCallLease) (vmcommon.ReturnCode, error) {
					l := lease.(*registrationNativeLease)
					require.True(t, l.DRWANativeAccountingEnabled())
					require.NoError(t, l.VerifyTransaction(w.tx, w.store, nil, w.target(t)))
					return vmcommon.UserError, l.RecordDRWANativeAccounting(control)
				})
				require.NoError(t, err)
				require.Equal(t, vmcommon.UserError, code)
				require.Equal(t, 1, writes)
				after, at := qualSP224State(t, w.store)
				require.Equal(t, root, after)
				require.Equal(t, journal, at)
			}
		})
	}
}
