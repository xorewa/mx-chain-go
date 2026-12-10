package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func sp280Receipt(t *testing.T, w *sp279World) (*sourceReceiptRecords, *RollbackContainment) {
	t.Helper()
	boundary, err := NewRollbackContainment(w.store)
	require.NoError(t, err)
	codec, err := newRegistrationRecords(w.store, &marshal.GogoProtoMarshalizer{}, w.hasher, 4096)
	require.NoError(t, err)
	writer, err := newSourceReceiptRecords(codec, w.limits, boundary)
	require.NoError(t, err)
	return writer, boundary
}

func sp280Write(t *testing.T, w *sp279World, next SourceReceipt) error {
	t.Helper()
	writer, boundary := sp280Receipt(t, w)
	err := boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		if err := writer.write(op, next); err != nil {
			return nil, err
		}
		return []*vmcommon.VMOutput{{ReturnCode: vmcommon.Ok}}, nil
	})
	if err != nil {
		return err
	}
	_, _, err = boundary.Commit()
	return err
}

func sp280Initial(w *sp279World) SourceReceipt {
	coords := SourceReceiptCoordinates{Shard: 1, Epoch: 10, Nonce: 100, Round: 200}
	return SourceReceipt{OriginalHash: w.hasher.Compute("original"), Payer: bytes.Repeat([]byte{0x12}, 32),
		RefundBeneficiary: make([]byte, 32), Source: coords, Updated: coords}
}

func TestQualSP280SourceReceiptPersistenceAndTransitions(t *testing.T) {
	w := sp279Default(t)
	writer, _ := sp280Receipt(t, w)
	r := sp280Initial(w)
	got, err := writer.readLocal(r.OriginalHash)
	require.ErrorIs(t, err, ErrSourceReceiptNotFound)
	require.Nil(t, got)
	require.NoError(t, sp280Write(t, w, r))
	// Exact retained values are independent synthetic accounting inputs,
	// not computed from carrier reservations and not a funded native run.
	r.Outcome = SourceReceiptSettled
	r.Updated.Nonce++
	r.Updated.Round++
	require.NoError(t, sp280Write(t, w, r))
	r.RefundKnown, r.RefundedGas = true, 23
	r.RefundBeneficiary = bytes.Repeat([]byte{0x23}, 32)
	r.Updated.Nonce++
	r.Updated.Round++
	require.NoError(t, sp280Write(t, w, r))
	r.GasFinal, r.ChargedGas, r.Completed = true, 117, true
	r.Updated.Nonce++
	r.Updated.Round++
	require.NoError(t, sp280Write(t, w, r))
	w.restart()
	writer, _ = sp280Receipt(t, w)
	got, err = writer.readLocal(r.OriginalHash)
	require.NoError(t, err)
	require.Equal(t, r, *got)
	key, err := sourceReceiptKey(writer.codec, r.OriginalHash)
	require.NoError(t, err)
	// Independent expected native Batch bytes, no production encoder.
	numbers := binary.BigEndian.AppendUint64(nil, 117)
	numbers = binary.BigEndian.AppendUint64(numbers, 23)
	coords := []byte{0, 0, 0, 1, 0, 0, 0, 10, 0, 0, 0, 0, 0, 0, 0, 100, 0, 0, 0, 0, 0, 0, 0, 200,
		0, 0, 0, 1, 0, 0, 0, 10, 0, 0, 0, 0, 0, 0, 0, 103, 0, 0, 0, 0, 0, 0, 0, 203}
	require.Equal(t, qualRecordFrame([]byte("DRWA/SOURCE_RECEIPT/candidate1"), r.OriginalHash, r.Payer, r.RefundBeneficiary,
		numbers, []byte{1, 7}, coords), qualRegistryValue(t, w.store, string(key)))
	before := w.root()
	require.NoError(t, sp280Write(t, w, r))
	require.Equal(t, before, w.root())
	for _, mutate := range []func(*SourceReceipt){
		func(v *SourceReceipt) { v.Payer = bytes.Repeat([]byte{7}, 32) },
		func(v *SourceReceipt) { v.ChargedGas++ },
		func(v *SourceReceipt) { v.RefundedGas++ },
		func(v *SourceReceipt) { v.Outcome = SourceReceiptReturned },
		func(v *SourceReceipt) { v.Completed = false },
		func(v *SourceReceipt) { v.Updated.Nonce--; v.Updated.Round-- },
		func(v *SourceReceipt) { v.Updated.Nonce++; v.Updated.Round++ },
	} {
		changed := r
		mutate(&changed)
		w.unchanged("conflicting snapshot", ErrSourceReceiptInvalid, func() error { return sp280Write(t, w, changed) })
	}
}

func TestQualSP280SourceReceiptRefusedAndRollback(t *testing.T) {
	w := sp279Default(t)
	r := sp280Initial(w)
	r.Outcome, r.Completed, r.GasFinal, r.RefundKnown, r.ChargedGas = SourceReceiptRefused, true, true, true, 77
	writer, boundary := sp280Receipt(t, w)
	before := w.root()
	fault := errors.New("fixture native failure")
	err := boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		require.NoError(t, writer.write(op, r))
		return nil, fault
	})
	require.ErrorIs(t, err, fault)
	require.Equal(t, before, w.root())
	require.Zero(t, w.store.JournalLen())
	got, err := writer.readLocal(r.OriginalHash)
	require.Nil(t, got)
	require.ErrorIs(t, err, ErrSourceReceiptNotFound)
	require.NoError(t, sp280Write(t, w, r))
	w.restart()
	writer, _ = sp280Receipt(t, w)
	got, err = writer.readLocal(r.OriginalHash)
	require.NoError(t, err)
	require.Equal(t, r, *got)
}

func TestQualSP280SourceReceiptMalformed(t *testing.T) {
	w := sp279Default(t)
	writer, _ := sp280Receipt(t, w)
	r := sp280Initial(w)
	_, err := newSourceReceiptRecords(nil, w.limits, nil)
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	_, err = sourceReceiptKey(writer.codec, []byte("short"))
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	_, err = writer.readLocal(nil)
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	for _, mutate := range []func(*SourceReceipt){
		func(v *SourceReceipt) { v.OriginalHash = nil },
		func(v *SourceReceipt) { v.Payer = nil },
		func(v *SourceReceipt) { v.RefundBeneficiary = nil },
		func(v *SourceReceipt) { v.Outcome = 255 },
		func(v *SourceReceipt) { v.Updated.Shard++ },
		func(v *SourceReceipt) { v.ChargedGas = 1 },
		func(v *SourceReceipt) { v.RefundedGas = 1 },
		func(v *SourceReceipt) { v.Completed = true },
		func(v *SourceReceipt) { v.RefundBeneficiary = bytes.Repeat([]byte{1}, 32) },
		func(v *SourceReceipt) { v.RefundKnown = true; v.RefundedGas = 1 },
		func(v *SourceReceipt) { v.Outcome = SourceReceiptSettled },
		func(v *SourceReceipt) { v.Updated.Nonce++; v.Updated.Round++ },
	} {
		v := r
		mutate(&v)
		w.unchanged("invalid", ErrSourceReceiptInvalid, func() error { return sp280Write(t, w, v) })
	}
	encoded, err := encodeSourceReceipt(writer.codec, r)
	require.NoError(t, err)
	_, err = decodeSourceReceipt(writer.codec, r.OriginalHash, encoded[:len(encoded)-1])
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	_, err = decodeSourceReceipt(writer.codec, w.hasher.Compute("other"), encoded)
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	fields, err := writer.codec.unframeBatch(true, encoded, 7)
	require.NoError(t, err)
	fields[5][1] = 128
	malformed, err := writer.codec.frameBatch(true, fields...)
	require.NoError(t, err)
	_, err = decodeSourceReceipt(writer.codec, r.OriginalHash, malformed)
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	key, err := sourceReceiptKey(writer.codec, r.OriginalHash)
	require.NoError(t, err)
	qualRecordPut(t, w.store, key, []byte{1})
	w.restart()
	_, err = writer.readLocal(r.OriginalHash)
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	require.ErrorIs(t, sp280Write(t, w, r), ErrSourceReceiptInvalid)
}

func TestQualSP280SourceReceiptCanonicalRead(t *testing.T) {
	w := sp232New(t)
	shard := w.shards[1]
	original := w.hash("source")
	key := append([]byte(sourceReceiptPrefix), original...)
	payer := bytes.Repeat([]byte{2}, 32)
	beneficiary := bytes.Repeat([]byte{3}, 32)
	// Exact independent source-shaped fixture in the committed native trie.
	numbers := binary.BigEndian.AppendUint64(nil, 117)
	numbers = binary.BigEndian.AppendUint64(numbers, 23)
	coords := []byte{0, 0, 0, 1, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 11, 0, 0, 0, 0, 0, 0, 0, 19,
		0, 0, 0, 1, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 12, 0, 0, 0, 0, 0, 0, 0, 21}
	raw := qualRecordFrame([]byte("DRWA/SOURCE_RECEIPT/candidate1"), original, payer, beneficiary, numbers, []byte{2, 7}, coords)
	qualRecordPut(t, shard.store, key, raw)
	shard.settle()
	w.meta.block.hash, w.meta.block.header = shard.f.bHash, shard.f.w.Consumer
	evidence := sp223Evidence(t, shard.witness(key))
	r, err := w.meta.host.ReadCanonicalSourceReceipt(1, original, evidence)
	require.NoError(t, err)
	got, origin, asOf := r.Snapshot()
	require.Equal(t, SourceReceiptReturned, got.Outcome)
	require.True(t, got.Completed && got.GasFinal && got.RefundKnown)
	require.Equal(t, uint64(117), got.ChargedGas)
	require.Equal(t, uint64(23), got.RefundedGas)
	require.Equal(t, payer, got.Payer)
	require.Equal(t, beneficiary, got.RefundBeneficiary)
	require.Equal(t, SourceReceiptCoordinates{Shard: 1, Epoch: 3, Nonce: 12, Round: 21}, asOf)
	require.Equal(t, shard.f.hash(shard.f.w.Account.ExecutedHeader), origin)
	got.Payer[0] = 99
	origin[0] ^= 255
	again, copyOrigin, _ := r.Snapshot()
	require.Equal(t, payer, again.Payer)
	require.Equal(t, shard.f.hash(shard.f.w.Account.ExecutedHeader), copyOrigin)
	var empty *CanonicalSourceReceipt
	_, none, _ := empty.Snapshot()
	require.Nil(t, none)
	_, err = w.meta.host.ReadCanonicalSourceReceipt(core.MetachainShardId, original, evidence)
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	_, err = w.meta.host.ReadCanonicalSourceReceipt(1, nil, evidence)
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	refuse := func(shardID uint32, evidence []byte, expected error) {
		t.Helper()
		root, journal := qualSP224State(t, w.meta.store)
		sourceRoot, sourceJournal := qualSP224State(t, shard.store)
		got, e := w.meta.host.ReadCanonicalSourceReceipt(shardID, original, evidence)
		require.ErrorIs(t, e, expected)
		require.Nil(t, got)
		after, at := qualSP224State(t, w.meta.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, at)
		after, at = qualSP224State(t, shard.store)
		require.Equal(t, sourceRoot, after)
		require.Equal(t, sourceJournal, at)
	}
	refuse(core.MetachainShardId, evidence, ErrSourceReceiptInvalid)
	refuse(1, []byte("broken"), errConvergence)
	refuse(2, evidence, ErrInvalidAccountWitness)
	committed := bytes.Clone(w.meta.block.hash)
	w.meta.block.hash = nil
	refuse(1, evidence, ErrFinalityImport)
	w.meta.block.hash = committed
	missing := w.hash("absent")
	witness := cloneCanonicalResultWitness(shard.f.w)
	witness.Account, err = shard.f.reader.accounts.BuildNativeWitness(shard.store, shard.f.hash(shard.f.w.Account.Header), 1,
		core.SystemAccountAddress, append([]byte(sourceReceiptPrefix), missing...), shard.f.w.Account, 1<<20)
	require.Error(t, err)
	_, err = w.meta.host.ReadCanonicalSourceReceipt(1, missing, sp223Evidence(t, witness))
	require.ErrorIs(t, err, ErrSourceReceiptNotFound)
	witness.Account.DataProof = nil
	_, err = w.meta.host.ReadCanonicalSourceReceipt(1, missing, sp223Evidence(t, witness))
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrSourceReceiptNotFound)
}

func TestQualSP280SourceReceiptReadFaults(t *testing.T) {
	w := sp279Default(t)
	writer, _ := sp280Receipt(t, w)
	r := sp280Initial(w)
	key, err := sourceReceiptKey(writer.codec, r.OriginalHash)
	require.NoError(t, err)
	fault := errors.New("fixture read failure")
	faultStore := &convergenceReadFaultStore{AccountsAdapter: w.store, key: key, readCalls: 1, failure: fault}
	codec, err := newRegistrationRecords(faultStore, &marshal.GogoProtoMarshalizer{}, w.hasher, 4096)
	require.NoError(t, err)
	writer.codec = codec
	_, err = writer.readLocal(r.OriginalHash)
	require.ErrorIs(t, err, fault)
	// A syntactically canonical frame can still be semantically invalid.
	encoded, err := encodeSourceReceipt(codec, r)
	require.NoError(t, err)
	fields, err := codec.unframeBatch(true, encoded, 7)
	require.NoError(t, err)
	fields[5][0] = 255
	encoded, err = codec.frameBatch(true, fields...)
	require.NoError(t, err)
	_, err = decodeSourceReceipt(codec, r.OriginalHash, encoded)
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
}

func TestQualSP280SourceReceiptCanonicalFaults(t *testing.T) {
	w := sp232New(t)
	shard := w.shards[1]
	original := w.hash("future-source")
	key := append([]byte(sourceReceiptPrefix), original...)
	codec, err := newRegistrationRecords(shard.store, &marshal.GogoProtoMarshalizer{}, w.meta.hasher, 4096)
	require.NoError(t, err)
	coords := SourceReceiptCoordinates{Shard: 1, Epoch: 3, Nonce: 99, Round: 99}
	record := SourceReceipt{OriginalHash: original, Payer: bytes.Repeat([]byte{2}, 32), RefundBeneficiary: make([]byte, 32), Source: coords, Updated: coords}
	raw, err := encodeSourceReceipt(codec, record)
	require.NoError(t, err)
	qualRecordPut(t, shard.store, key, raw)
	shard.settle()
	w.meta.block.hash, w.meta.block.header = shard.f.bHash, shard.f.w.Consumer
	evidence := sp223Evidence(t, shard.witness(key))
	_, err = w.meta.host.ReadCanonicalSourceReceipt(1, original, evidence)
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
	w.meta.block.hash = nil
	_, err = w.meta.host.ReadCanonicalSourceReceipt(1, original, evidence)
	require.ErrorIs(t, err, ErrFinalityImport)
	qualRecordPut(t, shard.store, key, []byte{1})
	shard.settle()
	w.meta.block.hash, w.meta.block.header = shard.f.bHash, shard.f.w.Consumer
	_, err = w.meta.host.ReadCanonicalSourceReceipt(1, original, sp223Evidence(t, shard.witness(key)))
	require.ErrorIs(t, err, ErrSourceReceiptInvalid)
}
