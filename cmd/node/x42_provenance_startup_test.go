package main

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

func TestX42PersistedProvenanceStartupMember(t *testing.T) {
	dir := t.TempDir()
	capture := filepath.Join(dir, "DRWA_ORIGINAL_GENERATION_PROVENANCE_V1")
	raw := x42StartupCapture(t)
	require.NoError(t, os.WriteFile(capture, raw, 0400))
	digest := sha256.Sum256(raw)
	member := drwaStartupMember{Path: capture, SHA256: fmt.Sprintf("%x", digest), Bytes: int64(len(raw))}
	got, err := readDRWAPersistedProvenancePin(member)
	require.NoError(t, err)
	require.Equal(t, digest, got)
	fullPin, role, err := readDRWAPersistedProvenance(member)
	require.NoError(t, err)
	require.Equal(t, digest, fullPin)
	require.EqualValues(t, 1, role)
	var metaRecord batch.Batch
	m := &marshal.GogoProtoMarshalizer{}
	require.NoError(t, m.Unmarshal(&metaRecord, raw))
	metaRecord.Data[4] = binary.BigEndian.AppendUint32(nil, ^uint32(0))
	metaRaw, err := m.Marshal(&metaRecord)
	require.NoError(t, err)
	metaPath := filepath.Join(dir, "metachain-original")
	require.NoError(t, os.WriteFile(metaPath, metaRaw, 0600))
	metaDigest := sha256.Sum256(metaRaw)
	metaPin, metaRole, err := readDRWAPersistedProvenance(drwaStartupMember{
		Path: metaPath, SHA256: fmt.Sprintf("%x", metaDigest), Bytes: int64(len(metaRaw)),
	})
	require.NoError(t, err)
	require.Equal(t, metaDigest, metaPin)
	require.Equal(t, ^uint32(0), metaRole)

	for _, changed := range []drwaStartupMember{
		{}, {Path: capture, SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("wrong"))), Bytes: int64(len(raw))},
		{Path: capture, SHA256: member.SHA256, Bytes: int64(len(raw) - 1)},
		{Path: filepath.Join(dir, "absent"), SHA256: member.SHA256, Bytes: int64(len(raw))},
	} {
		got, err = readDRWAPersistedProvenancePin(changed)
		require.Error(t, err)
		require.Equal(t, [32]byte{}, got)
	}
	bad := []byte("not a V1 capture")
	malformed := filepath.Join(dir, "malformed")
	require.NoError(t, os.WriteFile(malformed, bad, 0600))
	badDigest := sha256.Sum256(bad)
	got, err = readDRWAPersistedProvenancePin(drwaStartupMember{Path: malformed, SHA256: fmt.Sprintf("%x", badDigest), Bytes: int64(len(bad))})
	require.Error(t, err)
	require.Equal(t, [32]byte{}, got)
	for name, change := range map[string]func(*batch.Batch){
		"wrong tag":             func(b *batch.Batch) { b.Data[0] = []byte("wrong") },
		"zero topology":         func(b *batch.Batch) { b.Data[3] = make([]byte, 4) },
		"role outside topology": func(b *batch.Batch) { b.Data[4] = binary.BigEndian.AppendUint32(nil, 3) },
		"missing header":        func(b *batch.Batch) { b.Data = b.Data[:len(b.Data)-1] },
		"empty field":           func(b *batch.Batch) { b.Data[1] = nil },
	} {
		t.Run(name, func(t *testing.T) {
			var record batch.Batch
			m := &marshal.GogoProtoMarshalizer{}
			require.NoError(t, m.Unmarshal(&record, raw))
			change(&record)
			changed, err := m.Marshal(&record)
			require.NoError(t, err)
			p := filepath.Join(dir, name)
			require.NoError(t, os.WriteFile(p, changed, 0600))
			h := sha256.Sum256(changed)
			got, err := readDRWAPersistedProvenancePin(drwaStartupMember{Path: p, SHA256: fmt.Sprintf("%x", h), Bytes: int64(len(changed))})
			require.ErrorIs(t, err, errDRWAStartupRecord)
			require.Equal(t, [32]byte{}, got)
		})
	}
}

func x42StartupCapture(t *testing.T) []byte {
	t.Helper()
	raw, err := (&marshal.GogoProtoMarshalizer{}).Marshal(&batch.Batch{Data: [][]byte{
		[]byte("DRWA_ORIGINAL_GENERATION_PROVENANCE_V1"), []byte("identity"), []byte("commitment"),
		binary.BigEndian.AppendUint32(nil, 2), binary.BigEndian.AppendUint32(nil, 1),
		make([]byte, sha256.Size), binary.BigEndian.AppendUint64(nil, 19),
		[]byte("shard 0"), []byte("shard 1"), []byte("meta"),
	}})
	require.NoError(t, err)
	return raw
}
