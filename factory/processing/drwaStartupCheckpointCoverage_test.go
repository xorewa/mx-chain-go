package processing

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon/statusHandler"
	storageStubs "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestY10StartupStopPublishesDegradedStateOnce(t *testing.T) {
	var unbound *drwaFinalityEvidence
	require.ErrorIs(t, unbound.VerifyNativeInitialPlaneSelectedState(drwa.NativeInitialPlaneBinding{}, nil), drwa.ErrFinalityImport,
		"a selected-state walk requires the caller's verification callback")
	var statuses, stops []string
	e := &drwaFinalityEvidence{
		statusHandler: &statusHandler.AppStatusHandlerStub{SetStringValueHandler: func(key, value string) {
			if key == metricDRWANativeHistoryStatus {
				statuses = append(statuses, value)
			}
		}},
		stopNode: func(description string) { stops = append(stops, description) },
	}
	cause := errors.New("SYNTHETIC checkpoint failure")
	e.RequestDRWANodeStop("startup checkpoint", cause)
	e.RequestDRWANodeStop("duplicate stop", cause)
	require.Equal(t, []string{nativeHistoryStatusDegraded, nativeHistoryStatusDegraded}, statuses)
	require.Len(t, stops, 1)
	require.Contains(t, stops[0], "startup checkpoint")
	require.Contains(t, stops[0], cause.Error())
	require.True(t, e.stopRequested)
	(*drwaFinalityEvidence)(nil).RequestDRWANodeStop("nil owner", cause)
	require.Len(t, stops, 1)
}

func TestY10InitialHistoryMarkerStartupFaultsAndBounds(t *testing.T) {
	const walk = drwa.InitialHistoryWalkCanonical
	require.Empty(t, initialHistoryWalkName(255), "an unknown walk has no INITIAL history authority")
	var absent *drwaFinalityEvidence
	require.NoError(t, absent.loadInitialHistoryDegraded())

	e := &drwaFinalityEvidence{}
	require.NoError(t, e.writeInitialHistoryDegraded(walk, "detached fixture"))
	require.True(t, e.initialHistoryDegraded[walk])
	writeCalls := 0
	e.retention = &drwaFinalityEvidenceRetention{store: &storageStubs.StorerStub{
		PutCalled: func([]byte, []byte) error { writeCalls++; return nil },
	}}
	require.ErrorIs(t, e.writeInitialHistoryDegraded(walk, strings.Repeat("x", initialHistoryDegradedMaxBytes)), drwa.ErrFinalityImport)
	require.Zero(t, writeCalls, "an oversized marker cannot become a durable startup claim")

	readFault := errors.New("SYNTHETIC degraded marker read failure")
	e.retention.store = &storageStubs.StorerStub{GetCalled: func([]byte) ([]byte, error) { return nil, readFault }}
	err := e.loadInitialHistoryDegraded()
	require.ErrorIs(t, err, readFault)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))

	var statuses []string
	e.initialHistoryDegraded = nil
	e.statusHandler = &statusHandler.AppStatusHandlerStub{SetStringValueHandler: func(key, value string) {
		if key == metricDRWANativeHistoryStatus {
			statuses = append(statuses, value)
		}
	}}
	e.retention.store = &storageStubs.StorerStub{GetCalled: func(key []byte) ([]byte, error) {
		if bytes.Equal(key, initialHistoryDegradedKey(walk)) {
			return []byte(strings.Repeat("x", initialHistoryDegradedMaxBytes+1)), nil
		}
		return nil, storage.ErrKeyNotFound
	}}
	require.NoError(t, e.loadInitialHistoryDegraded())
	require.True(t, e.initialHistoryDegraded[walk], "an unreadable durable marker still degrades the node")
	require.Equal(t, []string{nativeHistoryStatusDegraded}, statuses)
}

func TestY10InitialHistoryVerifiedKeepsMarkerOnDurabilityFault(t *testing.T) {
	const walk = drwa.InitialHistoryWalkCanonical
	var status []string
	removeFault := errors.New("SYNTHETIC marker removal failed")
	fail := true
	e := &drwaFinalityEvidence{
		initialHistoryDegraded: map[string]bool{walk: true},
		retention: &drwaFinalityEvidenceRetention{store: &storageStubs.StorerStub{
			RemoveCalled: func(key []byte) error {
				require.Equal(t, initialHistoryDegradedKey(walk), key)
				if fail {
					return removeFault
				}
				return nil
			},
		}},
		statusHandler: &statusHandler.AppStatusHandlerStub{SetStringValueHandler: func(key, value string) {
			if key == metricDRWANativeHistoryStatus {
				status = append(status, value)
			}
		}},
	}
	e.InitialHistoryVerified(walk)
	require.True(t, e.initialHistoryDegraded[walk], "a failed durable removal keeps degraded status")
	require.Empty(t, status)
	fail = false
	e.InitialHistoryVerified(walk)
	require.Empty(t, e.initialHistoryDegraded)
	require.Equal(t, []string{nativeHistoryStatusOK}, status)
	(*drwaFinalityEvidence)(nil).InitialHistoryVerified(walk)
}

func TestY10InitialShardCheckpointStoreKeepsExactIdentityAndCause(t *testing.T) {
	hash := blake2b.NewBlake2b()
	identity := bytes.Repeat([]byte{7}, hash.Size())
	other := bytes.Repeat([]byte{8}, hash.Size())
	raw := []byte("SYNTHETIC authenticated replay checkpoint")
	data := make(map[string][]byte)
	readFault := errors.New("SYNTHETIC checkpoint read failure")
	writeFault := errors.New("SYNTHETIC checkpoint write failure")
	var failRead, failWrite bool
	store := &storageStubs.StorerStub{
		GetCalled: func(key []byte) ([]byte, error) {
			if failRead {
				return nil, readFault
			}
			value, ok := data[string(key)]
			if !ok {
				return nil, storage.ErrKeyNotFound
			}
			return bytes.Clone(value), nil
		},
		PutCalled: func(key, value []byte) error {
			if failWrite {
				return writeFault
			}
			data[string(key)] = bytes.Clone(value)
			return nil
		},
	}
	e := &drwaFinalityEvidence{hasher: hash, retention: &drwaFinalityEvidenceRetention{store: store, maxBytes: len(raw)}}
	require.NoError(t, e.WriteInitialShardHistoryCheckpoint(identity, raw))
	got, err := e.ReadInitialShardHistoryCheckpoint(identity)
	require.NoError(t, err)
	require.Equal(t, raw, got)
	got, err = e.ReadInitialShardHistoryCheckpoint(other)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	require.Nil(t, got)

	for _, bad := range [][]byte{nil, identity[:len(identity)-1]} {
		require.ErrorIs(t, e.WriteInitialShardHistoryCheckpoint(bad, raw), drwa.ErrFinalityImport)
		got, err = e.ReadInitialShardHistoryCheckpoint(bad)
		require.ErrorIs(t, err, drwa.ErrFinalityImport)
		require.Nil(t, got)
	}
	for _, bad := range [][]byte{nil, append(bytes.Clone(raw), 'x')} {
		require.ErrorIs(t, e.WriteInitialShardHistoryCheckpoint(identity, bad), drwa.ErrFinalityImport)
	}
	got, err = e.ReadInitialShardHistoryCheckpoint(identity)
	require.NoError(t, err)
	require.Equal(t, raw, got, "refused writes preserve the committed checkpoint")

	failWrite = true
	require.ErrorIs(t, e.WriteInitialShardHistoryCheckpoint(identity, []byte("x")), writeFault)
	failWrite = false
	failRead = true
	got, err = e.ReadInitialShardHistoryCheckpoint(identity)
	require.ErrorIs(t, err, readFault)
	require.Nil(t, got)
	failRead = false
	got, err = e.ReadInitialShardHistoryCheckpoint(identity)
	require.NoError(t, err)
	require.Equal(t, raw, got)
	var absent *drwaFinalityEvidence
	require.ErrorIs(t, absent.WriteInitialShardHistoryCheckpoint(identity, raw), drwa.ErrFinalityImport)
	got, err = absent.ReadInitialShardHistoryCheckpoint(identity)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Nil(t, got)
}

func TestY10InitialNativeCheckpointRejectsLocalStoreFaults(t *testing.T) {
	hash := blake2b.NewBlake2b()
	identity := hash.Compute("SYNTHETIC checkpoint identity")
	checkpoint := &initialNativeCheckpoint{Version: initialNativeCheckpointVersion, Identity: identity,
		XHash: hash.Compute("SYNTHETIC checkpoint header"), Next: hash.Compute("SYNTHETIC next header"),
		CarriedDigest: hash.Compute("SYNTHETIC carried state")}
	var absent drwaFinalityEvidence
	require.NoError(t, absent.saveInitialNativeCheckpoint(checkpoint))
	absent.hasher = hash
	identityDigest, err := absent.initialNativeCheckpointIdentity(drwa.NativeInitialPlaneBinding{}, initialNativeCanonical, initialCheckpointCanonicalSemantics)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Nil(t, identityDigest)
	got, err := absent.loadInitialNativeCheckpoint(identity)
	require.NoError(t, err)
	require.Nil(t, got)

	data := make(map[string][]byte)
	readFault := errors.New("SYNTHETIC checkpoint read failure")
	writeFault := errors.New("SYNTHETIC checkpoint write failure")
	var failRead, failWrite bool
	store := &storageStubs.StorerStub{
		GetCalled: func(key []byte) ([]byte, error) {
			if failRead {
				return nil, readFault
			}
			value, ok := data[string(key)]
			if !ok {
				return nil, storage.ErrKeyNotFound
			}
			return bytes.Clone(value), nil
		},
		PutCalled: func(key, value []byte) error {
			if failWrite {
				return writeFault
			}
			data[string(key)] = bytes.Clone(value)
			return nil
		},
	}
	e := &drwaFinalityEvidence{hasher: hash, retention: &drwaFinalityEvidenceRetention{store: store, maxBytes: 4096}}
	got, err = e.loadInitialNativeCheckpoint(identity)
	require.NoError(t, err)
	require.Nil(t, got)
	other := hash.Compute("SYNTHETIC other checkpoint")
	got, err = e.loadInitialNativeCheckpoint(other[:len(other)-1])
	require.NoError(t, err)
	require.Nil(t, got)
	failRead = true
	got, err = e.loadInitialNativeCheckpoint(identity)
	require.ErrorIs(t, err, readFault)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.Nil(t, got)
	failRead = false
	failWrite = true
	require.ErrorIs(t, e.saveInitialNativeCheckpoint(checkpoint), writeFault)
	got, err = e.loadInitialNativeCheckpoint(identity)
	require.NoError(t, err)
	require.Nil(t, got, "a failed checkpoint write cannot publish progress")
	failWrite = false
	e.retention.maxBytes = len(identity)
	require.ErrorIs(t, e.saveInitialNativeCheckpoint(checkpoint), drwa.ErrFinalityImport,
		"a checkpoint exceeding this node's admitted retention budget cannot be published")
	require.NotContains(t, data, string(initialNativeCheckpointKey(identity)))
	e.retention.maxBytes = 4096
	require.NoError(t, e.saveInitialNativeCheckpoint(checkpoint))
	got, err = e.loadInitialNativeCheckpoint(identity)
	require.NoError(t, err)
	require.Equal(t, checkpoint, got)

	key := initialNativeCheckpointKey(identity)
	committed := bytes.Clone(data[string(key)])
	data[string(key)] = nil
	got, err = e.loadInitialNativeCheckpoint(identity)
	require.ErrorIs(t, err, drwa.ErrInitialCheckpointCorrupt)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.Nil(t, got)
	var forged initialNativeCheckpoint
	require.NoError(t, json.Unmarshal(committed, &forged))
	forged.XNonce++ // retain the old digest over a different replay state
	data[string(key)], err = json.Marshal(&forged)
	require.NoError(t, err)
	got, err = e.loadInitialNativeCheckpoint(identity)
	require.ErrorIs(t, err, drwa.ErrInitialCheckpointCorrupt)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.Nil(t, got)
	data[string(key)] = committed
	got, err = e.loadInitialNativeCheckpoint(identity)
	require.NoError(t, err)
	require.Equal(t, checkpoint, got)
}
