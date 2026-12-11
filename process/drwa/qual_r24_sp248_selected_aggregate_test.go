package drwa

import (
	"encoding/gob"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// Labelled synthetic external transaction supplier only. No node DB, native
// permission or real programme appointment. Shared lock models the one
// external transaction boundary; on restart the durable record is reread.
// It is not evidence of deployed cross-process or all-native-path control.
type qualR24AggregateRecord struct {
	Version    uint64
	IDs        []string
	Quantities []*big.Int
}
type qualR24AggregateOwner struct {
	path                    string
	lock                    *sync.Mutex
	scope                   syntheticHoldingsCoordinate
	failCommit, skip, twice bool
}

var errQualR24AggregateCommit = errors.New("synthetic external commit failure")

func (o *qualR24AggregateOwner) IsInterfaceNil() bool { return o == nil }
func (o *qualR24AggregateOwner) WithSyntheticHoldings(programme, subject string, assess func(syntheticHoldingsSnapshot) (syntheticHoldingsSnapshot, error)) error {
	o.lock.Lock()
	defer o.lock.Unlock()
	if programme != o.scope.programme || subject != o.scope.subject {
		return errSupplyAccounting
	}
	f, err := os.Open(o.path)
	if err != nil {
		return err
	}
	var record qualR24AggregateRecord
	err = gob.NewDecoder(f).Decode(&record)
	f.Close()
	if err != nil {
		return err
	}
	s := syntheticHoldingsSnapshot{programme: programme, subject: subject, policyVersion: o.scope.policyVersion, recordVersion: record.Version, supplyVersion: o.scope.supplyVersion, at: o.scope.at, canonicalSupply: big.NewInt(400), reconciled: true}
	for i, id := range record.IDs {
		s.interests = append(s.interests, syntheticHoldingInterest{id, subject, record.Quantities[i]})
	}
	if o.skip {
		return nil
	}
	next, err := assess(s)
	if err != nil {
		return err
	}
	if o.twice {
		_, err = assess(s)
		return err
	}
	if o.failCommit {
		return errQualR24AggregateCommit
	}
	record = qualR24AggregateRecord{Version: next.recordVersion}
	for _, i := range next.interests {
		record.IDs = append(record.IDs, i.identity)
		record.Quantities = append(record.Quantities, i.quantity)
	}
	return qualR24WriteAggregate(o.path, record)
}
func qualR24WriteAggregate(path string, record qualR24AggregateRecord) error {
	f, err := os.CreateTemp(filepath.Dir(path), "synthetic-aggregate-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = gob.NewEncoder(f).Encode(record)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func TestQualR24SP248SelectedAggregate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "synthetic-aggregate")
	scope := syntheticHoldingsCoordinate{"synthetic-sp2-03-programme-1", "synthetic-investor", 1, 1, 1, 100}
	require.NoError(t, qualR24WriteAggregate(path, qualR24AggregateRecord{1, []string{"synthetic-held"}, []*big.Int{big.NewInt(65)}}))
	lock := &sync.Mutex{}
	first := &qualR24AggregateOwner{path: path, lock: lock, scope: scope}
	second := &qualR24AggregateOwner{path: path, lock: lock, scope: scope}
	out := make(chan error, 2)
	for i, owner := range []*qualR24AggregateOwner{first, second} {
		go func(i int, owner *qualR24AggregateOwner) {
			out <- reserveSyntheticAcquisition(owner, scope, syntheticHoldingInterest{[]string{"synthetic-primary", "synthetic-secondary"}[i], scope.subject, big.NewInt(10)}, 10, 8)
		}(i, owner)
	}
	a, b := <-out, <-out
	require.True(t, (a == nil) != (b == nil))
	if a != nil {
		require.True(t, a == errSupplyAccounting)
	} else {
		require.True(t, b == errSupplyAccounting)
	}
	// Restart: only one reservation was committed; stale version is refused.
	restarted := &qualR24AggregateOwner{path: path, lock: &sync.Mutex{}, scope: scope}
	pending := syntheticHoldingInterest{"synthetic-admin", scope.subject, big.NewInt(10)}
	// This is an external synthetic file supplier, not a native state root.
	// Check the durable bytes separately after every existing refused call.
	snapshot, err := os.ReadFile(path)
	require.NoError(t, err)
	unchanged := func() {
		t.Helper()
		observed, e := os.ReadFile(path)
		require.NoError(t, e)
		require.Equal(t, snapshot, observed)
	}
	require.ErrorIs(t, reserveSyntheticAcquisition(restarted, scope, pending, 10, 8), errSupplyAccounting)
	unchanged()
	scope.recordVersion = 2
	require.ErrorIs(t, reserveSyntheticAcquisition(restarted, scope, pending, 10, 8), errSupplyAccounting)
	unchanged()
	pending.quantity = big.NewInt(5)
	restarted.failCommit = true
	err = reserveSyntheticAcquisition(restarted, scope, pending, 10, 8)
	require.Error(t, err)
	require.ErrorIs(t, err, errQualR24AggregateCommit)
	require.True(t, err == errQualR24AggregateCommit)
	unchanged()
	restarted.failCommit = false
	restarted.skip = true
	require.ErrorIs(t, reserveSyntheticAcquisition(restarted, scope, pending, 10, 8), errSupplyAccounting)
	unchanged()
	restarted.skip = false
	restarted.twice = true
	require.ErrorIs(t, reserveSyntheticAcquisition(restarted, scope, pending, 10, 8), errSupplyAccounting)
	unchanged()
	restarted.twice = false
	require.NoError(t, reserveSyntheticAcquisition(restarted, scope, pending, 10, 8))
	prior := snapshot
	snapshot, err = os.ReadFile(path)
	require.NoError(t, err)
	require.NotEqual(t, prior, snapshot)
	scope.recordVersion = 3
	require.ErrorIs(t, reserveSyntheticAcquisition(restarted, scope, pending, 10, 8), errSupplyAccounting)
	unchanged()
	require.ErrorIs(t, reserveSyntheticAcquisition(nil, scope, pending, 10, 8), errSupplyAccounting)
	unchanged()
	require.ErrorIs(t, reserveSyntheticAcquisition(restarted, scope, pending, 3, 8), errSupplyAccounting)
	unchanged()
	f, err := os.Open(path)
	require.NoError(t, err)
	defer f.Close()
	var record qualR24AggregateRecord
	require.NoError(t, gob.NewDecoder(f).Decode(&record))
	require.Equal(t, uint64(3), record.Version)
	require.Len(t, record.IDs, 3)
	require.Equal(t, "synthetic-admin", record.IDs[2])
	require.Equal(t, big.NewInt(5), record.Quantities[2])
}
