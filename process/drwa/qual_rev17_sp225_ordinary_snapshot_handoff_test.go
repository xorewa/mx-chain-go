package drwa

import (
	"bytes"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-go/common/holders"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// A read-only ordinary query on its own adapter must not contain the
// processing VM's classifier handoff. The callback is an inert readback,
// and no registration, protected operation or state mutation is performed.
func TestQualRev17SP225OrdinarySnapshotDuringHandoff(t *testing.T) {
	f := qualSP225NewMeta(t, true)
	require.NoError(t, f.owner.BeginExecution())
	root := f.commit(t)
	peerRoot, err := f.peer.RootHash()
	require.NoError(t, err)

	apiUser := qualGenesisAccountsFromArgs(t, f.args)
	require.NoError(t, apiUser.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	apiPeer := qualGenesisAccounts(t, false)
	apiPeerRoot, err := apiPeer.RootHash()
	require.NoError(t, err)
	readOnly := f.owner.ReadOnlyClassifier(apiUser, apiPeer)
	require.NoError(t, readOnly.ValidateAccounts(apiUser, apiPeer))

	ordinary := []byte("ORDINARY-abcdef")
	want := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, ReturnData: [][]byte{[]byte("ordinary readback")}, GasRemaining: 17}
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	type queryResult struct {
		output    *vmcommon.VMOutput
		err       error
		regulated bool
	}
	result := make(chan queryResult, 1)
	go func() {
		var regulated bool
		output, queryErr := readOnly.WithTokenClassification(apiUser, ordinary, func(value bool) (*vmcommon.VMOutput, error) {
			regulated = value
			close(entered)
			<-release
			return want, nil
		})
		result <- queryResult{output: output, err: queryErr, regulated: regulated}
	}()
	select {
	case <-entered:
	case premature := <-result:
		t.Fatalf("ordinary readback did not enter its callback: %v", premature.err)
	case <-time.After(30 * time.Second):
		t.Fatal("ordinary readback did not enter its callback")
	}

	// Read the published ordinary snapshot continuously across empty
	// processing-owner lifecycle handoffs. With no membership additions,
	// the published snapshot stays unchanged while the candidate is replaced.
	// This reader has no access to either processing account adapter.
	published := f.owner.snapshot.Load()
	require.NotNil(t, published)
	readStarted, readStop := make(chan struct{}), make(chan struct{})
	readDone := make(chan error, 1)
	var stopOnce sync.Once
	stopReader := func() { stopOnce.Do(func() { close(readStop) }) }
	defer stopReader()
	go func() {
		first := true
		for {
			regulated, readErr := readOnly.ClassifyToken(ordinary)
			if readErr != nil || regulated {
				readDone <- fmt.Errorf("ordinary snapshot changed: regulated=%t, error=%v", regulated, readErr)
				return
			}
			if first {
				close(readStarted)
				first = false
			}
			select {
			case <-readStop:
				readDone <- nil
				return
			default:
			}
		}
	}()
	select {
	case <-readStarted:
	case readErr := <-readDone:
		t.Fatalf("ordinary snapshot did not start: %v", readErr)
	case <-time.After(30 * time.Second):
		t.Fatal("ordinary snapshot reader did not start")
	}

	// Complete processing-owner handoffs while the independent query is
	// still suspended. A shared blocking view would stall this operation.
	done := make(chan error, 1)
	go func() {
		for i := 0; i < 12; i++ {
			if e := f.owner.BeginExecution(); e != nil {
				done <- e
				return
			}
			user, e := f.user.Commit()
			if e != nil {
				done <- e
				return
			}
			peer, e := f.peer.Commit()
			if e != nil {
				done <- e
				return
			}
			if !bytes.Equal(user, root) || !bytes.Equal(peer, peerRoot) {
				done <- fmt.Errorf("empty handoff changed a committed root")
				return
			}
			previous := f.owner.current
			if previous == nil {
				done <- fmt.Errorf("empty handoff %d had no candidate before commit", i)
				return
			}
			if e = f.owner.Committed(); e != nil {
				done <- e
				return
			}
			if next := f.owner.current; next == nil || next == previous {
				done <- fmt.Errorf("empty handoff %d did not replace the candidate", i)
				return
			}
			if f.owner.snapshot.Load() != published {
				done <- fmt.Errorf("empty handoff %d replaced the published snapshot", i)
				return
			}
			if e = f.status(); e != nil {
				done <- e
				return
			}
		}
		done <- nil
	}()
	select {
	case err = <-done:
		require.NoError(t, err)
	case <-time.After(30 * time.Second):
		t.Fatal("processing handoff stalled behind an ordinary read-only callback")
	}
	stopReader()
	select {
	case readErr := <-readDone:
		require.NoError(t, readErr)
	case <-time.After(30 * time.Second):
		t.Fatal("ordinary snapshot reader did not finish")
	}
	unblock()
	select {
	case actual := <-result:
		require.NoError(t, actual.err)
		require.False(t, actual.regulated)
		require.Same(t, want, actual.output)
	case <-time.After(30 * time.Second):
		t.Fatal("ordinary readback did not finish after handoff")
	}
	regulated, err := readOnly.ClassifyToken(ordinary)
	require.NoError(t, err)
	require.False(t, regulated)
	for _, adapter := range []struct {
		root []byte
		db   interface {
			RootHash() ([]byte, error)
			JournalLen() int
		}
	}{
		{root, f.user}, {peerRoot, f.peer}, {root, apiUser}, {apiPeerRoot, apiPeer},
	} {
		got, readErr := adapter.db.RootHash()
		require.NoError(t, readErr)
		require.Equal(t, adapter.root, got)
		require.Zero(t, adapter.db.JournalLen())
	}
}
