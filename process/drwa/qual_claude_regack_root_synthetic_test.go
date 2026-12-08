package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/state/accounts"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
)

// Synthetic test only (Claude regack coverage, 254-R4). Reopening the held
// application root: the world's genuine held paths, and labelled synthetic
// account tries whose system-account leaf is malformed or incomplete.

// claudeRegackSyntheticRoot returns a root and its main-trie path records for
// a trie whose only leaf is the given system-account encoding.
func (w *claudeRegackWorld) claudeRegackSyntheticRoot(t *testing.T, leaf []byte) ([]byte, []RegistrationAckRecordSnapshot) {
	t.Helper()
	args, _ := qualContainmentArgs(t)
	tr := args.Trie
	require.NoError(t, tr.Update(core.SystemAccountAddress, leaf))
	root, err := tr.RootHash()
	require.NoError(t, err)
	path, _, err := tr.GetProof(core.SystemAccountAddress)
	require.NoError(t, err)
	var records []RegistrationAckRecordSnapshot
	for _, node := range path {
		records = append(records, RegistrationAckRecordSnapshot{Unit: dataRetriever.UserAccountsUnit, Shard: w.ref.Shard,
			Hash: w.owner.args.Hasher.Compute(string(node)), Record: node})
	}
	return root, records
}

func TestQualClaudeRegackSyntheticVerifyApplicationRoot(t *testing.T) {
	w := newClaudeRegackWorld(t)
	c := w.app()
	require.NoError(t, c.verifyApplicationRoot(w.ref, w.settled, w.records))
	withRoot := func(root []byte) *block.ExecutionResult {
		r := *w.settled.BaseExecutionResult
		r.RootHash = root
		return &block.ExecutionResult{BaseExecutionResult: &r}
	}

	// A held node of another shard, an empty node and a node whose bytes do
	// not hash to its identity.
	for name, edit := range map[string]func(*RegistrationAckRecordSnapshot){
		"shard":    func(r *RegistrationAckRecordSnapshot) { r.Shard = 1 },
		"empty":    func(r *RegistrationAckRecordSnapshot) { r.Record = nil },
		"identity": func(r *RegistrationAckRecordSnapshot) { r.Record = append(bytes.Clone(r.Record), 0) },
	} {
		records := claudeRegackCloneRecords(w.records)
		for i := range records {
			if records[i].Unit == dataRetriever.UserAccountsUnit {
				edit(&records[i])
				break
			}
		}
		require.ErrorIs(t, c.verifyApplicationRoot(w.ref, w.settled, records), ErrRegistrationAckUnavailable, name)
	}

	// The admin domain is unavailable.
	domain := w.destination.args.Domain
	w.destination.args.Domain = func() []byte { return nil }
	require.Error(t, c.verifyApplicationRoot(w.ref, w.settled, w.records))
	w.destination.args.Domain = domain

	// A synthetic recipient-proof flag handler that does not define the
	// native data-trie leaf validation flag: the native account cannot be created.
	flags := w.owner.args.RecipientProofFlags
	partialFlags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	partialFlags.IsFlagDefinedCalled = func(flag core.EnableEpochFlag) bool { return flag != common.FixDataTrieLeafValidationFlag }
	w.owner.args.RecipientProofFlags = partialFlags
	require.Error(t, c.verifyApplicationRoot(w.ref, w.settled, w.records))
	w.owner.args.RecipientProofFlags = flags

	// The earlier root's nodes are not held.
	require.ErrorIs(t, c.verifyApplicationRoot(w.ref, withRoot(w.root), w.records), ErrRegistrationAckUnavailable)

	// Synthetic system-account leaves: malformed, another address, no data
	// root, and a data root whose nodes are not held.
	valid, err := w.mar.Marshal(&accounts.UserAccountData{Address: core.SystemAccountAddress, RootHash: bytes.Repeat([]byte{7}, 32)})
	require.NoError(t, err)
	other, err := w.mar.Marshal(&accounts.UserAccountData{Address: bytes.Repeat([]byte{2}, 32), RootHash: bytes.Repeat([]byte{7}, 32)})
	require.NoError(t, err)
	noData, err := w.mar.Marshal(&accounts.UserAccountData{Address: core.SystemAccountAddress})
	require.NoError(t, err)
	for name, leaf := range map[string][]byte{"malformed": {0xff}, "address": other, "no data root": noData, "data not held": valid} {
		root, records := w.claudeRegackSyntheticRoot(t, leaf)
		require.ErrorIs(t, c.verifyApplicationRoot(w.ref, withRoot(root), records), ErrRegistrationAckUnavailable, name)
	}

	// Partially held tries: only the main root of a two-leaf trie; a held
	// data root whose children are not held; a fully held data trie without
	// the applied key.
	key := func() []byte {
		_, k, e := w.destination.appliedLegKey(w.ref.Effect)
		require.NoError(t, e)
		return k
	}()
	partial := func(name string, build func() ([]byte, []RegistrationAckRecordSnapshot)) {
		t.Helper()
		root, records := build()
		require.Error(t, c.verifyApplicationRoot(w.ref, withRoot(root), records), name)
	}
	hashOf := func(node []byte) []byte { return w.owner.args.Hasher.Compute(string(node)) }
	record := func(node []byte) RegistrationAckRecordSnapshot {
		return RegistrationAckRecordSnapshot{Unit: dataRetriever.UserAccountsUnit, Shard: w.ref.Shard, Hash: hashOf(node), Record: node}
	}
	partial("main root only", func() ([]byte, []RegistrationAckRecordSnapshot) {
		args, _ := qualContainmentArgs(t)
		tr := args.Trie
		require.NoError(t, tr.Update(core.SystemAccountAddress, valid))
		require.NoError(t, tr.Update(bytes.Repeat([]byte{3}, 32), valid))
		root, err := tr.RootHash()
		require.NoError(t, err)
		path, _, err := tr.GetProof(core.SystemAccountAddress)
		require.NoError(t, err)
		require.Greater(t, len(path), 1)
		return root, []RegistrationAckRecordSnapshot{record(path[0])}
	})
	dataTrie := func(keys ...[]byte) ([]byte, [][]byte) {
		args, _ := qualContainmentArgs(t)
		dt := args.Trie
		for _, k := range keys {
			require.NoError(t, dt.Update(k, []byte("synthetic data value")))
		}
		root, err := dt.RootHash()
		require.NoError(t, err)
		path, _, err := dt.GetProof(keys[0])
		require.NoError(t, err)
		return root, path
	}
	withData := func(dataRoot []byte, dataNodes [][]byte) ([]byte, []RegistrationAckRecordSnapshot) {
		leaf, err := w.mar.Marshal(&accounts.UserAccountData{Address: core.SystemAccountAddress, RootHash: dataRoot})
		require.NoError(t, err)
		root, records := w.claudeRegackSyntheticRoot(t, leaf)
		for _, node := range dataNodes {
			records = append(records, record(node))
		}
		return root, records
	}
	partial("data children not held", func() ([]byte, []RegistrationAckRecordSnapshot) {
		dataRoot, path := dataTrie(key, append(bytes.Clone(key[:len(key)-1]), key[len(key)-1]^0xff))
		require.Greater(t, len(path), 1)
		return withData(dataRoot, path[:1])
	})
	partial("applied key absent", func() ([]byte, []RegistrationAckRecordSnapshot) {
		dataRoot, path := dataTrie([]byte("synthetic other data key"))
		return withData(dataRoot, path)
	})
	// The applied key is present in a fully held data trie, but its stored
	// value lacks the native key suffix, so the native account read refuses.
	partial("applied value without native suffix", func() ([]byte, []RegistrationAckRecordSnapshot) {
		dataRoot, path := dataTrie(key)
		return withData(dataRoot, path)
	})

	// The held entry belongs to the reference's token, effect and consumer;
	// its outcome binds the LEG, the origin hash and the reference outcome.
	edit := func(f func(*RegistrationAckReferenceSnapshot)) RegistrationAckReferenceSnapshot {
		r := claudeRegackCloneRef(w.ref)
		f(&r)
		return r
	}
	for name, ref := range map[string]RegistrationAckReferenceSnapshot{
		"token":    edit(func(r *RegistrationAckReferenceSnapshot) { r.Token = []byte("OTHER-abcd12") }),
		"consumer": edit(func(r *RegistrationAckReferenceSnapshot) { r.Consumer = bytes.Repeat([]byte{1}, 32) }),
		"outcome":  edit(func(r *RegistrationAckReferenceSnapshot) { r.Outcome = bytes.Repeat([]byte{1}, 32) }),
		"leg":      edit(func(r *RegistrationAckReferenceSnapshot) { r.Leg = 2 }),
		"shard":    edit(func(r *RegistrationAckReferenceSnapshot) { r.Shard = 1 }),
	} {
		require.ErrorIs(t, c.verifyApplicationRoot(ref, w.settled, w.records), ErrRegistrationAckUnavailable, name)
	}
	moved := *w.settled.BaseExecutionResult
	moved.HeaderHash = bytes.Repeat([]byte{1}, 32)
	require.ErrorIs(t, c.verifyApplicationRoot(w.ref, &block.ExecutionResult{BaseExecutionResult: &moved}, w.records), ErrRegistrationAckUnavailable)

	require.NoError(t, c.verifyApplicationRoot(w.ref, w.settled, w.records))
}
