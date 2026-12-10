package processing

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/errChan"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/accounts"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/trie/keyBuilder"
	"github.com/stretchr/testify/require"
)

type r22RawLeaf struct {
	Raw     []byte
	Version core.TrieNodeVersion
}

type r22RawLeafHolder struct {
	key  []byte
	leaf r22RawLeaf
}

func (h r22RawLeafHolder) Key() []byte   { return h.key }
func (h r22RawLeafHolder) Value() []byte { return h.leaf.Raw }

type r22RawLeafParser struct{}

func (*r22RawLeafParser) IsInterfaceNil() bool { return false }
func (*r22RawLeafParser) ParseLeaf(key, value []byte, version core.TrieNodeVersion) (core.KeyValueHolder, error) {
	return r22RawLeafHolder{key: bytes.Clone(key), leaf: r22RawLeaf{Raw: bytes.Clone(value), Version: version}}, nil
}

type r22RawAccounts struct {
	Root []byte
	Main map[string]r22RawLeaf
	Data map[string]map[string]r22RawLeaf
}

type r22ClassifiedMetaCapture struct {
	Header, HeaderHash                       []byte
	Window                                   uint64
	Enforcement                              uint32
	Initial, Restored, Committed             r22RawAccounts
	InitialPeer, RestoredPeer, CommittedPeer r22RawAccounts
	Output                                   r22MetaJoinOutput
}

// Enumerate every physical leaf, including the encoded data-trie metadata and
// leaf version. Do not use the logical data-leaf parser, which strips suffixes.
func r22CaptureRawLeaves(t *testing.T, db *state.AccountsDB, root []byte) map[string]r22RawLeaf {
	t.Helper()
	out := make(map[string]r22RawLeaf)
	if common.IsEmptyTrie(root) {
		return out
	}
	tr, err := db.GetTrie(root)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	channels := &common.TrieIteratorChannels{LeavesChan: make(chan core.KeyValueHolder, 64), ErrChan: errChan.NewErrChanWrapper()}
	require.NoError(t, tr.GetAllLeavesOnChannel(channels, ctx, root, keyBuilder.NewKeyBuilder(), &r22RawLeafParser{}))
	for kv := range channels.LeavesChan {
		leaf, ok := kv.(r22RawLeafHolder)
		require.True(t, ok)
		key := hex.EncodeToString(leaf.key)
		require.NotContains(t, out, key)
		out[key] = leaf.leaf
	}
	require.NoError(t, channels.ErrChan.ReadFromChanNonBlocking())
	require.NoError(t, ctx.Err())
	require.NotEmpty(t, out)
	return out
}

func r22CaptureRawAccounts(t *testing.T, db *state.AccountsDB) r22RawAccounts {
	t.Helper()
	root, err := db.RootHash()
	require.NoError(t, err)
	require.Zero(t, db.JournalLen(), "enumerate only complete committed/rolled-back roots")
	out := r22RawAccounts{Root: bytes.Clone(root), Main: r22CaptureRawLeaves(t, db, root), Data: make(map[string]map[string]r22RawLeaf)}
	mar := &marshal.GogoProtoMarshalizer{}
	for address, leaf := range out.Main {
		// Main trie also contains code entries. Every main leaf is retained
		// raw; only native user-account records have the corresponding address.
		record := &accounts.UserAccountData{}
		if mar.Unmarshal(record, leaf.Raw) != nil || len(record.Address) == 0 || hex.EncodeToString(record.Address) != address {
			continue
		}
		encoded, e := mar.Marshal(record)
		require.NoError(t, e)
		require.Equal(t, leaf.Raw, encoded, "raw account record must roundtrip byte-for-byte")
		out.Data[address] = r22CaptureRawLeaves(t, db, record.RootHash)
	}
	return out
}

func r22RawFlatten(snapshot r22RawAccounts) map[string]r22RawLeaf {
	out := make(map[string]r22RawLeaf)
	for k, v := range snapshot.Main {
		out["main/"+k] = v
	}
	for address, data := range snapshot.Data {
		for k, v := range data {
			out["data/"+address+"/"+k] = v
		}
	}
	return out
}

type r22RawDifference struct{ Before, After *r22RawLeaf }

func r22RawDiff(before, after map[string]r22RawLeaf) map[string]r22RawDifference {
	out := make(map[string]r22RawDifference)
	for key, value := range before {
		other, ok := after[key]
		if ok && value.Version == other.Version && bytes.Equal(value.Raw, other.Raw) {
			continue
		}
		change := r22RawDifference{Before: &value}
		if ok {
			change.After = &other
		}
		out[key] = change
	}
	for key, value := range after {
		if _, ok := before[key]; !ok {
			out[key] = r22RawDifference{After: &value}
		}
	}
	return out
}

func r22RawLeafEqual(a, b *r22RawLeaf) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Version == b.Version && bytes.Equal(a.Raw, b.Raw)
}

func r22MatchRawDiff(before, after map[string]r22RawLeaf, expected map[string]r22RawDifference) error {
	actual := r22RawDiff(before, after)
	for key, got := range actual {
		want, ok := expected[key]
		if !ok {
			return fmt.Errorf("unexpected differing key %s", key)
		}
		if !r22RawLeafEqual(got.Before, want.Before) || !r22RawLeafEqual(got.After, want.After) {
			return fmt.Errorf("wrong differing value %s", key)
		}
	}
	for key := range expected {
		if _, ok := actual[key]; !ok {
			return fmt.Errorf("missing differing key %s", key)
		}
	}
	return nil
}

// Rebuild a fresh expected trie from the raw independently observed leaves.
// Neither actual trie is changed, projected, deleted from, or rewritten.
func r22RawExpectedRoot(t *testing.T, leaves map[string]r22RawLeaf) []byte {
	t.Helper()
	db := integrationtests.CreateInMemoryShardAccountsDB()
	tr, err := db.GetTrie(common.EmptyTrieHash)
	require.NoError(t, err)
	versioned, ok := tr.(interface {
		UpdateWithVersion([]byte, []byte, core.TrieNodeVersion) error
	})
	require.True(t, ok)
	keys := make([]string, 0, len(leaves))
	for key := range leaves {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		raw, e := hex.DecodeString(key)
		require.NoError(t, e)
		leaf := leaves[key]
		require.NotEmpty(t, leaf.Raw)
		require.NoError(t, versioned.UpdateWithVersion(raw, leaf.Raw, leaf.Version))
	}
	root, err := tr.RootHash()
	require.NoError(t, err)
	return root
}

// The R1 expectation is derived only from the executed header and the
// independently calculated configured capacity. This fixture uses unmigrated
// native data tries: physical value bytes are payload || key || account.
func r22ExpectedR1(t *testing.T, capture r22ClassifiedMetaCapture) (string, r22RawLeaf) {
	t.Helper()
	header := &block.MetaBlockV3{}
	require.NoError(t, (&marshal.GogoProtoMarshalizer{}).Unmarshal(header, capture.Header))
	require.Positive(t, header.Nonce)
	require.Len(t, header.PrevHash, integrationtests.TestHasher.Size())
	require.Equal(t, capture.HeaderHash, integrationtests.TestHasher.Compute(string(capture.Header)))
	require.Positive(t, capture.Window)
	nonce := header.Nonce - 1
	key := binary.BigEndian.AppendUint64([]byte(core.ProtectedKeyPrefix+"DRWA@metaLinkR1@"), nonce%capture.Window)
	payload := append(binary.BigEndian.AppendUint64(nil, nonce), header.PrevHash...)
	physical := append(append(bytes.Clone(payload), key...), core.SystemAccountAddress...)
	return hex.EncodeToString(key), r22RawLeaf{Raw: physical, Version: core.NotSpecified}
}

func r22NegativeDiffControls(t *testing.T, before, after map[string]r22RawLeaf, expected map[string]r22RawDifference, r1Key string) {
	t.Helper()
	extra := maps.Clone(after)
	const extraKey = "test-negative-extra"
	require.NotContains(t, before, extraKey)
	require.NotContains(t, after, extraKey)
	extra[extraKey] = r22RawLeaf{Raw: []byte("unexpected"), Version: core.NotSpecified}
	require.ErrorContains(t, r22MatchRawDiff(before, extra, expected), "unexpected differing key "+extraKey)
	missing := maps.Clone(after)
	delete(missing, r1Key)
	require.ErrorContains(t, r22MatchRawDiff(before, missing, expected), "missing differing key "+r1Key)
	wrong := maps.Clone(after)
	leaf := wrong[r1Key]
	leaf.Raw = append(bytes.Clone(leaf.Raw), 0)
	wrong[r1Key] = leaf
	require.ErrorContains(t, r22MatchRawDiff(before, wrong, expected), "wrong differing value "+r1Key)
}

func r22AssertClassifiedLocalR1(t *testing.T, capture r22ClassifiedMetaCapture) {
	t.Helper()
	address := hex.EncodeToString(core.SystemAccountAddress)
	key, expected := r22ExpectedR1(t, capture)
	before, ok := capture.Initial.Data[address]
	require.True(t, ok)
	after, ok := capture.Committed.Data[address]
	require.True(t, ok)
	require.NotContains(t, before, key)
	difference := map[string]r22RawDifference{key: {After: &expected}}
	require.NoError(t, r22MatchRawDiff(before, after, difference))
	r22NegativeDiffControls(t, before, after, difference, key)
}

func r22ClassifiedEnvCase(t *testing.T, name string) {
	t.Helper()
	for _, key := range []string{"R22_JOIN_META_INPUT", "R22_JOIN_META_OUTPUT", "R22_CLASSIFIED_RAW_OUTPUT", "R22_CLASSIFIED_COMPARE_CANDIDATE", "R22_CLASSIFIED_COMPARE_UPSTREAM", "R22_CLASSIFIED_DIFF_OUTPUT"} {
		if path := os.Getenv(key); path != "" {
			ext := filepath.Ext(path)
			t.Setenv(key, strings.TrimSuffix(path, ext)+"-"+name+ext)
		}
	}
}

func r22ReadRawMetaCapture(t *testing.T, path string) r22ClassifiedMetaCapture {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var out r22ClassifiedMetaCapture
	require.NoError(t, json.Unmarshal(raw, &out))
	return out
}

// This is the paired oracle invoked after the actual independent upstream
// runner. It compares the raw state and complete outputs, never projected state.
func TestQualR22ClassifiedMetaDiffsetCompare(t *testing.T) {
	candidatePath, upstreamPath := os.Getenv("R22_CLASSIFIED_COMPARE_CANDIDATE"), os.Getenv("R22_CLASSIFIED_COMPARE_UPSTREAM")
	if candidatePath == "" && upstreamPath == "" {
		// Ordinary package runs still verify the local set comparator with
		// an exact positive and all three negative controls.
		before := map[string]r22RawLeaf{"ordinary": {Raw: []byte("unchanged")}}
		added := r22RawLeaf{Raw: []byte("expected")}
		after := maps.Clone(before)
		after["r1"] = added
		expected := map[string]r22RawDifference{"r1": {After: &added}}
		require.NoError(t, r22MatchRawDiff(before, after, expected))
		r22NegativeDiffControls(t, before, after, expected, "r1")
		return
	}
	require.NotEmpty(t, candidatePath)
	require.NotEmpty(t, upstreamPath)
	for _, scenario := range []struct {
		name        string
		enforcement uint32
	}{{"enabled", 12}, {"disabled", 13}} {
		t.Run(scenario.name, func(t *testing.T) {
			r22ClassifiedEnvCase(t, scenario.name)
			r22CompareRawMetaCaptures(t, scenario.enforcement)
		})
	}
}

func r22CompareRawMetaCaptures(t *testing.T, enforcement uint32) {
	candidate, upstream := r22ReadRawMetaCapture(t, os.Getenv("R22_CLASSIFIED_COMPARE_CANDIDATE")), r22ReadRawMetaCapture(t, os.Getenv("R22_CLASSIFIED_COMPARE_UPSTREAM"))
	require.Equal(t, enforcement, candidate.Enforcement)
	require.Zero(t, upstream.Enforcement)
	require.Equal(t, upstream.Header, candidate.Header)
	require.Equal(t, upstream.HeaderHash, candidate.HeaderHash)
	require.Equal(t, upstream.Initial, candidate.Initial)
	require.Equal(t, upstream.InitialPeer, candidate.InitialPeer)
	require.Equal(t, upstream.Initial, upstream.Restored)
	require.Equal(t, candidate.Initial, candidate.Restored)
	require.Equal(t, upstream.Restored, candidate.Restored)
	require.Equal(t, upstream.RestoredPeer, candidate.RestoredPeer)
	require.Equal(t, upstream.CommittedPeer, candidate.CommittedPeer)

	address := hex.EncodeToString(core.SystemAccountAddress)
	key, rawR1 := r22ExpectedR1(t, candidate)
	baseData, ok := upstream.Committed.Data[address]
	require.True(t, ok)
	require.NotContains(t, baseData, key)
	expectedData := maps.Clone(baseData)
	expectedData[key] = rawR1
	expectedChildRoot := r22RawExpectedRoot(t, expectedData)
	baseAccountLeaf, ok := upstream.Committed.Main[address]
	require.True(t, ok)
	mar := &marshal.GogoProtoMarshalizer{}
	baseAccount := &accounts.UserAccountData{}
	require.NoError(t, mar.Unmarshal(baseAccount, baseAccountLeaf.Raw))
	require.Equal(t, baseAccount.RootHash, r22RawExpectedRoot(t, baseData))
	baseBytes, err := mar.Marshal(baseAccount)
	require.NoError(t, err)
	require.Equal(t, baseAccountLeaf.Raw, baseBytes)
	// The sole main-trie difference is its unavoidable child-root link.
	// Compute the expected *new* raw account leaf from independent upstream
	// bytes and the expected raw child trie, not from candidate data.
	baseAccount.RootHash = expectedChildRoot
	expectedAccountBytes, err := mar.Marshal(baseAccount)
	require.NoError(t, err)
	expectedAccount := r22RawLeaf{Raw: expectedAccountBytes, Version: baseAccountLeaf.Version}
	require.NotEqual(t, baseAccountLeaf.Raw, expectedAccountBytes)
	r1Path := "data/" + address + "/" + key
	expectedDiff := map[string]r22RawDifference{
		r1Path:            {After: &rawR1},
		"main/" + address: {Before: &baseAccountLeaf, After: &expectedAccount},
	}
	before, after := r22RawFlatten(upstream.Committed), r22RawFlatten(candidate.Committed)
	require.NoError(t, r22MatchRawDiff(before, after, expectedDiff), "complete raw leaf difference set")
	r22NegativeDiffControls(t, before, after, expectedDiff, r1Path)
	require.Equal(t, len(before)+1, len(after))
	require.Equal(t, upstream.Committed.Root, r22RawExpectedRoot(t, upstream.Committed.Main))
	expectedMain := maps.Clone(upstream.Committed.Main)
	expectedMain[address] = expectedAccount
	expectedRoot := r22RawExpectedRoot(t, expectedMain)
	require.Equal(t, expectedRoot, candidate.Committed.Root)
	require.NotEqual(t, upstream.Committed.Root, candidate.Committed.Root)

	// Preserve both raw execution results. Only the block-level root
	// commitment can differ: independently rebuild its expected encoded
	// candidate value; every other result byte, receipt, fee, gas, ordering
	// and native ordinary result/log/refund payload remains identical.
	want, got := &block.MetaExecutionResult{}, &block.MetaExecutionResult{}
	require.NoError(t, mar.Unmarshal(want, upstream.Output.Result))
	require.NoError(t, mar.Unmarshal(got, candidate.Output.Result))
	require.Equal(t, upstream.Committed.Root, want.GetRootHash())
	require.Equal(t, candidate.Committed.Root, got.GetRootHash())
	want.ExecutionResult.BaseExecutionResult.RootHash = expectedRoot
	expectedResult, err := mar.Marshal(want)
	require.NoError(t, err)
	require.Equal(t, expectedResult, candidate.Output.Result)
	require.Equal(t, upstream.Output.Outcome, candidate.Output.Outcome)
	require.Equal(t, upstream.Output.NativeEvents, candidate.Output.NativeEvents)
	require.Equal(t, upstream.Output.Token, candidate.Output.Token)
	require.Equal(t, upstream.Output.TokenRecord, candidate.Output.TokenRecord)
	require.Equal(t, upstream.Output.RestoredRoot, candidate.Output.RestoredRoot)
	require.Equal(t, upstream.Output.RestoredPeer, candidate.Output.RestoredPeer)
	require.Equal(t, upstream.Output.CommittedPeer, candidate.Output.CommittedPeer)
	require.Equal(t, expectedRoot, candidate.Output.ProcessedRoot)
	require.Equal(t, expectedRoot, candidate.Output.CommittedRoot)
	require.Equal(t, upstream.Committed.Root, upstream.Output.ProcessedRoot)
	require.Equal(t, upstream.Committed.Root, upstream.Output.CommittedRoot)
	r22MetaWrite(t, "R22_CLASSIFIED_DIFF_OUTPUT", r22RawDiff(before, after))
}
