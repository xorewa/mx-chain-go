package processing

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/stretchr/testify/require"
)

// Use the installed native metachain transaction processor, real system VM,
// finality import owner, user/peer account stores and native validation
// receipt of F6. A normal ordinary ESDT issue must roll back completely and
// must subsequently commit the same native execution result.
func TestQualR22SP222MetaNativeCommitRollback(t *testing.T) {
	r22MetaRunLifecycle(t, 0)
}

func TestQualR22ClassifiedMetaRawDiffset(t *testing.T) {
	for _, scenario := range []struct {
		name        string
		enforcement uint32
	}{{"enabled", 12}, {"disabled", 13}} {
		t.Run(scenario.name, func(t *testing.T) {
			r22ClassifiedEnvCase(t, scenario.name)
			r22MetaRunLifecycle(t, scenario.enforcement)
		})
	}
}

func r22MetaRunLifecycle(t *testing.T, enforcement uint32) {
	classified := enforcement != 0
	// Native opaque trie records are captured *after* production genesis and
	// setup. They are never inserted into the candidate. The independent
	// upstream control reopens the same prestate from these exact bytes.
	nodes := integrationtests.CreateMemUnit()
	store := integrationtests.CreateAccountsDB(nodes, &enableEpochsHandlerMock.EnableEpochsHandlerStub{})
	qualSP225PopulateGenesisStore(t, store, 100, 1<<20, 50)
	var expectedWindow uint64
	var configure []func(*processComponentsFactory)
	if classified {
		configure = append(configure, func(pcf *processComponentsFactory) {
			expectedWindow = r22ClassifiedMetaConfigure(t, pcf, enforcement)
		})
	}
	c := qualF6NewChainOn(t, store, configure...)
	t.Cleanup(func() { require.NoError(t, c.blocks.Close()) })
	user, peer := c.w.node.user, c.w.node.peer
	owner := c.w.owners.FinalityImport
	key, sender := qualSP238Key(t, c.w)
	call := "issue@" + hex.EncodeToString([]byte("Ordinary")) + "@" + hex.EncodeToString([]byte("ORDN")) + "@" +
		hex.EncodeToString(big.NewInt(1000).Bytes()) + "@02"
	tx, hash, receipt := c.original(key, sender, 0, big.NewInt(1000), c.move+qualF6LiveESDTGas, call)
	header, headerHash := c.next()
	body := &block.Body{MiniBlocks: []*block.MiniBlock{c.pool(sender, tx, hash, receipt)}}
	root, err := user.RootHash()
	require.NoError(t, err)
	peerRoot, err := peer.RootHash()
	require.NoError(t, err)
	require.Equal(t, c.root, root)
	require.Equal(t, c.peerRoot, peerRoot)
	require.Zero(t, user.JournalLen())
	require.Zero(t, peer.JournalLen())
	marshal := c.w.source.ProtoMarshalizer
	hraw, err := marshal.Marshal(header)
	require.NoError(t, err)
	txraw, err := marshal.Marshal(tx)
	require.NoError(t, err)
	bodyraw, err := marshal.Marshal(body)
	require.NoError(t, err)
	parentraw, err := marshal.Marshal(c.last)
	require.NoError(t, err)
	var pairs []r22MetaTriePair
	nodes.RangeKeys(func(k, v []byte) bool {
		pairs = append(pairs, r22MetaTriePair{Key: bytes.Clone(k), Value: bytes.Clone(v)})
		return true
	})
	sort.Slice(pairs, func(i, j int) bool { return bytes.Compare(pairs[i].Key, pairs[j].Key) < 0 })
	require.NotEmpty(t, pairs)
	input := r22MetaJoinInput{Nodes: pairs, Root: root, PeerRoot: peerRoot, Header: hraw, HeaderHash: headerHash, Body: bodyraw, Transaction: txraw, TransactionHash: hash, Parent: parentraw}
	r22MetaWrite(t, "R22_JOIN_META_INPUT", input)
	var rawCapture r22ClassifiedMetaCapture
	if classified {
		require.Positive(t, expectedWindow)
		require.Equal(t, uint32(12), header.Epoch)
		if enforcement == 12 {
			require.NoError(t, c.w.node.pcf.drwaConfigurationCandidate.CheckEnforcedBlock(header.Epoch, header.Round))
		} else {
			require.False(t, c.w.node.pcf.drwaConfigurationCandidate.Enabled(header.Epoch, header.Round))
			require.EqualError(t, c.w.node.pcf.drwaConfigurationCandidate.CheckEnforcedBlock(header.Epoch, header.Round), "DRWA is inactive for epoch 12 round 500")
		}
		rawCapture = r22ClassifiedMetaCapture{Header: hraw, HeaderHash: headerHash, Window: expectedWindow, Enforcement: enforcement, Initial: r22CaptureRawAccounts(t, user), InitialPeer: r22CaptureRawAccounts(t, peer)}
	}

	var nativeEvents [][]byte
	var nativeKinds map[string]bool
	c.w.nativeObserver = func(kind string, hash []byte, payload interface{}) {
		encoded, e := json.Marshal(struct {
			Kind    string
			Hash    []byte
			Payload interface{}
		}{kind, hash, payload})
		require.NoError(t, e)
		nativeKinds[kind] = true
		nativeEvents = append(nativeEvents, encoded)
	}
	defer func() { c.w.nativeObserver = nil }()
	run := func() ([]byte, []byte, []string, string, [][]byte) {
		nativeEvents = nil
		nativeKinds = make(map[string]bool)
		t.Helper()
		result, e := c.blocks.ProcessBlockProposal(header, headerHash, body)
		require.NoError(t, e)
		raw, e := marshal.Marshal(result)
		require.NoError(t, e)
		executing, exactHeader, epoch, e := owner.ExecutingBlock()
		require.NoError(t, e)
		require.Equal(t, headerHash, executing)
		require.Equal(t, hraw, exactHeader)
		require.Equal(t, header.Epoch, epoch)
		now, e := user.RootHash()
		require.NoError(t, e)
		require.NotEqual(t, root, now)
		require.Positive(t, user.JournalLen())
		seen := c.w.outcome()
		token := ""
		for _, line := range seen {
			require.False(t, strings.HasPrefix(line, "signalError|"), "%q", line)
			if strings.HasPrefix(line, "issue|") {
				token = strings.Split(line, "|")[1]
			}
		}
		require.Regexp(t, "^ORDN-[0-9a-f]{6}$", token)
		require.NotEmpty(t, c.esdtRecord(token))
		require.NoError(t, c.executionError())
		require.True(t, nativeKinds["forwarder"], "ordinary issue must forward actual results")
		require.True(t, nativeKinds["log"], "ordinary issue must emit actual log entries")
		require.NotEmpty(t, nativeEvents)
		return raw, now, seen, token, nativeEvents
	}
	result, processed, outcome, token, events := run()
	require.NoError(t, c.blocks.RevertBlockProposalState())
	_, _, _, err = owner.ExecutingBlock()
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	restored, err := user.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, restored)
	restoredPeer, err := peer.RootHash()
	require.NoError(t, err)
	require.Equal(t, peerRoot, restoredPeer)
	require.Zero(t, user.JournalLen())
	require.Zero(t, peer.JournalLen())
	require.Empty(t, c.esdtRecord(token))
	require.NoError(t, c.executionError())
	if classified {
		rawCapture.Restored = r22CaptureRawAccounts(t, user)
		rawCapture.RestoredPeer = r22CaptureRawAccounts(t, peer)
		require.Equal(t, rawCapture.Initial, rawCapture.Restored)
		require.Equal(t, rawCapture.InitialPeer, rawCapture.RestoredPeer)
	}

	second, secondRoot, secondOutcome, secondToken, secondEvents := run()
	require.Equal(t, result, second)
	require.Equal(t, processed, secondRoot)
	require.Equal(t, outcome, secondOutcome)
	require.Equal(t, token, secondToken)
	require.Equal(t, events, secondEvents)
	require.NoError(t, c.blocks.CommitBlockProposalState(header, headerHash))
	_, _, _, err = owner.ExecutingBlock()
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	committed, err := user.RootHash()
	require.NoError(t, err)
	require.True(t, bytes.Equal(processed, committed))
	committedPeer, err := peer.RootHash()
	require.NoError(t, err)
	require.Equal(t, peerRoot, committedPeer)
	require.Zero(t, user.JournalLen())
	require.Zero(t, peer.JournalLen())
	require.NotEmpty(t, c.esdtRecord(token))
	require.NoError(t, c.executionError())
	var outcomeBytes [][]byte
	for _, line := range outcome {
		outcomeBytes = append(outcomeBytes, []byte(line))
	}
	output := r22MetaJoinOutput{Result: result, ProcessedRoot: processed, RestoredRoot: restored, RestoredPeer: restoredPeer, CommittedRoot: committed, CommittedPeer: committedPeer, NativeEvents: events, Outcome: outcomeBytes, Token: token, TokenRecord: c.esdtRecord(token)}
	r22MetaWrite(t, "R22_JOIN_META_OUTPUT", output)
	if classified {
		rawCapture.Committed = r22CaptureRawAccounts(t, user)
		rawCapture.CommittedPeer = r22CaptureRawAccounts(t, peer)
		rawCapture.Output = output
		require.Equal(t, committed, rawCapture.Committed.Root)
		require.Equal(t, rawCapture.InitialPeer, rawCapture.CommittedPeer)
		r22AssertClassifiedLocalR1(t, rawCapture)
		r22MetaWrite(t, "R22_CLASSIFIED_RAW_OUTPUT", rawCapture)
	}
}

type r22MetaTriePair struct{ Key, Value []byte }
type r22MetaJoinInput struct {
	Nodes                                                                          []r22MetaTriePair
	Root, PeerRoot, Header, HeaderHash, Body, Transaction, TransactionHash, Parent []byte
}
type r22MetaJoinOutput struct {
	Result, ProcessedRoot, RestoredRoot, RestoredPeer, CommittedRoot, CommittedPeer []byte
	Outcome, NativeEvents                                                           [][]byte
	Token                                                                           string
	TokenRecord                                                                     []byte
}

func r22MetaWrite(t *testing.T, env string, value interface{}) {
	t.Helper()
	if path := os.Getenv(env); path != "" {
		raw, err := json.MarshalIndent(value, "", "  ")
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(path, append(raw, '\n'), 0600))
	}
}
