package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// TEST ONLY native admin history produced by the existing metachain writer.
// The family/role facts and header-proof oracle are standing component test
// supplies, not live authority or finality. This exercises refusing current
// registration-terminal reads with actual account paths, not an ACK or release.
func TestDep2Round29RegistrationTerminalRejectsDifferentNativeHistory(t *testing.T) {
	w := sp233New(t, true)
	const shard uint32 = 0
	token := []byte(sp232Token)
	family := core.FungibleESDT
	qualRecordPut(t, w.meta.store, []byte(reservedManagerKey), ReservedManagerAddress())
	families := &sp238Families{family: family}
	roleReader := &sp234MaterializationReader{sp233Roles: w.roles,
		record: vm.DRWATokenAdminRecord{Owner: ReservedManagerAddress(), TokenType: []byte(family), CanAddSpecialRoles: true}}
	open, err := NewOpenEffects(ArgsOpenEffects{Accounts: w.accounts, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: w.meta.hasher, RecordBytes: 4096})
	require.NoError(t, err)
	require.NoError(t, w.effects.SetOpenEffects(open))
	require.NoError(t, open.Initialize(token))
	args := w.args()
	args.Families, args.Roles = families, roleReader
	w.readiness, err = NewBurnForAllReadiness(args)
	require.NoError(t, err)

	typeLegs, _ := w.open(family)
	ids, err := w.readiness.Effects(token)
	require.NoError(t, err)
	require.Len(t, ids, 2)
	effect := ids[0]
	w.apply(shard, typeLegs[shard])
	progress, err := w.sp232World.acknowledge(w.shards[shard], effect, shard)
	require.NoError(t, err)
	require.True(t, progress.Applied)
	require.False(t, progress.Closed)
	root, err := w.meta.store.Commit()
	require.NoError(t, err)
	// The existing origin writer made the bytes and the actual committed
	// source root. Obtain native account paths from that root, without
	// writing a history record in the test.
	historyKey := adminHistoryEntryKey(effect)
	account, err := w.meta.store.GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	value, _, err := user.RetrieveValue(historyKey)
	require.NoError(t, err)
	require.NotEmpty(t, value)
	dbArgs, _ := qualContainmentArgs(t, w.meta.store.backing)
	main, err := dbArgs.Trie.Recreate(holders.NewDefaultRootHashesHolder(root))
	require.NoError(t, err)
	ap, _, err := main.GetProof(core.SystemAccountAddress)
	require.NoError(t, err)
	dp, _, err := user.DataTrie().(common.Trie).GetProof(historyKey)
	require.NoError(t, err)
	require.NotEmpty(t, ap)
	require.NotEmpty(t, dp)
	fields, err := decodeAdminHistoryEntry(w.effects.codec, value, token, effect)
	require.NoError(t, err)
	require.Equal(t, shard, binary.BigEndian.Uint32(fields[4]))
	size := w.meta.hasher.Size()
	require.NotEqual(t, make([]byte, size), fields[5][:size])
	require.Equal(t, make([]byte, len(fields[5])-size), fields[5][size:])

	// The canonical context is an explicitly synthetic in-process header
	// fixture. It carries the actual committed writer root and the actual
	// native item, not an invented history value or authority.
	n := newSP222Node(t, shard, true)
	s := &block.MetaBlockV3{}
	require.NoError(t, n.mar.Unmarshal(s, w.meta.block.header))
	sHash := n.hold(s)
	require.Equal(t, w.meta.block.hash, sHash)
	carrying := &block.MetaBlockV3{Nonce: s.Nonce + 1, Round: s.Round + 1, Epoch: s.Epoch,
		ChainID: bytes.Clone(s.ChainID), PrevHash: bytes.Clone(sHash), PrevRandSeed: bytes.Clone(s.RandSeed), RandSeed: []byte{1},
		ExecutionResults: []*block.MetaExecutionResult{{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
			HeaderHash: sHash, HeaderNonce: s.Nonce, HeaderRound: s.Round, HeaderEpoch: s.Epoch, RootHash: root}}}},
	}
	hHash := n.hold(carrying)
	descendant := func(prev *block.MetaBlockV3, prevHash []byte, seed byte) *block.MetaBlockV3 {
		return &block.MetaBlockV3{Nonce: prev.Nonce + 1, Round: prev.Round + 1, Epoch: prev.Epoch, ChainID: bytes.Clone(prev.ChainID),
			PrevHash: bytes.Clone(prevHash), PrevRandSeed: bytes.Clone(prev.RandSeed), RandSeed: []byte{seed}}
	}
	m1 := descendant(carrying, hHash, 2)
	m1Hash := n.hold(m1)
	m2 := descendant(m1, m1Hash, 3)
	m2Hash := n.hold(m2)
	b := &block.HeaderV3{Nonce: 100, Round: m2.Round + 1, Epoch: m2.Epoch, ShardID: shard, ChainID: bytes.Clone(s.ChainID),
		MetaBlockHashes: [][]byte{m2Hash}, LastExecutionResult: &block.ExecutionResultInfo{}}
	bRaw, err := n.mar.Marshal(b)
	require.NoError(t, err)
	bHash := n.hash(b)
	consumerRoot, journalBefore := qualSP224State(t, n.store)
	before := holders.NewBlockInfo(bHash, b.Nonce, consumerRoot)
	actual := nativeRegistrationAppliedSource{hash: sHash, root: root, value: bytes.Clone(value), nonce: s.Nonce,
		accountProof: ap, dataProof: dp}
	ownerArgs := n.imp.args
	ownerArgs.RecipientEvidenceBytes = 1 << 20
	ownerArgs.RecipientProofFlags = enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	ownerArgs.RecipientProofTrieDepth = 5
	owner, err := NewFinalityImport(ownerArgs)
	require.NoError(t, err)
	// Verify the native read itself in the existing unit canonical context
	// before the terminal-reference test. The result is detached item data.
	metaHeaders, metaProofs := [][]byte{}, [][]byte{}
	for _, digest := range [][]byte{m2Hash, m1Hash, hHash} {
		raw, e := n.mar.Marshal(n.src.headers[string(digest)])
		require.NoError(t, e)
		proof, e := n.mar.Marshal(n.src.proofs[string(digest)])
		require.NoError(t, e)
		metaHeaders, metaProofs = append(metaHeaders, raw), append(metaProofs, proof)
	}
	sRaw, err := n.mar.Marshal(s)
	require.NoError(t, err)
	cacheReader, err := NewResultAccountReader(ArgsResultAccountReader{StorageManager: &convergenceProofCache{nodes: make(map[string][]byte)},
		Marshaller: ownerArgs.Marshaller, Hasher: ownerArgs.Hasher, EnableEpochsHandler: ownerArgs.RecipientProofFlags, MaxTrieLevelInMemory: ownerArgs.RecipientProofTrieDepth})
	require.NoError(t, err)
	reader := *owner.reader
	reader.accounts = cacheReader
	witness := canonicalResultWitness{Consumer: bRaw, MetaHeaders: metaHeaders, MetaProofs: metaProofs,
		Account: AccountItemWitness{Header: metaHeaders[2], ExecutedHeader: sRaw, AccountProof: ap, DataProof: dp}}
	got, err := reader.read(bHash, shard, core.MetachainShardId, sHash, historyKey, witness, ownerArgs.RecipientEvidenceBytes)
	require.NoError(t, err)
	require.Equal(t, value, got)
	destination := &AdminEffectFunction{codec: sp238SCodec(t, n.store), args: ArgsAdminEffectFunction{Shard: shard}}
	retention := &registrationAckSourceObserver{}
	c := &registrationAckShardApplication{owner: owner, destination: destination, retention: retention}
	// All terminal references below disagree with the independently read
	// native history. There is no registration release or positive path.
	for _, tc := range []struct {
		name string
		ref  RegistrationAckReferenceSnapshot
	}{
		{"different token", RegistrationAckReferenceSnapshot{Token: []byte("OTHER-abcdef"), Effect: effect, Leg: shard, Shard: shard, Outcome: bytes.Clone(fields[5][:size])}},
		{"out-of-range leg", RegistrationAckReferenceSnapshot{Token: token, Effect: effect, Leg: 3, Shard: shard, Outcome: bytes.Clone(fields[5][:size])}},
		{"different target", RegistrationAckReferenceSnapshot{Token: token, Effect: effect, Leg: 1, Shard: shard, Outcome: bytes.Clone(fields[5][:size])}},
		{"different outcome", RegistrationAckReferenceSnapshot{Token: token, Effect: effect, Leg: shard, Shard: shard, Outcome: w.meta.hasher.Compute("different ordinary observation")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n.src.asked = nil
			require.ErrorIs(t, c.verifyCurrentTerminal(before, bRaw, tc.ref, actual), ErrRegistrationAckUnavailable)
			require.Equal(t, []string{"h:" + string(sHash), "h:" + string(m2Hash), "p:" + string(m2Hash),
				"h:" + string(m1Hash), "p:" + string(m1Hash), "h:" + string(hHash), "p:" + string(hHash)}, n.src.asked)
			require.Zero(t, retention.releaseCalls)
			require.Nil(t, retention.selected)
			current, journal := qualSP224State(t, n.store)
			require.Equal(t, consumerRoot, current)
			require.Equal(t, journalBefore, journal)
		})
	}
}
