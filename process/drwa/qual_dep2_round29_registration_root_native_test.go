package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// dep2Round29RegistrationLegs obtains the existing actual local writer
// output under the standing synthetic component fixture; not an admission.
func dep2Round29RegistrationLegs(t *testing.T) ([]byte, [][]byte, []vmcommon.OutputTransfer) {
	t.Helper()
	store := qualRegistrationStore(t, 0)
	t.Cleanup(func() { _ = store.Close() })
	token := []byte(sp232Token)
	mar, hash := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	// Same existing synthetic budget and registry bound as the
	// established registration native-owner unit fixture.
	budget := binary.BigEndian.AppendUint64(nil, 1)
	budget = binary.BigEndian.AppendUint64(budget, uint64(len(sp223BudgetKey)+32))
	budget = binary.BigEndian.AppendUint64(budget, 10)
	budget = binary.BigEndian.AppendUint64(budget, 0)
	qualRecordPut(t, store, []byte(sp223BudgetKey), budget)
	qualRecordPut(t, store, []byte(maxEverTokensKey), binary.BigEndian.AppendUint64(nil, 8))
	_, err := store.Commit()
	require.NoError(t, err)
	registry, boundary := qualRegistrationOwner(t, store, 8)
	require.NoError(t, registry.RegisterToken(qualRegistrationCreator(t, string(token))))
	_, _, err = boundary.Commit()
	require.NoError(t, err)

	meta := &block.MetaBlockV3{Nonce: 11, Round: 15, Epoch: 10, ChainID: []byte("unit-chain"), LastExecutionResult: &block.MetaExecutionResultInfo{}}
	metaRaw, err := mar.Marshal(meta)
	require.NoError(t, err)
	metaHash := hash.Compute(string(metaRaw))
	execution := &sp223Block{epoch: meta.Epoch, hash: metaHash, header: metaRaw}
	limits := sp223Ample()
	funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: store, Marshaller: mar, Hasher: hash, Block: execution,
		Prices: &sp232Prices{price: sp232Price()}, Limits: limits, RecordBytes: 4096})
	require.NoError(t, err)
	domain := func() []byte { return bytes.Clone(sp232Domain) }
	effects, err := NewAdminEffects(ArgsAdminEffects{Accounts: store, Marshaller: mar, Hasher: hash, Domain: domain,
		Funding: funding, Block: execution, Evidence: &registrationAckNoEvidence{}, Limits: limits, RecordBytes: 4096, Shards: 3})
	require.NoError(t, err)
	readiness, err := NewBurnForAllReadiness(ArgsBurnForAllReadiness{Accounts: store, Marshaller: mar, Hasher: hash, Domain: domain,
		Effects: effects, Funding: funding, Roles: &sp233Roles{granted: map[string]bool{}}, Block: execution,
		Flags: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.DynamicESDTFlag), Limits: limits, RecordBytes: 4096, Shards: 3})
	require.NoError(t, err)
	accumulator, err := NewOpenEffects(ArgsOpenEffects{Accounts: store, Marshaller: mar, Hasher: hash, RecordBytes: 4096})
	require.NoError(t, err)
	require.NoError(t, effects.SetOpenEffects(accumulator))
	require.NoError(t, accumulator.Initialize(token))
	output := &vmcommon.VMOutput{}
	_, err = readiness.Open(output, BurnForAllReadinessRequest{TokenID: token, Family: []byte(core.FungibleESDT),
		Origin: metaHash, Binding: registrationGenesisBinding, Epoch: registrationGenesisEpoch}, 1<<20)
	require.NoError(t, err)
	ids, err := readiness.Effects(token)
	require.NoError(t, err)
	require.Len(t, ids, 2)
	return token, ids, sp232Transfers(output)
}

// TEST ONLY: reuse the established local native registration writers and
// their actual account paths. The component's local read is not admission,
// canonical finality, a sealed role, or terminal release. The test supplies
// detached reference metadata to measure how the read binds the retained
// bytes to the requested token and outcome, never to install authority.
func TestDep2Round29RegistrationRootBindsActualLocalWriter(t *testing.T) {
	token, ids, legs := dep2Round29RegistrationLegs(t)
	hash := blake2b.NewBlake2b()
	domain := func() []byte { return bytes.Clone(sp232Domain) }
	// Actual locally written native account item and exact proof path.
	applied, _ := checkRegistrationAckShardOwner(t, token, ids, legs)

	n := newSP222Node(t, 0, true)
	args := n.imp.args
	args.RecipientEvidenceBytes = 65536
	args.RecipientProofFlags = enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	args.RecipientProofTrieDepth = 5
	owner, err := NewFinalityImport(args)
	require.NoError(t, err)
	destination := &AdminEffectFunction{codec: sp238SCodec(t, n.store), args: ArgsAdminEffectFunction{Domain: domain, Shard: 0}}
	carrier, key, err := destination.appliedLegKey(ids[0])
	require.NoError(t, err)
	observed, err := carrier.decode(applied.value)
	require.NoError(t, err)
	require.Equal(t, ids[0], observed.effectID)
	require.Equal(t, token, observed.tokenID)
	require.Equal(t, uint32(0), observed.targetShard)
	// Detached local test metadata binds the real written bytes; this
	// is not a retention publication or a qualifying ACK.
	commitment, err := registrationAppliedHistoryCommitment(destination.codec, observed.effectID, observed.openCommitment, 0, 0, applied.hash, key, applied.value)
	require.NoError(t, err)
	ref := RegistrationAckReferenceSnapshot{Consumer: bytes.Clone(observed.legID), Token: bytes.Clone(token), Effect: bytes.Clone(ids[0]),
		Outcome: commitment, Leg: 0, Shard: 0}
	var records []RegistrationAckRecordSnapshot
	for _, proof := range [][][]byte{applied.accountProof, applied.dataProof} {
		for _, raw := range proof {
			records = append(records, RegistrationAckRecordSnapshot{Unit: dataRetriever.UserAccountsUnit,
				Shard: 0, Epoch: 3, Hash: hash.Compute(string(raw)), Record: bytes.Clone(raw)})
		}
	}
	result := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: applied.hash, HeaderNonce: applied.nonce, HeaderEpoch: 3, RootHash: applied.root}}
	journal := &registrationAckSourceObserver{}
	c := &registrationAckShardApplication{owner: owner, destination: destination, retention: journal}
	root, j := qualSP224State(t, n.store)
	require.NoError(t, c.verifyApplicationRoot(ref, result, records))
	for _, mismatch := range []struct {
		name   string
		change func(*RegistrationAckReferenceSnapshot)
	}{
		{"wrong token", func(r *RegistrationAckReferenceSnapshot) { r.Token = []byte("OTHER-abcdef") }},
		{"wrong consumer", func(r *RegistrationAckReferenceSnapshot) { r.Consumer = hash.Compute("unrelated local observation") }},
		{"wrong outcome", func(r *RegistrationAckReferenceSnapshot) { r.Outcome = hash.Compute("unrelated outcome") }},
	} {
		t.Run(mismatch.name, func(t *testing.T) {
			incorrect := ref
			mismatch.change(&incorrect)
			require.ErrorIs(t, c.verifyApplicationRoot(incorrect, result, records), ErrRegistrationAckUnavailable)
			require.NoError(t, c.verifyApplicationRoot(ref, result, records))
			after, afterJ := qualSP224State(t, n.store)
			require.Equal(t, root, after)
			require.Equal(t, j, afterJ)
			require.Zero(t, journal.releaseCalls)
			require.Nil(t, journal.selected)
		})
	}
}
