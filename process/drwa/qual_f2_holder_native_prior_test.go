package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/mock"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/accounts"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// An unavailable original retained history service; this fixture supplies
// no association data, authority or promotion evidence.
type f2RetainedAssociationUnavailable struct {
	FinalityEvidenceSource
	observe    func(*HeaderTimeContext, []byte, NativeHolderCanonicalHead, []byte, []byte)
	incomplete bool
}

func (f *f2RetainedAssociationUnavailable) ReadNativeRetainedHolderAssociationData(header *HeaderTimeContext,
	key []byte, head NativeHolderCanonicalHead, parent, root []byte) (NativeHolderSuccessRead, error) {
	f.observe(header, key, head, parent, root)
	if f.incomplete {
		return NativeHolderSuccessRead{}, nil
	}
	return NativeHolderSuccessRead{}, errF2PriorUnavailable
}

// These ordinary availability controls only wrap the actual opened native
// trie. They do not produce or substitute historical roots, records or proofs.
var errF2PriorUnavailable = errors.New("historical native service unavailable")

type f2PriorReadFault struct {
	state.AccountsAdapter
	at string
}

func (f *f2PriorReadFault) GetTrie(root []byte) (common.Trie, error) {
	switch f.at {
	case "main unavailable":
		return nil, errF2PriorUnavailable
	case "main absent":
		return nil, nil
	}
	tr, err := f.AccountsAdapter.GetTrie(root)
	if err != nil {
		return nil, err
	}
	return &f2HistoricalTrieFault{Trie: tr, at: f.at}, nil
}

type f2HistoricalTrieFault struct {
	common.Trie
	at    string
	child bool
}

func (f *f2HistoricalTrieFault) RootHash() ([]byte, error) {
	if !f.child && f.at == "main root unavailable" || f.child && f.at == "child root unavailable" {
		return nil, errF2PriorUnavailable
	}
	return f.Trie.RootHash()
}
func (f *f2HistoricalTrieFault) Get(key []byte) ([]byte, uint32, error) {
	if !f.child && f.at == "system read unavailable" {
		return nil, 0, errF2PriorUnavailable
	}
	return f.Trie.Get(key)
}
func (f *f2HistoricalTrieFault) GetWithVersion(key []byte) ([]byte, uint32, uint32, error) {
	if f.child && f.at == "child read unavailable" {
		return nil, 0, 0, errF2PriorUnavailable
	}
	return f.Trie.GetWithVersion(key)
}
func (f *f2HistoricalTrieFault) Recreate(root common.RootHashHolder) (common.Trie, error) {
	switch f.at {
	case "child unavailable":
		return nil, errF2PriorUnavailable
	case "child absent":
		return nil, nil
	}
	tr, err := f.Trie.Recreate(root)
	if err != nil {
		return nil, err
	}
	return &f2HistoricalTrieFault{Trie: tr, at: f.at, child: true}, nil
}

// The product retained reader now reopens the independently authenticated
// native storage rather than the ordinary detached API wrapper. Preserve the
// ordinary outage controls above, and interrupt that same actual native
// content-addressed service at its corresponding committed root. No node or
// record is substituted; the unavailable-data assertions remain mandatory.
func (f *f2HistoricalTrieFault) GetStorageManager() common.StorageManager {
	store := f.Trie.GetStorageManager()
	var target []byte
	switch f.at {
	case "system read unavailable":
		target, _ = f.Trie.RootHash()
	case "child unavailable", "child absent", "child root unavailable", "child read unavailable":
		raw, _, err := f.Trie.Get(core.SystemAccountAddress)
		var account accounts.UserAccountData
		if err != nil || account.Unmarshal(raw) != nil {
			return &f2InitialStorageUnavailable{StorageManager: store}
		}
		target = account.RootHash
	default:
		return store
	}
	return &f2HistoricalStorageFault{StorageManager: store, target: bytes.Clone(target), absent: f.at == "child absent"}
}

type f2HistoricalStorageFault struct {
	common.StorageManager
	target []byte
	absent bool
}

func (f *f2HistoricalStorageFault) Get(key []byte) ([]byte, error) {
	if bytes.Equal(f.target, key) {
		if f.absent {
			return nil, nil
		}
		return nil, errF2PriorUnavailable
	}
	return f.StorageManager.Get(key)
}

// This is a local state-read fixture, not evidence of holder origin, retention,
// accepted genesis or any real authority. Native chain and AccountsDB select
// the root; there is no root argument to the registered reader.
func TestQualF2HolderNativePriorExecutionState(t *testing.T) {
	n := newSP222Node(t, 0, true)
	args := n.imp.args
	fault := &f2PriorReadFault{AccountsAdapter: n.store}
	args.Accounts = fault
	var activationErr error
	args.Activation = func(uint32, uint64) error { return activationErr }
	gate, err := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: fault, Marshaller: args.Marshaller, Hasher: args.Hasher, RecordBytes: 4096})
	require.NoError(t, err)
	require.NoError(t, gate.InstallCEBDecoder())
	admission, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{
		Accounts: fault, Marshaller: args.Marshaller, Hasher: args.Hasher,
		Coordinator: sp238SCoordinator(t, 0), RecordBytes: 4096,
		Dependencies: gate, Setup: &SetupShard{},
	})
	require.NoError(t, err)
	writer, err := NewHolderNativeWriter(admission)
	require.NoError(t, err)
	args.Classes = writer.FinalityClasses()
	codec, err := newHolderRecordCodec(admission.codec, 2048)
	require.NoError(t, err)
	holder := sp241SHolder(t, 0)
	another := sp241SHolder(t, 0)
	another[0]++
	for _, address := range [][]byte{holder, another} {
		account, err := n.store.LoadAccount(address)
		require.NoError(t, err)
		require.NoError(t, n.store.SaveAccount(account))
	}
	key, err := codec.profileKey(holder)
	require.NoError(t, err)
	body, err := codec.profileBody(0)
	require.NoError(t, err)
	records := &pendingFinalRecords{codec: admission.codec}
	encoded, err := records.encode(pendingFinalCandidate{key: key, version: 1, body: body, origin: n.tipHash})
	require.NoError(t, err)
	physical, err := records.key("final", key)
	require.NoError(t, err)
	qualRecordPut(t, n.store, physical, encoded)
	// Labelled native D1 data, not a competent clearance or admitted CEB.
	// The existing replica writer supplies ordinary dependency DATA so the
	// real registered current-reader can reach its prior-state seam.
	ceb := sp238SCEB(t, "preserve-and-close", qualContainmentAddress)
	ceb.install(t, gate, -1)
	req := HolderDecisionRequest{Class: HolderFinancialCrimeDecision, Token: ceb.body.token, Holder: holder, CEBEpoch: 1, Version: 1}
	crimeKey, err := HolderDecisionKey(req.Class, req.Token, req.Holder)
	require.NoError(t, err)
	crimeBody := f2ProfileDecisionBody(t, codec, req, 0, true)
	crimeRaw, err := records.encode(pendingFinalCandidate{key: crimeKey, version: 1, body: crimeBody, origin: n.tipHash})
	require.NoError(t, err)
	crimePhysical, err := records.key("final", crimeKey)
	require.NoError(t, err)
	qualRecordPut(t, n.store, crimePhysical, crimeRaw)
	crimeDigest := args.Hasher.Compute(string(crimeRaw))
	// Ordinary persisted record unavailable for the other native holder.
	// This is not an admitted decision or an operation payload.
	incompleteKey, err := HolderDecisionKey(HolderFinancialCrimeDecision, req.Token, another)
	require.NoError(t, err)
	incompletePhysical, err := records.key("final", incompleteKey)
	require.NoError(t, err)
	qualRecordPut(t, n.store, incompletePhysical, []byte("incomplete persisted native record"))
	root, err := n.store.Commit()
	require.NoError(t, err)

	chain, err := blockchain.NewBlockChain(&mock.AppStatusHandlerStub{})
	require.NoError(t, err)
	chain.SetLastExecutionInfo(n.tip, &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: n.tipHash, HeaderNonce: n.tip.GetNonce(), HeaderRound: n.tip.GetRound(),
		HeaderEpoch: n.tip.GetEpoch(), RootHash: root,
	}})
	args.HolderPriorChain = chain
	h := n.next(false)
	require.NoError(t, h.SetTimeStamp(20))
	clock, flags := qualHeaderTimeOwnerAndFlags(t)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
	args.HolderPriorFlags = flags
	args.RecipientProofTrieDepth = 5 // actual qualContainmentArgs native trie depth
	require.NoError(t, admission.SetHeaderTimeSource(qualClockSource(clock, fault)))

	open := func(native data.ChainHandler) *HeaderTimeContext {
		t.Helper()
		args.HolderPriorChain = native
		n.imp, err = NewFinalityImport(args)
		require.NoError(t, err)
		require.NoError(t, n.begin(h))
		ctx, err := clock.Begin(h)
		require.NoError(t, err)
		return ctx
	}
	close := func(ctx *HeaderTimeContext) {
		t.Helper()
		clock.End(ctx)
		n.imp.EndBlock(false)
		require.NoError(t, n.store.RevertToSnapshot(0))
	}
	assertObserved := func(ctx *HeaderTimeContext) {
		t.Helper()
		before, err := n.store.RootHash()
		require.NoError(t, err)
		journal := n.store.JournalLen()
		observation, err := n.imp.readPriorHolderFinal(ctx, key)
		require.NoError(t, err)
		require.Equal(t, root, observation.root)
		require.Equal(t, n.tipHash, observation.predecessor)
		require.Equal(t, encoded, observation.encoded)
		require.Equal(t, args.Hasher.Compute(string(encoded)), observation.commitment)
		// The ordinary detached prior-reader entry must observe the same
		// retained root and bytes, without making a current authority claim.
		detached, err := n.imp.holderPrior.read(ctx, key)
		require.NoError(t, err)
		require.Equal(t, observation.root, detached.root)
		require.Equal(t, observation.encoded, detached.encoded)
		require.Equal(t, observation.commitment, detached.commitment)

		missing, err := HolderDecisionKey(HolderEligibilityDecision, []byte(sp238SToken), holder)
		require.NoError(t, err)
		absent, err := n.imp.readPriorHolderFinal(ctx, missing)
		require.NoError(t, err)
		require.Equal(t, root, absent.root)
		require.Empty(t, absent.encoded)
		require.Empty(t, absent.commitment)
		after, err := n.store.RootHash()
		require.NoError(t, err)
		require.Equal(t, before, after)
		require.Equal(t, journal, n.store.JournalLen())
	}
	ctx := open(chain)
	require.NoError(t, admission.BindLocalFinalityAndNativeHolderPolicy(n.imp, writer, 0, 0))
	assertObserved(ctx)
	// The actual native profile class refuses independently missing current
	// proof, even after its exact local lineage read has succeeded.
	require.ErrorIs(t, n.imp.verifyCurrentFinalProfile(ctx, codec, holder, 0), ErrHolderDecisionAdmission)
	fault.at = "main unavailable"
	require.ErrorIs(t, n.imp.verifyCurrentFinalProfile(ctx, codec, holder, 0), errF2PriorUnavailable)
	// Both the existing native retained-profile and the independent first
	// profile writer guards refuse ordinary historical service unavailability.
	for _, address := range [][]byte{holder, another} {
		req := HolderDecisionRequest{Class: HolderEligibilityDecision, Token: []byte(sp238SToken), Holder: address, CEBEpoch: 1, Version: 1}
		view := HolderDecisionView{Class: req.Class, Token: req.Token, Holder: req.Holder, CEBEpoch: req.CEBEpoch, Version: req.Version}
		require.Error(t, writer.VerifyHolderDecisionAccount(view, f2ProfileDecisionBody(t, codec, req, 0, true)))
	}
	fault.at = ""
	digest := args.Hasher.Compute(string(encoded))
	require.NoError(t, n.imp.verifyCurrentHolderLineage(ctx, key, encoded, digest))
	checkClearance := func() {
		t.Helper()
		before, journal := qualSP224State(t, n.store)
		prior, e := n.imp.currentHolderLineage(ctx, crimeKey, crimeRaw, crimeDigest)
		require.NoError(t, e)
		require.Equal(t, root, prior.root)
		require.Equal(t, n.tipHash, prior.predecessor)
		require.Equal(t, crimeRaw, prior.encoded)
		require.Equal(t, crimeDigest, prior.commitment)
		// The structural D1 bit is not canonical/effective clearance.
		decoded, e := codec.decisionEnvelope(req.Class, req.Token, req.Holder, crimeRaw)
		require.NoError(t, e)
		require.True(t, decoded.financialCrime.cleared)
		require.False(t, decoded.financialCrime.canonicalFinal)
		got, e := admission.readCurrentFinalDecision(n.imp, ctx, req.Class, req.Token, req.Holder, 1)
		require.ErrorIs(t, e, ErrHolderDecisionAdmission)
		require.False(t, got.financialCrime.canonicalFinal)
		require.Empty(t, got.finalHeadDigest)
		// The original current supply consumer uses the same typed D1
		// native owner; lack of current authority is still a refusal.
		require.ErrorIs(t, admission.verifyCurrentNativeHolderClearance(ctx, req.Token, req.Holder, 1, ceb.hash), ErrHolderDecisionAdmission)
		require.ErrorIs(t, admission.verifyCurrentNativeHolderClearance(ctx, req.Token, req.Holder, 1, nil), ErrHolderDecisionAdmission)
		require.ErrorIs(t, admission.verifyCurrentNativeHolderClearance(ctx, req.Token, req.Holder, 0, ceb.hash), ErrHolderDecisionAdmission)
		require.ErrorIs(t, admission.verifyCurrentNativeHolderClearance(nil, req.Token, req.Holder, 1, ceb.hash), ErrHolderDecisionAdmission)
		require.ErrorIs(t, (*HolderDecisionAdmission)(nil).verifyCurrentNativeHolderClearance(ctx, req.Token, req.Holder, 1, ceb.hash), ErrHolderDecisionAdmission)
		after, afterJournal := qualSP224State(t, n.store)
		require.Equal(t, before, after)
		require.Equal(t, journal, afterJournal)
	}
	checkClearance()
	t.Run("registered current reader requires retained original association", func(t *testing.T) {
		actual := n.imp.args.Source
		calls := 0
		unavailable := &f2RetainedAssociationUnavailable{FinalityEvidenceSource: actual,
			observe: func(header *HeaderTimeContext, key []byte, head NativeHolderCanonicalHead, parent, selected []byte) {
				calls++
				require.Equal(t, ctx, header)
				require.Equal(t, crimeKey, key)
				require.Equal(t, crimeDigest, head.Commitment)
				require.Equal(t, n.tipHash, head.Origin)
				require.Equal(t, n.tipHash, parent)
				require.Equal(t, root, selected)
			}}
		n.imp.args.Source = unavailable
		defer func() { n.imp.args.Source = actual }()
		before, journal := qualSP224State(t, n.store)
		got, e := admission.readCurrentFinalDecision(n.imp, ctx, req.Class, req.Token, req.Holder, 1)
		// Revision 3 (R1 admission): a decision head is read from committed
		// current state, not from retained history. This fixture's head has
		// no revision-3 record (it predates it): a deterministic refusal
		// under transition option (i), identical on every node, never a
		// node-local stop; the history source is not consulted.
		require.ErrorIs(t, e, ErrHolderDecisionAdmission)
		require.NotErrorIs(t, e, vm.ErrDRWAExecution)
		require.False(t, got.financialCrime.canonicalFinal)
		require.Empty(t, got.finalHeadDigest)
		require.Zero(t, calls)
		// A completed read with no association is distinct from an
		// unavailable reader; neither establishes canonicality.
		unavailable.incomplete = true
		got, e = admission.readCurrentFinalDecision(n.imp, ctx, req.Class, req.Token, req.Holder, 1)
		require.ErrorIs(t, e, ErrHolderDecisionAdmission)
		require.False(t, got.financialCrime.canonicalFinal)
		require.Empty(t, got.finalHeadDigest)
		require.Zero(t, calls)
		after, afterJournal := qualSP224State(t, n.store)
		require.Equal(t, before, after)
		require.Equal(t, journal, afterJournal)
	})
	// Local native read-only errors return no observation. A normal
	// serialization service outage and unavailable stored record do not
	// grant canonicality or mutate the native state.
	rootBeforeError, journalBeforeError := qualSP224State(t, n.store)
	_, e := n.imp.holderPrior.readMode(ctx, incompleteKey, true)
	require.Error(t, e)
	serializer := n.imp.holderPrior.codec.marshaller
	serializerFault := &f2CovMarshalFault{Marshalizer: serializer, failAt: 1, err: errF2PriorUnavailable}
	n.imp.holderPrior.codec.marshaller = serializerFault
	failed, e := n.imp.holderPrior.readMode(ctx, crimeKey, true)
	require.ErrorIs(t, e, errF2PriorUnavailable)
	require.Equal(t, 1, serializerFault.calls)
	require.Empty(t, failed)
	n.imp.holderPrior.codec.marshaller = serializer
	rootAfterError, journalAfterError := qualSP224State(t, n.store)
	require.Equal(t, rootBeforeError, rootAfterError)
	require.Equal(t, journalBeforeError, journalAfterError)
	fault.at = "main unavailable"
	got, e := admission.readCurrentFinalDecision(n.imp, ctx, req.Class, req.Token, req.Holder, 1)
	require.ErrorIs(t, e, errF2PriorUnavailable)
	require.False(t, got.financialCrime.canonicalFinal)
	require.ErrorIs(t, admission.verifyCurrentNativeHolderClearance(ctx, req.Token, req.Holder, 1, ceb.hash), errF2PriorUnavailable)
	fault.at = ""
	underlying := fault.AccountsAdapter
	fault.AccountsAdapter = &f2InitialStorageFault{AccountsAdapter: underlying}
	got, e = admission.readCurrentFinalDecision(n.imp, ctx, req.Class, req.Token, req.Holder, 1)
	require.ErrorContains(t, e, "getNodeFromDB error: "+errF2PriorUnavailable.Error()+" for key ")
	require.False(t, got.financialCrime.canonicalFinal)
	fault.AccountsAdapter = underlying
	// A different ordinary selected native parent with the same committed
	// root must invalidate the active binding; no storage error is required.
	alternate := n.tip.ShallowClone()
	require.NoError(t, alternate.SetTimeStamp(9))
	alternateHash := n.hash(alternate)
	chain.SetLastExecutionInfo(alternate, &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: alternateHash, HeaderNonce: alternate.GetNonce(), HeaderRound: alternate.GetRound(),
		HeaderEpoch: alternate.GetEpoch(), RootHash: root,
	}})
	got, e = admission.readCurrentFinalDecision(n.imp, ctx, req.Class, req.Token, req.Holder, 1)
	require.ErrorIs(t, e, ErrFinalityImport)
	require.False(t, got.financialCrime.canonicalFinal)
	require.ErrorIs(t, admission.verifyCurrentNativeHolderClearance(ctx, req.Token, req.Holder, 1, ceb.hash), ErrFinalityImport)
	chain.SetLastExecutionInfo(n.tip, &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: n.tipHash, HeaderNonce: n.tip.GetNonce(), HeaderRound: n.tip.GetRound(),
		HeaderEpoch: n.tip.GetEpoch(), RootHash: root,
	}})
	checkClearance()
	require.Error(t, n.imp.verifyCurrentHolderLineage(ctx, key, nil, nil))
	require.Error(t, n.imp.verifyCurrentHolderLineage(ctx, key, encoded, nil))
	anotherKey, e := codec.profileKey(another)
	require.NoError(t, e)
	require.Error(t, n.imp.verifyCurrentHolderLineage(ctx, anotherKey, encoded, digest))
	// Detached read-only candidates cannot jump the native retained
	// version or replace the absent first version. No candidate is staged.
	for _, candidate := range []pendingFinalCandidate{
		{key: anotherKey, version: 2, body: body, origin: n.tipHash},
		{key: key, version: 3, predecessor: digest, body: body, origin: n.tipHash},
	} {
		raw, e := records.encode(candidate)
		require.NoError(t, e)
		before, at := qualSP224State(t, n.store)
		require.ErrorIs(t, n.imp.verifyCurrentHolderLineage(ctx, candidate.key, raw, args.Hasher.Compute(string(raw))), ErrHolderDecisionAdmission)
		after, journal := qualSP224State(t, n.store)
		require.Equal(t, before, after)
		require.Equal(t, at, journal)
	}
	require.False(t, n.imp.holderPrior.matchedPromotion(nil, key, nil, nil, nil))
	require.False(t, n.imp.holderPrior.matchedPromotion(ctx, key, nil, nil, nil))
	ordinary := &holderPriorContext{}
	ordinary.retainPromotions([]*vmcommon.VMOutput{nil, {Logs: []*vmcommon.LogEntry{nil, {Identifier: []byte("ordinary")}}}})
	require.Empty(t, ordinary.promotions)
	for _, stage := range []string{"main unavailable", "main absent", "main root unavailable", "system read unavailable",
		"child unavailable", "child absent", "child root unavailable", "child read unavailable"} {
		t.Run(stage, func(t *testing.T) {
			fault.at = stage
			before, journal := qualSP224State(t, n.store)
			_, err := n.imp.readPriorHolderFinal(ctx, key)
			require.Error(t, err)
			after, afterJournal := qualSP224State(t, n.store)
			require.Equal(t, before, after)
			require.Equal(t, journal, afterJournal)
			fault.at = ""
		})
	}
	activationErr = errF2PriorUnavailable
	_, err = n.imp.readPriorHolderFinal(ctx, key)
	require.ErrorIs(t, err, activationErr)
	activationErr = nil
	_, err = n.imp.readPriorHolderFinal(ctx, []byte("ordinary-not-holder-key"))
	require.Error(t, err)
	_, err = (*FinalityImport)(nil).readPriorHolderFinal(ctx, key)
	require.Error(t, err)

	// A separate ordinary write in the current execution must neither affect
	// the previously selected root nor be rolled back by the read.
	qualRecordPut(t, n.store, []byte(core.ProtectedKeyPrefix+"DRWA@known-prior-fixture"), []byte("current"))
	require.Positive(t, n.store.JournalLen())
	assertObserved(ctx)
	clock.End(ctx)
	_, err = n.imp.readPriorHolderFinal(ctx, key)
	require.Error(t, err)
	close(ctx)
	_, err = n.imp.readPriorHolderFinal(ctx, key)
	require.Error(t, err)

	// Reconstruct the importer with the unchanged real native chain/store.
	ctx = open(chain)
	assertObserved(ctx)
	// The independently reconstructed importer resolves the same D1
	// detached native head without reusing a prior observation.
	prior, err := n.imp.currentHolderLineage(ctx, crimeKey, crimeRaw, crimeDigest)
	require.NoError(t, err)
	require.Equal(t, crimeRaw, prior.encoded)
	require.Equal(t, root, prior.root)
	close(ctx)

	ctx = open(nil)
	_, err = n.imp.readPriorHolderFinal(ctx, key)
	require.Error(t, err)
	require.Error(t, n.imp.verifyCurrentHolderLineage(ctx, key, encoded, digest))
	close(ctx)
	// The normal native header/root service without its execution result
	// cannot establish an authenticated selected prior execution.
	noResult, err := blockchain.NewBlockChain(&mock.AppStatusHandlerStub{})
	require.NoError(t, err)
	noResult.SetLastExecutedBlockHeaderAndRootHash(n.tip, n.tipHash, root)
	ctx = open(noResult)
	_, err = n.imp.readPriorHolderFinal(ctx, key)
	require.Error(t, err)
	close(ctx)
	args.HolderPriorChain = chain
	reader := newHolderPriorReader(args)
	require.NotNil(t, reader)
	// A read of the wrong selected native execution identity is unavailable.
	otherCurrent := n.next(false)
	require.NoError(t, otherCurrent.SetTimeStamp(21))
	unavailable, captureErr := reader.capture(h, n.hash(otherCurrent))
	require.NoError(t, captureErr)
	require.Nil(t, unavailable)
	// Two otherwise valid native header views with inconsistent selected
	// predecessor identity are an unavailable observation.
	otherPrior := n.tip.ShallowClone()
	require.NoError(t, otherPrior.SetTimeStamp(9))
	otherHash := n.hash(otherPrior)
	otherExecution := h.ShallowClone()
	require.NoError(t, otherExecution.SetPrevHash(otherHash))
	inconsistent, err := blockchain.NewBlockChain(&mock.AppStatusHandlerStub{})
	require.NoError(t, err)
	inconsistent.SetLastExecutedBlockHeaderAndRootHash(n.tip, otherHash, root)
	inconsistentArgs := args
	inconsistentArgs.HolderPriorChain = inconsistent
	unavailable, captureErr = newHolderPriorReader(inconsistentArgs).capture(otherExecution, n.hash(otherExecution))
	require.NoError(t, captureErr)
	require.Nil(t, unavailable)
	require.False(t, reader.matchedPromotion(ctx, key, nil, nil, nil))
	withoutProfile := args
	withoutProfile.Classes = map[string]FinalityRecordClass{HolderDecisionKeyPrefix: writer.decision}
	require.Nil(t, newHolderPriorReader(withoutProfile))
	withoutDecision := args
	withoutDecision.Classes = map[string]FinalityRecordClass{holderProfileKeyPrefix: writer.profile}
	require.Nil(t, newHolderPriorReader(withoutDecision))
	invalidBounds := args
	invalidBounds.MaxRecordBytes = 0
	require.Nil(t, newHolderPriorReader(invalidBounds))

	// A committed native account change without a matching selected execution
	// result provides no eligible prior observation.
	qualRecordPut(t, n.store, []byte(core.ProtectedKeyPrefix+"DRWA@known-prior-fixture"), []byte("committed"))
	newRoot, err := n.store.Commit()
	require.NoError(t, err)
	require.NotEqual(t, root, newRoot)
	ctx = open(chain)
	_, err = n.imp.readPriorHolderFinal(ctx, key)
	require.Error(t, err)
	close(ctx)
}

// No native system-account data root is unavailable rather than logical
// non-membership. Both cases use the real native AccountsDB and chain.
func TestQualF2HolderNativePriorSystemInventoryUnavailable(t *testing.T) {
	for _, system := range []bool{false, true} {
		label := "missing system account"
		if system {
			label = "system has no child trie"
		}
		t.Run(label, func(t *testing.T) {
			n := newSP222Node(t, 0, system)
			args := n.imp.args
			args.Accounts = n.store
			args.Activation = func(uint32, uint64) error { return nil }
			a, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{
				Accounts: n.store, Marshaller: args.Marshaller, Hasher: args.Hasher,
				Coordinator: sp238SCoordinator(t, 0), RecordBytes: 4096,
				Dependencies: sp238Gate(t, n.store), Setup: &SetupShard{},
			})
			require.NoError(t, err)
			writer, err := NewHolderNativeWriter(a)
			require.NoError(t, err)
			args.Classes = writer.FinalityClasses()
			chain, err := blockchain.NewBlockChain(&mock.AppStatusHandlerStub{})
			require.NoError(t, err)
			root, err := n.store.RootHash()
			require.NoError(t, err)
			chain.SetLastExecutionInfo(n.tip, &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
				HeaderHash: n.tipHash, HeaderNonce: n.tip.GetNonce(), HeaderRound: n.tip.GetRound(),
				HeaderEpoch: n.tip.GetEpoch(), RootHash: root,
			}})
			clock, flags := qualHeaderTimeOwnerAndFlags(t)
			flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
			args.HolderPriorChain, args.HolderPriorFlags = chain, flags
			n.imp, err = NewFinalityImport(args)
			require.NoError(t, err)
			h := n.next(false)
			require.NoError(t, h.SetTimeStamp(20))
			require.NoError(t, n.begin(h))
			defer n.imp.EndBlock(false)
			ctx, err := clock.Begin(h)
			require.NoError(t, err)
			defer clock.End(ctx)
			codec, err := newHolderRecordCodec(a.codec, 2048)
			require.NoError(t, err)
			key, err := codec.profileKey(sp241SHolder(t, 0))
			require.NoError(t, err)
			before, journal := qualSP224State(t, n.store)
			got, err := n.imp.readPriorHolderFinal(ctx, key)
			require.Error(t, err)
			require.Empty(t, got.root)
			require.Empty(t, got.commitment)
			after, afterJournal := qualSP224State(t, n.store)
			require.Equal(t, before, after)
			require.Equal(t, journal, afterJournal)
		})
	}
}

// Complete native DATA observation over two ordinary persisted trie layouts.
// Both fixtures contain only their normal known inventory, not holder
// authority, an accepted first-use proof or a promotable record.
func TestQualF2NativeHolderPriorPhysicalNonmembershipLayouts(t *testing.T) {
	for _, auto := range []bool{false, true} {
		name := "legacy"
		if auto {
			name = "autoBalanced"
		}
		t.Run(name, func(t *testing.T) {
			args := qualReaderArgs(auto)
			db := qualGenesisAccountsFromArgs(t, args)
			account, err := db.LoadAccount(core.SystemAccountAddress)
			require.NoError(t, err)
			inventory := []byte("ordinary retained native inventory")
			require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(inventory, []byte("known fixture")))
			require.NoError(t, db.SaveAccount(account))
			root, err := db.Commit()
			require.NoError(t, err)
			codec, err := newRegistrationRecords(db, args.Marshaller, args.Hasher, 4096)
			require.NoError(t, err)
			r := &holderPriorReader{codec: codec, flags: args.EnableEpochsHandler, trieDepth: 5}
			records := &pendingFinalRecords{codec: codec}
			logical, err := HolderDecisionKey(HolderEligibilityDecision, []byte(sp238SToken), sp241SHolder(t, 0))
			require.NoError(t, err)
			journal := db.JournalLen()
			require.NoError(t, r.withNativeSystemTrie(root, true, func(tracker state.DataTrieTracker) error {
				// Normal known inventory is present, so this observation
				// cannot describe that item as absent.
				require.ErrorIs(t, r.requireNativeHolderItemNonmembership(tracker, inventory), ErrHolderDecisionAdmission)
				for _, kind := range []string{"final", "pending"} {
					key, e := records.key(kind, logical)
					require.NoError(t, e)
					require.NoError(t, r.requireNativeHolderItemNonmembership(tracker, key))
					// Ordinary detached-reader unavailability is never
					// equivalent to authenticated empty state. Only this
					// private detached tracker is temporarily disconnected.
					child := tracker.DataTrie().(common.Trie)
					tracker.SetDataTrie(nil)
					require.ErrorIs(t, r.requireNativeHolderItemNonmembership(tracker, key), ErrHolderDecisionAdmission)
					tracker.SetDataTrie(&f2NativePhysicalReadUnavailable{Trie: child})
					require.ErrorIs(t, r.requireNativeHolderItemNonmembership(tracker, key), errF2PriorUnavailable)
					tracker.SetDataTrie(child)
					require.NoError(t, r.requireNativeHolderItemNonmembership(tracker, key))
				}
				return nil
			}))
			after, err := db.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			require.Equal(t, journal, db.JournalLen())
		})
	}
}

// The existing retained native child remains intact; only its ordinary
// detached physical data read is unavailable during this test.
type f2NativePhysicalReadUnavailable struct{ common.Trie }

func (*f2NativePhysicalReadUnavailable) Get([]byte) ([]byte, uint32, error) {
	return nil, 0, errF2PriorUnavailable
}
