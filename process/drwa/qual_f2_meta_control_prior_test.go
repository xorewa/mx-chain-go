package drwa

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/mock"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/disabled"
	"github.com/multiversx/mx-chain-go/state/trackableDataTrie"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// A locally generated, labelled deployment-integrity fixture only, not
// the independent accepted-genesis/currentness delivery channel.
func f2InitialDeploymentFixture(t *testing.T, args ArgsFinalityImport, genesis *block.MetaBlock, chainID []byte) *DeploymentIdentity {
	t.Helper()
	header, err := args.Marshaller.Marshal(genesis)
	require.NoError(t, err)
	hash := args.Hasher.Compute(string(header))
	domain, err := common.ComputeDRWANetworkDomain(chainID, hash, args.Hasher)
	require.NoError(t, err)
	raw := qualRecordFrame([]byte(deploymentIdentityTag), chainID, binary.BigEndian.AppendUint32(nil, genesis.Epoch), header, hash, domain)
	pin := sha256.Sum256(raw)
	deployment, err := DecodeDeploymentIdentity(raw, pin[:], chainID, genesis.Epoch,
		DeploymentIdentityBounds{Bytes: 4096, ChainIDBytes: 64, HeaderBytes: 2048}, args.Marshaller, args.Hasher)
	require.NoError(t, err)
	return deployment
}

// These ordinary unavailable-history controls never return successful
// INITIAL evidence, never supply a root, and cannot admit any transition.
type f2InitialHistoryUnavailable struct {
	FinalityEvidenceSource
	binding          NativeInitialPlaneBinding
	calls            int
	canonicalBinding NativeInitialPlaneBinding
	canonicalCalls   int
	canonicalErr     error
}

func (s *f2InitialHistoryUnavailable) RetainNativeRecord(dataRetriever.UnitType, uint32, uint32, []byte, []byte, ...[]byte) error {
	return errF2PriorUnavailable
}
func (s *f2InitialHistoryUnavailable) ReleaseNativeRecord(dataRetriever.UnitType, []byte, []byte) error {
	return errF2PriorUnavailable
}

// This labelled sequencing component cannot establish INITIAL: even when
// its canonical prerequisite is available, the independent history refuses.
func (s *f2InitialHistoryUnavailable) VerifyNativeInitialCanonicalHistory(binding NativeInitialPlaneBinding) error {
	s.canonicalCalls++
	s.canonicalBinding = binding
	return s.canonicalErr
}

func (s *f2InitialHistoryUnavailable) VerifyNativeInitialPlaneHistory(binding NativeInitialPlaneBinding) error {
	s.calls++
	s.binding = binding
	return errF2PriorUnavailable
}

// Test-scoped NativeInitialPlaneSelectedStateSource. Its only read is
// the already persisted genesis data of the ordinary fixture. Neither
// the callback nor this unavailable source establishes selected history.
type r41InitialSelectedStateUnavailable struct {
	*f2InitialHistoryUnavailable
	genesisRoot []byte
	reads       int
}

func (s *r41InitialSelectedStateUnavailable) VerifyNativeInitialSelectedState(_ NativeInitialPlaneBinding, verify func([]byte, bool) error) error {
	s.reads++
	if err := verify(bytes.Clone(s.genesisRoot), true); err != nil {
		return err
	}
	return errF2PriorUnavailable
}

// Ordinary native reorganization of the actual chain owner between its
// two selected-parent observations, not a fabricated proof/source result.
type f2InitialReorgDuringRead struct {
	holderPriorChain
	switchTip func()
	reads     int
}

func (r *f2InitialReorgDuringRead) GetLastExecutedBlockHeaderAndInfo() (data.HeaderHandler, []byte, []byte) {
	r.reads++
	if r.reads == 2 {
		r.switchTip()
	}
	return r.holderPriorChain.GetLastExecutedBlockHeaderAndInfo()
}

// Actual detached trie available, but its independently read-only native
// content-addressed storage service is unavailable. These controls only
// return ordinary errors; never substitute node bytes or a proof.
type f2InitialStorageFault struct {
	state.AccountsAdapter
	noStorage bool
}

func (f *f2InitialStorageFault) GetTrie(root []byte) (common.Trie, error) {
	t, err := f.AccountsAdapter.GetTrie(root)
	if err != nil {
		return nil, err
	}
	return &f2InitialStorageFaultTrie{Trie: t, noStorage: f.noStorage}, nil
}

type f2InitialStorageFaultTrie struct {
	common.Trie
	noStorage bool
}

func (t *f2InitialStorageFaultTrie) GetStorageManager() common.StorageManager {
	if t.noStorage {
		return nil
	}
	return &f2InitialStorageUnavailable{StorageManager: t.Trie.GetStorageManager()}
}

type f2InitialStorageUnavailable struct {
	common.StorageManager
}

func (s *f2InitialStorageUnavailable) Get([]byte) ([]byte, error) {
	return nil, errF2PriorUnavailable
}

// The ordinary direct detached trie read can become unavailable after
// the prior successful logical lookup. All other data reads are delegated.
type r41PhysicalReadUnavailable struct {
	common.Trie
	calls int
}

func (s *r41PhysicalReadUnavailable) Get([]byte) ([]byte, uint32, error) {
	s.calls++
	return nil, 0, errF2PriorUnavailable
}

// Normal committed genesis DATA read, not a runtime plane predicate. The
// test exercises the actual native metachain execution parent and detached
// state after reconstruction, while its existing R1 owner remains separate.
func TestQualF2MetaControlPriorNativeObservation(t *testing.T) {
	var unavailable *FinalityImport
	_, unavailableErr := unavailable.observePriorMetaControlPlane(nil)
	require.ErrorIs(t, unavailableErr, ErrFinalityImport)
	_, unavailableErr = unavailable.observePriorNativePlaneHead(nil)
	require.ErrorIs(t, unavailableErr, ErrFinalityImport)
	_, unavailableErr = (&FinalityImport{}).observePriorNativePlaneHead(nil)
	require.ErrorIs(t, unavailableErr, ErrFinalityImport)
	_, unavailableErr = unavailable.observePriorMetaInitialData(nil)
	require.ErrorIs(t, unavailableErr, ErrFinalityImport)
	n := newSP222Node(t, core.MetachainShardId, false)
	cfg, backing := qualContainmentArgs(t)
	db, err := state.NewAccountsDB(cfg)
	require.NoError(t, err)
	n.store = &qualNativeStore{AccountsAdapter: db, backing: backing}
	boundary, err := NewRollbackContainment(n.store)
	require.NoError(t, err)
	initial := qualDRWADevelopmentMinimumGenesis(t)
	protected := &protectedState{accounts: n.store}
	require.NoError(t, boundary.Execute(func() (*vmcommon.VMOutput, error) {
		return nil, protected.provisionMinimumGenesis(initial)
	}))
	genesisRoot, err := n.store.Commit()
	require.NoError(t, err)
	// A separate ordinary fixture item distinguishes the actual retained
	// genesis root from the later selected native execution-parent root.
	qualRecordPut(t, n.store, []byte("f2-initial-data-fixture"), []byte("later"))
	root, err := n.store.Commit()
	require.NoError(t, err)
	require.NotEqual(t, genesisRoot, root)
	n.store = qualSP224Reopen(t, n.store)
	args := n.imp.args
	args.Accounts = n.store
	var activationErr error
	args.Activation = func(uint32, uint64) error { return activationErr }
	args.MetaLinkEntries = 5
	require.Nil(t, newHolderPriorReader(args))
	require.Nil(t, newMetaControlPriorReader(args))
	ordinary := args
	ordinary.SelfShardID = 0
	require.Nil(t, newMetaControlPriorReader(ordinary))
	chain, err := blockchain.NewMetaChain(&mock.AppStatusHandlerStub{})
	require.NoError(t, err)
	genesis := &block.MetaBlock{Nonce: 0, RootHash: genesisRoot}
	require.NoError(t, chain.SetGenesisHeader(genesis))
	genesisHash, err := core.CalculateHash(args.Marshaller, args.Hasher, genesis)
	require.NoError(t, err)
	chain.SetGenesisHeaderHash(genesisHash)
	chainID := []byte("fixture-chain")
	domain, err := common.ComputeDRWANetworkDomain(chainID, genesisHash, args.Hasher)
	require.NoError(t, err)
	sourceDomain := append([]byte(nil), domain...)
	deployment := f2InitialDeploymentFixture(t, args, genesis, chainID)
	deploymentSource := deployment
	args.InitialPlaneDeploymentIdentity = func() *DeploymentIdentity { return deploymentSource }
	args.MetaControlInitial = &ArgsMetaControlInitial{Minimum: config.DRWAMinimumGenesis{
		ProfileDigest: initial.profileDigest, ReleaseDigest: initial.releaseDigest,
		MaxEverTokens: initial.maxEverTokens, RegistryProofBytes: initial.registryProofBytes,
	}, DomainSource: func() []byte { return sourceDomain }, ChainID: chainID}

	chain.SetLastExecutionInfo(n.metaTip, &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{
		BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: n.metaHsh, HeaderNonce: n.metaTip.GetNonce(),
			HeaderRound: n.metaTip.GetRound(), HeaderEpoch: n.metaTip.GetEpoch(), RootHash: root},
	}})
	clock, flags := qualHeaderTimeOwnerAndFlags(t)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
	args.MetaControlPriorChain, args.MetaControlPriorFlags = chain, flags
	args.RecipientProofTrieDepth = 5
	n.imp, err = NewFinalityImport(args)
	require.NoError(t, err)
	require.NotNil(t, n.imp.metaControlPrior)
	require.NotNil(t, n.imp.metaControlInitial)
	require.NotNil(t, n.imp.metaLink)
	require.Nil(t, n.imp.holderPrior)
	classification, err := NewMetaClassification(ArgsMetaClassification{Accounts: n.store,
		PeerAccounts: qualGenesisAccounts(t, false), Coordinator: qualRegistrationCoordinator()})
	require.NoError(t, err)
	other := newSP222Node(t, core.MetachainShardId, false)
	require.ErrorIs(t, classification.BindNativeMetaInitialPlane(other.imp), ErrInvalidRegistryRegistration)
	require.NoError(t, classification.BindNativeMetaInitialPlane(n.imp))
	require.ErrorIs(t, classification.BindNativeMetaInitialPlane(n.imp), ErrInvalidRegistryRegistration)
	_, err = n.imp.observePriorMetaControlPlane(nil)
	require.Error(t, err)
	h := n.next(false)
	require.NoError(t, h.SetTimeStamp(20))
	require.NoError(t, n.begin(h))
	ctx, err := clock.Begin(h)
	require.NoError(t, err)
	before, journal := qualSP224State(t, n.store)
	view, err := n.imp.observePriorMetaControlPlane(ctx)
	require.NoError(t, err)
	require.Equal(t, n.metaHsh, view.predecessor)
	require.Equal(t, root, view.root)
	expected := append(append([]byte("NORMAL"), make([]byte, 8)...), initial.releaseDigest[:]...)
	require.Equal(t, expected, view.encoded)
	require.Equal(t, args.Hasher.Compute(string(expected)), view.commitment)
	data, err := n.imp.observePriorMetaInitialData(ctx)
	require.NoError(t, err)
	require.Equal(t, initial, data.minimum)
	require.Equal(t, domain, data.domain)
	require.Equal(t, genesisHash, data.genesisHash)
	require.Equal(t, genesisRoot, data.genesisRoot)
	require.Equal(t, root, data.prior.root)
	require.Equal(t, n.metaHsh, data.prior.predecessor)
	// Owner201's exact new runtime location is absent at this actual selected
	// root. This local observation conveys no INITIAL or history proof.
	runtime, err := n.imp.observePriorNativePlaneHead(ctx)
	require.NoError(t, err)
	require.Equal(t, root, runtime.root)
	require.Equal(t, n.metaHsh, runtime.predecessor)
	require.Empty(t, runtime.encoded)
	require.Empty(t, runtime.commitment)

	// The combined currentness consumer validates the selected native
	// predecessor, independently reopens actual genesis and exact current
	// nonmembership, but cannot authorize INITIAL without the real history
	// owner. This fixture is only native DATA, never an appointment or proof.
	candidate, err := n.imp.nativeInitialCandidate(ctx)
	require.NoError(t, err)
	_, err = n.imp.nativeInitialCandidate(nil)
	require.ErrorIs(t, err, ErrFinalityImport)
	_, err = (*FinalityImport)(nil).nativeInitialCandidate(ctx)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Equal(t, core.MetachainShardId, candidate.Shard)
	identity, _ := ctx.HeaderIdentity()
	require.Equal(t, identity, candidate.Executing)
	require.Equal(t, root, candidate.Root)
	require.Equal(t, n.metaHsh, candidate.Predecessor)
	require.Equal(t, domain, candidate.Domain)
	require.Equal(t, genesisHash, candidate.GenesisHash)
	require.Equal(t, genesisRoot, candidate.GenesisRoot)
	require.Equal(t, view.commitment, candidate.InitialCommitment)
	bound, err := n.imp.bindInitialDeployment(candidate)
	require.NoError(t, err)
	require.True(t, bound.equal(candidate))
	// This is detached meta DATA only. A real reopened AccountsDB is
	// required even for the callback, and an absent canonical native
	// selected-history supplier remains unavailable after protection.
	var noImporter *FinalityImport
	require.Nil(t, noImporter.NativeInitialMetaHistoryData(args.Source))
	require.Nil(t, other.imp.NativeInitialMetaHistoryData(args.Source))
	require.Nil(t, n.imp.NativeInitialMetaHistoryData(nil))
	metaData := n.imp.NativeInitialMetaHistoryData(args.Source)
	require.NotNil(t, metaData)
	require.ErrorIs(t, metaData(candidate), ErrFinalityImport)
	detachedArgs := args
	detachedConfig, _ := qualContainmentArgs(t, n.store.backing)
	detachedDB, e := state.NewAccountsDB(detachedConfig)
	require.NoError(t, e)
	require.NoError(t, detachedDB.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	detachedArgs.Accounts = detachedDB
	detached, e := NewFinalityImport(detachedArgs)
	require.NoError(t, e)
	require.NoError(t, detachedDB.EnforceDRWANetworkPlaneHead())
	metaData = detached.NativeInitialMetaHistoryData(args.Source)
	require.NotNil(t, metaData)
	require.ErrorIs(t, metaData(candidate), ErrFinalityImport, "data and live protection alone do not establish selected history")
	require.NoError(t, detached.verifyNativeInitialProtection())
	// A detached callback cannot accept a different shard or a missing
	// retained deployment observation. The original selected-state
	// supplier remains mandatory even when the native genesis read passes.
	differentShard := candidate.clone()
	differentShard.Shard = 0
	require.ErrorIs(t, metaData(differentShard), ErrFinalityImport)
	require.ErrorIs(t, detached.verifyNativeInitialSelectedState(nil, differentShard), ErrFinalityImport)
	missingCommitment := candidate.clone()
	missingCommitment.InitialCommitment = nil
	require.ErrorIs(t, metaData(missingCommitment), ErrFinalityImport)
	// An independent deployment/configuration read can become unavailable
	// while the detached inventory reader still has its original store.
	mismatchedGenesis := candidate.clone()
	mismatchedGenesis.GenesisHash = nil
	require.ErrorIs(t, metaData(mismatchedGenesis), ErrFinalityImport)
	sourceDomain = nil
	require.ErrorIs(t, metaData(candidate), ErrFinalityImport)
	sourceDomain = bytes.Clone(domain)
	// Construct a separate read-only fixture with a different valid local
	// minimum configuration. Its original stored inventory is unchanged.
	otherMinimumArgs := detachedArgs
	otherMinimum := *detachedArgs.MetaControlInitial
	otherMinimum.Minimum.MaxEverTokens++
	otherMinimumArgs.MetaControlInitial = &otherMinimum
	otherMinimumOwner, e := NewFinalityImport(otherMinimumArgs)
	require.NoError(t, e)
	otherMinimumData := otherMinimumOwner.NativeInitialMetaHistoryData(args.Source)
	require.NotNil(t, otherMinimumData)
	require.ErrorIs(t, otherMinimumData(candidate), ErrFinalityImport)
	// The concrete protected AccountsDB is unchanged, including its
	// actual persisted genesis. Interrupt only the reader's detached
	// historical storage service; it cannot accept unavailable inventory.
	independentAccounts := detached.metaControlPrior.codec.state.accounts
	countHistory := &r41SequentialHistoryStorage{}
	detached.metaControlPrior.codec.state.accounts = &r41SequentialHistoryAccounts{AccountsAdapter: independentAccounts, fault: countHistory}
	require.ErrorIs(t, metaData(candidate), ErrFinalityImport)
	detached.metaControlPrior.codec.state.accounts = independentAccounts
	require.Positive(t, countHistory.reads)
	require.Less(t, countHistory.reads, 512)
	genesisReadRoot, genesisReadJournal := qualSP224State(t, detachedDB)
	for at := 1; at <= countHistory.reads; at++ {
		fault := &r41SequentialHistoryStorage{failAt: at}
		detached.metaControlPrior.codec.state.accounts = &r41SequentialHistoryAccounts{AccountsAdapter: independentAccounts, fault: fault}
		e := metaData(candidate)
		detached.metaControlPrior.codec.state.accounts = independentAccounts
		require.Error(t, e)
		require.GreaterOrEqual(t, fault.reads, at)
		after, journal := qualSP224State(t, detachedDB)
		require.Equal(t, genesisReadRoot, after)
		require.Equal(t, genesisReadJournal, journal)
	}
	priorSource := detached.args.Source
	selectedUnavailable := &r41InitialSelectedStateUnavailable{
		f2InitialHistoryUnavailable: &f2InitialHistoryUnavailable{FinalityEvidenceSource: priorSource},
		genesisRoot:                 bytes.Clone(genesisRoot),
	}
	detached.args.Source = selectedUnavailable
	require.ErrorIs(t, detached.verifyNativeInitialSelectedState(nil, candidate), errF2PriorUnavailable)
	require.Equal(t, 1, selectedUnavailable.reads)
	detached.args.Source = priorSource

	// The bounded native deployment identity itself supplies no complete
	// history or applicability. Missing identity/source and a genuinely
	// conflicting retained genesis are each ordinary refusal.
	noIdentity := n.imp.args.InitialPlaneDeploymentIdentity
	n.imp.args.InitialPlaneDeploymentIdentity = nil
	_, err = n.imp.bindInitialDeployment(candidate)
	require.ErrorIs(t, err, ErrFinalityImport)
	n.imp.args.InitialPlaneDeploymentIdentity = noIdentity
	conflicting := candidate.clone()
	conflicting.GenesisRoot = bytes.Clone(root)
	_, err = n.imp.bindInitialDeployment(conflicting)
	require.ErrorIs(t, err, ErrFinalityImport)
	// A known metadata format alone cannot give a root of unsupported width.
	badRoot := f2InitialDeploymentFixture(t, args, &block.MetaBlock{Epoch: 1}, chainID)
	conflicting.Domain = badRoot.Domain()
	deploymentSource = badRoot
	_, err = n.imp.bindInitialDeployment(conflicting)
	require.ErrorIs(t, err, ErrFinalityImport)
	deploymentSource = deployment
	// The live startup identity is mandatory even with retained trie DATA.
	deploymentSource = nil
	_, err = n.imp.bindInitialDeployment(candidate)
	require.ErrorIs(t, err, ErrFinalityImport)
	deploymentSource = deployment
	require.ErrorIs(t, n.imp.VerifyNativeMetaInitialPlane(ctx), ErrFinalityImport)
	originalSource := n.imp.args.Source
	unavailableHistory := &f2InitialHistoryUnavailable{FinalityEvidenceSource: originalSource}
	// A full-history-shaped reader without the separate canonical owner
	// cannot be used, even for an unavailable-history component.
	n.imp.args.Source = struct {
		NativeInitialPlaneHistorySource
	}{unavailableHistory}
	require.ErrorIs(t, n.imp.VerifyNativeMetaInitialPlane(ctx), ErrFinalityImport)
	require.Zero(t, unavailableHistory.calls)
	require.Zero(t, unavailableHistory.canonicalCalls)
	n.imp.args.Source = unavailableHistory
	unavailableHistory.canonicalErr = errF2PriorUnavailable
	require.ErrorIs(t, n.imp.VerifyNativeMetaInitialPlane(ctx), errF2PriorUnavailable)
	require.Equal(t, 1, unavailableHistory.canonicalCalls)
	require.Zero(t, unavailableHistory.calls)
	require.True(t, candidate.equal(unavailableHistory.canonicalBinding))
	unavailableHistory.canonicalErr = nil
	require.ErrorIs(t, n.imp.VerifyNativeMetaInitialPlane(ctx), errF2PriorUnavailable)
	require.Equal(t, 2, unavailableHistory.canonicalCalls)
	require.Equal(t, 1, unavailableHistory.calls)
	require.True(t, candidate.equal(unavailableHistory.canonicalBinding))
	require.True(t, candidate.equal(unavailableHistory.binding))
	unavailableHistory.binding.GenesisRoot[0] ^= 1
	require.Equal(t, genesisRoot, candidate.GenesisRoot)
	n.imp.args.Source = originalSource
	// The original metachain classification lease uses this exact native
	// owner and evaluated header, not the historical NORMAL data just read.
	lease := &registrationNativeLease{candidate: classification.current, context: ctx}
	require.ErrorIs(t, lease.verifyNativeMetaInitialPlane(), ErrFinalityImport)
	require.ErrorIs(t, n.imp.VerifyNativeShardInitialPlane(ctx, HolderAppliedPlaneBinding{}), ErrFinalityImport)
	require.ErrorIs(t, unavailable.VerifyNativeMetaInitialPlane(ctx), ErrFinalityImport)
	require.ErrorIs(t, unavailable.VerifyNativeShardInitialPlane(ctx, HolderAppliedPlaneBinding{}), ErrFinalityImport)
	// A detached observation cannot mutate the native stored identity.
	copied := candidate.clone()
	require.True(t, candidate.equal(copied))
	copied.GenesisRoot[0] ^= 1
	require.False(t, candidate.equal(copied))
	// A normal selected-tip change invalidates the previous opened context.
	// Use a separately computed native header/result, not a supplied proof.
	replacement := n.metaTip.ShallowClone()
	require.NoError(t, replacement.SetTimeStamp(17))
	replacementHash := n.hash(replacement)
	chain.SetLastExecutionInfo(replacement, &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{
		BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: replacementHash, HeaderNonce: replacement.GetNonce(),
			HeaderRound: replacement.GetRound(), HeaderEpoch: replacement.GetEpoch(), RootHash: root},
	}})
	_, err = n.imp.nativeInitialCandidate(ctx)
	require.ErrorIs(t, err, ErrFinalityImport)
	chain.SetLastExecutionInfo(n.metaTip, &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{
		BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: n.metaHsh, HeaderNonce: n.metaTip.GetNonce(),
			HeaderRound: n.metaTip.GetRound(), HeaderEpoch: n.metaTip.GetEpoch(), RootHash: root},
	}})
	restored, err := n.imp.nativeInitialCandidate(ctx)
	require.NoError(t, err)
	require.True(t, candidate.equal(restored))
	prior := holderPriorObservation{predecessor: candidate.Predecessor, root: candidate.Root}
	reader := n.imp.metaControlPrior
	require.ErrorIs(t, (*holderPriorReader)(nil).recheckNativePrior(ctx, prior), ErrFinalityImport)
	require.ErrorIs(t, reader.recheckNativePrior(nil, prior), ErrFinalityImport)
	activationErr = errF2PriorUnavailable
	require.ErrorIs(t, reader.recheckNativePrior(ctx, prior), activationErr)
	activationErr = nil
	// The real chain's execution result cannot remain from a replacement
	// if the separately selected header/root have been restored.
	chooseReplacement := func() {
		chain.SetLastExecutionInfo(replacement, &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{
			BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: replacementHash, HeaderNonce: replacement.GetNonce(),
				HeaderRound: replacement.GetRound(), HeaderEpoch: replacement.GetEpoch(), RootHash: root},
		}})
	}
	restoreTip := func() {
		chain.SetLastExecutionInfo(n.metaTip, &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{
			BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: n.metaHsh, HeaderNonce: n.metaTip.GetNonce(),
				HeaderRound: n.metaTip.GetRound(), HeaderEpoch: n.metaTip.GetEpoch(), RootHash: root},
		}})
	}
	chooseReplacement()
	chain.SetLastExecutedBlockHeaderAndRootHash(n.metaTip, n.metaHsh, root)
	require.ErrorIs(t, reader.recheckNativePrior(ctx, prior), ErrFinalityImport)
	// REVIEW_RECHECK R-5 (lane I): every recheck repeats a check made at
	// capture in the same invocation, so a failure is this node's own
	// context changing: node-local (S3), never a public refusal.
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(reader.recheckNativePrior(ctx, prior)))
	activationErr = errF2PriorUnavailable
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(reader.recheckNativePrior(ctx, prior)), "activation")
	activationErr = nil
	restoreTip()
	// A separately scheduled native replacement between selected reads
	// also refuses at the second observation.
	reorg := &f2InitialReorgDuringRead{holderPriorChain: chain, switchTip: chooseReplacement}
	reader.chain = reorg
	err = reader.recheckNativePrior(ctx, prior)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err), "R-5: a reorg under the read is this node's context")
	require.Equal(t, 2, reorg.reads)
	reader.chain = chain
	restoreTip()
	// Actual root replacement at the same local selected header invalidates
	// this capture, even with both ordinary committed roots available.
	chain.SetLastExecutionInfo(n.metaTip, &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{
		BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: n.metaHsh, HeaderNonce: n.metaTip.GetNonce(),
			HeaderRound: n.metaTip.GetRound(), HeaderEpoch: n.metaTip.GetEpoch(), RootHash: genesisRoot},
	}})
	_, err = n.imp.nativeInitialCandidate(ctx)
	require.ErrorIs(t, err, ErrFinalityImport)
	chain.SetLastExecutionInfo(n.metaTip, &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{
		BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: n.metaHsh, HeaderNonce: n.metaTip.GetNonce(),
			HeaderRound: n.metaTip.GetRound(), HeaderEpoch: n.metaTip.GetEpoch(), RootHash: root},
	}})
	// Actual committed storage is content-addressed as consumed; unavailable
	// native nodes never become a negative fact or a write to the store.
	nativeTrie, err := n.store.GetTrie(root)
	require.NoError(t, err)
	storage := &nativeInitialTrieStorage{StorageManager: nativeTrie.GetStorageManager(), hasher: args.Hasher}
	rawNode, err := storage.Get(root)
	require.NoError(t, err)
	require.Equal(t, root, args.Hasher.Compute(string(rawNode)))
	_, err = storage.Get(args.Hasher.Compute("ordinary unavailable retained node"))
	require.Error(t, err)
	require.ErrorIs(t, storage.Put(root, rawNode), ErrFinalityImport)
	require.ErrorIs(t, storage.Remove(root), ErrFinalityImport)
	_, err = storage.authenticate(genesisRoot, rawNode, nil)
	require.ErrorIs(t, err, ErrFinalityImport)
	nativeEpochNode, nativeEpochErr := nativeTrie.GetStorageManager().GetFromCurrentEpoch(root)
	verifiedEpochNode, verifiedEpochErr := storage.GetFromCurrentEpoch(root)
	if nativeEpochErr != nil {
		require.EqualError(t, verifiedEpochErr, nativeEpochErr.Error())
	} else {
		require.NoError(t, verifiedEpochErr)
		require.Equal(t, nativeEpochNode, verifiedEpochNode)
	}
	// Missing native configured depth is not filled by a fallback.
	reader.trieDepth = 0
	_, err = n.imp.nativeInitialCandidate(ctx)
	require.Error(t, err)
	reader.trieDepth = 5
	actualAccounts := n.store.AccountsAdapter
	n.store.AccountsAdapter = &f2InitialStorageFault{AccountsAdapter: actualAccounts, noStorage: true}
	_, err = n.imp.nativeInitialCandidate(ctx)
	require.ErrorIs(t, err, ErrFinalityImport)
	n.store.AccountsAdapter = &f2InitialStorageFault{AccountsAdapter: actualAccounts}
	_, err = n.imp.nativeInitialCandidate(ctx)
	// The upstream trie returns its own error with the native service cause
	// and key in the text, rather than wrapping the underlying sentinel.
	require.ErrorContains(t, err, "getNodeFromDB error: "+errF2PriorUnavailable.Error()+" for key ")
	n.store.AccountsAdapter = actualAccounts
	noTrie, err := trackableDataTrie.NewTrackableDataTrie(core.SystemAccountAddress, args.Hasher,
		args.Marshaller, flags, disabled.NewDisabledStateAccessesCollector())
	require.NoError(t, err)
	require.ErrorIs(t, reader.requireNativeInitialNonmembership(noTrie), state.ErrNilTrie)
	// On the actual committed historical child trie, a direct storage
	// operation can fail even when the ordinary logical read is complete.
	require.NoError(t, reader.withNativeSystemTrie(root, true, func(tracker state.DataTrieTracker) error {
		child, ok := tracker.DataTrie().(common.Trie)
		require.True(t, ok)
		value, _, e := tracker.RetrieveValue([]byte(networkPlaneHeadKey))
		require.NoError(t, e)
		require.Empty(t, value)
		fault := &r41PhysicalReadUnavailable{Trie: child}
		tracker.SetDataTrie(fault)
		require.ErrorIs(t, reader.requireNativeInitialNonmembership(tracker), errF2PriorUnavailable)
		require.Equal(t, 1, fault.calls)
		tracker.SetDataTrie(child)
		return reader.requireNativeInitialNonmembership(tracker)
	}))
	// Unavailable actual selected identity refuses authorization of even
	// initialization data. The native genesis account bytes are unchanged.
	chain.SetGenesisHeaderHash(nil)
	_, err = n.imp.observePriorMetaInitialData(ctx)
	require.ErrorIs(t, err, ErrFinalityImport)
	chain.SetGenesisHeaderHash(genesisHash)
	// Compare both actual deployment and all minimum inventory items.
	sourceDomain = nil
	_, err = n.imp.observePriorMetaInitialData(ctx)
	require.ErrorIs(t, err, ErrFinalityImport)
	sourceDomain = append([]byte(nil), domain...)
	sourceDomain[0] ^= 1
	_, err = n.imp.observePriorMetaInitialData(ctx)
	require.ErrorIs(t, err, ErrFinalityImport)
	sourceDomain = append([]byte(nil), domain...)
	wrongGenesis := append([]byte(nil), genesisHash...)
	wrongGenesis[0] ^= 1
	chain.SetGenesisHeaderHash(wrongGenesis)
	_, err = n.imp.observePriorMetaInitialData(ctx)
	require.ErrorIs(t, err, ErrFinalityImport)
	chain.SetGenesisHeaderHash(genesisHash)
	n.imp.metaControlInitial.minimum.maxEverTokens++
	_, err = n.imp.observePriorMetaInitialData(ctx)
	require.ErrorIs(t, err, ErrFinalityImport)
	n.imp.metaControlInitial.minimum = initial

	after, afterJournal := qualSP224State(t, n.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
	clock.End(ctx)
	require.ErrorIs(t, reader.recheckNativePrior(ctx, prior), ErrFinalityImport)
	n.imp.EndBlock(false)
	require.NoError(t, n.store.RevertToSnapshot(0))
	_, err = n.imp.observePriorMetaControlPlane(ctx)
	require.Error(t, err)
	_, err = n.imp.observePriorNativePlaneHead(ctx)
	require.Error(t, err)
	// A missing native selected-parent root cannot fall back to the local
	// genesis record, even though that record remains in the store.
	chain.SetLastExecutedBlockHeaderAndRootHash(n.metaTip, n.metaHsh, nil)
	require.NoError(t, n.begin(h))
	ctx, err = clock.Begin(h)
	require.NoError(t, err)
	before, journal = qualSP224State(t, n.store)
	_, err = n.imp.observePriorMetaControlPlane(ctx)
	require.Error(t, err)
	_, err = n.imp.observePriorMetaInitialData(ctx)
	require.Error(t, err)
	after, afterJournal = qualSP224State(t, n.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
	clock.End(ctx)
	n.imp.EndBlock(false)
	require.NoError(t, n.store.RevertToSnapshot(0))
	require.Equal(t, expected, qualRegistryValue(t, n.store, genesisPlaneKey))

	// A separate controlled, retained native fixture with no plane item
	// must remain unavailable after commit and native reconstruction.
	qualRecordPut(t, n.store, []byte(genesisPlaneKey), nil)
	rootWithoutPlane, err := n.store.Commit()
	require.NoError(t, err)
	n.store = qualSP224Reopen(t, n.store)
	args.Accounts = n.store
	chain.SetLastExecutionInfo(n.metaTip, &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{
		BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: n.metaHsh, HeaderNonce: n.metaTip.GetNonce(),
			HeaderRound: n.metaTip.GetRound(), HeaderEpoch: n.metaTip.GetEpoch(), RootHash: rootWithoutPlane},
	}})
	n.imp, err = NewFinalityImport(args)
	require.NoError(t, err)
	require.NoError(t, n.begin(h))
	ctx, err = clock.Begin(h)
	require.NoError(t, err)
	before, journal = qualSP224State(t, n.store)
	_, err = n.imp.observePriorMetaControlPlane(ctx)
	require.Error(t, err)
	_, err = n.imp.observePriorMetaInitialData(ctx)
	require.Error(t, err)
	after, afterJournal = qualSP224State(t, n.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
	clock.End(ctx)
	n.imp.EndBlock(false)
	require.NoError(t, n.store.RevertToSnapshot(0))
	require.Empty(t, qualRegistryValue(t, n.store, genesisPlaneKey))

	// A separate labelled committed byte fixture uses the exact approved
	// runtime head grammar, not a transition or positive runtime state.
	_, vectors := f2NetworkPlaneVectors(t)
	head := vectors("plane_enter_fail_safe", "runtime_plane_head_frame_proposed")
	// Restore the prior ordinary genesis minimum fixture so this test's
	// INITIAL refusal independently exercises present runtime-head bytes.
	qualRecordPut(t, n.store, []byte(genesisPlaneKey), expected)
	qualRecordPut(t, n.store, []byte(networkPlaneHeadKey), head)
	withHead, err := n.store.Commit()
	require.NoError(t, err)
	n.store = qualSP224Reopen(t, n.store)
	args.Accounts = n.store
	chain.SetLastExecutionInfo(n.metaTip, &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{
		BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: n.metaHsh, HeaderNonce: n.metaTip.GetNonce(),
			HeaderRound: n.metaTip.GetRound(), HeaderEpoch: n.metaTip.GetEpoch(), RootHash: withHead},
	}})
	n.imp, err = NewFinalityImport(args)
	require.NoError(t, err)
	require.NoError(t, n.begin(h))
	ctx, err = clock.Begin(h)
	require.NoError(t, err)
	before, journal = qualSP224State(t, n.store)
	runtime, err = n.imp.observePriorNativePlaneHead(ctx)
	require.NoError(t, err)
	require.Equal(t, withHead, runtime.root)
	require.Equal(t, head, runtime.encoded)
	require.Equal(t, args.Hasher.Compute(string(head)), runtime.commitment)
	_, err = n.imp.nativeInitialCandidate(ctx)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.ErrorIs(t, n.imp.VerifyNativeMetaInitialPlane(ctx), ErrFinalityImport)
	after, afterJournal = qualSP224State(t, n.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
	clock.End(ctx)
	n.imp.EndBlock(false)
	require.NoError(t, n.store.RevertToSnapshot(0))
}
