package processing

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/block"
	converter "github.com/multiversx/mx-chain-core-go/data/typeConverters/uint64ByteSlice"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	blockFactory "github.com/multiversx/mx-chain-go/factory/block"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	nativeBlock "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/headerCheck"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/statusHandler"
	"github.com/multiversx/mx-chain-go/testscommon/bootstrapMocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/mainFactoryMocks"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// C1-145 (drwaInitialExecutedRelease.go:63-65). The metachain fixture is the
// "meta" case of TestNativeAcceptedHistorySelectedPath with its subtest
// "executed release checks both native stores and selected history":
// actual AccountsDB roots, native chain owner, header construction and
// integrity, native persisted header, nonce and result units, the real
// factory executed-release guard over two reserved AccountsDB stores and the
// exact executing test image. The deployment identity, chain ID and values
// are labelled synthetic fixture values (entry 253); no original role,
// execution or network is asserted.
//
// The composed source first verifies with its metachain history data
// verifier present. The only change is then that verifier absent: the
// source refuses before consulting the executed-release owner, and without
// calling an absent verifier.
func TestQualClaudeR31C1MetaHistoryRefusesMissingDataVerifier(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("executing image observation needs procfs")
	}
	const shard = core.MetachainShardId
	mar, hash := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	nonce := converter.NewBigEndianConverter()
	chainID := []byte("unit-chain")
	accounts := nativeHistoryTestAccounts(t, mar, hash)
	t.Cleanup(func() { require.NoError(t, accounts.Close()) })
	put := func(key string) []byte {
		system, err := accounts.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, err)
		require.NoError(t, system.(state.UserAccountHandler).SaveKeyValue([]byte(key), []byte("native fixture value")))
		require.NoError(t, accounts.SaveAccount(system))
		root, err := accounts.Commit()
		require.NoError(t, err)
		return root
	}
	genesisRoot := put("genesis")
	metaGenesis := &block.MetaBlock{Epoch: 0, RootHash: genesisRoot, RandSeed: []byte{1}, ChainID: chainID}
	metaRaw, err := mar.Marshal(metaGenesis)
	require.NoError(t, err)
	metaHash := hash.Compute(string(metaRaw))
	domain, err := common.ComputeDRWANetworkDomain(chainID, metaHash, hash)
	require.NoError(t, err)
	identityRaw, err := mar.Marshal(&batch.Batch{Data: [][]byte{[]byte("DRWA/DEPLOYMENT-IDENTITY/v1"), chainID,
		binary.BigEndian.AppendUint32(nil, 0), metaRaw, metaHash, domain}})
	require.NoError(t, err)
	identityPin := sha256.Sum256(identityRaw)
	identity, err := drwa.DecodeDeploymentIdentity(identityRaw, identityPin[:], chainID, 0,
		drwa.DeploymentIdentityBounds{Bytes: 4096, ChainIDBytes: 64, HeaderBytes: 2048}, mar, hash)
	require.NoError(t, err)
	chain, err := blockchain.NewMetaChain(statusHandler.NewNilStatusHandler())
	require.NoError(t, err)
	var genesis data.HeaderHandler = metaGenesis
	require.NoError(t, chain.SetGenesisHeader(genesis))
	chain.SetGenesisHeaderHash(metaHash)

	dir := t.TempDir()
	storage := dataRetriever.NewChainStorer()
	for _, unit := range []dataRetriever.UnitType{dataRetriever.GetHeadersDataUnit(shard), dataRetriever.GetHdrNonceHashDataUnit(shard), dataRetriever.ExecutionResultsUnit} {
		storer, _ := qualEvidenceNativeStorer(t, dir, unit, 0)
		storage.AddStorer(unit, storer)
	}
	t.Cleanup(func() { require.NoError(t, storage.CloseAll()) })
	store := func(header data.HeaderHandler) []byte {
		raw, e := mar.Marshal(header)
		require.NoError(t, e)
		digest := hash.Compute(string(raw))
		require.NoError(t, storage.Put(dataRetriever.GetHeadersDataUnit(shard), digest, raw))
		require.NoError(t, storage.Put(dataRetriever.GetHdrNonceHashDataUnit(shard), nonce.ToByteSlice(header.GetNonce()), digest))
		return digest
	}
	require.Equal(t, metaHash, store(genesis))
	newHeader := func(n uint64, parent data.HeaderHandler, parentHash []byte) data.HeaderHandler {
		return &block.MetaBlockV3{Nonce: n, Round: n, Epoch: 0, PrevHash: parentHash, PrevRandSeed: parent.GetRandSeed(),
			RandSeed: []byte{byte(n + 1)}, ChainID: chainID, SoftwareVersion: []byte("fixture"), LastExecutionResult: &block.MetaExecutionResultInfo{}}
	}
	makeResult := func(header data.HeaderHandler, digest, root []byte) data.BaseExecutionResultHandler {
		base := &block.BaseExecutionResult{HeaderHash: digest, HeaderNonce: header.GetNonce(), HeaderRound: header.GetRound(), HeaderEpoch: header.GetEpoch(), RootHash: root}
		return &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: base}}
	}
	first := newHeader(1, genesis, metaHash)
	firstHash := store(first)
	prior := newHeader(2, first, firstHash)
	firstRoot := put("committed selected original")
	firstResult := makeResult(first, firstHash, firstRoot)
	require.NoError(t, prior.SetExecutionResultsHandlers([]data.BaseExecutionResultHandler{firstResult}))
	priorHash := store(prior)
	root := put("committed selected parent")
	result := makeResult(prior, priorHash, root)
	chain.SetLastExecutionInfo(prior, result)
	results, err := storage.GetStorer(dataRetriever.ExecutionResultsUnit)
	require.NoError(t, err)
	for _, item := range []struct {
		key    []byte
		result data.BaseExecutionResultHandler
	}{{priorHash, result}, {firstHash, firstResult}} {
		raw, e := mar.Marshal(item.result)
		require.NoError(t, e)
		require.NoError(t, results.PutInEpoch(item.key, raw, 0))
	}
	validator, err := nativeBlock.NewHeaderValidator(nativeBlock.ArgsHeaderValidator{Hasher: hash, Marshalizer: mar, EnableEpochsHandler: enableEpochsHandlerMock.NewEnableEpochsHandlerStub()})
	require.NoError(t, err)
	versions, err := blockFactory.NewHeaderVersionHandler([]config.VersionByEpochs{{StartEpoch: 0, Version: "*"}}, "fixture")
	require.NoError(t, err)
	integrity, err := headerCheck.NewHeaderIntegrityVerifier(chainID, versions)
	require.NoError(t, err)
	source := &drwaFinalityEvidence{storage: storage, marshaller: mar, hasher: hash}
	source.history = newNativeAcceptedHistory(source, chain, validator, integrity, nonce, func() *drwa.DeploymentIdentity { return identity }, shard, chainID, qualEvidenceLimits().AggregateBytes)
	require.NotNil(t, source.history)
	executing := newHeader(3, prior, priorHash)
	executingRaw, err := mar.Marshal(executing)
	require.NoError(t, err)
	binding := drwa.NativeInitialPlaneBinding{Shard: shard, Executing: hash.Compute(string(executingRaw)),
		Predecessor: priorHash, Root: root, Domain: domain, GenesisHash: metaHash, GenesisRoot: genesisRoot}
	require.NoError(t, source.verifySelectedNativeHistory(binding, nil))

	// Executed release: the exact executing test image modelled through the
	// existing observer, and the real factory guard over reserved stores.
	image, err := os.Open("/proc/self/exe")
	require.NoError(t, err)
	digest := sha256.New()
	size, err := io.Copy(digest, image)
	require.NoError(t, err)
	require.NoError(t, image.Close())
	pin := config.DRWAStartupReleaseBinary{Bytes: size}
	copy(pin.Digest[:], digest.Sum(nil))
	path := filepath.Join(t.TempDir(), "native")
	startup := &config.DRWAInitialProgrammeStartup{OriginalDatabasePath: path, ReleaseBinary: pin,
		RecordDigest: sha256.Sum256([]byte("component original record")), SelectedConfiguration: &config.DRWAStartupConfiguration{
			RecordDigest: sha256.Sum256([]byte("component original record")), MainConfigDigest: sha256.Sum256([]byte("component config")),
			RestartConfigDigest: sha256.Sum256([]byte("component restart config")), ReleaseBinary: pin}}
	execution := nativeHistoryTestAccounts(t, mar, hash)
	defer execution.Close()
	proposal := nativeHistoryTestAccounts(t, mar, hash)
	defer proposal.Close()
	factory := &processComponentsFactory{
		coreData:                    &qualD18Core{path: path, chain: string(chainID)},
		drwaDeploymentIdentity:      &config.DRWADeploymentIdentityConfig{DB: qualA77IdentityParameters()},
		drwaInitialProgrammeStartup: startup,
		bootstrapComponents:         &mainFactoryMocks.BootstrapComponentsStub{BootstrapParams: &bootstrapMocks.BootstrapParamsHandlerMock{EpochCalled: func() uint32 { return identity.GenesisEpoch() }}},
		state: &factoryMock.StateComponentsHolderStub{
			AccountsAdapterCalled:         func() state.AccountsAdapter { return execution },
			AccountsAdapterProposalCalled: func() state.AccountsAdapter { return proposal },
		},
	}
	factory.drwaOriginalGenesisStarted.Store(true)
	calls := 0
	available := true
	factory.drwaOriginalExecutedRelease = func(selected *config.DRWAInitialProgrammeStartup) bool {
		calls++
		return available && selected == startup && selected.ReleaseBinary == pin
	}
	unit, err := factory.openFinalizedDRWAGenesis(identity, metaGenesis)
	require.NoError(t, err)
	defer unit.Close()
	source.history.deployment = factory.drwaInitialHistoryIdentity
	source.executedRelease = factory.verifyOriginalExecutedRelease
	require.NoError(t, execution.EnforceDRWANetworkPlaneHead())
	require.NoError(t, proposal.EnforceDRWANetworkPlaneHead())
	require.NoError(t, source.VerifyNativeInitialExecutedRelease(binding))

	// The injected observer is a component test supplier, not an authentic
	// release grant. The factory must refuse these invalid startup contexts
	// itself, before consulting that observer. Keep both native stores and
	// the retained history store on the same fixture as the accepted control.
	type storeImage struct {
		root    []byte
		journal int
	}
	readStores := func(t *testing.T) []storeImage {
		t.Helper()
		var images []storeImage
		for _, db := range []*state.AccountsDB{execution, proposal, accounts} {
			root, readErr := db.RootHash()
			require.NoError(t, readErr)
			images = append(images, storeImage{bytes.Clone(root), db.JournalLen()})
		}
		return images
	}
	for _, tc := range []struct {
		name   string
		change func()
	}{
		{"persisted startup", func() { startup.Persisted = true }},
		{"original genesis not started", func() { factory.drwaOriginalGenesisStarted.Store(false) }},
		{"release binary pin absent", func() { startup.ReleaseBinary = config.DRWAStartupReleaseBinary{} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := readStores(t)
			calls = 0
			require.True(t, factory.verifyOriginalExecutedRelease())
			require.Equal(t, 1, calls)
			require.Equal(t, before, readStores(t))
			require.NoError(t, source.VerifyNativeInitialExecutedRelease(binding))
			require.Equal(t, 3, calls)
			require.Equal(t, before, readStores(t))

			t.Cleanup(func() {
				startup.Persisted = false
				factory.drwaOriginalGenesisStarted.Store(true)
				startup.ReleaseBinary = pin
			})
			tc.change()
			calls = 0
			require.False(t, factory.verifyOriginalExecutedRelease())
			require.Zero(t, calls, "invalid context must refuse before the release observer")
			require.Equal(t, before, readStores(t))
			require.ErrorIs(t, source.VerifyNativeInitialExecutedRelease(binding), drwa.ErrFinalityImport)
			require.Zero(t, calls)
			require.Equal(t, before, readStores(t))
		})
	}
	pins, err := openDRWAFinalityEvidenceRetention(storage, t.TempDir(), qualEvidenceDBConfig(), hash.Size(), qualEvidenceLimits(), true)
	require.NoError(t, err)
	source.retention = pins

	dataCalls := 0
	verifier := func(candidate drwa.NativeInitialPlaneBinding) error {
		dataCalls++
		return source.VerifyNativeInitialSelectedState(candidate, func(selected []byte, _ bool) error {
			_, readErr := accounts.GetTrie(selected)
			return readErr
		})
	}
	verify := func() error {
		var verifyErr error
		require.NotPanics(t, func() { verifyErr = source.VerifyNativeInitialPlaneHistory(binding) })
		return verifyErr
	}

	// Accepted control: the data verifier is present and passes.
	source.initialMetaHistoryData = verifier
	calls = 0
	require.NoError(t, verify())
	require.Equal(t, 1, dataCalls)
	require.Equal(t, 4, calls)

	// The same source without the data verifier is refused; neither the
	// executed-release owner nor any verifier is consulted.
	source.initialMetaHistoryData = nil
	calls = 0
	// Lane J2: the absent verifier is this node's construction (S4), node-local.
	missing := verify()
	require.ErrorIs(t, missing, drwa.ErrFinalityImport)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(missing))
	require.Contains(t, missing.Error(), "DRWA node configuration")
	require.Zero(t, calls)
	require.Equal(t, 1, dataCalls)

	// Restored, the same source is accepted again.
	source.initialMetaHistoryData = verifier
	require.NoError(t, verify())
	require.Equal(t, 2, dataCalls)

	// With the data verifier installed, a refusal of the executed-release
	// owner alone refuses on its first observation; the data verifier is
	// not called.
	available = false
	calls = 0
	// Lane J2, old -> new: was require.Equal(ErrFinalityImport). Since the
	// N-2 ruling (e20bd9e0, split F-6) an absent release observation is this
	// node's own process state (startup record, release pin, identity record,
	// executable observer, store reservation), node-local with the cause
	// kept; an exact public refusal here would split consensus.
	refused := verify()
	require.ErrorIs(t, refused, drwa.ErrFinalityImport)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(refused))
	require.Equal(t, 1, calls)
	require.Equal(t, 2, dataCalls)

	// Release available again: accepted, with the data verifier called.
	available = true
	calls = 0
	require.NoError(t, verify())
	require.Equal(t, 4, calls)
	require.Equal(t, 3, dataCalls)
}
