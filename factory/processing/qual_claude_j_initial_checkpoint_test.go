package processing

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"testing"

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
	nativeBlock "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/headerCheck"
	"github.com/multiversx/mx-chain-go/statusHandler"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Lane J, item 6 (R-2): the extending INITIAL checkpoint, option (a).
// SYNTHETIC TEST-ONLY chain: real header validator, integrity verifier,
// hashing, marshalling, native stores and cursor code; header contents and
// roots are synthetic (entry 253).

type jCountingStorage struct {
	dataRetriever.StorageService
	headerGets int
}

func (s *jCountingStorage) Get(unit dataRetriever.UnitType, key []byte) ([]byte, error) {
	if unit == dataRetriever.GetHeadersDataUnit(0) {
		s.headerGets++
	}
	return s.StorageService.Get(unit, key)
}

type jChain struct {
	t         *testing.T
	mar       marshal.Marshalizer
	chainID   []byte
	storage   *dataRetriever.ChainStorer
	counting  *jCountingStorage
	results   storage.Storer
	chain     nativeAcceptedHistoryChain
	retention storage.Storer
	identity  *drwa.DeploymentIdentity
	domain    []byte
	metaHash  []byte
	metaRoot  []byte
	headers   []data.HeaderHandler // index = nonce; 0 is the shard genesis
	hashes    [][]byte
	roots     [][]byte
	carried   uint64 // highest nonce whose result is carried
	rng       *rand.Rand
	source    *drwaFinalityEvidence
	resultPad map[uint64]int
}

var jHasher = blake2b.NewBlake2b()

func newJChain(t *testing.T, seed int64) *jChain {
	t.Helper()
	mar := &marshal.GogoProtoMarshalizer{}
	chainID := []byte("unit-chain")
	metaRoot := jHasher.Compute("synthetic meta genesis root")
	metaGenesis := &block.MetaBlock{Epoch: 0, RootHash: metaRoot, RandSeed: []byte{1}, ChainID: chainID}
	metaRaw, err := mar.Marshal(metaGenesis)
	require.NoError(t, err)
	metaHash := jHasher.Compute(string(metaRaw))
	domain, err := common.ComputeDRWANetworkDomain(chainID, metaHash, jHasher)
	require.NoError(t, err)
	identityRaw, err := mar.Marshal(&batch.Batch{Data: [][]byte{[]byte("DRWA/DEPLOYMENT-IDENTITY/v1"), chainID,
		binary.BigEndian.AppendUint32(nil, 0), metaRaw, metaHash, domain}})
	require.NoError(t, err)
	pin := sha256.Sum256(identityRaw)
	identity, err := drwa.DecodeDeploymentIdentity(identityRaw, pin[:], chainID, 0,
		drwa.DeploymentIdentityBounds{Bytes: 4096, ChainIDBytes: 64, HeaderBytes: 2048}, mar, jHasher)
	require.NoError(t, err)
	chain, err := blockchain.NewBlockChain(statusHandler.NewNilStatusHandler())
	require.NoError(t, err)
	genesis := &block.Header{ShardID: 0, Epoch: 0, RootHash: jHasher.Compute("own-shard genesis"), RandSeed: []byte{1}, ChainID: chainID}
	require.NoError(t, chain.SetGenesisHeader(genesis))
	genesisRaw, err := mar.Marshal(genesis)
	require.NoError(t, err)
	genesisHash := jHasher.Compute(string(genesisRaw))
	chain.SetGenesisHeaderHash(genesisHash)
	st := dataRetriever.NewChainStorer()
	for _, unit := range []dataRetriever.UnitType{dataRetriever.GetHeadersDataUnit(0), dataRetriever.GetHdrNonceHashDataUnit(0), dataRetriever.ExecutionResultsUnit} {
		st.AddStorer(unit, testscommon.CreateMemUnit())
	}
	results, err := st.GetStorer(dataRetriever.ExecutionResultsUnit)
	require.NoError(t, err)
	c := &jChain{t: t, mar: mar, chainID: chainID, storage: st, results: results, chain: chain,
		retention: testscommon.CreateMemUnit(), identity: identity, domain: domain, metaHash: metaHash, metaRoot: metaRoot,
		headers: []data.HeaderHandler{genesis}, hashes: [][]byte{genesisHash}, roots: [][]byte{genesis.RootHash},
		rng: rand.New(rand.NewSource(seed))}
	c.storeHeader(genesis, genesisHash)
	c.source = c.newSource()
	return c
}

// newSource is one node process over the same native stores and retention
// store (a restart reopens both).
func (c *jChain) newSource() *drwaFinalityEvidence {
	t := c.t
	validator, err := nativeBlock.NewHeaderValidator(nativeBlock.ArgsHeaderValidator{Hasher: jHasher, Marshalizer: c.mar,
		EnableEpochsHandler: enableEpochsHandlerMock.NewEnableEpochsHandlerStub()})
	require.NoError(t, err)
	versions, err := blockFactory.NewHeaderVersionHandler([]config.VersionByEpochs{{StartEpoch: 0, Version: "*"}}, "fixture")
	require.NoError(t, err)
	integrity, err := headerCheck.NewHeaderIntegrityVerifier(c.chainID, versions)
	require.NoError(t, err)
	c.counting = &jCountingStorage{StorageService: c.storage}
	source := &drwaFinalityEvidence{storage: c.counting, marshaller: c.mar, hasher: jHasher}
	_, absent := c.retention.Get([]byte(finalityRetentionKey))
	retained, err := newDRWAFinalityEvidenceRetention(c.retention, jHasher.Size(), 20, 8192, errors.Is(absent, storage.ErrKeyNotFound))
	require.NoError(t, err)
	source.retention = retained
	identity := c.identity
	source.history = newNativeAcceptedHistory(source, c.chain, validator, integrity, converter.NewBigEndianConverter(),
		func() *drwa.DeploymentIdentity { return identity }, 0, c.chainID, 8192)
	require.NotNil(t, source.history)
	return source
}

func (c *jChain) storeHeader(h data.HeaderHandler, hash []byte) {
	raw, err := c.mar.Marshal(h)
	require.NoError(c.t, err)
	require.NoError(c.t, c.storage.Put(dataRetriever.GetHeadersDataUnit(0), hash, raw))
	require.NoError(c.t, c.storage.Put(dataRetriever.GetHdrNonceHashDataUnit(0), converter.NewBigEndianConverter().ToByteSlice(h.GetNonce()), hash))
}

func (c *jChain) result(n uint64) *block.ExecutionResult {
	h := c.headers[n]
	r := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: c.hashes[n],
		HeaderNonce: n, HeaderRound: h.GetRound(), HeaderEpoch: h.GetEpoch(), RootHash: c.roots[n]}}
	if pad := c.resultPad[n]; pad > 0 { // lane J2 R-6: a production-size result record
		r.ReceiptsHash = bytes.Repeat([]byte{0x72}, pad)
	}
	return r
}

// extend appends headers. Header n carries the results of a consecutive
// range ending at n-1 (a target) or, inside the history, a random lag of up
// to lag results, like a V3 chain (each result carried exactly once).
func (c *jChain) extend(count int, lag int, salt byte) {
	for range count {
		n := uint64(len(c.headers))
		parent := c.headers[n-1]
		h := &block.HeaderV3{ShardID: 0, Nonce: n, Round: n, Epoch: 0, PrevHash: c.hashes[n-1], PrevRandSeed: parent.GetRandSeed(),
			RandSeed: []byte{byte(n), byte(n >> 8), salt}, ChainID: c.chainID, SoftwareVersion: []byte("fixture"),
			LastExecutionResult: &block.ExecutionResultInfo{}}
		upto := n - 1
		if lag > 0 && n > 2 {
			upto = n - 1 - uint64(c.rng.Intn(lag+1))
			if upto < c.carried {
				upto = c.carried
			}
		}
		var results []data.BaseExecutionResultHandler
		for k := c.carried + 1; k <= upto; k++ {
			results = append(results, c.result(k))
		}
		require.NoError(c.t, h.SetExecutionResultsHandlers(results))
		c.carried = upto
		raw, err := c.mar.Marshal(h)
		require.NoError(c.t, err)
		hash := jHasher.Compute(string(raw))
		c.headers, c.hashes = append(c.headers, h), append(c.hashes, hash)
		c.roots = append(c.roots, jHasher.Compute(fmt.Sprintf("root %d %d", n, salt)))
		c.storeHeader(h, hash)
		resultRaw, err := c.mar.Marshal(c.result(n))
		require.NoError(c.t, err)
		require.NoError(c.t, c.results.PutInEpoch(hash, resultRaw, 0))
	}
}

// catchUp makes the tip a target: it carries every result up to its parent.
func (c *jChain) catchUp(salt byte) {
	for c.carried+2 < uint64(len(c.headers)) {
		c.extend(1, 0, salt)
	}
}

// truncate drops headers above nonce n (a fork from n).
func (c *jChain) truncate(n uint64) {
	c.headers, c.hashes, c.roots = c.headers[:n+1], c.hashes[:n+1], c.roots[:n+1]
	c.carried = 0
	for k := uint64(1); k <= n; k++ {
		for _, r := range c.headers[k].GetExecutionResultsHandlers() {
			c.carried = max(c.carried, r.GetHeaderNonce())
		}
	}
}

// target selects the tip P as the executed predecessor; final is P - lag.
func (c *jChain) target(finalLag uint64) drwa.NativeInitialPlaneBinding {
	p := uint64(len(c.headers) - 1)
	c.chain.SetLastExecutionInfo(c.headers[p], c.result(p))
	f := p - min(finalLag, p)
	c.chain.SetFinalBlockInfo(f, c.hashes[f], c.roots[f])
	return drwa.NativeInitialPlaneBinding{Shard: 0, Executing: jHasher.Compute(fmt.Sprintf("executing %d", p+1)),
		Predecessor: bytes.Clone(c.hashes[p]), Root: bytes.Clone(c.roots[p]), Domain: bytes.Clone(c.domain),
		GenesisHash: bytes.Clone(c.metaHash), GenesisRoot: bytes.Clone(c.metaRoot),
		InitialCommitment: jHasher.Compute("synthetic INITIAL commitment")}
}

type jRun struct {
	err         error
	invocations int
	pending     int
	headerGets  int
	roots       int
}

// run drives the walk as the block executor would: every pending attempt
// fails the block and is retried; a non-pending error ends the run.
func (c *jChain) run(source *drwaFinalityEvidence, binding drwa.NativeInitialPlaneBinding, mode uint8,
	bad map[string]bool, label []byte) jRun {
	var r jRun
	verify := func(root []byte, _ bool) error {
		r.roots++
		if bad[string(root)] {
			return drwa.ErrFinalityImport
		}
		return nil
	}
	if mode == initialNativeCanonical {
		verify = nil
	}
	before := c.counting.headerGets
	for r.invocations < 100000 {
		r.invocations++
		r.err = source.meteredInitialNativeHistory(binding, mode, verify, nil, label)
		if errors.Is(r.err, vm.ErrDRWANativeWorkPending) {
			r.pending++
			continue
		}
		break
	}
	r.headerGets = c.counting.headerGets - before
	source.initialNativeCursor = nil
	return r
}

func (c *jChain) checkpoint(source *drwaFinalityEvidence, binding drwa.NativeInitialPlaneBinding, mode uint8, label []byte) *initialNativeCheckpoint {
	identity, err := source.initialNativeCheckpointIdentity(binding, mode, label)
	require.NoError(c.t, err)
	cp, err := source.loadInitialNativeCheckpoint(identity)
	require.NoError(c.t, err)
	return cp
}

// The arithmetic test at H = 1000: the first walk pays the history once
// (pending, retried, never public); every caught-up block afterwards extends
// the checkpoint in one invocation with O(new headers) reads.
func TestQualClaudeJInitialCheckpointCaughtUpPerBlockAtH1000(t *testing.T) {
	for _, mode := range []uint8{initialNativeCanonical, initialNativeState} {
		label := initialCheckpointCanonicalSemantics
		if mode == initialNativeState {
			label = initialCheckpointStateSemantics
		}
		t.Run(fmt.Sprint("mode-", mode), func(t *testing.T) {
			c := newJChain(t, 1)
			c.extend(1000, 2, 0)
			c.catchUp(0)
			h := uint64(len(c.headers) - 1)
			first := c.run(c.source, c.target(1), mode, nil, label)
			require.NoError(t, first.err)
			steps := drwa.NativeInitialHistoryStepsPerInvocation
			require.Equal(t, int((h+1+uint64(steps)-1)/uint64(steps)), first.invocations, "first walk: H/steps attempts")
			cp := c.checkpoint(c.source, c.target(1), mode, label)
			require.NotNil(t, cp, "a completed walk leaves the checkpoint")
			require.LessOrEqual(t, cp.XNonce, h-1, "anchored at or below the final nonce")
			t.Logf("H=%d first walk: %d invocations, %d header reads; checkpoint X=%d", h, first.invocations, first.headerGets, cp.XNonce)
			for block := 0; block < 20; block++ {
				c.extend(1, 0, 0)
				binding := c.target(1)
				p := uint64(len(c.headers) - 1)
				prev := c.checkpoint(c.source, binding, mode, label)
				ext := c.run(c.source, binding, mode, nil, label)
				require.NoError(t, ext.err)
				require.Equal(t, 1, ext.invocations, "caught up: one invocation per block, never pending")
				require.Zero(t, ext.pending)
				walked := int(p - prev.XNonce + 1)
				// Each step reads its header (and a spilled carrier at most once).
				require.LessOrEqual(t, ext.headerGets, 2*walked+2, "O(new headers) reads")
				if block == 0 {
					t.Logf("caught-up block at P=%d: %d invocation, %d header reads, %d steps (X=%d)", p, ext.invocations, ext.headerGets, walked, prev.XNonce)
				}
			}
		})
	}
}

// The extended result equals the full-walk result on random chains, random
// lags, random extension distances, forks below the checkpoint, replacements
// above the final header and refused roots. The root check is a fixed
// function of the root (the lemma's premise): a refused root stays refused.
func TestQualClaudeJInitialCheckpointEqualsFullWalkProperty(t *testing.T) {
	for seed := int64(1); seed <= 12; seed++ {
		t.Run(fmt.Sprint("seed-", seed), func(t *testing.T) {
			c := newJChain(t, seed)
			c.extend(40+c.rng.Intn(40), 1+c.rng.Intn(3), 0)
			c.catchUp(0)
			label := initialCheckpointStateSemantics
			bad := map[string]bool{}
			require.NoError(t, c.run(c.source, c.target(1), initialNativeState, bad, label).err)
			extended, fellBack := 0, 0
			for round := 0; round < 8; round++ {
				salt := byte(round + 1)
				switch c.rng.Intn(3) {
				case 0: // steady extension by a random distance
					c.extend(1+c.rng.Intn(5), c.rng.Intn(3), salt)
				case 1: // a fork from below the checkpoint
					cp := c.checkpoint(c.source, c.target(1), initialNativeState, label)
					if cp != nil && cp.XNonce > 2 {
						c.truncate(cp.XNonce - 1 - uint64(c.rng.Intn(int(min(cp.XNonce-2, 5)))))
					}
					c.extend(2+c.rng.Intn(5), c.rng.Intn(3), salt)
				default: // a replacement of the block above the final header
					c.truncate(uint64(len(c.headers)) - 2)
					c.extend(2, 0, salt)
				}
				c.catchUp(salt)
				from := len(c.headers) - 1
				for k := from; k > 0 && c.headers[k].GetRandSeed()[2] == salt; k-- {
					from = k
				}
				if c.rng.Intn(4) == 0 {
					bad[string(c.roots[from+c.rng.Intn(len(c.headers)-from)])] = true
				}
				binding := c.target(1)
				fresh := newJChain(t, seed)
				fresh.storage, fresh.headers, fresh.hashes, fresh.roots, fresh.chain = c.storage, c.headers, c.hashes, c.roots, c.chain
				full := fresh.run(fresh.newSource(), binding, initialNativeState, bad, nil)
				ext := c.run(c.source, binding, initialNativeState, bad, label)
				require.Equal(t, full.err == nil, ext.err == nil, "round %d: extended %v, full %v", round, ext.err, full.err)
				if ext.invocations == 1 {
					extended++
				} else {
					fellBack++
				}
				if ext.err != nil {
					// Fork away from the lowest refused root and re-establish.
					low := uint64(len(c.headers))
					for k := uint64(1); k < uint64(len(c.headers)); k++ {
						if bad[string(c.roots[k])] {
							low = min(low, k)
						}
					}
					c.truncate(low - 1)
					c.extend(2, 0, salt+100)
					c.catchUp(salt + 100)
					require.NoError(t, c.run(c.source, c.target(1), initialNativeState, bad, label).err)
				}
			}
			t.Logf("seed %d: %d one-invocation extensions, %d multi-invocation (fallback or long)", seed, extended, fellBack)
		})
	}
}

// A replacement block above the final header extends from the checkpoint
// without a full walk (anchoring at finality, D-4).
func TestQualClaudeJInitialCheckpointReplacementAboveFinalExtends(t *testing.T) {
	c := newJChain(t, 7)
	c.extend(200, 2, 0)
	c.catchUp(0)
	label := initialCheckpointStateSemantics
	require.NoError(t, c.run(c.source, c.target(2), initialNativeState, nil, label).err)
	p := uint64(len(c.headers) - 1)
	c.truncate(p - 2)
	c.extend(3, 0, 9)
	run := c.run(c.source, c.target(2), initialNativeState, nil, label)
	require.NoError(t, run.err)
	require.Equal(t, 1, run.invocations, "the checkpoint at or below the final nonce survives the replacement")
}

// A fork below the checkpoint's header falls back to the full walk: pending
// until it is done, then the canonical outcome and a new checkpoint.
func TestQualClaudeJInitialCheckpointForkFallsBack(t *testing.T) {
	c := newJChain(t, 3)
	c.extend(120, 2, 0)
	c.catchUp(0)
	label := initialCheckpointStateSemantics
	require.NoError(t, c.run(c.source, c.target(1), initialNativeState, nil, label).err)
	old := c.checkpoint(c.source, c.target(1), initialNativeState, label)
	c.truncate(old.XNonce - 3)
	c.extend(10, 1, 5)
	c.catchUp(5)
	binding := c.target(1)
	run := c.run(c.source, binding, initialNativeState, nil, label)
	require.NoError(t, run.err)
	require.Greater(t, run.invocations, 1, "fallback: the full walk")
	fresh := c.checkpoint(c.source, binding, initialNativeState, label)
	require.NotNil(t, fresh)
	require.False(t, sameInitialCheckpointState(old, fresh))
	// A refused root on a new branch below the current checkpoint is seen by
	// the fallback walk (the branch's headers are new, so their roots too).
	c.truncate(fresh.XNonce - 4)
	c.extend(6, 0, 6)
	c.catchUp(6)
	bad := map[string]bool{string(c.roots[fresh.XNonce-2]): true}
	require.ErrorIs(t, c.run(c.source, c.target(1), initialNativeState, bad, label).err, drwa.ErrFinalityImport)
}

// Restart (option (a)): a new process over the same stores trusts this
// node's own checkpoint; a record failing its digest is a local record
// fault, never a public refusal and never pending.
func TestQualClaudeJInitialCheckpointRestartTrustAndCorruption(t *testing.T) {
	c := newJChain(t, 5)
	c.extend(300, 2, 0)
	c.catchUp(0)
	label := initialCheckpointStateSemantics
	require.NoError(t, c.run(c.source, c.target(1), initialNativeState, nil, label).err)
	c.extend(30, 0, 0) // blocks missed while down
	binding := c.target(1)
	restarted := c.newSource()
	run := c.run(restarted, binding, initialNativeState, nil, label)
	require.NoError(t, run.err)
	require.LessOrEqual(t, run.invocations, 6, "O(missed blocks) after a restart, not O(H)")

	identity, err := restarted.initialNativeCheckpointIdentity(binding, initialNativeState, label)
	require.NoError(t, err)
	raw, err := c.retention.Get(initialNativeCheckpointKey(identity))
	require.NoError(t, err)
	tampered := bytes.Clone(raw)
	tampered[len(tampered)/2] ^= 1
	require.NoError(t, c.retention.Put(initialNativeCheckpointKey(identity), tampered))
	c.extend(1, 0, 0)
	got := c.run(c.newSource(), c.target(1), initialNativeState, nil, label)
	require.ErrorIs(t, got.err, vm.ErrDRWAExecution, "local record fault")
	require.NotErrorIs(t, got.err, vm.ErrDRWANativeWorkPending)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(got.err))
}

// The identity excludes the executing block, predecessor and root, and
// includes the mode, deployment and verification semantics: a changed one
// selects another (absent) checkpoint; a walk without a label (scoped
// re-admission, which must see every root) is never checkpointed.
func TestQualClaudeJInitialCheckpointIdentity(t *testing.T) {
	c := newJChain(t, 11)
	c.extend(60, 1, 0)
	c.catchUp(0)
	a := c.target(1)
	b := a
	b.Executing, b.Predecessor, b.Root = jHasher.Compute("other executing"), jHasher.Compute("p"), jHasher.Compute("r")
	ia, err := c.source.initialNativeCheckpointIdentity(a, initialNativeState, initialCheckpointStateSemantics)
	require.NoError(t, err)
	ib, err := c.source.initialNativeCheckpointIdentity(b, initialNativeState, initialCheckpointStateSemantics)
	require.NoError(t, err)
	require.Equal(t, ia, ib, "no executing block, predecessor or root in the identity")
	for name, change := range map[string]func(*drwa.NativeInitialPlaneBinding) ([]byte, uint8){
		"domain": func(x *drwa.NativeInitialPlaneBinding) ([]byte, uint8) {
			x.Domain = jHasher.Compute("d")
			return nil, initialNativeState
		},
		"genesis": func(x *drwa.NativeInitialPlaneBinding) ([]byte, uint8) {
			x.GenesisHash = jHasher.Compute("g")
			return nil, initialNativeState
		},
		"root": func(x *drwa.NativeInitialPlaneBinding) ([]byte, uint8) {
			x.GenesisRoot = jHasher.Compute("gr")
			return nil, initialNativeState
		},
		"initial": func(x *drwa.NativeInitialPlaneBinding) ([]byte, uint8) {
			x.InitialCommitment = nil
			return nil, initialNativeState
		},
		"mode":      func(*drwa.NativeInitialPlaneBinding) ([]byte, uint8) { return nil, initialNativeCanonical },
		"semantics": func(*drwa.NativeInitialPlaneBinding) ([]byte, uint8) { return []byte("other"), initialNativeState },
	} {
		x := a
		label, mode := change(&x)
		if label == nil {
			label = initialCheckpointStateSemantics
		}
		id, err := c.source.initialNativeCheckpointIdentity(x, mode, label)
		require.NoError(t, err)
		require.NotEqual(t, ia, id, name)
	}
	c.source.history.localActivationDigest = jHasher.Compute("activation 1")
	o1, err := c.source.initialNativeCheckpointIdentity(a, initialNativeOwnShard, initialCheckpointOwnShardSemantics)
	require.NoError(t, err)
	c.source.history.localActivationDigest = jHasher.Compute("activation 2")
	o2, err := c.source.initialNativeCheckpointIdentity(a, initialNativeOwnShard, initialCheckpointOwnShardSemantics)
	require.NoError(t, err)
	require.NotEqual(t, o1, o2, "own-shard identity binds the activation configuration")

	// No label: full walk every time, no checkpoint written.
	first := c.run(c.source, a, initialNativeState, nil, nil)
	require.NoError(t, first.err)
	require.Nil(t, c.checkpoint(c.source, a, initialNativeState, initialCheckpointStateSemantics))
	again := c.run(c.source, a, initialNativeState, nil, nil)
	require.Equal(t, first.roots, again.roots, "every root is observed again")
	// With a label, the checkpoint exists; the unlabelled walk still sees every root.
	require.NoError(t, c.run(c.source, a, initialNativeState, nil, initialCheckpointStateSemantics).err)
	require.NotNil(t, c.checkpoint(c.source, a, initialNativeState, initialCheckpointStateSemantics))
	require.Equal(t, first.roots, c.run(c.source, a, initialNativeState, nil, nil).roots)
}

// A splice leaves no spilled locator of the extending walk behind.
func TestQualClaudeJInitialCheckpointSpliceRemovesOpenSpills(t *testing.T) {
	c := newJChain(t, 13)
	c.extend(150, 3, 0)
	c.catchUp(0)
	label := initialCheckpointStateSemantics
	require.NoError(t, c.run(c.source, c.target(1), initialNativeState, nil, label).err)
	for range 10 {
		c.extend(1+c.rng.Intn(3), 3, 0)
		c.catchUp(0)
		binding := c.target(1)
		require.NoError(t, c.run(c.source, binding, initialNativeState, nil, label).err)
		identity, err := c.source.initialNativeBindingDigest(binding)
		require.NoError(t, err)
		probe := &initialNativeHistoryCursor{Binding: identity, Mode: initialNativeState}
		for _, hash := range c.hashes {
			_, err = c.retention.Get(initialNativePendingKey(probe, hash))
			require.ErrorIs(t, err, storage.ErrKeyNotFound)
		}
	}
}
