package drwa

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math/big"
	"sort"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	sc "github.com/multiversx/mx-chain-core-go/data/stateChange"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-go/vmhost/contexts"
	"github.com/stretchr/testify/require"
)

// The existing component measurement root may be replayed with native
// resource observations enabled. Every observer forwards to its real
// counterpart; no price conversion, changed funding or new admission input.
// Native access events distinguish physical lookup key/value bytes (including
// metadata) from logical updates (including deletions). Serialized storage
// bytes are collected separately at real native persistence boundaries.
type s11ResourceCounts struct {
	trieGets, trieGetBytes, trieDepthSum, trieDepthMax, trieZeroDepth, trieUpdates, trieUpdateBytes, trieDeletes uint64
	proofGets, proofGetBytes, proofPuts, proofPutBytes                                                           uint64
	returnedReadDepth, maxReadDepth, zeroReadDepth                                                               uint64
	dataDeletes, dataDeletedBytes                                                                                uint64
	accountReads, accountReadBytes, accountWrites, accountWriteBytes                                             uint64
	dataReads, dataReadBytes, dataWrites, dataWriteBytes                                                         uint64
	hashes, hashInput, marshals, marshalBytes, unmarshals, unmarshalBytes                                        uint64
	storageReads, storageReadBytes, storageWrites, storageWriteBytes                                             uint64
}

type s11GasObservation struct {
	kind                string
	provided, remaining uint64
}

type s11ProofObservation struct {
	kind        string
	count, size int
}

type s11Resources struct {
	mu       sync.Mutex
	active   bool
	counts   s11ResourceCounts
	gas      []s11GasObservation
	proofs   []s11ProofObservation
	backings map[*testscommon.MemDbMock]struct{}
}

func (r *s11Resources) count(add func(*s11ResourceCounts)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.active {
		add(&r.counts)
	}
}

func (r *s11Resources) depth(d uint32) {
	r.count(func(c *s11ResourceCounts) {
		c.returnedReadDepth += uint64(d)
		if d == 0 {
			c.zeroReadDepth++
		}
		if uint64(d) > c.maxReadDepth {
			c.maxReadDepth = uint64(d)
		}
	})
}

func (r *s11Resources) backing(db *testscommon.MemDbMock) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.backings[db] = struct{}{}
}

// Totals over the actual serialized node key/value store, including old
// hashes retained by the fixture's unpruned in-memory backing. This is not
// disk filesystem allocation, DB overhead or compacted live-root size.
func (r *s11Resources) backingSize() (count, size uint64) {
	r.mu.Lock()
	dbs := make([]*testscommon.MemDbMock, 0, len(r.backings))
	for db := range r.backings {
		dbs = append(dbs, db)
	}
	r.mu.Unlock()
	for _, db := range dbs {
		db.RangeKeys(func(key, value []byte) bool {
			count++
			size += uint64(len(key) + len(value))
			return true
		})
	}
	return
}

func s11CPU(t *testing.T) int64 {
	var ru syscall.Rusage
	require.NoError(t, syscall.Getrusage(syscall.RUSAGE_SELF, &ru))
	return ru.Utime.Nano() + ru.Stime.Nano()
}

type s11ResourceStart struct {
	nodes, bytes uint64
	cpu          int64
	at           time.Time
}

func (r *s11Resources) begin(t *testing.T) s11ResourceStart {
	n, b := r.backingSize()
	r.mu.Lock()
	defer r.mu.Unlock()
	require.False(t, r.active)
	r.counts = s11ResourceCounts{}
	r.gas = nil
	r.proofs = nil
	r.active = true
	return s11ResourceStart{n, b, s11CPU(t), time.Now()}
}

func (r *s11Resources) stop() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.active = false
}

func (r *s11Resources) finish(m s11Measure, start s11ResourceStart, phase, path string, shard uint32, output *vmcommon.VMOutput) {
	elapsed, cpu := time.Since(start.at).Nanoseconds(), s11CPU(m.t)-start.cpu
	r.mu.Lock()
	r.active = false
	c, gas := r.counts, append([]s11GasObservation(nil), r.gas...)
	proofs := append([]s11ProofObservation(nil), r.proofs...)
	r.mu.Unlock()
	n, b := r.backingSize()
	geom := s11GeometryFor(m.t)
	key := fmt.Sprintf("%s\t%s\t%t\t%s\t%d\t%s", m.class, m.scenario, geom.balanced, phase, shard, path)
	// CPU includes concurrent runtime/GC work in this isolated test process,
	// not a deterministic consensus measure. Counts are deterministic.
	m.t.Logf("S11_RESOURCE\t%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d",
		key, c.accountReads, c.accountReadBytes, c.accountWrites, c.accountWriteBytes, c.dataReads, c.dataReadBytes, c.dataWrites, c.dataWriteBytes,
		c.hashes, c.hashInput, c.marshals, c.marshalBytes, c.unmarshals, c.unmarshalBytes,
		c.storageReads, c.storageReadBytes, c.storageWrites, c.storageWriteBytes, start.nodes, n, start.bytes, b, elapsed, cpu)
	m.t.Logf("S11_DEPTH\t%s\t%d\t%d\t%d", key, c.returnedReadDepth, c.maxReadDepth, c.zeroReadDepth)
	m.t.Logf("S11_DELETES\t%s\t%d\t%d", key, c.dataDeletes, c.dataDeletedBytes)
	m.t.Logf("S11_TRIE\t%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d", key, c.trieGets, c.trieGetBytes, c.trieDepthSum, c.trieDepthMax, c.trieZeroDepth, c.trieUpdates, c.trieUpdateBytes, c.trieDeletes)
	m.t.Logf("S11_PROOF_CACHE\t%s\t%d\t%d\t%d\t%d", key, c.proofGets, c.proofGetBytes, c.proofPuts, c.proofPutBytes)
	require.GreaterOrEqual(m.t, elapsed, int64(0))
	require.GreaterOrEqual(m.t, cpu, int64(0))
	if len(gas) == 0 {
		m.t.Logf("S11_GAS\t%s\tno-metered-gas-argument\tNA\tNA", key)
	}
	for _, g := range gas {
		m.t.Logf("S11_GAS\t%s\t%s\t%d\t%d", key, g.kind, g.provided, g.remaining)
	}
	for _, p := range proofs {
		m.t.Logf("S11_PROOF\t%s\t%s\t%d\t%d", key, p.kind, p.count, p.size)
	}
	if output == nil {
		return
	}
	m.t.Logf("S11_VM\t%s\t%d\t%d", key, output.GasRemaining, len(output.ReturnData))
	// OutputAccounts is a map; sorting avoids unstable ordering. These are
	// actual emitted VM fields, not fabricated SCR envelopes or network fees.
	type leg struct {
		dest     string
		transfer vmcommon.OutputTransfer
	}
	var legs []leg
	for dest, a := range output.OutputAccounts {
		for _, tr := range a.OutputTransfers {
			legs = append(legs, leg{dest, tr})
		}
	}
	sort.Slice(legs, func(i, j int) bool {
		if legs[i].dest != legs[j].dest {
			return legs[i].dest < legs[j].dest
		}
		return legs[i].transfer.Index < legs[j].transfer.Index
	})
	for ordinal, l := range legs {
		tr := l.transfer
		valueBytes := 0
		if tr.Value != nil {
			valueBytes = len(tr.Value.Bytes())
		}
		m.t.Logf("S11_LEG\t%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d",
			key, ordinal, tr.Index, len(l.dest), len(tr.SenderAddress), len(tr.Data), len(tr.AsyncData), valueBytes, tr.GasLimit, tr.GasLocked)
	}
}

// Only native actual gas arguments/returns or charge callbacks are recorded.
// They are the currently configured fixture-reserve units, never a measured
// CPU-to-gas conversion or proof of paying transaction accounting.
func (m s11Measure) gas(kind string, provided, remaining uint64) {
	geom := s11GeometryFor(m.t)
	if geom == nil || geom.resources == nil {
		return
	}
	r := geom.resources
	r.mu.Lock()
	defer r.mu.Unlock()
	require.True(m.t, r.active)
	r.gas = append(r.gas, s11GasObservation{kind, provided, remaining})
}

func (m s11Measure) proof(kind string, inputs ...[]byte) {
	geom := s11GeometryFor(m.t)
	if geom == nil || geom.resources == nil {
		return
	}
	r := geom.resources
	size := 0
	for _, b := range inputs {
		size += len(b)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	require.True(m.t, r.active)
	r.proofs = append(r.proofs, s11ProofObservation{kind, len(inputs), size})
}

// Count the operations reported by the native collector, preserving every
// other method of the existing disabled test collector.
type s11AccessObserver struct {
	state.StateAccessesCollector
	r *s11Resources
}

func (c *s11AccessObserver) AddStateAccess(a *sc.StateAccess) {
	c.StateAccessesCollector.AddStateAccess(a)
	c.r.count(func(w *s11ResourceCounts) {
		// A DataTrie Get has a main-trie address solely as attribution,
		// not as an additional account read.
		if a.Operation != sc.GetDataTrieValue {
			size := uint64(len(a.MainTrieKey) + len(a.MainTrieVal))
			if a.Type == sc.Read {
				w.accountReads++
				w.accountReadBytes += size
			} else if a.Type == sc.Write {
				w.accountWrites++
				w.accountWriteBytes += size
			}
		}
		for _, d := range a.DataTrieChanges {
			size := uint64(len(d.Key) + len(d.Val))
			if d.Type == sc.Read {
				w.dataReads++
				w.dataReadBytes += size
			} else if d.Type == sc.Write {
				w.dataWrites++
				w.dataWriteBytes += size
				if d.Operation == uint32(sc.Delete) {
					w.dataDeletes++
					w.dataDeletedBytes += size
				}
			}
		}
	})
}

type s11HashObserver struct {
	hashing.Hasher
	r *s11Resources
}

func (h *s11HashObserver) Compute(s string) []byte {
	out := h.Hasher.Compute(s)
	h.r.count(func(w *s11ResourceCounts) { w.hashes++; w.hashInput += uint64(len(s)) })
	return out
}

type s11MarshalObserver struct {
	marshal.Marshalizer
	r *s11Resources
}

func (m *s11MarshalObserver) Marshal(obj interface{}) ([]byte, error) {
	out, e := m.Marshalizer.Marshal(obj)
	m.r.count(func(w *s11ResourceCounts) { w.marshals++; w.marshalBytes += uint64(len(out)) })
	return out, e
}
func (m *s11MarshalObserver) Unmarshal(obj interface{}, raw []byte) error {
	e := m.Marshalizer.Unmarshal(obj, raw)
	m.r.count(func(w *s11ResourceCounts) { w.unmarshals++; w.unmarshalBytes += uint64(len(raw)) })
	return e
}
func (r *s11Resources) read(db *testscommon.MemDbMock, key []byte) ([]byte, error) {
	out, e := db.Get(key)
	r.count(func(w *s11ResourceCounts) { w.storageReads++; w.storageReadBytes += uint64(len(key) + len(out)) })
	return out, e
}
func (r *s11Resources) put(db *testscommon.MemDbMock, key, value []byte) error {
	e := db.Put(key, value)
	r.count(func(w *s11ResourceCounts) { w.storageWrites++; w.storageWriteBytes += uint64(len(key) + len(value)) })
	return e
}

// Keep the native trie implementation (including all node types and
// recreation). Observe every actual native Get/GetWithVersion result, not
// just the outer account-data request, and the exact key and metadata-bearing
// bytes passed to UpdateWithVersion. Depth is the returned edge depth from
// rootDepthLevel=0; zero includes both an empty tree and a single node.
type s11TrieObserver struct {
	state.DataTrie
	r *s11Resources
}

func (r *s11Resources) trieRead(key, value []byte, depth uint32) {
	r.count(func(c *s11ResourceCounts) {
		c.trieGets++
		c.trieGetBytes += uint64(len(key) + len(value))
		c.trieDepthSum += uint64(depth)
		if uint64(depth) > c.trieDepthMax {
			c.trieDepthMax = uint64(depth)
		}
		if depth == 0 {
			c.trieZeroDepth++
		}
	})
}
func (r *s11Resources) trieWrite(key, value []byte) {
	r.count(func(c *s11ResourceCounts) {
		c.trieUpdates++
		c.trieUpdateBytes += uint64(len(key) + len(value))
		if len(value) == 0 {
			c.trieDeletes++
		}
	})
}
func (tr *s11TrieObserver) Get(key []byte) ([]byte, uint32, error) {
	v, d, e := tr.DataTrie.Get(key)
	tr.r.trieRead(key, v, d)
	return v, d, e
}
func (tr *s11TrieObserver) GetWithVersion(key []byte) ([]byte, uint32, uint32, error) {
	v, d, ver, e := tr.DataTrie.GetWithVersion(key)
	tr.r.trieRead(key, v, d)
	return v, d, ver, e
}
func (tr *s11TrieObserver) Update(key, value []byte) error {
	tr.r.trieWrite(key, value)
	return tr.DataTrie.Update(key, value)
}
func (tr *s11TrieObserver) UpdateWithVersion(key, value []byte, version core.TrieNodeVersion) error {
	tr.r.trieWrite(key, value)
	return tr.DataTrie.UpdateWithVersion(key, value, version)
}
func (tr *s11TrieObserver) Delete(key []byte) error {
	tr.r.trieWrite(key, nil)
	return tr.DataTrie.Delete(key)
}
func (tr *s11TrieObserver) Recreate(root common.RootHashHolder) (common.Trie, error) {
	next, e := tr.DataTrie.Recreate(root)
	if e != nil {
		return nil, e
	}
	return &s11TrieObserver{next.(state.DataTrie), tr.r}, nil
}
func (tr *s11TrieObserver) GetTrieStats(address string, root []byte) (common.TrieStatisticsHandler, error) {
	return tr.DataTrie.(common.TrieStats).GetTrieStats(address, root)
}
func (tr *s11TrieObserver) GetProofForQuery(key []byte) ([][]byte, []byte, error) {
	return tr.DataTrie.(interface {
		GetProofForQuery([]byte) ([][]byte, []byte, error)
	}).GetProofForQuery(key)
}
func (r *s11Resources) proofRead(db *testscommon.MemDbMock, key []byte) ([]byte, error) {
	v, e := db.Get(key)
	r.count(func(c *s11ResourceCounts) { c.proofGets++; c.proofGetBytes += uint64(len(key) + len(v)) })
	return v, e
}
func (r *s11Resources) proofPut(db *testscommon.MemDbMock, key, value []byte) error {
	e := db.Put(key, value)
	r.count(func(c *s11ResourceCounts) { c.proofPuts++; c.proofPutBytes += uint64(len(key) + len(value)) })
	return e
}

// Read the exact live nodes of a committed root, using the production
// recreation and serialized-node reader. Deduplicate by hash within this
// backing store, and exclude the observer's own work from phase timings.
func (m s11Measure) checkpoint(store *qualNativeStore, phase string, shard uint32) {
	geom := s11GeometryFor(m.t)
	if geom == nil || geom.resources == nil {
		return
	}
	m.t.Helper()
	root, j := qualSP224State(m.t, store)
	require.Zero(m.t, j)
	tries, e := store.RecreateAllTries(root)
	require.NoError(m.t, e)
	require.NotEmpty(m.t, tries)
	seen := map[string][]byte{}
	var size uint64
	for _, tr := range tries {
		hashes, e := tr.GetAllHashes()
		require.NoError(m.t, e)
		for _, h := range hashes {
			raw, e := tr.GetSerializedNode(h)
			require.NoError(m.t, e)
			require.NotEmpty(m.t, raw)
			if old, ok := seen[string(h)]; ok {
				require.Equal(m.t, old, raw)
				continue
			}
			seen[string(h)] = bytes.Clone(raw)
			size += uint64(len(h) + len(raw))
		}
	}
	require.NotEmpty(m.t, seen)
	var storedNodes, storedBytes uint64
	store.backing.RangeKeys(func(key, value []byte) bool { storedNodes++; storedBytes += uint64(len(key) + len(value)); return true })
	require.LessOrEqual(m.t, uint64(len(seen)), storedNodes)
	require.LessOrEqual(m.t, size, storedBytes)
	after, jafter := qualSP224State(m.t, store)
	require.Equal(m.t, root, after)
	require.Equal(m.t, j, jafter)
	m.t.Logf("S11_LIVE\t%s\t%s\t%t\t%s\t%d\t%d\t%d\t%d\t%d", m.class, m.scenario, geom.balanced, phase, shard, len(seen), size, storedNodes, storedBytes)
}

// Native persistence of the complete component batch. Only invoked at an
// existing fixture commit, or after the last comparison in an isolated
// component fixture; never commit a partially executing native block.
func (m s11Measure) persist(store *qualNativeStore, phase string, shard uint32, commit func() error) {
	geom := s11GeometryFor(m.t)
	if geom == nil || geom.resources == nil {
		if commit != nil {
			require.NoError(m.t, commit())
		}
		return
	}
	m.t.Helper()
	before, _ := qualSP224State(m.t, store)
	r := geom.resources
	start := r.begin(m.t)
	defer r.stop()
	if commit == nil {
		root, e := store.Commit()
		require.NoError(m.t, e)
		require.Equal(m.t, before, root)
	} else {
		require.NoError(m.t, commit())
	}
	r.finish(m, start, "persistence/"+phase, "AccountsDB.Commit (component batch)", shard, nil)
	after, j := qualSP224State(m.t, store)
	require.Equal(m.t, before, after)
	require.Zero(m.t, j)
	m.checkpoint(store, "persistence/"+phase, shard)
}

// The joined activation fixture carries the real original processor and
// its intermediate-result collector. Count actual serialized native SCRs
// from that collector, not reconstructed envelopes. Verify all three real
// emitted activation legs cross the collector. Keep fixture fee accounting
// as an observation only; the fixture is not an authenticated paying source.
func (m s11Measure) activationProcessor(w *closingLeaseWorld, out *vmcommon.VMOutput) {
	geom := s11GeometryFor(m.t)
	if geom.resources == nil {
		return
	}
	root, journal := qualSP224State(m.t, w.store)
	legs := sp232Transfers(out)
	require.Len(m.t, legs, 3)
	matched := make(map[uint32]bool)
	var nativeRows []string
	var sent uint64
	for _, tx := range w.results() {
		res, ok := tx.(*smartContractResult.SmartContractResult)
		require.True(m.t, ok)
		raw, e := (&marshal.GogoProtoMarshalizer{}).Marshal(res)
		require.NoError(m.t, e)
		require.NotEmpty(m.t, raw)
		require.Equal(m.t, len(raw), res.Size())
		kind := "other-native-result"
		for id, leg := range legs {
			if !bytes.Equal(res.RcvAddr, registryDeltaSystemAddress(uint32(id))) {
				continue
			}
			require.False(m.t, matched[uint32(id)])
			expected, err := contexts.AppendTransferAsyncDataToCallData(leg.Data, leg.AsyncData, w.parser.ParseArguments)
			require.NoError(m.t, err)
			expected = append(expected, []byte("@"+hex.EncodeToString(new(big.Int).SetUint64(leg.GasLocked).Bytes()))...)
			require.Equal(m.t, expected, res.Data)
			require.Equal(m.t, leg.GasLimit+leg.GasLocked, res.GasLimit)
			require.Equal(m.t, core.ESDTSCAddress, res.SndAddr)
			require.Equal(m.t, vmData.AsynchronousCall, res.CallType)
			matched[uint32(id)] = true
			kind = fmt.Sprintf("carrier-shard-%d", id)
			sent += res.GasLimit
		}
		nativeRows = append(nativeRows, fmt.Sprintf("%s\t%d\t%d\t%d\t%d\t%d", kind, len(raw), len(res.Data), len(res.SndAddr), len(res.RcvAddr), res.GasLimit))
	}
	require.Len(m.t, matched, 3)
	sort.Strings(nativeRows)
	key := fmt.Sprintf("%s\t%s\t%t\tsource\t%d\t%s", m.class, m.scenario, geom.balanced, core.MetachainShardId, "Activation native processor SCR collector")
	for _, row := range nativeRows {
		m.t.Logf("S11_SCR\t%s\t%s", key, row)
	}
	fees, developer := w.fees()
	require.NotNil(m.t, fees)
	require.NotNil(m.t, developer)
	require.GreaterOrEqual(m.t, fees.Sign(), 0)
	require.GreaterOrEqual(m.t, developer.Sign(), 0)
	require.LessOrEqual(m.t, out.GasRemaining+sent, w.tx.GetGasLimit())
	// Arithmetic over actual native arguments and output snapshot, not the
	// processor's internal economic conversion and not proof of a debit.
	m.t.Logf("S11_PROCESSOR\t%s\t%d\t%d\t%d\t%d\t%s\t%s", key, w.tx.GetGasLimit(), out.GasRemaining, sent, w.tx.GetGasLimit()-out.GasRemaining-sent, fees.String(), developer.String())
	after, j := qualSP224State(m.t, w.store)
	require.Equal(m.t, root, after)
	require.Equal(m.t, journal, j)
}

func TestQualDefectsS11NativeResources(t *testing.T) {
	s11RunCarriers(t, true)
}
