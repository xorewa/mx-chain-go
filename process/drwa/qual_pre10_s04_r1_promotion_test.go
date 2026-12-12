package drwa

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Test-only registered class and proof oracle: this qualifies the existing
// native importer, not actual D01 authority, tariff, or class installation.
func TestQualPre10S04MetachainEnrollmentPromotionRequiresR1(t *testing.T) {
	n := newSP222Node(t, core.MetachainShardId, true)
	args := n.imp.args
	args.Classes = map[string]FinalityRecordClass{d01HolderEnrollmentClass: n.class}
	args.Activation = func(uint32, uint64) error { return nil }
	var err error
	n.imp, err = NewFinalityImport(args)
	require.NoError(t, err)
	key := d01HolderEnrollmentClass + string(args.Hasher.Compute("labelled D01 enrollment instance"))
	s := n.run(n.next(false), key)
	pending := n.value("pending", []byte(key))
	require.NotEmpty(t, pending)
	require.Empty(t, n.final(key))
	n.run(n.next(true))
	n.run(n.next(false))
	n.run(n.next(false))
	q := n.next(false)
	require.Equal(t, s.GetNonce()+4, q.GetNonce())
	before, journal := qualSP224State(t, n.store)
	require.Zero(t, journal)
	require.ErrorIs(t, n.begin(q), ErrInvalidAccountWitness)
	n.revert()
	after, entries := qualSP224State(t, n.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, entries)
	require.Equal(t, pending, n.value("pending", []byte(key)))
	require.Empty(t, n.final(key))
	require.Empty(t, n.imp.CommittedObservations())
	require.True(t, bytes.Equal(n.hash(s), n.executed[string(n.hash(s))].hash))
}

// Reuse the test-only classified R1 geometry and existing native proof oracle.
// No tariff, class, key readiness, or profile is supplied by production here.
func qualPre10S04PromotionR1Inputs(t *testing.T, args *ArgsFinalityImport, n *sp222Node) {
	t.Helper()
	args.MetaLinkEntries = qualF3MetaLinkEntries(t)
	args.MetaLinkShards = 2
	args.MetaLinkEvidenceBytes = 1 << 20
	args.MetaLinkSizes = &testscommon.FieldsSizeCheckerMock{IsProofSizeValidCalled: func(p data.HeaderProofHandler) bool {
		return len(p.GetAggregatedSignature()) != 0
	}}
	args.Proofs = &qualF3ProofReadiness{canonicalTestProofVerifier: n.oracle}
}

func TestQualPre10S04EnrollmentR1PromotionAndShardRead(t *testing.T) {
	for _, balanced := range []bool{false, true} {
		t.Run(fmt.Sprint(balanced), func(t *testing.T) {
			// The unchanged real D01 verifier yields a labelled synthetic body.
			// All native promotion/root writes use the original importer.
			w := qualClaudeR31D01NewWorld(t, "synthetic-sp2-03-programme-1")
			body, cda, fca := w.enrollment(t)
			assessment := w.admit(t, body.statement)
			digest, err := w.producer.controlDigest(body.statement, assessment)
			require.NoError(t, err)
			key, raw, err := w.producer.verifiedEnrollmentRecord(w.ctx, cda, fca, assessment,
				qualD01Proof(t, w.cda, digest), qualD01Proof(t, w.fca, digest))
			require.NoError(t, err)
			n := newSP222Node(t, core.MetachainShardId, true)
			native, _ := qualProtectedFixture(t, balanced)
			n.store = &qualNativeStore{AccountsAdapter: native.adb}
			n.faults = &sp222FaultStore{qualNativeStore: n.store}
			args := n.imp.args
			fault := &qualPre10S04PromotionReadFault{AccountsAdapter: n.faults}
			args.Accounts = fault
			args.Classes = map[string]FinalityRecordClass{d01HolderEnrollmentClass: n.class, "class/": n.class}
			activation := errors.New("labelled historical activation denied")
			var deniedRound uint64
			args.Activation = func(_ uint32, round uint64) error {
				if round == deniedRound {
					return activation
				}
				return nil
			}
			qualPre10S04PromotionR1Inputs(t, &args, n)
			n.imp, err = NewFinalityImport(args)
			require.NoError(t, err)
			s := n.next(false)
			require.NoError(t, n.begin(s))
			require.NoError(t, n.imp.Stage(key, 0, nil, raw, func(gas uint64) error {
				n.class.charged += gas
				return nil
			}))
			ordinary := "class/unrelated"
			require.NoError(t, n.stage(ordinary, 0, nil, "labelled unrelated protected class"))
			n.commit(s)
			pending, otherPending := n.value("pending", key), n.value("pending", []byte(ordinary))
			require.NotEmpty(t, pending)
			require.NotEmpty(t, otherPending)
			h := n.run(n.next(true))
			require.Equal(t, n.executed[string(n.hash(s))].root, n.value("seal", n.hash(s)),
				"R1's write in H must not change the sealed native S root")
			c1 := n.run(n.next(false))
			c2 := n.run(n.next(false))
			q := n.next(false)
			before, journal := qualSP224State(t, n.store)
			before = bytes.Clone(before)
			require.Zero(t, journal)
			charged := n.class.charged
			unchanged := func() {
				t.Helper()
				after, entries := qualSP224State(t, n.store)
				require.Equal(t, before, after)
				require.Equal(t, journal, entries)
				require.Equal(t, pending, n.value("pending", key))
				require.Equal(t, otherPending, n.value("pending", []byte(ordinary)))
				require.Empty(t, n.final(string(key)))
				require.Empty(t, n.final(ordinary))
				require.Empty(t, n.imp.CommittedObservations())
				require.Equal(t, charged, n.class.charged)
			}
			refuse := func(want error) {
				t.Helper()
				require.ErrorIs(t, n.begin(q), want)
				n.revert()
				unchanged()
			}

			// Work-key source read failure and absence are separately
			// refused; neither selects the ordinary proof mode.
			fault.key, err = (&pendingFinalRecords{codec: w.c}).key(finalityWorkKind, n.hash(s), args.Hasher.Compute(string(pending)))
			require.NoError(t, err)
			fault.err = errSP222Fault
			fault.armed = true
			require.ErrorIs(t, n.begin(q), errSP222Fault)
			require.Equal(t, 1, fault.hits)
			fault.armed = false
			n.revert()
			unchanged()
			fault.err = nil
			fault.armed = true
			require.ErrorIs(t, n.begin(q), ErrFinalityImport)
			require.Equal(t, 2, fault.hits)
			fault.armed = false
			n.revert()
			unchanged()

			// Same-fixture single-boundary refusals; restore each before
			// changing the next. No missing observation may be treated as
			// a successful R1 check.
			window := n.imp.metaLink
			n.imp.metaLink = nil
			refuse(ErrInvalidAccountWitness)
			n.imp.metaLink = window
			n.imp.args.MetaLinkShards = 0
			refuse(ErrInvalidAccountWitness)
			n.imp.args.MetaLinkShards = args.MetaLinkShards
			n.imp.args.MetaLinkSizes = nil
			refuse(ErrInvalidAccountWitness)
			n.imp.args.MetaLinkSizes = args.MetaLinkSizes
			n.imp.args.MetaLinkEvidenceBytes = 1
			refuse(ErrInvalidAccountWitness)
			n.imp.args.MetaLinkEvidenceBytes = -1
			refuse(ErrInvalidAccountWitness)
			n.imp.args.MetaLinkEvidenceBytes = args.MetaLinkEvidenceBytes
			n.imp.reader.activation = nil
			refuse(ErrInvalidAccountWitness)
			n.imp.reader.activation = args.Activation
			for _, header := range []data.HeaderHandler{s, h, c1, c2, q} {
				deniedRound = header.GetRound()
				refuse(activation)
			}
			deniedRound = 0
			n.imp.args.MetaLinkSizes = &testscommon.FieldsSizeCheckerMock{IsProofSizeValidCalled: func(data.HeaderProofHandler) bool {
				return false
			}}
			refuse(ErrInvalidAccountWitness)
			n.imp.args.MetaLinkSizes = args.MetaLinkSizes
			ready := args.Proofs.(*qualF3ProofReadiness)
			ready.ready = vm.ErrDRWAValidatorSetUnavailable
			refuse(vm.ErrDRWAValidatorSetUnavailable)
			ready.ready = nil
			lookup, verified := ready.lookups, n.oracle.calls

			// The original native block owns the promotion and its rollback.
			// Re-execution produces identical pending→final bytes and root.
			require.NoError(t, n.begin(q))
			require.Equal(t, 3, ready.lookups-lookup)
			require.Equal(t, 3, n.oracle.calls-verified)
			final := bytes.Clone(n.final(string(key)))
			require.Equal(t, pending, final)
			require.Equal(t, otherPending, n.final(ordinary))
			require.Empty(t, n.value("pending", key))
			require.Empty(t, n.value("pending", []byte(ordinary)))
			expectedRoot := n.root()
			require.NotEqual(t, before, expectedRoot)
			n.revert()
			unchanged()
			require.NoError(t, n.begin(q))
			require.Equal(t, final, n.final(string(key)))
			require.Equal(t, otherPending, n.final(ordinary))
			require.Equal(t, expectedRoot, n.root())
			require.Equal(t, expectedRoot, n.commit(q))
			require.Len(t, n.imp.CommittedObservations(), 2)
			require.Equal(t, charged, n.class.charged)

			// Actual K carries Q's native execution result. Shard B consumes
			// that result through existing references without a local R1
			// window. The synthetic proof oracle still is not an authentic
			// protocol receipt or an installed G3 producer.
			k := n.run(n.next(true))
			d1 := n.run(n.next(false))
			d2 := n.run(n.next(false))
			encode := func(value any) []byte {
				encoded, e := n.mar.Marshal(value)
				require.NoError(t, e)
				return encoded
			}
			witness := canonicalResultWitness{Account: AccountItemWitness{
				Header: encode(k), ExecutedHeader: encode(q),
			}}
			for _, header := range []data.HeaderHandler{k, d1, d2} {
				witness.MetaHeaders = append(witness.MetaHeaders, encode(header))
				witness.MetaProofs = append(witness.MetaProofs, encode(n.src.proofs[string(n.hash(header))]))
			}
			reader := *n.imp.reader
			reader.accounts, err = NewResultAccountReader(qualReaderArgs(balanced))
			require.NoError(t, err)
			physical, err := (&pendingFinalRecords{codec: w.c}).key("final", key)
			require.NoError(t, err)
			proofKey := physical
			if balanced {
				proofKey = w.c.hasher.Compute(string(physical))
			}
			witness.Account, err = reader.accounts.BuildNativeWitness(n.store, n.hash(k), core.MetachainShardId,
				core.SystemAccountAddress, proofKey, witness.Account, args.MetaLinkEvidenceBytes)
			require.NoError(t, err)
			for _, shard := range []uint32{0, 1} {
				t.Run(fmt.Sprintf("consumer-%d", shard), func(t *testing.T) {
					coordinator, err := sharding.NewMultiShardCoordinator(2, shard)
					require.NoError(t, err)
					b := &block.HeaderV3{ShardID: shard, Nonce: 50, Round: d2.GetRound() + 1, Epoch: 4,
						ChainID: []byte("unit-chain"), MetaBlockHashes: [][]byte{n.hash(k), n.hash(d1), n.hash(d2)}}
					witness.Consumer = encode(b)
					host, err := NewConvergenceHost(ArgsConvergenceHost{
						Accounts: w.store, Records: w.c, Reader: &reader,
						Block:  &sp223Block{hash: n.hash(b), header: witness.Consumer, epoch: 4},
						Limits: RegistrationResourceLimits{100, 1 << 20, 100}, EvidenceBytes: args.MetaLinkEvidenceBytes,
					})
					require.NoError(t, err)
					require.Nil(t, host.link)
					sourceRoot, sourceJournal := qualSP224State(t, n.store)
					destRoot, destJournal := qualSP224State(t, w.store)
					sourceRoot, destRoot = bytes.Clone(sourceRoot), bytes.Clone(destRoot)
					unchanged := func() {
						t.Helper()
						r, j := qualSP224State(t, n.store)
						require.Equal(t, sourceRoot, r)
						require.Equal(t, sourceJournal, j)
						r, j = qualSP224State(t, w.store)
						require.Equal(t, destRoot, r)
						require.Equal(t, destJournal, j)
					}
					evidence := sp223Evidence(t, witness)
					coords, err := w.producer.readD01EnrollmentReplicaCoordinates(host, coordinator, body.scope, evidence, args.MetaLinkSizes)
					require.NoError(t, err)
					require.Equal(t, n.hash(s), coords.original)
					require.Equal(t, n.hash(q), coords.finalizedAt)
					require.Equal(t, n.hash(b), coords.consumerIdentity)
					require.Equal(t, key, coords.key)
					require.Equal(t, final, coords.envelope)
					require.Equal(t, w.c.hasher.Compute(string(final)), coords.target)
					require.Equal(t, []uint32{0, 1}, coords.shards)
					unchanged()
					replay, err := w.producer.readD01EnrollmentReplicaCoordinates(host, coordinator, body.scope, evidence, args.MetaLinkSizes)
					require.NoError(t, err)
					require.Equal(t, coords, replay)
					unchanged()
				})
			}
		})
	}
}

func TestQualPre10S04NonEnrollmentPromotionPreservesLegacyPath(t *testing.T) {
	n := newSP222Node(t, core.MetachainShardId, true)
	args := n.imp.args
	args.Classes = map[string]FinalityRecordClass{d01HolderEnrollmentClass: n.class, "class/": n.class}
	var err error
	n.imp, err = NewFinalityImport(args)
	require.NoError(t, err)
	key := "class/non-enrollment"
	n.run(n.next(false), key)
	pending := n.value("pending", []byte(key))
	require.NotEmpty(t, pending)
	n.run(n.next(true))
	n.run(n.next(false))
	n.run(n.next(false))
	n.run(n.next(false))
	require.Equal(t, pending, n.final(key))
	require.Empty(t, n.value("pending", []byte(key)))
	require.Len(t, n.imp.CommittedObservations(), 1)
}

func TestQualPre10S04EnrollmentR1RequiresRootedOrigin(t *testing.T) {
	for _, name := range []string{"recorded", "source-slot-unavailable", "outside-source-epoch"} {
		t.Run(name, func(t *testing.T) {
			n := newSP222Node(t, core.MetachainShardId, true)
			args := n.imp.args
			args.Activation = func(uint32, uint64) error { return nil }
			args.Classes = map[string]FinalityRecordClass{d01HolderEnrollmentClass: n.class}
			qualPre10S04PromotionR1Inputs(t, &args, n)
			var err error
			n.imp, err = NewFinalityImport(args)
			require.NoError(t, err)
			key := d01HolderEnrollmentClass + string(args.Hasher.Compute("synthetic rooted enrollment"))
			s := n.next(false).(*block.MetaBlockV3)
			if name == "outside-source-epoch" {
				s.Epoch = 2
			}
			n.run(s, key)
			pending := n.value("pending", []byte(key))
			require.NotEmpty(t, pending)
			window := n.imp.metaLink
			if name == "source-slot-unavailable" {
				// An unavailable R1 recorder at H leaves S without a
				// native predecessor slot. Restore it for every later block.
				n.imp.metaLink = nil
			}
			n.run(n.next(true))
			require.Equal(t, n.executed[string(n.hash(s))].root, n.value("seal", n.hash(s)))
			n.imp.metaLink = window
			n.run(n.next(false))
			n.run(n.next(false))
			q := n.next(false)
			root, journal := qualSP224State(t, n.store)
			present, err := window.contains(q.GetNonce(), s.GetNonce(), n.hash(s))
			require.NoError(t, err)
			require.Equal(t, name != "source-slot-unavailable", present)
			if name == "recorded" {
				require.NoError(t, n.begin(q))
				require.Equal(t, pending, n.final(key))
				n.commit(q)
				require.Len(t, n.imp.CommittedObservations(), 1)
				return
			}
			before := n.oracle.calls
			require.ErrorIs(t, n.begin(q), ErrInvalidAccountWitness)
			require.Equal(t, before, n.oracle.calls, "refusal precedes the proof oracle")
			n.revert()
			after, entries := qualSP224State(t, n.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, entries)
			require.Equal(t, pending, n.value("pending", []byte(key)))
			require.Empty(t, n.final(key))
			require.Empty(t, n.imp.CommittedObservations())
		})
	}
}

// Faults only an exact native work read; every other account operation uses
// the actual test store. This tests unavailable evidence, not a new writer.
type qualPre10S04PromotionReadFault struct {
	state.AccountsAdapter
	key   []byte
	err   error
	armed bool
	hits  int
}

type qualPre10S04PromotionReadAccount struct {
	state.UserAccountHandler
	fault *qualPre10S04PromotionReadFault
}

func (s *qualPre10S04PromotionReadFault) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	a, err := s.AccountsAdapter.GetExistingAccount(address)
	if err != nil || !bytes.Equal(address, core.SystemAccountAddress) {
		return a, err
	}
	return &qualPre10S04PromotionReadAccount{UserAccountHandler: a.(state.UserAccountHandler), fault: s}, nil
}

func (s *qualPre10S04PromotionReadFault) SaveAccount(a vmcommon.AccountHandler) error {
	if wrapped, ok := a.(*qualPre10S04PromotionReadAccount); ok {
		a = wrapped.UserAccountHandler
	}
	return s.AccountsAdapter.SaveAccount(a)
}

func (a *qualPre10S04PromotionReadAccount) RetrieveValue(key []byte) ([]byte, uint32, error) {
	if a.fault.armed && bytes.Equal(key, a.fault.key) {
		a.fault.hits++
		return nil, 0, a.fault.err
	}
	return a.UserAccountHandler.RetrieveValue(key)
}

func TestQualPre10S04EnrollmentPromotionRefusesShardLocus(t *testing.T) {
	for _, enrollment := range []bool{false, true} {
		t.Run(fmt.Sprint(enrollment), func(t *testing.T) {
			n := newSP222Node(t, 0, true)
			args := n.imp.args
			args.Classes = map[string]FinalityRecordClass{d01HolderEnrollmentClass: n.class, "class/": n.class}
			args.Activation = func(uint32, uint64) error { return nil }
			var err error
			n.imp, err = NewFinalityImport(args)
			require.NoError(t, err)
			require.Nil(t, n.imp.metaLink, "native shard importer cannot own R1")
			key := "class/synthetic-unrelated"
			if enrollment {
				key = d01HolderEnrollmentClass + string(args.Hasher.Compute("labelled locus fixture"))
			}
			s := n.run(n.next(false), key)
			pending := n.value("pending", []byte(key))
			h := n.run(n.next(true))
			m := n.meta([]data.HeaderHandler{h}, []data.HeaderHandler{s})
			n.run(n.next(false, m))
			n.run(n.next(false, n.meta(nil, nil)))
			b := n.next(false, n.meta(nil, nil))
			root, journal := qualSP224State(t, n.store)
			if !enrollment {
				require.NoError(t, n.begin(b))
				require.Equal(t, pending, n.final(key))
				n.commit(b)
				require.Len(t, n.imp.CommittedObservations(), 1)
				return
			}
			require.ErrorIs(t, n.begin(b), ErrInvalidAccountWitness)
			n.revert()
			after, entries := qualSP224State(t, n.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, entries)
			require.Equal(t, pending, n.value("pending", []byte(key)))
			require.Empty(t, n.final(key))
			require.Empty(t, n.imp.CommittedObservations())
		})
	}
}
