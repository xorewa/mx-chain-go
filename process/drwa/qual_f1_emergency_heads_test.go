package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

type f1EmergencyPolicy struct {
	context    EmergencyHeadContext
	profile    EmergencyHeadProfile
	denied     bool
	contextErr error
}

func (p *f1EmergencyPolicy) IsInterfaceNil() bool { return p == nil }
func (p *f1EmergencyPolicy) CurrentEmergencyContext(EmergencyHeadSubject) (EmergencyHeadContext, error) {
	return p.context, p.contextErr
}
func (p *f1EmergencyPolicy) ReadEmergencyProfile(id []byte) (EmergencyHeadProfile, error) {
	if !bytes.Equal(p.profile.ID, id) {
		return EmergencyHeadProfile{}, ErrEmergencyHead
	}
	return p.profile, nil
}
func (p *f1EmergencyPolicy) VerifyEmergencyAuthorization(q EmergencyHeadProposal, _ EmergencyHeadContext, _ []byte) error {
	if p.denied || !bytes.Equal(q.AuthorityVersion, []byte("synthetic-current")) {
		return ErrEmergencyHead
	}
	return nil
}
func (*f1EmergencyPolicy) FinalizationGas(int, int) uint64 { return 7 }

type f1EmergencyPrice struct{ zeroLeg bool }

func (*f1EmergencyPrice) IsInterfaceNil() bool { return false }
func (p *f1EmergencyPrice) CarrierPrice(class string) (CarrierPrice, error) {
	if class != emergencyHeadCarrierClass {
		return CarrierPrice{}, ErrCarrierFunding
	}
	if p.zeroLeg {
		return CarrierPrice{Source: 1}, nil
	}
	return CarrierPrice{Source: 3, Destination: 11, Success: 4, Refund: 2, Completion: 5}, nil
}

// Test-only canonical evidence adapter over the real native final records.
// Not a replacement for the production canonical result proof reader.
type f1EmergencyEvidence struct {
	meta   *EmergencyHeadOwner
	shards map[uint32]*EmergencyHeadOwner
}

func (e *f1EmergencyEvidence) IsInterfaceNil() bool { return e == nil }
func (e *f1EmergencyEvidence) VerifyEmergencyReplica(h EmergencyHead, op string, v uint64, id, proof []byte) error {
	c, _, err := e.meta.currentCandidate(h.EmergencyHeadSubject)
	if err != nil || c == nil {
		return ErrEmergencyHead
	}
	a, err := e.meta.encodeHead(c.head)
	if err != nil {
		return err
	}
	b, err := e.meta.encodeHead(h)
	if err != nil || !bytes.Equal(a, b) || !bytes.Equal(proof, c.head.RestrictionID) || c.operation != op || c.previousVersion != v || !bytes.Equal(c.previousID, id) {
		return ErrEmergencyHead
	}
	return nil
}
func (e *f1EmergencyEvidence) ReadFinalItem(shard uint32, key, evidence []byte) ([]byte, []byte, error) {
	o := e.shards[shard]
	if o == nil || !bytes.Equal(evidence, []byte("test-final-local-proof")) {
		return nil, nil, ErrEmergencyHead
	}
	raw, err := o.heads.read(key)
	return nil, raw, err
}

type f1EmergencyNode struct {
	n       *sp222Node
	o       *EmergencyHeadOwner
	p       *f1EmergencyPolicy
	f       *qualSP227Constitution
	funding *CarrierFunding
}

func f1EmergencyNew(t *testing.T, shard uint32, proof *f1EmergencyEvidence, all []qualSP227Binding) *f1EmergencyNode {
	return f1EmergencyNewOnStore(t, shard, proof, all, nil)
}

func f1EmergencyNewOnStore(t *testing.T, shard uint32, proof *f1EmergencyEvidence, all []qualSP227Binding, store *qualNativeStore, nativeAccounts ...state.AccountsAdapter) *f1EmergencyNode {
	n := newSP222Node(t, shard, true)
	if store != nil {
		n.store = store
		n.faults = &sp222FaultStore{qualNativeStore: store}
		n.imp = n.owner()
	} else {
		budget := binary.BigEndian.AppendUint64(nil, 2)
		budget = binary.BigEndian.AppendUint64(budget, uint64(len(sp223BudgetKey)+32+len(scopedExemptKey())+16))
		budget = binary.BigEndian.AppendUint64(budget, 0)
		budget = binary.BigEndian.AppendUint64(budget, 0)
		qualRecordPut(t, n.store, []byte(sp223BudgetKey), budget)
		qualRecordPut(t, n.store, scopedExemptKey(), scopedExemptRecord(0, 0))
		_, err := n.store.Commit()
		require.NoError(t, err)
	}
	accounts := state.AccountsAdapter(n.faults)
	if len(nativeAccounts) == 1 {
		accounts = nativeAccounts[0]
	}
	p := &f1EmergencyPolicy{context: EmergencyHeadContext{CEBHash: bytes.Repeat([]byte{8}, 32), CEBEpoch: 1, Profile: []byte("synthetic-profile"), Lifecycle: "SETUP", Plane: "NORMAL"},
		profile: EmergencyHeadProfile{ID: []byte("synthetic-profile"), TokenBits: 0x3f, HolderBits: 0x1c0, FirstVersion: 1}}
	f := qualSP227ConstitutionNew(t, all, all[0].Programme)
	if shard != core.MetachainShardId {
		f.clock.End(f.s.v.time)
		f.s.v.time = qualGovernedContext(t, f.clock, shard, 110)
	}
	a := &emergencyScopedAuthority{source: f.source, reader: f.s, limits: f.limits, domain: []byte("synthetic-emergency"), scope: []byte("synthetic-programme"), owner: []byte("synthetic-owner")}
	o, err := NewEmergencyHeadOwner(ArgsEmergencyHeadOwner{Accounts: accounts, Marshaller: n.mar, Hasher: blake2b.NewBlake2b(), Coordinator: sp238SCoordinator(t, shard),
		RecordBytes: 1 << 20, Domain: []byte("synthetic-restriction"), Policy: p, ReplicaAuthority: proof, ScopedAuthority: a})
	require.NoError(t, err)
	args := n.imp.args
	args.Accounts = accounts
	args.Classes = map[string]FinalityRecordClass{EmergencyHeadKeyPrefix: o}
	args.MaxRecordBytes = 1 << 20
	n.imp, err = NewFinalityImport(args)
	require.NoError(t, err)
	require.NoError(t, o.BindFinalityImport(n.imp))
	funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: accounts, Marshaller: n.mar, Hasher: args.Hasher, Block: n.imp, Prices: &f1EmergencyPrice{}, Limits: sp223Ample(), RecordBytes: 4096})
	require.NoError(t, err)
	return &f1EmergencyNode{n: n, o: o, p: p, f: f, funding: funding}
}
func (w *f1EmergencyNode) proposal(s EmergencyHeadSubject, op string, mask uint64) EmergencyHeadProposal {
	t := w.n.t
	h, err := w.o.CurrentHead(s)
	require.NoError(t, err)
	p := EmergencyHeadProposal{EmergencyHeadSubject: s, Operation: op, Mask: mask, AuthorityVersion: []byte("synthetic-current"), Authorization: []byte("fixture-inception")}
	if h != nil {
		p.PreviousVersion = h.Version
		p.PreviousID = h.RestrictionID
	}
	if op == EmergencyInitialize {
		return p
	}
	return w.sign(p)
}
func (w *f1EmergencyNode) sign(p EmergencyHeadProposal) EmergencyHeadProposal {
	t := w.n.t
	p.Authorization = []byte("placeholder")
	c, _, err := w.o.proposal(p)
	require.NoError(t, err)
	c.authorization = nil
	raw, err := w.o.encodeCandidate(c)
	require.NoError(t, err)
	key, err := w.o.key(p.EmergencyHeadSubject)
	require.NoError(t, err)
	digest := w.o.codec.hasher.Compute(string(raw))
	w.f.r = w.o.args.ScopedAuthority.request(key, p.Operation, digest, w.n.self)
	w.f.s.v.lrc = w.p.context.Lifecycle
	w.f.s.v.plane = w.p.context.Plane
	w.f.bindRequest()
	wants := []scopedAuthorityRequirement{{scopedEA, "add", scopedCurrent}}
	if p.Operation == EmergencyRelease {
		wants = []scopedAuthorityRequirement{{scopedPA, "release", scopedCurrent}, {scopedPR, "release", scopedCurrent}}
		if w.f.s.v.highImpact {
			wants = append(wants, scopedAuthorityRequirement{scopedATA, "release", scopedCurrent})
		}
	}
	proofs := w.f.sign(t, wants)
	var frames [][]byte
	for _, proof := range proofs {
		var indexes [][]byte
		for _, i := range proof.indices {
			indexes = append(indexes, binary.BigEndian.AppendUint64(nil, i))
		}
		i, e := w.o.codec.frame(indexes...)
		require.NoError(t, e)
		sigs, e := w.o.codec.frame(proof.signatures...)
		require.NoError(t, e)
		b, e := w.o.codec.frame(proof.id, proof.hash, binary.BigEndian.AppendUint64(nil, proof.version), binary.BigEndian.AppendUint64(nil, uint64(proof.notBefore)), binary.BigEndian.AppendUint64(nil, uint64(proof.until)), i, sigs)
		require.NoError(t, e)
		frames = append(frames, b)
	}
	p.Authorization, err = w.o.codec.frame(frames...)
	require.NoError(t, err)
	return p
}
func (w *f1EmergencyNode) stage(p EmergencyHeadProposal) error {
	if p.Scope == EmergencyTokenScope {
		return w.o.StageToken(p, func(uint64) error { return nil })
	}
	return w.o.StageLocal(p, func(uint64) error { return nil })
}
func (w *f1EmergencyNode) finalize(s data.HeaderHandler) {
	n := w.n
	n.commit(s)
	h := n.run(n.next(true))
	if n.self == core.MetachainShardId {
		for i := 0; i < 3; i++ {
			n.run(n.next(false))
		}
	} else {
		m := n.meta([]data.HeaderHandler{h}, []data.HeaderHandler{s})
		n.run(n.next(false, m))
		for i := 0; i < 2; i++ {
			n.run(n.next(false, n.meta(nil, nil)))
		}
	}
}
func (w *f1EmergencyNode) deny(f func() error) {
	t := w.n.t
	root := w.n.root()
	j := w.n.faults.JournalLen()
	require.Error(t, f())
	require.Equal(t, root, w.n.root())
	require.Equal(t, j, w.n.faults.JournalLen())
}

// Sweep the precise native operations of a request across each single fault.
// Read-only requests must leave the same root/journal on success, and
// mutation requests are reverted only after successful probe execution.
func f1EmergencyHistorySweep(t *testing.T, w *f1EmergencyNode, r *emergencyReplication, mutate bool, run func() error) {
	t.Helper()
	store := w.n.faults
	root, journal := w.n.root(), store.JournalLen()
	check := func(err error, hit bool) bool {
		if !hit {
			require.NoError(t, err)
			if mutate {
				require.NoError(t, store.RevertToSnapshot(journal))
			}
		} else {
			require.Error(t, err)
		}
		require.Equal(t, root, w.n.root())
		require.Equal(t, journal, store.JournalLen())
		return hit
	}
	for _, kind := range []string{"read", "load", "write", "save"} {
		for at := 1; ; at++ {
			require.Less(t, at, 400)
			store.kind, store.at, store.count = kind, at, 0
			e := run()
			hit := store.count >= at
			store.kind = ""
			if !check(e, hit) {
				break
			}
		}
	}
	for _, codec := range []*registrationRecords{r.owner.codec, r.funding.codec} {
		native := codec.marshaller
		fault := &sp237Marshaller{Marshalizer: native}
		codec.marshaller = fault
		for at := 1; ; at++ {
			require.Less(t, at, 600)
			fault.at, fault.calls, fault.hit = at, 0, false
			e := run()
			hit := fault.hit
			fault.at = 0
			if !check(e, hit) {
				break
			}
		}
		codec.marshaller = native
	}
}

func TestQualF1EmergencyHeads(t *testing.T) {
	all := qualSP227Rosters(t)
	evidence := &f1EmergencyEvidence{shards: map[uint32]*EmergencyHeadOwner{}}
	w := f1EmergencyNew(t, core.MetachainShardId, evidence, all)
	evidence.meta = w.o
	token := []byte("RWA-abcdef")
	s := EmergencyHeadSubject{Token: token, Scope: EmergencyTokenScope, Subject: token}
	v, err := NewSetupTokenEmergencyVerifier(w.o)
	require.NoError(t, err)
	require.Error(t, v.VerifyTokenRestrictionInactive(token))
	// An absent head is still an ordinary semantic refusal, not a fault.
	readOnly := &emergencyReplication{owner: w.o, funding: w.funding}
	absentRoot, absentJournal := w.n.root(), w.n.faults.JournalLen()
	leg, candidate, missingErr := readOnly.leg(s)
	require.ErrorIs(t, missingErr, ErrEmergencyHead)
	require.Nil(t, leg)
	require.Nil(t, candidate)
	require.Equal(t, absentRoot, w.n.root())
	require.Equal(t, absentJournal, w.n.faults.JournalLen())
	b := w.n.next(false)
	require.NoError(t, w.n.begin(b))
	p := w.proposal(s, EmergencyInitialize, 0)
	w.p.denied = true
	w.deny(func() error { return w.stage(p) })
	w.p.denied = false
	require.NoError(t, w.stage(p))
	require.Error(t, v.VerifyTokenRestrictionInactive(token), "pending is not a current inactive head")
	w.deny(func() error { return w.stage(p) })
	w.finalize(b)
	require.NoError(t, v.VerifyTokenRestrictionInactive(token))
	shards := make([]*f1EmergencyNode, 3)
	for i := range shards {
		shards[i] = f1EmergencyNew(t, uint32(i), evidence, all)
		evidence.shards[uint32(i)] = shards[i].o
	}
	r := &emergencyReplication{owner: w.o, funding: w.funding, reader: evidence}
	require.NoError(t, r.bindHistory())
	require.Error(t, r.bindHistory())
	require.False(t, r.IsInterfaceNil())
	require.True(t, (*emergencyReplication)(nil).IsInterfaceNil())
	require.Error(t, (*emergencyReplication)(nil).bindHistory())
	// Diagnostic-only read failure: no new proof or emergency route is installed.
	root, journal := w.n.root(), w.n.faults.JournalLen()
	w.n.faults.kind, w.n.faults.at, w.n.faults.count = "read", 1, 0
	_, _, _, e := r.historicalLeg(s, w.p.profile.FirstVersion)
	w.n.faults.kind = ""
	require.ErrorIs(t, e, errSP222Fault)
	require.Equal(t, root, w.n.root())
	require.Equal(t, journal, w.n.faults.JournalLen())
	w.n.faults.kind, w.n.faults.at, w.n.faults.count = "read", 1, 0
	_, _, e = r.history(s, w.p.profile.FirstVersion)
	w.n.faults.kind = ""
	require.ErrorIs(t, e, errSP222Fault)
	require.Equal(t, root, w.n.root())
	require.Equal(t, journal, w.n.faults.JournalLen())
	_, e = r.historyKey(EmergencyHeadSubject{}, 1)
	require.Error(t, e)
	_, _, e = r.history(EmergencyHeadSubject{}, 1)
	require.Error(t, e)
	_, e = (*emergencyReplication)(nil).ReadPreOpenEffectInventory(token, 1, w.p.context.CEBHash)
	require.Error(t, e)
	_, e = r.ReadPreOpenEffectInventory(token, 0, w.p.context.CEBHash)
	require.Error(t, e)
	_, e = r.ReadPreOpenEffectInventory(token, 1, nil)
	require.Error(t, e)
	_, e = r.ReadPreOpenEffectInventory(token, 2, w.p.context.CEBHash)
	require.Error(t, e)
	readHistory := func() (*SetupOriginEffectInventory, error) {
		return r.ReadPreOpenEffectInventory(token, w.p.context.CEBEpoch, w.p.context.CEBHash)
	}
	w.deny(func() error { _, e := readHistory(); return e })
	replicate := func() {
		c, _, e := w.o.currentCandidate(s)
		require.NoError(t, e)
		key, e := w.o.key(s)
		require.NoError(t, e)
		physical, e := w.o.heads.key("final", key)
		require.NoError(t, e)
		var fixtures [3]*canonicalTestFixture
		var proofs [3][]byte
		for i := range fixtures {
			fixtures[i], proofs[i] = f1EmergencyCanonicalProof(t, w, uint32(i), physical)
		}
		b := w.n.next(false)
		require.NoError(t, w.n.begin(b))
		w.deny(func() error { _, e := r.dispatch(s, 1); return e })
		oldPrices := w.funding.args.Prices
		w.funding.args.Prices = &f1EmergencyPrice{zeroLeg: true}
		w.deny(func() error { _, e := r.dispatch(s, 1000); return e })
		w.funding.args.Prices = oldPrices
		if c.head.Version == 1 {
			f1EmergencyHistorySweep(t, w, r, true, func() error { _, e := r.dispatch(s, 1000); return e })
		}
		out, e := r.dispatch(s, 1000)
		require.NoError(t, e)
		require.Len(t, sp232Transfers(out), 3)
		require.Equal(t, uint64(937), out.GasRemaining)
		for shard := uint32(0); shard < 3; shard++ {
			addr := registryDeltaSystemAddress(shard)
			transfer := out.OutputAccounts[string(addr)].OutputTransfers[0]
			input := sp232Input(t, addr, transfer, "synthetic-emergency")
			require.Len(t, input.Arguments, 2)
			fields, e := w.o.codec.unframe(input.Arguments[0], 4)
			require.NoError(t, e)
			h, e := w.o.decodeHead(fields[0])
			require.NoError(t, e)
			require.Equal(t, c.head, h)
			require.Equal(t, c.operation, string(fields[1]))
			require.Equal(t, c.previousVersion, binary.BigEndian.Uint64(fields[2]))
			require.Equal(t, c.previousID, fields[3])
			require.Equal(t, uint64(20), transfer.GasLimit)
			require.Equal(t, uint64(11), binary.BigEndian.Uint64(input.Arguments[1]))
		}
		w.deny(func() error { _, e := r.dispatch(s, 1000); return e })
		w.deny(func() error { _, e := r.redrive(s, 3, 1000); return e })
		w.deny(func() error { _, e := r.redrive(s, 0, 1); return e })
		re, e := r.redrive(s, 0, 1000)
		require.NoError(t, e)
		rt := re.OutputAccounts[string(registryDeltaSystemAddress(0))].OutputTransfers[0]
		original := out.OutputAccounts[string(registryDeltaSystemAddress(0))].OutputTransfers[0]
		require.Equal(t, original.Data, rt.Data)
		require.Equal(t, original.GasLimit, rt.GasLimit)
		require.Equal(t, uint64(977), re.GasRemaining)
		w.n.commit(b)
		w.deny(func() error { _, e := readHistory(); return e })
		for i, local := range shards {
			f, proof := fixtures[i], proofs[i]
			prior, _, e := local.o.currentCandidate(s)
			require.NoError(t, e)
			if prior != nil {
				require.NotEqual(t, prior.head.Version, c.head.Version)
			}
			tip := f.hash(f.w.MetaHeaders[len(f.w.MetaHeaders)-1])
			lb := local.n.next(false, tip)
			require.NoError(t, local.n.begin(lb))
			raw, e := local.n.mar.Marshal(lb)
			require.NoError(t, e)
			blockSource := &sp223Block{hash: local.n.hash(lb), header: raw, epoch: lb.GetEpoch()}
			host, e := NewConvergenceHost(ArgsConvergenceHost{Accounts: local.n.faults, Records: local.o.codec, Reader: f.reader, Block: blockSource, Limits: sp223Ample(), EvidenceBytes: 1 << 20})
			require.NoError(t, e)
			local.o.args.ReplicaAuthority = &emergencyCanonicalSource{owner: local.o, host: host}
			stage := func(proof []byte) error {
				return local.o.StageReplica(c.head, c.operation, c.previousVersion, c.previousID, proof, func(uint64) error { return nil })
			}
			local.deny(func() error { return stage([]byte("bad")) })
			badH := c.head
			badH.RestrictionID = []byte("wrong")
			local.deny(func() error {
				return local.o.StageReplica(badH, c.operation, c.previousVersion, c.previousID, proof, func(uint64) error { return nil })
			})
			local.p.contextErr = ErrEmergencyHead
			local.deny(func() error { return stage(proof) })
			local.p.contextErr = nil
			local.n.faults.kind, local.n.faults.at, local.n.faults.count = "read", 1, 0
			require.Error(t, stage(proof))
			local.n.faults.kind = ""

			address := registryDeltaSystemAddress(uint32(i))
			transfer := out.OutputAccounts[string(address)].OutputTransfers[0]
			input := sp232Input(t, address, transfer, "synthetic-emergency")
			for _, bad := range []struct {
				body, work []byte
				gas        uint64
			}{
				{input.Arguments[0], nil, transfer.GasLimit},
				{input.Arguments[0], input.Arguments[1], 1},
				{[]byte("bad packet"), input.Arguments[1], transfer.GasLimit},
				{qualRecordFrame([]byte("bad head"), []byte(c.operation), binary.BigEndian.AppendUint64(nil, c.previousVersion), c.previousID), input.Arguments[1], transfer.GasLimit},
			} {
				local.deny(func() error {
					_, e := local.o.stageCarrier(bad.body, bad.work, proof, bad.gas, 2)
					return e
				})
			}
			local.deny(func() error {
				_, e := local.o.stageCarrier(input.Arguments[0], input.Arguments[1], proof, transfer.GasLimit, 5)
				return e
			})
			remaining, e := local.o.stageCarrier(input.Arguments[0], input.Arguments[1], proof, transfer.GasLimit, 2)
			require.NoError(t, e)
			require.Equal(t, uint64(11), remaining)
			stillLocal, _, e := local.o.currentCandidate(s)
			require.NoError(t, e)
			require.Equal(t, prior, stillLocal, "pending replicated head is not locally authoritative")
			r.reader = evidence
			w.deny(func() error { _, e := r.acknowledge(s, uint32(i), []byte("test-final-local-proof"), 100); return e })
			w.deny(func() error { _, e := r.acknowledge(s, uint32(i), []byte("malformed"), 100); return e })
			local.finalize(lb)
			h, e := local.o.CurrentHead(s)
			require.NoError(t, e)
			require.Equal(t, c.head, *h)
			duplicate := local.n.next(false, tip)
			require.NoError(t, local.n.begin(duplicate))
			raw, e = local.n.mar.Marshal(duplicate)
			require.NoError(t, e)
			blockSource.hash, blockSource.header = local.n.hash(duplicate), raw
			root := local.n.root()
			require.NoError(t, stage(proof))
			require.Equal(t, root, local.n.root())
			local.deny(func() error {
				return local.o.StageReplica(c.head, "another", c.previousVersion, c.previousID, proof, func(uint64) error { return nil })
			})
			local.deny(func() error { return stage([]byte("bad")) })
			if prior != nil {
				local.deny(func() error {
					return local.o.StageReplica(prior.head, prior.operation, prior.previousVersion, prior.previousID, prior.authorization, func(uint64) error { return nil })
				})
			}
			skipped := c.head
			skipped.Version += 2
			skipped.RestrictionID, e = local.o.restrictionID(key, skipped)
			require.NoError(t, e)
			local.deny(func() error {
				return local.o.StageReplica(skipped, c.operation, c.head.Version, c.head.RestrictionID, proof, func(uint64) error { return nil })
			})
			local.n.commit(duplicate)
			// The actual source block is a descendant of the meta header which
			// authenticated the shard's final record root. The same canonical proof
			// reader that ordinary convergence uses now validates the ACK.
			ackFixture, _ := f1EmergencyCanonicalProof(t, local, core.MetachainShardId, physical)
			first := w.n.next(false).(*block.MetaBlockV3)
			first.ShardInfoProposal = ackFixture.metas[0].ShardInfoProposal
			first.ShardInfo = ackFixture.metas[0].ShardInfo
			w.n.run(first)
			second := w.n.run(w.n.next(false)).(*block.MetaBlockV3)
			third := w.n.run(w.n.next(false)).(*block.MetaBlockV3)
			ackFixture.metas = []*block.MetaBlockV3{first, second, third}
			ackFixture.rechain(t)
			ackProof := sp223Evidence(t, ackFixture.w)
			ackBlock := w.n.next(false)
			require.NoError(t, w.n.begin(ackBlock))
			ackHost, e := NewConvergenceHost(ArgsConvergenceHost{Accounts: w.n.faults, Records: w.o.codec, Reader: ackFixture.reader, Block: w.n.imp, Limits: sp223Ample(), EvidenceBytes: 1 << 20})
			require.NoError(t, e)
			r.reader = ackHost
			w.deny(func() error { _, e := r.acknowledge(s, uint32((i+1)%3), ackProof, 100); return e })
			w.deny(func() error { _, e := r.acknowledge(s, uint32(i), ackProof, 1); return e })
			if c.head.Version == 1 && i == 0 {
				f1EmergencyHistorySweep(t, w, r, true, func() error { _, e := r.acknowledge(s, 0, ackProof, 100); return e })
				// Existing component fixture: native save unavailability
				// is distinct from ordinary insufficient gas.
				before, journal := w.n.root(), w.n.faults.JournalLen()
				denied, cause := r.acknowledgeVersion(s, c.head.Version, uint32(i), ackProof, 1)
				require.ErrorIs(t, cause, ErrEmergencyHead)
				require.Equal(t, CarrierOutcomeResult{}, denied)
				require.Equal(t, before, w.n.root())
				require.Equal(t, journal, w.n.faults.JournalLen())

				w.n.faults.kind, w.n.faults.at, w.n.faults.count = "save", 1, 0
				denied, cause = r.acknowledgeVersion(s, c.head.Version, uint32(i), ackProof, 100)
				w.n.faults.kind = ""
				require.Equal(t, 1, w.n.faults.count)
				require.ErrorIs(t, cause, errSP222Fault)
				require.NotErrorIs(t, cause, ErrEmergencyHead)
				require.Equal(t, CarrierOutcomeResult{}, denied)
				require.Equal(t, before, w.n.root())
				require.Equal(t, journal, w.n.faults.JournalLen())
			}
			result, e := r.acknowledge(s, uint32(i), ackProof, 100)
			require.NoError(t, e)
			require.True(t, result.Applied)
			require.Equal(t, i == 2, result.Terminal)
			root = w.n.root()
			result, e = r.acknowledge(s, uint32(i), ackProof, 100)
			require.NoError(t, e)
			require.False(t, result.Applied)
			require.Equal(t, root, w.n.root())
			w.deny(func() error { _, e := r.redrive(s, uint32(i), 1000); return e })
			w.n.commit(ackBlock)
			if i != 2 {
				w.deny(func() error { _, e := readHistory(); return e })
			}
		}
		if c.head.Version == 1 {
			f1EmergencyHistorySweep(t, w, r, false, func() error { _, e := readHistory(); return e })
		}
		var inventory *SetupOriginEffectInventory
		dep2C9StateUnchanged(t, w.n.store, func() {
			var err error
			inventory, err = readHistory()
			require.NoError(t, err)
		})
		require.Len(t, inventory.Effects, int(c.head.Version))
		require.True(t, validSetupOriginInventory(inventory, token, 1, w.p.context.CEBHash, 3))
		// An already completed legacy post-head dispatch remains readable on
		// its old route, but cannot be credited to a newly selected prepaid C9.
		r.prepaidRequired = true
		_, e = readHistory()
		require.ErrorIs(t, e, ErrEmergencyHead)
		r.prepaidRequired = false
		// Independently remove every history entry and every target receipt,
		// even after that version's carrier is terminal.
		for version := uint64(1); version <= c.head.Version; version++ {
			key, entry, e := r.history(s, version)
			require.NoError(t, e)
			// Match the retained canonical version's identity and individual
			// proof slots rather than only checking the inventory's shape.
			leg, e := r.candidateLeg(&entry.candidate)
			require.NoError(t, e)
			matches := 0
			for _, effect := range inventory.Effects {
				if !bytes.Equal(effect.Identity, leg.effect) {
					continue
				}
				matches++
				require.Equal(t, []uint32{0, 1, 2}, effect.Targets)
				require.Len(t, effect.TerminalProofs, 3)
				for shard, proof := range effect.TerminalProofs {
					require.Equal(t, entry.proofs[shard*32:(shard+1)*32], proof)
				}
			}
			require.Equal(t, 1, matches)
			refuseThenRecover := func(snapshot int) {
				t.Helper()
				dep2C9StateUnchanged(t, w.n.store, func() {
					got, err := readHistory()
					require.ErrorIs(t, err, ErrEmergencyHead)
					require.Nil(t, got)
				})
				require.NoError(t, w.n.store.RevertToSnapshot(snapshot))
				dep2C9StateUnchanged(t, w.n.store, func() {
					got, err := readHistory()
					require.NoError(t, err)
					require.Equal(t, inventory, got)
				})
			}
			for _, bad := range [][]byte{nil, []byte("corrupt"), qualRecordFrame(entry.raw, []byte("invalid slots"))} {
				snapshot := w.n.store.JournalLen()
				qualRecordPut(t, w.n.store, key, bad)
				refuseThenRecover(snapshot)
			}
			for shard := 0; shard < 3; shard++ {
				snapshot := w.n.store.JournalLen()
				missing := bytes.Clone(entry.proofs)
				clear(missing[shard*32 : (shard+1)*32])
				value, e := w.funding.codec.frame(entry.raw, missing)
				require.NoError(t, e)
				qualRecordPut(t, w.n.store, key, value)
				refuseThenRecover(snapshot)
			}
		}

	}
	replicate()
	for _, step := range []struct {
		op   string
		mask uint64
	}{{EmergencyAdd, 1}, {EmergencyAdd, 1}, {EmergencyAdd, 3}, {EmergencyRelease, 1}, {EmergencyRelease, 0}} {
		b = w.n.next(false)
		require.NoError(t, w.n.begin(b))
		p = w.proposal(s, step.op, step.mask)
		bad := p
		bad.Authorization = []byte("not a certificate")
		w.deny(func() error { return w.stage(bad) })
		bad = p
		bad.PreviousVersion++
		w.deny(func() error { return w.stage(bad) })
		bad = p
		bad.PreviousID = []byte("stale")
		w.deny(func() error { return w.stage(bad) })
		if step.mask == 1 && step.op == EmergencyAdd {
			f1EmergencyHistorySweep(t, w, r, true, func() error { return w.stage(p) })
		}
		require.NoError(t, w.stage(p))
		w.deny(func() error { _, e := readHistory(); return e })
		w.deny(func() error { return w.stage(p) })
		if step.op == EmergencyAdd {
			competitor := w.proposal(s, EmergencyAdd, step.mask|4)
			w.deny(func() error { return w.stage(competitor) })
		}
		w.finalize(b)
		if step.mask == 0 {
			require.NoError(t, v.VerifyTokenRestrictionInactive(token))
		} else {
			require.Error(t, v.VerifyTokenRestrictionInactive(token))
		}
		replicate()
	}
	require.Equal(t, "SETUP", w.p.context.Lifecycle, "release does not change lifecycle")
	// No terminal mutation, and no release in Fail-Safe.
	b = w.n.next(false)
	require.NoError(t, w.n.begin(b))
	p = w.proposal(s, EmergencyAdd, 1)
	w.p.context.Lifecycle = "RETIRED"
	w.deny(func() error { return w.stage(p) })
	w.p.context.Lifecycle = "WIND_DOWN_SEALED"
	w.deny(func() error { return w.stage(p) })
	w.p.context.Lifecycle = "SETUP"
	require.NoError(t, w.stage(p))
	w.finalize(b)
	// A canonical proof for the older source is obtained before its meta
	// head is replaced. The lagging replica will consume this proof later.
	lagKey, e := w.o.key(s)
	require.NoError(t, e)
	lagPhysical, e := w.o.heads.key("final", lagKey)
	require.NoError(t, e)
	lagFixture, lagProof := f1EmergencyCanonicalProof(t, w, 2, lagPhysical)
	p = w.proposal(s, EmergencyRelease, 0)
	b = w.n.next(false)
	require.NoError(t, w.n.begin(b))
	w.p.context.Plane = "FAIL_SAFE"
	w.deny(func() error { return w.stage(p) })
	w.p.context.Plane = "FAIL_SAFE"
	p = w.proposal(s, EmergencyAdd, 3)
	f1EmergencyHistorySweep(t, w, r, true, func() error { return w.stage(p) })
	require.NoError(t, w.stage(p))
	w.finalize(b)
	h, err := w.o.CurrentHead(s)
	require.NoError(t, err)
	require.Equal(t, uint64(3), h.Mask)
	w.p.context.Plane = "NORMAL"
	// Version 7 was never dispatched before version 8 became canonical.
	// Its exact source record is retained by the origin before overwrite,
	// allowing delayed first dispatch and redrive by version, not a snapshot.
	_, retained, err := r.history(s, h.Version-1)
	require.NoError(t, err)
	require.Equal(t, uint64(1), retained.candidate.head.Mask)
	w.deny(func() error { _, e := readHistory(); return e })
	b = w.n.next(false)
	require.NoError(t, w.n.begin(b))
	output, err := r.dispatchVersion(s, h.Version-1, 1000)
	require.NoError(t, err)
	redrive, err := r.redriveVersion(s, h.Version-1, 2, 1000)
	require.NoError(t, err)
	require.Equal(t, output.OutputAccounts[string(registryDeltaSystemAddress(2))].OutputTransfers[0].Data,
		redrive.OutputAccounts[string(registryDeltaSystemAddress(2))].OutputTransfers[0].Data)
	w.deny(func() error { _, e := r.dispatchVersion(s, h.Version+1, 1000); return e })
	w.deny(func() error { _, e := r.dispatchVersion(s, h.Version-1, 1000); return e })
	w.n.commit(b)
	// Lag after a newer meta version: apply an exact older canonical
	// witness, then acknowledge that old version through the real native
	// result proof rather than the latest meta head or a callback.
	local := shards[2]
	tip := lagFixture.hash(lagFixture.w.MetaHeaders[len(lagFixture.w.MetaHeaders)-1])
	lb := local.n.next(false, tip)
	require.NoError(t, local.n.begin(lb))
	raw, e := local.n.mar.Marshal(lb)
	require.NoError(t, e)
	lh, e := NewConvergenceHost(ArgsConvergenceHost{Accounts: local.n.faults, Records: local.o.codec, Reader: lagFixture.reader, Block: &sp223Block{hash: local.n.hash(lb), header: raw, epoch: lb.GetEpoch()}, Limits: sp223Ample(), EvidenceBytes: 1 << 20})
	require.NoError(t, e)
	local.o.args.ReplicaAuthority = &emergencyCanonicalSource{owner: local.o, host: lh}
	transfer := output.OutputAccounts[string(registryDeltaSystemAddress(2))].OutputTransfers[0]
	input := sp232Input(t, registryDeltaSystemAddress(2), transfer, "lagging emergency delivery")
	_, e = local.o.stageCarrier(input.Arguments[0], input.Arguments[1], lagProof, transfer.GasLimit, 2)
	require.NoError(t, e)
	local.finalize(lb)
	ackFixture, _ := f1EmergencyCanonicalProof(t, local, core.MetachainShardId, lagPhysical)
	first := w.n.next(false).(*block.MetaBlockV3)
	first.ShardInfoProposal, first.ShardInfo = ackFixture.metas[0].ShardInfoProposal, ackFixture.metas[0].ShardInfo
	w.n.run(first)
	second := w.n.run(w.n.next(false)).(*block.MetaBlockV3)
	third := w.n.run(w.n.next(false)).(*block.MetaBlockV3)
	ackFixture.metas = []*block.MetaBlockV3{first, second, third}
	ackFixture.rechain(t)
	b = w.n.next(false)
	require.NoError(t, w.n.begin(b))
	ackHost, e := NewConvergenceHost(ArgsConvergenceHost{Accounts: w.n.faults, Records: w.o.codec, Reader: ackFixture.reader, Block: w.n.imp, Limits: sp223Ample(), EvidenceBytes: 1 << 20})
	require.NoError(t, e)
	r.reader = ackHost
	proof := sp223Evidence(t, ackFixture.w)
	w.deny(func() error { _, e := r.acknowledgeVersion(s, h.Version, 2, proof, 100); return e })
	result, e := r.acknowledgeVersion(s, h.Version-1, 2, proof, 100)
	require.NoError(t, e)
	require.True(t, result.Applied)
	require.False(t, result.Terminal)
	w.n.commit(b)
	// Recreate the native owners over the committed store. A lagging version
	// remains available and incomplete; an absent slot cannot become zero.
	restart := f1EmergencyNewOnStore(t, core.MetachainShardId, evidence, all, w.n.store)
	restarted := &emergencyReplication{owner: restart.o, funding: restart.funding, reader: evidence}
	require.NoError(t, restarted.bindHistory())
	_, entry, err := restarted.history(s, h.Version-1)
	require.NoError(t, err)
	require.Equal(t, retained.raw, entry.raw)
	require.NotEqual(t, make([]byte, 32), entry.proofs[64:96])
	require.Equal(t, make([]byte, 64), entry.proofs[:64])
	_, err = restarted.ReadPreOpenEffectInventory(token, 1, restart.p.context.CEBHash)
	require.Error(t, err)
}

func TestQualF1EmergencyHeadHolderAndIndependentRelease(t *testing.T) {
	all := qualSP227Rosters(t)
	w := f1EmergencyNew(t, 0, nil, all)
	holder := bytes.Repeat([]byte{0}, 32)
	s := EmergencyHeadSubject{Token: []byte("RWA-abcdef"), Scope: EmergencyHolderScope, Subject: holder}
	require.Equal(t, uint32(0), w.o.args.Coordinator.ComputeId(holder))
	stage := func(op string, mask uint64) {
		b := w.n.next(false)
		require.NoError(t, w.n.begin(b))
		p := w.proposal(s, op, mask)
		require.NoError(t, w.stage(p))
		w.finalize(b)
	}
	stage(EmergencyInitialize, 0)
	stage(EmergencyAdd, 0x40)
	stage(EmergencyAdd, 0xc0)
	stage(EmergencyRelease, 0x40)
	b := w.n.next(false)
	require.NoError(t, w.n.begin(b))
	p := w.proposal(s, EmergencyRelease, 0)
	frames, err := w.o.codec.unframe(p.Authorization, 2)
	require.NoError(t, err)
	for _, frame := range frames {
		bad := p
		bad.Authorization, err = w.o.codec.frame(frame)
		require.NoError(t, err)
		w.deny(func() error { return w.stage(bad) })
	}
	w.f.s.v.highImpact = true
	w.deny(func() error { return w.stage(p) })
	p = w.sign(p)
	require.NoError(t, w.stage(p))
	w.finalize(b)
	h, err := w.o.CurrentHead(s)
	require.NoError(t, err)
	require.False(t, h.Active)
	b = w.n.next(false)
	require.NoError(t, w.n.begin(b))
	p = w.proposal(s, EmergencyAdd, 0x40)
	w.deny(func() error { return w.o.StageLocal(p, func(uint64) error { return errors.New("gas refusal") }) })
	require.NoError(t, w.stage(p))
	w.finalize(b)
}

// Witness construction uses the existing SP2-22 native trie witness builder,
// over the actual committed emergency record, not a planted emergency head.
func f1EmergencyCanonicalProof(t *testing.T, w *f1EmergencyNode, consumer uint32, key []byte) (*canonicalTestFixture, []byte) {
	f := newCanonicalTestFixture(t, w.n.self, consumer)
	root := w.n.root()
	producer := w.n.self
	if producer == core.MetachainShardId {
		h := f.metas[0]
		h.ExecutionResults[0].ExecutionResult.BaseExecutionResult.RootHash = root
		f.w.Account.Header = f.encode(t, h)
	} else {
		h := &block.HeaderV3{}
		require.NoError(t, w.n.mar.Unmarshal(h, f.w.Account.Header))
		h.ExecutionResults[0].BaseExecutionResult.RootHash = root
		f.w.Account.Header = f.encode(t, h)
		f.w.HeaderProof = f.proof(t, h, f.w.Account.Header)
		f.metas[0].ShardInfoProposal[0].HeaderHash = f.hash(f.w.Account.Header)
	}
	f.rechain(t)
	witness := cloneCanonicalResultWitness(f.w)
	var err error
	witness.Account, err = f.reader.accounts.BuildNativeWitness(w.n.store, f.hash(f.w.Account.Header), producer, core.SystemAccountAddress, s11PhysicalKey(t, f.hash, key), f.w.Account, 1<<20)
	require.NoError(t, err)
	f.w.Account = witness.Account
	return f, sp223Evidence(t, witness)
}
func TestQualF1EmergencyCanonicalEvidence(t *testing.T) {
	all := qualSP227Rosters(t)
	meta := f1EmergencyNew(t, core.MetachainShardId, nil, all)
	shard := f1EmergencyNew(t, 1, nil, all)
	token := []byte("RWA-abcdef")
	s := EmergencyHeadSubject{Token: token, Scope: EmergencyTokenScope, Subject: token}
	b := meta.n.next(false)
	require.NoError(t, meta.n.begin(b))
	require.NoError(t, meta.stage(meta.proposal(s, EmergencyInitialize, 0)))
	meta.finalize(b)
	c, _, err := meta.o.currentCandidate(s)
	require.NoError(t, err)
	key, err := meta.o.key(s)
	require.NoError(t, err)
	physical, err := meta.o.heads.key("final", key)
	require.NoError(t, err)
	f, evidence := f1EmergencyCanonicalProof(t, meta, 1, physical)
	blockSource := &sp223Block{hash: f.bHash, header: f.w.Consumer, epoch: 4}
	host, err := NewConvergenceHost(ArgsConvergenceHost{Accounts: shard.n.faults, Records: shard.o.codec, Reader: f.reader, Block: blockSource, Limits: sp223Ample(), EvidenceBytes: 1 << 20})
	require.NoError(t, err)
	a := &emergencyCanonicalSource{owner: shard.o, host: host}
	require.NoError(t, a.VerifyEmergencyReplica(c.head, c.operation, c.previousVersion, c.previousID, evidence))
	require.Error(t, a.VerifyEmergencyReplica(c.head, EmergencyAdd, c.previousVersion, c.previousID, evidence))
	bad := c.head
	bad.Mask = 1
	require.Error(t, a.VerifyEmergencyReplica(bad, c.operation, c.previousVersion, c.previousID, evidence))
	require.Error(t, a.VerifyEmergencyReplica(c.head, c.operation, c.previousVersion, c.previousID, []byte("bad evidence")))
	badH := c.head
	badH.Subject = []byte("invalid")
	require.Error(t, a.VerifyEmergencyReplica(badH, c.operation, c.previousVersion, c.previousID, evidence))
	blockSource.hash = []byte("other context")
	require.Error(t, a.VerifyEmergencyReplica(c.head, c.operation, c.previousVersion, c.previousID, evidence))
	blockSource.hash = nil
	require.Error(t, a.VerifyEmergencyReplica(c.head, c.operation, c.previousVersion, c.previousID, evidence))
}

func TestQualF1EmergencyHeadRefusalsAndFaults(t *testing.T) {
	all := qualSP227Rosters(t)
	w := f1EmergencyNew(t, core.MetachainShardId, nil, all)
	o := w.o
	token := []byte("RWA-abcdef")
	s := EmergencyHeadSubject{Token: token, Scope: EmergencyTokenScope, Subject: token}
	badSubject := s
	badSubject.Subject = []byte("wrong")
	_, err := o.key(badSubject)
	require.Error(t, err)

	_, _, err = o.currentCandidate(badSubject)
	require.Error(t, err)
	_, err = o.CurrentHead(EmergencyHeadSubject{Token: token, Scope: EmergencyHolderScope, Subject: bytes.Repeat([]byte{0}, 32)})
	require.Error(t, err)
	require.True(t, (*EmergencyHeadOwner)(nil).IsInterfaceNil())
	_, err = (*EmergencyHeadOwner)(nil).CurrentTokenEmergencyHead(token)
	require.Error(t, err)
	args := o.args
	args.Domain = nil
	_, err = NewEmergencyHeadOwner(args)
	require.Error(t, err)
	args = o.args
	args.Accounts = nil
	_, err = NewEmergencyHeadOwner(args)
	require.Error(t, err)
	require.Error(t, o.BindFinalityImport(w.n.imp))
	_, err = o.profile(nil)
	require.Error(t, err)
	_, err = o.profile([]byte("unknown"))
	require.Error(t, err)
	invalidContext := w.p.context
	invalidContext.CEBEpoch = 0
	require.False(t, validEmergencyContext(invalidContext, 32, EmergencyAdd))
	require.True(t, (&emergencyScopedReader{}).IsInterfaceNil() == false)
	require.True(t, (*emergencyScopedReader)(nil).IsInterfaceNil())
	require.True(t, (*emergencyCanonicalSource)(nil).IsInterfaceNil())
	require.Error(t, (*emergencyCanonicalSource)(nil).VerifyEmergencyReplica(EmergencyHead{}, "", 0, nil, nil))
	p := w.proposal(s, EmergencyInitialize, 0)
	c, _, err := o.proposal(p)
	require.NoError(t, err)
	key, err := o.key(s)
	require.NoError(t, err)
	raw, err := o.encodeCandidate(c)
	require.NoError(t, err)
	hraw, err := o.encodeHead(c.head)
	require.NoError(t, err)
	for _, edit := range []func(*EmergencyHead){
		func(h *EmergencyHead) { h.Subject = []byte("wrong") },
		func(h *EmergencyHead) { h.Profile = []byte("unknown") },
		func(h *EmergencyHead) { h.Mask = 0x100; h.Active = true },
		func(h *EmergencyHead) { h.RestrictionID = []byte("wrong") },
		func(h *EmergencyHead) { h.AuthorityVersion = bytes.Repeat([]byte{1}, o.codec.maxBytes) },
	} {
		bad := c.head
		edit(&bad)
		_, err = o.encodeHead(bad)
		require.Error(t, err)
		badC := c
		badC.head = bad
		_, err = o.encodeCandidate(badC)
		require.Error(t, err)
	}
	_, err = o.decodeHead([]byte("invalid"))
	require.Error(t, err)
	f, err := o.codec.unframe(hraw, 11)
	require.NoError(t, err)
	f[7] = []byte{2}
	malformed, err := o.codec.frame(f...)
	require.NoError(t, err)
	_, err = o.decodeHead(malformed)
	require.Error(t, err)
	f[7] = []byte{0}
	f[5] = []byte("wrong id")
	malformed, err = o.codec.frame(f...)
	require.NoError(t, err)
	_, err = o.decodeHead(malformed)
	require.Error(t, err)
	_, err = o.decodeCandidate([]byte("invalid"))
	require.Error(t, err)
	fs, err := o.codec.unframe(raw, 10)
	require.NoError(t, err)
	fs[0] = malformed
	malformed, err = o.codec.frame(fs...)
	require.NoError(t, err)
	_, err = o.decodeCandidate(malformed)
	require.Error(t, err)
	badC := c
	badC.head.Profile = []byte("unknown")
	require.Error(t, o.checkSuccessor(badC, nil))
	badC = c
	badC.operation = EmergencyAdd
	require.Error(t, o.checkSuccessor(badC, nil))
	badC = c
	badC.head.Version++
	badC.previousID = c.head.RestrictionID
	badC.previousVersion = c.head.Version
	for _, op := range []string{EmergencyAdd, EmergencyRelease, "unknown"} {
		badC.operation = op
		require.Error(t, o.checkSuccessor(badC, &c.head))
	}
	require.Error(t, o.Admit(key, c.head.Version+1, nil, raw))
	require.Error(t, o.Admit([]byte("wrong"), c.head.Version, nil, raw))
	require.Error(t, o.Admit(key, c.head.Version, []byte("wrong"), raw))
	require.Error(t, o.VerifyPromotion(key, c.head.Version+1, nil, raw))
	require.Error(t, o.VerifyPromotion([]byte("wrong"), c.head.Version, nil, raw))
	require.Error(t, o.VerifyPromotion(key, c.head.Version, []byte("wrong"), raw))
	badC = c
	badC.operation = EmergencyAdd
	badRaw, err := o.encodeCandidate(badC)
	require.NoError(t, err)
	require.Error(t, o.Admit(key, c.head.Version, nil, badRaw))
	require.Error(t, o.VerifyPromotion(key, c.head.Version, nil, badRaw))
	w.p.context.Plane = "FAIL_SAFE"
	require.Error(t, o.Admit(key, c.head.Version, nil, raw))
	require.ErrorIs(t, o.VerifyPromotion(key, c.head.Version, nil, raw), ErrEmergencyCrossingUnsupported)
	w.p.context.Plane = "NORMAL"
	w.p.context.CEBEpoch = 2
	badC = c
	badC.context = w.p.context
	badRaw, err = o.encodeCandidate(badC)
	require.NoError(t, err)
	require.Error(t, o.Admit(key, c.head.Version, nil, badRaw))
	w.p.context.CEBEpoch = 1
	require.Error(t, o.StageLocal(p, func(uint64) error { return nil }))
	wrong := p
	wrong.Scope = EmergencyHolderScope
	require.Error(t, o.StageToken(wrong, func(uint64) error { return nil }))
	require.Error(t, o.StageReplica(c.head, c.operation, 0, nil, []byte("proof"), func(uint64) error { return nil }))
	wrong = p
	wrong.Authorization = nil
	require.Error(t, w.stage(wrong))
	wrong = p
	wrong.Subject = []byte("wrong")
	require.Error(t, w.stage(wrong))
	oldProfile := w.p.context.Profile
	w.p.context.Profile = []byte("unknown")
	require.Error(t, w.stage(p))
	w.p.context.Profile = oldProfile
	require.Error(t, o.stage(c, nil, nil))
	badC = c
	badC.head.Subject = []byte("wrong")
	require.Error(t, o.stage(badC, nil, func(uint64) error { return nil }))
	badC = c
	badC.head.Profile = []byte("wrong")
	require.Error(t, o.stage(badC, nil, func(uint64) error { return nil }))
	// Fault every encoding/read in a real admission; no journal change survives.
	b := w.n.next(false)
	require.NoError(t, w.n.begin(b))
	native := o.codec.marshaller
	mar := &sp237Marshaller{Marshalizer: native}
	o.codec.marshaller = mar
	for i := 1; i < 150; i++ {
		snapshot := w.n.store.JournalLen()
		root := w.n.root()
		mar.at, mar.calls, mar.hit = i, 0, false
		err = w.stage(p)
		hit := mar.hit
		mar.at = 0
		if !hit {
			require.NoError(t, err)
			require.NoError(t, w.n.store.RevertToSnapshot(snapshot))
			break
		}
		require.Error(t, err, "encoding %d", i)
		require.Equal(t, snapshot, w.n.store.JournalLen())
		require.Equal(t, root, w.n.root())
	}
	o.codec.marshaller = native
	for i := 1; i < 150; i++ {
		snapshot := w.n.store.JournalLen()
		root := w.n.root()
		w.n.faults.kind, w.n.faults.at, w.n.faults.count = "read", i, 0
		err = w.stage(p)
		hit := w.n.faults.count >= i
		w.n.faults.kind = ""
		if !hit {
			require.NoError(t, err)
			require.NoError(t, w.n.store.RevertToSnapshot(snapshot))
			break
		}
		require.Error(t, err, "read %d", i)
		require.Equal(t, snapshot, w.n.store.JournalLen())
		require.Equal(t, root, w.n.root())
	}
	require.NoError(t, w.stage(p))
	w.finalize(b)
	// Corrupt the body under a well-formed generic final record; never treat
	// it as inactive. Restore through the test's snapshot, not a product repair.
	physical, err := o.heads.key("final", key)
	require.NoError(t, err)
	good, err := o.heads.read(physical)
	require.NoError(t, err)
	env, err := o.codec.unframe(good, 5)
	require.NoError(t, err)
	for _, edit := range []func([][]byte){
		func(f [][]byte) { f[3] = []byte("malformed") },
		func(f [][]byte) { f[1] = binary.BigEndian.AppendUint64(nil, 100) },
		func(f [][]byte) {
			bad := c
			bad.head.Token = []byte("OTH-abcdef")
			bad.head.Subject = bad.head.Token
			k, e := o.key(bad.head.EmergencyHeadSubject)
			require.NoError(t, e)
			bad.head.RestrictionID, e = o.restrictionID(k, bad.head)
			require.NoError(t, e)
			f[3], e = o.encodeCandidate(bad)
			require.NoError(t, e)
		},
		func(f [][]byte) {
			bad := c
			bad.operation = "unknown"
			var e error
			f[3], e = o.encodeCandidate(bad)
			require.NoError(t, e)
		},
	} {
		f := make([][]byte, len(env))
		copy(f, env)
		edit(f)
		v, e := o.codec.frame(f...)
		require.NoError(t, e)
		snapshot := w.n.store.JournalLen()
		qualRecordPut(t, w.n.store, physical, v)
		_, e = o.CurrentTokenEmergencyHead(token)
		require.Error(t, e)
		require.NoError(t, w.n.store.RevertToSnapshot(snapshot))
	}
	r := &emergencyReplication{owner: o, funding: w.funding}
	mar = &sp237Marshaller{Marshalizer: native}
	o.codec.marshaller = mar
	for i := 1; i < 150; i++ {
		mar.at, mar.calls, mar.hit = i, 0, false
		_, _, e := r.leg(s)
		hit := mar.hit
		mar.at = 0
		if !hit {
			require.NoError(t, e)
			break
		}
		require.Error(t, e)
	}
	o.codec.marshaller = native
	_, _, err = r.leg(badSubject)
	require.Error(t, err)
	_, _, err = (*emergencyReplication)(nil).leg(s)
	require.Error(t, err)
	_, err = r.dispatch(badSubject, 1000)
	require.Error(t, err)
	_, err = r.redrive(badSubject, 0, 1000)
	require.Error(t, err)
	require.Error(t, r.retainHistory(scopedAdmissionWrite{key: []byte("not executing"), value: []byte{1}}))
	_, err = r.acknowledge(s, 3, nil, 1000)
	require.Error(t, err)
	require.Error(t, (*emergencyScopedAuthority)(nil).verify(o.codec, key, p, []byte("d"), core.MetachainShardId, w.p.context))
	b = w.n.next(false)
	require.NoError(t, w.n.begin(b))
	add := w.proposal(s, EmergencyAdd, 1)
	w.f.s.v.plane = "FAIL_SAFE"
	w.deny(func() error { return w.stage(add) })
	w.f.s.v.plane = "NORMAL"
	// Valid framed, malformed certificate; not an authority slot.
	add.Authorization, err = o.codec.frame([]byte("bad proof"))
	require.NoError(t, err)
	w.deny(func() error { return w.stage(add) })
	w.n.revert()

}

func TestQualF1EmergencyHeadRestartAndPendingCrossing(t *testing.T) {
	all := qualSP227Rosters(t)
	w := f1EmergencyNew(t, core.MetachainShardId, nil, all)
	token := []byte("RWA-abcdef")
	s := EmergencyHeadSubject{Token: token, Scope: EmergencyTokenScope, Subject: token}
	b := w.n.next(false)
	require.NoError(t, w.n.begin(b))
	require.NoError(t, w.stage(w.proposal(s, EmergencyInitialize, 0)))
	w.finalize(b)
	b = w.n.next(false)
	require.NoError(t, w.n.begin(b))
	require.NoError(t, w.stage(w.proposal(s, EmergencyAdd, 1)))
	w.finalize(b)
	b = w.n.next(false)
	require.NoError(t, w.n.begin(b))
	lift := w.proposal(s, EmergencyRelease, 0)
	require.NoError(t, w.stage(lift))
	competitor := w.proposal(s, EmergencyAdd, 1)
	w.deny(func() error { return w.stage(competitor) })
	w.n.commit(b)
	w.n.run(w.n.next(true))
	w.n.run(w.n.next(false))
	w.n.run(w.n.next(false))
	// Reconstruct solely from persisted native roots and the class data.
	oldArgs := w.o.args
	restarted := w.n.restart(w.n.root())
	oldArgs.Accounts = restarted.faults
	owner, err := NewEmergencyHeadOwner(oldArgs)
	require.NoError(t, err)
	importerArgs := restarted.imp.args
	importerArgs.Classes = map[string]FinalityRecordClass{EmergencyHeadKeyPrefix: owner}
	importerArgs.MaxRecordBytes = 1 << 20
	restarted.imp, err = NewFinalityImport(importerArgs)
	require.NoError(t, err)
	require.NoError(t, owner.BindFinalityImport(restarted.imp))
	w.n, w.o = restarted, owner
	head, err := owner.CurrentHead(s)
	require.NoError(t, err)
	require.True(t, head.Active)
	key, err := owner.key(s)
	require.NoError(t, err)
	pending := w.n.value("pending", key)
	require.NotEmpty(t, pending)
	// The OPEN C04 composition is unsupported, not a disposal or an
	// accepted chain crossing. Exercise that exact refusal and retained item.
	w.p.context.Plane = "FAIL_SAFE"
	candidate := w.n.next(false)
	root := w.n.root()
	require.ErrorIs(t, w.n.begin(candidate), ErrEmergencyCrossingUnsupported)
	w.n.revert()
	require.Equal(t, root, w.n.root())
	require.Equal(t, pending, w.n.value("pending", key))
	head, err = owner.CurrentHead(s)
	require.NoError(t, err)
	require.True(t, head.Active)
	// Independently evaluate the stable original-input ordering instead.
	w.p.context.Plane = "NORMAL"
	w.n.run(candidate)
	head, err = owner.CurrentHead(s)
	require.NoError(t, err)
	require.False(t, head.Active)
	require.Empty(t, w.n.value("pending", key))
	b = w.n.next(false)
	require.NoError(t, w.n.begin(b))
	w.deny(func() error { return w.stage(competitor) })
	fresh := w.proposal(s, EmergencyAdd, 1)
	require.NoError(t, w.stage(fresh))
	w.finalize(b)
	head, err = owner.CurrentHead(s)
	require.NoError(t, err)
	require.True(t, head.Active)
}

// The joined OPEN fixture uses the actual head, fan-out, exact-next
// destination stage/finality and independent final application witnesses on
// the same meta store as the setup owner. Its local contexts remain the
// synthetic SP2-54 authority fixture, not an admitted product ingress.
func f1EmergencyReplicateCurrent(t *testing.T, meta *f1EmergencyNode, replica []*f1EmergencyNode, r *emergencyReplication, s EmergencyHeadSubject) {
	t.Helper()
	c, _, err := meta.o.currentCandidate(s)
	require.NoError(t, err)
	require.NotNil(t, c)
	key, err := meta.o.key(s)
	require.NoError(t, err)
	physical, err := meta.o.heads.key("final", key)
	require.NoError(t, err)
	var fs [3]*canonicalTestFixture
	var proofs [3][]byte
	for i := range fs {
		fs[i], proofs[i] = f1EmergencyCanonicalProof(t, meta, uint32(i), physical)
	}
	b := meta.n.next(false)
	require.NoError(t, meta.n.begin(b))
	output, err := r.dispatch(s, 1000)
	require.NoError(t, err)
	meta.n.commit(b)
	for i, local := range replica {
		id := uint32(i)
		local.p.context = meta.p.context
		f := fs[i]
		tip := f.hash(f.w.MetaHeaders[len(f.w.MetaHeaders)-1])
		lb := local.n.next(false, tip)
		require.NoError(t, local.n.begin(lb))
		raw, err := local.n.mar.Marshal(lb)
		require.NoError(t, err)
		lh, err := NewConvergenceHost(ArgsConvergenceHost{Accounts: local.n.faults, Records: local.o.codec, Reader: f.reader, Block: &sp223Block{hash: local.n.hash(lb), header: raw, epoch: lb.GetEpoch()}, Limits: sp223Ample(), EvidenceBytes: 1 << 20})
		require.NoError(t, err)
		local.o.args.ReplicaAuthority = &emergencyCanonicalSource{owner: local.o, host: lh}
		transfer := output.OutputAccounts[string(registryDeltaSystemAddress(id))].OutputTransfers[0]
		input := sp232Input(t, registryDeltaSystemAddress(id), transfer, "OPEN history delivery")
		_, err = local.o.stageCarrier(input.Arguments[0], input.Arguments[1], proofs[i], transfer.GasLimit, 2)
		require.NoError(t, err)
		local.finalize(lb)
		ackFixture, _ := f1EmergencyCanonicalProof(t, local, core.MetachainShardId, physical)
		first := meta.n.next(false).(*block.MetaBlockV3)
		first.ShardInfoProposal, first.ShardInfo = ackFixture.metas[0].ShardInfoProposal, ackFixture.metas[0].ShardInfo
		meta.n.run(first)
		second := meta.n.run(meta.n.next(false)).(*block.MetaBlockV3)
		third := meta.n.run(meta.n.next(false)).(*block.MetaBlockV3)
		ackFixture.metas = []*block.MetaBlockV3{first, second, third}
		ackFixture.rechain(t)
		b = meta.n.next(false)
		require.NoError(t, meta.n.begin(b))
		r.reader, err = NewConvergenceHost(ArgsConvergenceHost{Accounts: meta.n.faults, Records: meta.o.codec, Reader: ackFixture.reader, Block: meta.n.imp, Limits: sp223Ample(), EvidenceBytes: 1 << 20})
		require.NoError(t, err)
		result, err := r.acknowledgeVersion(s, c.head.Version, id, sp223Evidence(t, ackFixture.w), 100)
		require.NoError(t, err)
		require.True(t, result.Applied)
		require.Equal(t, i == 2, result.Terminal)
		meta.n.commit(b)
	}
}
