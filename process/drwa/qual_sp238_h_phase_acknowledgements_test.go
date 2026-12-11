package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

func sp238Plant(t *testing.T, accounts state.AccountsAdapter, key, value []byte) {
	t.Helper()
	account, err := accounts.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(key, value))
	require.NoError(t, accounts.SaveAccount(account))
}

// sp238Shard is one execution shard with its own state, in which the product's
// shard owner applied the bootstrap-state call, committed in an executed
// header that a later header carries and the metachain made final.
type sp238ShardAck struct {
	f      *canonicalTestFixture
	shard  uint32
	origin []byte
	codec  *registrationRecords
}

// item reads a value of the shard's own committed state.
func (a *sp238ShardAck) item(t *testing.T, key []byte) []byte {
	t.Helper()
	account, err := a.f.s.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	value, _, err := account.(state.UserAccountHandler).RetrieveValue(key)
	require.NoError(t, err)
	return value
}

func (a *sp238ShardAck) evidence(t *testing.T, key []byte) []byte {
	t.Helper()
	w := cloneCanonicalResultWitness(a.f.w)
	var err error
	w.Account, err = a.f.reader.accounts.BuildNativeWitness(a.f.s, a.f.hash(a.f.w.Account.Header), a.shard,
		core.SystemAccountAddress, s11PhysicalKey(t, a.f.hash, key), a.f.w.Account, 1<<20)
	require.NoError(t, err)
	return sp223Evidence(t, w)
}

// sp238Presented is the metachain with the production convergence host, the
// bootstrap family's owner on it, the phase of a registered token created by
// the phase records, and the presenter of acknowledgements.
type sp238Presented struct {
	t         *testing.T
	b         *sp238Bootstrap
	meta      *sp223World
	records   *convergenceRecords
	phase     *BootstrapReadinessOrigin
	members   *sp238Members
	readiness *sp238Readiness
	presenter *PhaseAcknowledgements
	tr        convergenceTransition
}

func sp238PresentedNew(t *testing.T) *sp238Presented {
	t.Helper()
	p := &sp238Presented{t: t, b: sp238BootstrapNew(t), meta: sp223New(t, sp223Ample()), members: &sp238Members{acknowledged: true},
		readiness: &sp238Readiness{ids: [][]byte{[]byte("type effect"), []byte("unset effect")}}}
	w, c, store := p.b.w, p.b.w.x.codec, p.meta.store
	token := p.b.call.token
	qualRecordPut(t, store, append([]byte(registrationIntentPrefix), w.x.id...), qualRecordFrame(w.ctx.intentBody, []byte("CONSUMED"), token))
	qualRecordPut(t, store, append([]byte(registrationAssociationPrefix), token...),
		qualRecordFrame(token, w.x.id, w.x.digest, w.ctx.intentBody, p.b.call.manager))
	_, err := store.Commit()
	require.NoError(t, err)
	m := &marshal.GogoProtoMarshalizer{}
	p.phase, err = NewBootstrapReadinessOrigin(ArgsBootstrapReadinessOrigin{Accounts: store, Marshaller: m, Hasher: p.meta.hasher, RecordBytes: 4096,
		FieldBytes: c.bounds.fieldBytes, RoleBytes: c.bounds.roleBytes, MaxMembers: c.bounds.maxMembers, Shards: 3})
	require.NoError(t, err)
	codec, err := newRegistrationRecords(store, m, p.meta.hasher, 4096)
	require.NoError(t, err)
	host, err := NewConvergenceHost(ArgsConvergenceHost{Accounts: store, Records: codec, Reader: p.meta.reader, Block: p.meta.block,
		Limits: p.meta.limits, EvidenceBytes: 1 << 20, Owners: map[string]ConvergenceFamilyOwner{ConvergenceFamilyBootstrap: p.phase}})
	require.NoError(t, err)
	boundary, err := NewRollbackContainment(store)
	require.NoError(t, err)
	p.records, err = newConvergenceRecords(store, boundary, m, p.meta.hasher, 4096, 3, host)
	require.NoError(t, err)
	p.tr, err = p.phase.phaseTransition(token)
	require.NoError(t, err)
	require.NoError(t, p.records.create(p.tr), "registration creates the phase")
	_, err = store.Commit()
	require.NoError(t, err)
	prices, err := NewGasScheduleCarrierPricing(&sp279Notifier{schedule: sp279Schedule(map[string]CarrierPrice{BootstrapStateCarrierClass: sp238BootstrapPrice})})
	require.NoError(t, err)
	funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: store, Marshaller: m, Hasher: p.meta.hasher, Block: p.meta.block,
		Prices: prices, Limits: p.meta.limits, RecordBytes: 4096})
	require.NoError(t, err)
	origin, err := NewBootstrapStateOrigin(ArgsBootstrapStateOrigin{Phase: p.phase, Funding: funding, Members: p.members, Readiness: p.readiness})
	require.NoError(t, err)
	p.presenter, err = NewPhaseAcknowledgements(ArgsPhaseAcknowledgements{Accounts: store, Marshaller: m, Hasher: p.meta.hasher, RecordBytes: 4096,
		Shards: 3, Host: host})
	require.NoError(t, err)
	require.NoError(t, p.presenter.SetPhase(ConvergenceFamilyBootstrap, bootstrapReadinessPhase, p.phase, origin))
	return p
}

// shard builds shard number id, on which the product's shard owner applies
// the bootstrap-state call over the shard's own state. change alters that
// state or what is written, before the shard's block is made.
func (p *sp238Presented) shard(id uint32, nonce uint64, change func(accounts state.AccountsAdapter, apply func() error) error) *sp238ShardAck {
	t := p.t
	t.Helper()
	f := newCanonicalTestFixture(t, id, core.MetachainShardId)
	hasher, m := f.reader.accounts.args.Hasher, f.reader.accounts.args.Marshaller
	codec, err := newRegistrationRecords(f.s, m, hasher, 4096)
	require.NoError(t, err)
	c := p.b.w.x.codec
	sp238Plant(t, f.s, shardMemberKey(p.b.call.token), []byte{1})
	sp238Plant(t, f.s, p.b.typeKey, []byte{0, burnReadinessTypeByte[string(p.b.call.family)]})
	gate, err := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: f.s, Marshaller: m, Hasher: hasher, RecordBytes: 4096})
	require.NoError(t, err)
	require.NoError(t, gate.InstallCEBDecoder())
	owner, err := NewBootstrapState(ArgsBootstrapState{Accounts: f.s, Marshaller: m, Hasher: hasher, Shard: id, Shards: 3, RecordBytes: 4096,
		FieldBytes: c.bounds.fieldBytes, RoleBytes: c.bounds.roleBytes, MaxMembers: c.bounds.maxMembers, Dependencies: gate,
		Applied: p.b.applied, TypeRequired: func() bool { return true }})
	require.NoError(t, err)
	apply := func() error { _, e := owner.Apply(p.b.call); return e }
	if change == nil {
		require.NoError(t, apply())
	} else {
		require.NoError(t, change(f.s, apply))
	}
	root, err := f.s.Commit()
	require.NoError(t, err)
	executed := &block.HeaderV3{Nonce: nonce, Round: 21, Epoch: 3, ShardID: id, ChainID: []byte("unit-chain")}
	f.w.Account.ExecutedHeader = f.encode(t, executed)
	origin := f.hash(f.w.Account.ExecutedHeader)
	carrying := &block.HeaderV3{Nonce: 15, Round: 25, Epoch: 4, ShardID: id, ChainID: []byte("unit-chain"),
		ExecutionResults: []*block.ExecutionResult{{BaseExecutionResult: &block.BaseExecutionResult{
			HeaderHash: origin, HeaderNonce: nonce, HeaderRound: 21, HeaderEpoch: 3, RootHash: root}}}}
	f.w.Account.Header = f.encode(t, carrying)
	f.w.HeaderProof = f.proof(t, carrying, f.w.Account.Header)
	f.metas[0].ShardInfoProposal[0].HeaderHash = f.hash(f.w.Account.Header)
	f.metas[0].ShardInfo[0].HeaderHash, f.metas[0].ShardInfo[0].Nonce = origin, nonce
	f.rechain(t)
	return &sp238ShardAck{f: f, shard: id, origin: origin, codec: codec}
}

func (p *sp238Presented) ackKey() []byte   { return p.b.ackKey() }
func (p *sp238Presented) stateKey() []byte { return p.b.stateKey() }

// extra is what the presenter carries for the bootstrap family: the evidence
// of the second item and the four values only the shard knows.
func (p *sp238Presented) extra(a *sp238ShardAck) [][]byte {
	h := qualA38Hash
	item := []byte{0, burnReadinessTypeByte[string(p.b.call.family)]}
	return [][]byte{a.evidence(p.t, p.stateKey()), h(qualRecordFrame(p.b.typeKey, item)), {0},
		qualRecordFrame([]byte("applied key of type effect"), []byte("type leg applied"), []byte("applied key of unset effect"), []byte("unset leg applied")),
		h(qualRecordFrame(shardMemberKey(p.b.call.token), []byte{1}))}
}

func (p *sp238Presented) present(a *sp238ShardAck, extra [][]byte) error {
	p.meta.block.hash, p.meta.block.header = a.f.bHash, a.f.w.Consumer
	return p.presenter.Acknowledge(ConvergenceFamilyBootstrap, bootstrapReadinessPhase, p.b.call.token, a.shard, a.origin, a.evidence(p.t, p.ackKey()), extra)
}

func (p *sp238Presented) credited() int {
	p.t.Helper()
	_, progress, err := p.records.observe(p.tr)
	require.NoError(p.t, err)
	count := 0
	for _, entry := range progress.acks {
		if len(entry) != 0 {
			count++
		}
	}
	return count
}

func (p *sp238Presented) refused(label string, a *sp238ShardAck, extra [][]byte) {
	p.t.Helper()
	before := p.credited()
	root, journal := qualSP224State(p.t, p.meta.store)
	require.Error(p.t, p.present(a, extra), label)
	require.NoError(p.t, p.meta.store.RevertToSnapshot(journal), label)
	after, _ := qualSP224State(p.t, p.meta.store)
	require.Equal(p.t, root, after, label)
	require.Equal(p.t, before, p.credited(), label+": nothing credited")
}

// The two records of a shard are one acknowledgement: the metachain credits
// the shard only when the phase's item and the shard's commitment to its
// local state are final in the same executed header, the commitment is that
// of exactly the carried values, and every value the metachain knows itself
// is the expected one. With every shard credited the phase completes, and
// its commitment covers each shard's executed header.
func TestQualSP238BootstrapAcknowledgementIsCreditedOnlyAsOneAuthenticatedPair(t *testing.T) {
	p := sp238PresentedNew(t)
	shards := []*sp238ShardAck{p.shard(0, 40, nil), p.shard(1, 41, nil), p.shard(2, 42, nil)}
	require.Zero(t, p.credited())

	// Each of the carried values altered alone, and each mix of records.
	a := shards[1]
	good := p.extra(a)
	with := func(index int, value []byte) [][]byte {
		extra := append([][]byte(nil), good...)
		extra[index] = value
		return extra
	}
	other := qualA38Hash([]byte("another value"))
	for label, extra := range map[string][][]byte{
		"nothing carried":                       nil,
		"four values":                           good[:4],
		"six values":                            append(append([][]byte(nil), good...), []byte{1}),
		"no evidence of the second item":        with(0, nil),
		"the ack item's evidence as the second": with(0, a.evidence(t, p.ackKey())),
		"another shard's second item":           with(0, shards[2].evidence(t, p.stateKey())),
		"another type-state hash":               with(1, other),
		"burn-for-all carried as set":           with(2, []byte{1}),
		"a burn state of two bytes":             with(2, []byte{0, 0}),
		"another token-admin state hash":        with(3, other),
		"another membership hash":               with(4, other),
		"a short hash":                          with(4, other[:31]),
	} {
		p.refused(label, a, extra)
	}
	// The preconditions of the replication hold for the credit as well.
	p.members.acknowledged = false
	p.refused("a shard has not acknowledged the member", a, good)
	p.members.acknowledged = true
	p.readiness.verify = ErrBurnForAllNotReady
	p.refused("the shards' native state is not ready", a, good)
	p.readiness.verify = nil
	// Another shard's acknowledgement presented as this shard's.
	require.Error(t, p.presenter.Acknowledge(ConvergenceFamilyBootstrap, bootstrapReadinessPhase, p.b.call.token, 1, shards[2].origin,
		shards[2].evidence(t, p.ackKey()), p.extra(shards[2])))
	require.Zero(t, p.credited())

	// n-1 shards credited: the phase does not complete.
	require.NoError(t, p.present(shards[0], p.extra(shards[0])))
	require.NoError(t, p.present(shards[1], good))
	require.Equal(t, 2, p.credited())
	_, err := p.meta.store.Commit()
	require.NoError(t, err)
	require.Error(t, p.records.complete(p.tr), "two of three shards")
	_, progress, err := p.records.observe(p.tr)
	require.NoError(t, err)
	require.Equal(t, "PENDING", progress.status)
	// The same acknowledgement again changes nothing.
	require.NoError(t, p.present(shards[1], good))
	require.Equal(t, 2, p.credited())

	require.NoError(t, p.present(shards[2], p.extra(shards[2])))
	require.Equal(t, 3, p.credited())
	_, err = p.meta.store.Commit()
	require.NoError(t, err)
	require.NoError(t, p.records.complete(p.tr))
	binding, progress, err := p.records.observe(p.tr)
	require.NoError(t, err)
	require.Equal(t, "COMPLETE", progress.status)
	// The completed commitment, framed here from its definition: the binding,
	// the bitmap and, per shard, the hash of {the hash of {binding, shard,
	// executed header}, the shard's commitment to its local state}.
	h := qualA38Hash
	var entries [][]byte
	for i, s := range shards {
		second := s.item(t, p.stateKey())
		require.Len(t, second, 32)
		entries = append(entries, h(qualRecordFrame(h(qualRecordFrame(binding, []byte{0, 0, 0, byte(i)}, s.origin)), second)))
	}
	require.Equal(t, h(qualRecordFrame(binding, []byte{7}, qualRecordFrame(entries...))), progress.commitment)
}

// A shard that holds only one of the two records is not acknowledged; nor is
// one whose commitment is to another local state, even when both records are
// final in the same header.
func TestQualSP238BootstrapAcknowledgementNeedsBothRecords(t *testing.T) {
	p := sp238PresentedNew(t)
	codecOf := func(accounts state.AccountsAdapter) *registrationRecords {
		codec, err := newRegistrationRecords(accounts, &marshal.GogoProtoMarshalizer{}, p.meta.hasher, 4096)
		require.NoError(t, err)
		return codec
	}
	onlyAck := p.shard(1, 41, func(accounts state.AccountsAdapter, _ func() error) error {
		writer, err := NewConvergenceAckWriter(codecOf(accounts), 1)
		require.NoError(t, err)
		return writer.Acknowledge(p.b.binding)
	})
	// No evidence of the commitment can exist: the item is not in the shard's
	// state. The presenter can only offer the evidence of another item.
	values := p.extra(p.shard(1, 41, nil))
	withoutState := append([][]byte{onlyAck.evidence(t, p.ackKey())}, values[1:]...)
	p.refused("the phase's item without the shard's commitment", onlyAck, withoutState)

	onlyState := p.shard(1, 41, func(accounts state.AccountsAdapter, _ func() error) error {
		sp238Plant(t, accounts, p.stateKey(), p.b.expected([]byte{0, burnReadinessTypeByte[string(p.b.call.family)]}, 0))
		return nil
	})
	// No evidence of the phase's item can exist; the commitment's evidence
	// offered in its place is not the phase's item.
	before := p.credited()
	p.meta.block.hash, p.meta.block.header = onlyState.f.bHash, onlyState.f.w.Consumer
	require.Error(t, p.presenter.Acknowledge(ConvergenceFamilyBootstrap, bootstrapReadinessPhase, p.b.call.token, 1, onlyState.origin,
		onlyState.evidence(t, p.stateKey()), p.extra(onlyState)), "the shard's commitment without the phase's item")
	require.Equal(t, before, p.credited())

	// Both records final in one header, the commitment to a state in which
	// burn-for-all is set: the carried values that match it are refused by
	// what the metachain knows, and the expected values do not match it.
	burning := p.shard(1, 41, func(accounts state.AccountsAdapter, _ func() error) error {
		sp238Plant(t, accounts, p.stateKey(), p.b.expected([]byte{4, burnReadinessTypeByte[string(p.b.call.family)]}, 1))
		writer, err := NewConvergenceAckWriter(codecOf(accounts), 1)
		require.NoError(t, err)
		return writer.Acknowledge(p.b.binding)
	})
	p.refused("a commitment to burn-for-all set, expected values carried", burning, p.extra(burning))
	matching := p.extra(burning)
	matching[1] = qualA38Hash(qualRecordFrame(p.b.typeKey, []byte{4, burnReadinessTypeByte[string(p.b.call.family)]}))
	matching[2] = []byte{1}
	p.refused("a commitment to burn-for-all set, its own values carried", burning, matching)

	// The two records of one shard in two different executed headers.
	first, second := p.shard(1, 41, nil), p.shard(1, 43, nil)
	mixed := p.extra(first)
	mixed[0] = second.evidence(t, p.stateKey())
	p.refused("the two records in different headers", first, mixed)
	require.Zero(t, p.credited())
}

// The presenter itself: phases installed once, only defined ones; an unknown
// phase, another family's source and construction are refused.
func TestQualSP238PhaseAcknowledgementsPresenter(t *testing.T) {
	p := sp238PresentedNew(t)
	require.False(t, p.presenter.IsInterfaceNil())
	require.True(t, (*PhaseAcknowledgements)(nil).IsInterfaceNil())
	for label, err := range map[string]error{
		"the same phase twice":       p.presenter.SetPhase(ConvergenceFamilyBootstrap, bootstrapReadinessPhase, p.phase, nil),
		"an undefined family":        p.presenter.SetPhase("NO_FAMILY", bootstrapReadinessPhase, p.phase, nil),
		"a phase the family has not": p.presenter.SetPhase(ConvergenceFamilyBootstrap, "SETUP_READY_ACK", p.phase, nil),
		"no source":                  p.presenter.SetPhase(ConvergenceFamilySetup, "SETUP_READY_ACK", nil, nil),
	} {
		require.ErrorIs(t, err, ErrPhaseAcknowledgement, label)
	}
	a := p.shard(1, 41, nil)
	p.meta.block.hash, p.meta.block.header = a.f.bHash, a.f.w.Consumer
	evidence := a.evidence(t, p.ackKey())
	for label, err := range map[string]error{
		"a phase that is not installed":  p.presenter.Acknowledge(ConvergenceFamilySetup, "SETUP_READY_ACK", p.b.call.token, 1, a.origin, evidence, nil),
		"a token that is not registered": p.presenter.Acknowledge(ConvergenceFamilyBootstrap, bootstrapReadinessPhase, []byte("OTHER-abcdef"), 1, a.origin, evidence, p.extra(a)),
		"a shard outside the phase":      p.presenter.Acknowledge(ConvergenceFamilyBootstrap, bootstrapReadinessPhase, p.b.call.token, 5, a.origin, evidence, p.extra(a)),
		"no evidence":                    p.presenter.Acknowledge(ConvergenceFamilyBootstrap, bootstrapReadinessPhase, p.b.call.token, 1, a.origin, nil, p.extra(a)),
		"another header hash":            p.presenter.Acknowledge(ConvergenceFamilyBootstrap, bootstrapReadinessPhase, p.b.call.token, 1, qualA38Hash([]byte("x")), evidence, p.extra(a)),
	} {
		require.ErrorIs(t, err, ErrPhaseAcknowledgement, label)
	}
	// A source that answers with another family's phase is refused.
	wrong, err := NewPhaseAcknowledgements(p.presenter.args)
	require.NoError(t, err)
	require.NoError(t, wrong.SetPhase(ConvergenceFamilySetup, "SETUP_READY_ACK", p.phase, nil))
	require.ErrorIs(t, wrong.Acknowledge(ConvergenceFamilySetup, "SETUP_READY_ACK", p.b.call.token, 1, a.origin, evidence, nil), ErrPhaseAcknowledgement)

	for label, change := range map[string]func(*ArgsPhaseAcknowledgements){
		"no store":                        func(a *ArgsPhaseAcknowledgements) { a.Accounts = nil },
		"no host":                         func(a *ArgsPhaseAcknowledgements) { a.Host = nil },
		"no shard":                        func(a *ArgsPhaseAcknowledgements) { a.Shards = 0 },
		"no record bound":                 func(a *ArgsPhaseAcknowledgements) { a.RecordBytes = 0 },
		"more shards than a record lists": func(a *ArgsPhaseAcknowledgements) { a.Shards, a.RecordBytes = 200, 600 },
	} {
		args := p.presenter.args
		change(&args)
		built, buildErr := NewPhaseAcknowledgements(args)
		require.ErrorIs(t, buildErr, ErrPhaseAcknowledgement, label)
		require.Nil(t, built, label)
	}
	require.True(t, bytes.Equal(p.tr.token, p.b.call.token))
}

// The completed phase commitment preserves the shard's local values: two
// metachains complete the same phase of the same token with the same three
// executed shard headers, and differ in one value only one shard knows — the
// applied-leg item of its burn-normalisation leg. Both phases complete, each
// with its own acknowledgements; their completed commitments differ. With no
// difference they are equal.
func TestQualSP238CompletedCommitmentBindsEachShardsLocalState(t *testing.T) {
	complete := func(appliedOnShardOne string) []byte {
		p := sp238PresentedNew(t)
		for id := uint32(0); id < 3; id++ {
			p.b.applied.items["unset effect"] = []byte("unset leg applied")
			if id == 1 {
				p.b.applied.items["unset effect"] = []byte(appliedOnShardOne)
			}
			a := p.shard(id, 40+uint64(id), nil)
			extra := p.extra(a)
			extra[3] = qualRecordFrame([]byte("applied key of type effect"), []byte("type leg applied"),
				[]byte("applied key of unset effect"), p.b.applied.items["unset effect"])
			require.NoError(t, p.present(a, extra))
			_, err := p.meta.store.Commit()
			require.NoError(t, err)
		}
		require.NoError(t, p.records.complete(p.tr))
		_, progress, err := p.records.observe(p.tr)
		require.NoError(t, err)
		require.Equal(t, "COMPLETE", progress.status)
		return progress.commitment
	}
	first, same, other := complete("unset leg applied"), complete("unset leg applied"), complete("another applied leg")
	require.Equal(t, first, same, "the same states give the same commitment")
	require.NotEqual(t, first, other, "one shard's local value changes the completed commitment")
}
