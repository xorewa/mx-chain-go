package drwa

import (
	"bytes"
	"fmt"
	"math"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// The numbers are synthetic typed milliseconds, not an admitted profile.
// Verify full derivation independently of the source grant's eventual receipt.
func TestQualF3SP245BoundedProjectionLifetime(t *testing.T) {
	p := qualHeaderTimeOwner(t)
	ctx := qualGovernedContext(t, p, core.MetachainShardId, 105)
	w := &governedActionWindow{proposedAt: 100, earliest: 105, validUntil: 120}
	bounds := projectionLifetimeBounds{networkMax: 30, classMin: 5, classMax: 20}
	expiry, err := w.projectionExpiryForClass(ctx, bounds, nil)
	require.NoError(t, err)
	require.EqualValues(t, 125, expiry)
	for _, lifetime := range []HeaderMilliseconds{5, 20} {
		expiry, err = w.projectionExpiryForClass(ctx, bounds, &lifetime)
		require.NoError(t, err)
		require.EqualValues(t, HeaderMilliseconds(105)+lifetime, expiry)
	}
	for _, bad := range []projectionLifetimeBounds{{}, {30, 21, 20}, {10, 5, 20}} {
		expiry, err = w.projectionExpiryForClass(ctx, bad, nil)
		require.Error(t, err)
		require.Zero(t, expiry)
	}
	for _, bad := range []HeaderMilliseconds{0, 4, 21} {
		expiry, err = w.projectionExpiryForClass(ctx, bounds, &bad)
		require.Error(t, err)
		require.Zero(t, expiry)
	}
	// The end of the GAS start window cannot arm a new projection.
	ctx = qualGovernedContext(t, p, core.MetachainShardId, 120)
	expiry, err = w.projectionExpiryForClass(ctx, bounds, nil)
	require.Error(t, err)
	require.Zero(t, expiry)
	ctx = qualGovernedContext(t, p, core.MetachainShardId, math.MaxUint64-2)
	last := &governedActionWindow{proposedAt: math.MaxUint64 - 10, earliest: math.MaxUint64 - 3, validUntil: math.MaxUint64}
	_, err = last.projectionExpiryForClass(ctx, bounds, nil)
	require.Error(t, err)
}

// The source record is written by the existing native AccountsDB/journal
// component, not planted terminal bytes. Use the existing synthetic canonical
// header/proof fixture with the real committed source state. This qualifies a
// read of a retained grant on each execution shard; it is NOT the missing
// production projection, native regulated debit or settlement owner.
func f3SP245CanonicalGrant(t *testing.T, shard uint32, status string) (*sp223World, sourceGrantProjection, []byte, []byte, []byte) {
	t.Helper()
	g := qualSourceGrantNew(t)
	g.context = qualGovernedContext(t, g.clock, shard, 111)
	var err error
	g.records, err = newSourceGrantRecords(g.store, g.owner, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096, shard, g.host, qualClockSource(g.clock, g.store))
	require.NoError(t, err)
	g.install(t)
	switch status {
	case "CONSUMED":
		require.NoError(t, g.consume())
	case "CLOSED_UNUSED":
		g.context = qualGovernedContext(t, g.clock, shard, 112)
		require.NoError(t, g.close("EXPIRED"))
	}
	roots, _, err := g.owner.Commit()
	require.NoError(t, err)
	require.Len(t, roots, 1)

	f := newCanonicalTestFixture(t, shard, core.MetachainShardId)
	executed := &block.HeaderV3{Nonce: 11, Round: 21, Epoch: 3, ShardID: shard, TimestampMs: 113, ChainID: []byte("unit-chain")}
	f.w.Account.ExecutedHeader = f.encode(t, executed)
	origin := f.hash(f.w.Account.ExecutedHeader)
	carrying := &block.HeaderV3{Nonce: 15, Round: 25, Epoch: 4, ShardID: shard, TimestampMs: 200, ChainID: []byte("unit-chain"),
		ExecutionResults: []*block.ExecutionResult{{BaseExecutionResult: &block.BaseExecutionResult{
			HeaderHash: origin, HeaderNonce: 11, HeaderRound: 21, HeaderEpoch: 3, RootHash: roots[0]}}}}
	f.w.Account.Header = f.encode(t, carrying)
	f.w.HeaderProof = f.proof(t, carrying, f.w.Account.Header)
	f.metas[0].ShardInfoProposal[0].HeaderHash = f.hash(f.w.Account.Header)
	f.metas[0].ShardInfo[0].HeaderHash = origin
	f.w.Account, err = f.reader.accounts.BuildNativeWitness(g.store, f.hash(f.w.Account.Header), shard, core.SystemAccountAddress, g.key, f.w.Account, 1<<20)
	require.NoError(t, err)
	f.rechain(t)
	meta := sp223New(t, sp223Ample())
	meta.block.hash, meta.block.header = f.bHash, f.w.Consumer
	return meta, g.p, sp223Evidence(t, f.w), origin, bytes.Clone(g.host.effect)
}

func TestQualF3SP245CanonicalSourceOutcome(t *testing.T) {
	for shard := uint32(0); shard < 3; shard++ {
		for _, status := range []string{"OPEN", "CONSUMED", "CLOSED_UNUSED"} {
			t.Run(fmt.Sprintf("shard_%d_%s", shard, status), func(t *testing.T) {
				meta, p, evidence, origin, effect := f3SP245CanonicalGrant(t, shard, status)
				before, journal := meta.root(), meta.store.JournalLen()
				observation, err := meta.host.readSourceGrantOutcome(shard, p, evidence)
				require.NoError(t, err)
				require.Equal(t, origin, observation.origin)
				require.Equal(t, status, observation.status)
				switch status {
				case "OPEN":
					require.Empty(t, observation.effect)
					require.Empty(t, observation.reason)
				case "CONSUMED":
					require.Equal(t, effect, observation.effect)
					require.Empty(t, observation.reason)
				case "CLOSED_UNUSED":
					require.Empty(t, observation.effect)
					require.Equal(t, "EXPIRED", observation.reason)
				}
				// No expiry-based settlement. An unavailable observation does
				// not turn any of these facts into an UNUSED or terminal one.
				unavailable, err := meta.host.readSourceGrantOutcome(shard, p, nil)
				require.Error(t, err)
				require.Nil(t, unavailable)
				meta.restart()
				again, err := meta.host.readSourceGrantOutcome(shard, p, evidence)
				require.NoError(t, err)
				require.Equal(t, observation, again)
				require.Equal(t, before, meta.root())
				require.Equal(t, journal, meta.store.JournalLen())
			})
		}
	}
}

func TestQualF3SP245SourceObservationRequiresAdmittedInputs(t *testing.T) {
	meta, p, evidence, _, _ := f3SP245CanonicalGrant(t, 1, "OPEN")
	before, journal := meta.root(), meta.store.JournalLen()
	for _, h := range []*ConvergenceHost{nil, {}} {
		got, err := h.readSourceGrantOutcome(1, p, evidence)
		require.Error(t, err)
		require.Nil(t, got)
	}
	got, err := meta.host.readSourceGrantOutcome(core.MetachainShardId, p, evidence)
	require.Error(t, err)
	require.Nil(t, got)
	got, err = meta.host.readSourceGrantOutcome(1, p, make([]byte, meta.host.args.EvidenceBytes+1))
	require.Error(t, err)
	require.Nil(t, got)
	got, err = meta.host.readSourceGrantOutcome(1, sourceGrantProjection{}, evidence)
	require.Error(t, err)
	require.Nil(t, got)
	// A new frozen permission with another lifetime is distinct, even if it
	// refers to the same action. The observed record cannot prove the newer one.
	renewed := p
	renewed.expiry++
	got, err = meta.host.readSourceGrantOutcome(1, renewed, evidence)
	require.Error(t, err)
	require.Nil(t, got)
	// The current block anchor is absent; historical cache data cannot promote.
	meta.block.hash = nil
	got, err = meta.host.readSourceGrantOutcome(1, p, evidence)
	require.Error(t, err)
	require.Nil(t, got)
	require.Equal(t, before, meta.root())
	require.Equal(t, journal, meta.store.JournalLen())
}
