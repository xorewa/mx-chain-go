package drwa

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/sharding"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Synthetic class resolver and fee/debit host only. These are not admitted
// authority, recovery, carrier, funding or deployment inputs.
type sp253ArmHost struct {
	*qualGovernedActionHost
	binding                                       administrativeTransferBinding
	bounds                                        projectionLifetimeBounds
	earlier                                       *HeaderMilliseconds
	resolveErr, lifetimeErr, emitErr, finalizeErr error
	projection                                    sourceGrantProjection
	emits, finalizes                              int
}

func (h *sp253ArmHost) FrozenAdministrativeTransfer(envelope []byte) (administrativeTransferBinding, error) {
	if !bytes.Equal(h.envelope, envelope) {
		return administrativeTransferBinding{}, errAdministrativeTransfer
	}
	return h.binding, h.resolveErr
}
func (h *sp253ArmHost) AdministrativeTransferLifetime(envelope []byte) (projectionLifetimeBounds, *HeaderMilliseconds, error) {
	return h.bounds, h.earlier, h.lifetimeErr
}
func (h *sp253ArmHost) EmitAdministrativeTransfer(p sourceGrantProjection, shard uint32) (*vmcommon.VMOutput, error) {
	h.emits++
	h.projection = p
	if h.emitErr != nil {
		return nil, h.emitErr
	}
	return h.ApplyStart(p.action, p.digest, p.body, true, p.expiry)
}
func (h *sp253ArmHost) FinalizeAdministrativeTransferUnused(p sourceGrantProjection, origin []byte) error {
	h.finalizes++
	if hook := h.hooks["finalize"]; hook != nil {
		hook()
	}
	if h.finalizeErr != nil {
		return h.finalizeErr
	}
	return nil
}

func sp253Address(shard uint32) []byte {
	a := bytes.Repeat([]byte{11}, len(core.SystemAccountAddress))
	a[len(a)-1] = byte(shard)
	return a
}

func sp253Executable(t *testing.T, shard uint32) (*qualGovernedActionFixture, *sp253ArmHost, []byte) {
	t.Helper()
	f := qualGovernedActionNew(t)
	f.p.class = []byte(administrativeTransferClass)
	// This framing is only fixture data, not a production transfer codec.
	f.p.payload = qualRecordFrame(sp253Address(shard), sp253Address((shard+2)%3), []byte("nonce"), []byte("quantity"), []byte("admitted-estate"), []byte("recovery evidence"))
	f.h.arm = true
	h := &sp253ArmHost{qualGovernedActionHost: f.h,
		binding: administrativeTransferBinding{source: sp253Address(shard), destination: sp253Address((shard + 2) % 3), shard: shard, purpose: "admitted-estate", authorizationClass: "HOLDER_RECOVERY"},
		bounds:  projectionLifetimeBounds{networkMax: 20, classMin: 5, classMax: 7}}
	f.g.host = h
	f.initialize(t)
	id := f.propose(t)
	f.x = qualGovernedContext(t, f.c, core.MetachainShardId, 105)
	require.NoError(t, f.g.authorize(f.x, id, []byte("synthetic-full-authorize")))
	return f, h, id
}
func TestSP253ArmExactProjection(t *testing.T) {
	for _, class := range []string{"HOLDER_RECOVERY", "REDEMPTION", "EXTERNAL_ORDER", "PROGRAM_WIND_DOWN"} {
		t.Run(class, func(t *testing.T) {
			f, h, id := sp253Executable(t, 1)
			h.binding.authorizationClass = class
			require.NoError(t, f.g.start(f.x, id, []byte("synthetic-current-start")))
			r, _, _, err := f.g.load(id)
			require.NoError(t, err)
			require.Equal(t, "IN_PROGRESS", r.status)
			require.EqualValues(t, 105, r.started)
			require.EqualValues(t, 112, r.expiry)
			require.Equal(t, sourceGrantProjection{token: f.p.token, source: h.binding.source, action: id, digest: r.digest, body: r.envelope, expiry: 112}, h.projection)
			require.Equal(t, 1, h.emits)
			f.count(t, 1)
			f.denied(t, func() error { return f.g.start(f.x, id, []byte("synthetic-current-start")) })
			f.x = qualGovernedContext(t, f.c, core.MetachainShardId, 130)
			f.denied(t, func() error { return f.g.cleanup(f.x, id, "EXPIRED", []byte("synthetic-no-irreversible-proof")) })
		})
	}
}
func TestSP253ArmDenials(t *testing.T) {
	for name, fault := range map[string]func(*qualGovernedActionFixture, *sp253ArmHost){
		"not arm":               func(f *qualGovernedActionFixture, h *sp253ArmHost) { f.h.arm = false },
		"missing class owner":   func(f *qualGovernedActionFixture, h *sp253ArmHost) { f.g.host = f.h },
		"missing purpose":       func(f *qualGovernedActionFixture, h *sp253ArmHost) { h.binding.purpose = "" },
		"recovery not admitted": func(f *qualGovernedActionFixture, h *sp253ArmHost) { h.resolveErr = errAdministrativeTransfer },
		"wrong class":           func(f *qualGovernedActionFixture, h *sp253ArmHost) { h.binding.authorizationClass = "OTHER" },
		"bad source":            func(f *qualGovernedActionFixture, h *sp253ArmHost) { h.binding.source = nil },
		"meta source":           func(f *qualGovernedActionFixture, h *sp253ArmHost) { h.binding.shard = core.MetachainShardId },
		"bad bounds":            func(f *qualGovernedActionFixture, h *sp253ArmHost) { h.bounds.networkMax = 2 },
		"missing profile":       func(f *qualGovernedActionFixture, h *sp253ArmHost) { h.lifetimeErr = errAdministrativeTransfer },
		"mismatched lifetime":   func(f *qualGovernedActionFixture, h *sp253ArmHost) { h.lifetime = 6 },
		"emit refused":          func(f *qualGovernedActionFixture, h *sp253ArmHost) { h.emitErr = errAdministrativeTransfer },
		"output denied":         func(f *qualGovernedActionFixture, h *sp253ArmHost) { h.badOutput = true },
		"nil output":            func(f *qualGovernedActionFixture, h *sp253ArmHost) { h.nilOutput = true },
		"start window ended": func(f *qualGovernedActionFixture, h *sp253ArmHost) {
			f.x = qualGovernedContext(t, f.c, core.MetachainShardId, 120)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, h, id := sp253Executable(t, 1)
			fault(f, h)
			f.denied(t, func() error { return f.g.start(f.x, id, []byte("synthetic-current-start")) })
			r, _, _, err := f.g.load(id)
			require.NoError(t, err)
			require.Equal(t, "EXECUTABLE", r.status)
		})
	}
	f, h, id := sp253Executable(t, 1)
	f.denied(t, func() error { return f.g.start(f.x, id, []byte("foreign-submitter-is-not-PA")) })
	earlier := HeaderMilliseconds(5)
	h.earlier, h.lifetime = &earlier, earlier
	require.NoError(t, f.g.start(f.x, id, []byte("synthetic-current-start")))
	require.EqualValues(t, 110, h.projection.expiry)
}

func sp253Source(t *testing.T, shard uint32, p sourceGrantProjection) *qualSourceGrantFixture {
	t.Helper()
	f := qualSourceGrantNew(t)
	var err error
	f.records, err = newSourceGrantRecords(f.store, f.owner, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096, shard, f.host, qualClockSource(f.clock, f.store))
	require.NoError(t, err)
	f.p = p
	f.key, f.body, err = f.records.encode(p)
	require.NoError(t, err)
	f.host.key, f.host.projection = f.key, f.body
	f.context = qualGovernedContext(t, f.clock, shard, uint64(p.expiry-1))
	f.install(t)
	return f
}
func sp253DeniedSource(t *testing.T, f *qualSourceGrantFixture, op func() error) {
	t.Helper()
	root, err := f.store.RootHash()
	require.NoError(t, err)
	journal := f.store.JournalLen()
	require.Error(t, op())
	after, err := f.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, f.store.JournalLen())
}

func TestSP253RemoteSourceAndExpiry(t *testing.T) {
	for shard := uint32(0); shard < 3; shard++ {
		t.Run(fmt.Sprint(shard), func(t *testing.T) {
			meta, h, id := sp253Executable(t, shard)
			require.NoError(t, meta.g.start(meta.x, id, []byte("synthetic-current-start")))
			p := h.projection
			f := sp253Source(t, shard, p)
			payerShard, beneficiaryShard := (shard+1)%3, (shard+2)%3
			c, err := sharding.NewMultiShardCoordinator(3, shard)
			require.NoError(t, err)
			remote, err := sharding.NewMultiShardCoordinator(3, payerShard)
			require.NoError(t, err)
			payer, beneficiary := sp253Address(payerShard), sp253Address(beneficiaryShard)
			require.Equal(t, shard, c.ComputeId(p.source))
			proof := []byte("synthetic-canonical-proof")
			submit := func() error {
				return f.records.submitAdministrativeTransfer(f.context, c, payer, p.source, p.body, p, proof)
			}
			sp253DeniedSource(t, f, func() error {
				return f.records.submitAdministrativeTransfer(f.context, remote, payer, p.source, p.body, p, proof)
			})
			sp253DeniedSource(t, f, func() error {
				return f.records.submitAdministrativeTransfer(f.context, c, payer, beneficiary, p.body, p, proof)
			})
			sp253DeniedSource(t, f, func() error {
				return f.records.submitAdministrativeTransfer(f.context, c, payer, p.source, []byte("different body"), p, proof)
			})
			sp253DeniedSource(t, f, func() error {
				return f.records.submitAdministrativeTransfer(f.context, nil, payer, p.source, p.body, p, proof)
			})
			sp253DeniedSource(t, f, func() error {
				return f.records.submitAdministrativeTransfer(f.context, c, nil, p.source, p.body, p, proof)
			})
			bad := p
			bad.body = []byte("not an administrative GAS envelope")
			sp253DeniedSource(t, f, func() error {
				return f.records.submitAdministrativeTransfer(f.context, c, payer, bad.source, bad.body, bad, proof)
			})
			sp253DeniedSource(t, f, func() error {
				return f.records.submitAdministrativeTransfer(f.context, c, payer, p.source, p.body, p, nil)
			})
			f.host.faults["consume"] = errAdministrativeTransfer
			sp253DeniedSource(t, f, submit)
			delete(f.host.faults, "consume")

			sp253DeniedSource(t, f, func() error { return f.close("EXPIRED") })
			f.context = qualGovernedContext(t, f.clock, shard, uint64(p.expiry))
			sp253DeniedSource(t, f, submit)
			f.host.faults["unused"] = errAdministrativeTransfer
			sp253DeniedSource(t, f, func() error { return f.close("EXPIRED") })
			delete(f.host.faults, "unused")
			require.NoError(t, f.close("EXPIRED"))
			f.assertState(t, "CLOSED_UNUSED", "EXPIRED", nil)
			sp253DeniedSource(t, f, submit)
			require.Zero(t, f.host.effectCalls)
			consumed := sp253Source(t, shard, p)
			require.NoError(t, consumed.records.submitAdministrativeTransfer(consumed.context, c, payer, p.source, p.body, p, proof))
			consumed.assertState(t, "CONSUMED", "", consumed.host.effect)
			require.NoError(t, consumed.records.submitAdministrativeTransfer(consumed.context, c, sp253Address(shard), p.source, p.body, p, proof))

			consumed.context = qualGovernedContext(t, consumed.clock, shard, uint64(p.expiry+1))
			sp253DeniedSource(t, consumed, func() error { return consumed.close("EXPIRED") })
			require.Equal(t, 1, consumed.host.effectCalls)
		})
	}
}

// Reconcile the actual retained source journal via the existing S/H/M/B
// reader, with synthetic canonical header authority (as in SP2-45).
func sp253Witness(t *testing.T, meta *qualGovernedActionFixture, source *qualSourceGrantFixture, shard uint32) (*ConvergenceHost, []byte) {
	t.Helper()
	roots, _, err := source.owner.Commit()
	require.NoError(t, err)
	require.Len(t, roots, 1)
	f := newCanonicalTestFixture(t, shard, core.MetachainShardId)
	executed := &block.HeaderV3{Nonce: 11, Round: 21, Epoch: 3, ShardID: shard, TimestampMs: 113, ChainID: []byte("unit-chain")}
	f.w.Account.ExecutedHeader = f.encode(t, executed)
	origin := f.hash(f.w.Account.ExecutedHeader)
	carrying := &block.HeaderV3{Nonce: 15, Round: 25, Epoch: 4, ShardID: shard, TimestampMs: 200, ChainID: []byte("unit-chain"),
		ExecutionResults: []*block.ExecutionResult{{BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: origin, HeaderNonce: 11, HeaderRound: 21, HeaderEpoch: 3, RootHash: roots[0]}}}}
	f.w.Account.Header = f.encode(t, carrying)
	f.w.HeaderProof = f.proof(t, carrying, f.w.Account.Header)
	f.metas[0].ShardInfoProposal[0].HeaderHash = f.hash(f.w.Account.Header)
	f.metas[0].ShardInfo[0].HeaderHash = origin
	f.w.Account, err = f.reader.accounts.BuildNativeWitness(source.store, f.hash(f.w.Account.Header), shard, core.SystemAccountAddress, source.key, f.w.Account, 1<<20)
	require.NoError(t, err)
	f.rechain(t)
	reader, err := NewConvergenceHost(ArgsConvergenceHost{Accounts: meta.s, Records: meta.g.codec, Reader: f.reader, Block: &sp223Block{epoch: 10, hash: f.bHash, header: f.w.Consumer}, Limits: sp223Ample(), EvidenceBytes: 1 << 20})
	require.NoError(t, err)
	return reader, sp223Evidence(t, f.w)
}
func TestSP253MetachainReconciliation(t *testing.T) {
	for _, status := range []string{"OPEN", "CONSUMED", "EXPIRED", "STALE_BINDING"} {
		t.Run(status, func(t *testing.T) {
			meta, h, id := sp253Executable(t, 1)
			require.NoError(t, meta.g.start(meta.x, id, []byte("synthetic-current-start")))
			source := sp253Source(t, 1, h.projection)
			switch status {
			case "CONSUMED":
				require.NoError(t, source.consume())
			case "EXPIRED", "STALE_BINDING":
				source.context = qualGovernedContext(t, source.clock, 1, uint64(h.projection.expiry))
				require.NoError(t, source.close(status))
			}
			reader, proof := sp253Witness(t, meta, source, 1)
			meta.x = qualGovernedContext(t, meta.c, core.MetachainShardId, 200)
			reconcile := func() error { return meta.g.reconcileAdministrativeTransferUnused(meta.x, reader, id, proof) }
			meta.denied(t, func() error { return meta.g.reconcileAdministrativeTransferUnused(meta.x, reader, id, nil) })
			meta.denied(t, func() error { return meta.g.reconcileAdministrativeTransferUnused(meta.x, nil, id, proof) })
			meta.denied(t, func() error {
				return meta.g.reconcileAdministrativeTransferUnused(meta.x, reader, []byte("unknown"), proof)
			})
			h.resolveErr = errAdministrativeTransfer
			meta.denied(t, reconcile)
			h.resolveErr = nil
			meta.x = qualGovernedContext(t, meta.c, 1, 200)
			meta.denied(t, reconcile)
			meta.x = qualGovernedContext(t, meta.c, core.MetachainShardId, 200)

			if status != "EXPIRED" {
				meta.denied(t, reconcile)
				r, _, _, err := meta.g.load(id)
				require.NoError(t, err)
				require.Equal(t, "IN_PROGRESS", r.status)
				meta.count(t, 1)
				return
			}
			// A distinct still-unarmed action on the same token remains active.
			meta.p.nonce = 1
			meta.p.earliest = 205
			meta.p.until = 220
			firstEnvelope := bytes.Clone(h.envelope)
			secondID := meta.propose(t)
			meta.denied(t, func() error { return meta.g.reconcileAdministrativeTransferUnused(meta.x, reader, secondID, proof) })
			h.envelope = firstEnvelope
			h.finalizeErr = errAdministrativeTransfer
			meta.denied(t, reconcile)
			h.finalizeErr = nil
			h.hooks["finalize"] = func() { qualRecordPut(t, meta.s, meta.activeKey(), []byte("fixture-owner-write-rejected")) }
			meta.denied(t, reconcile)
			delete(h.hooks, "finalize")
			require.NoError(t, reconcile())
			r, _, _, err := meta.g.load(id)
			require.NoError(t, err)
			require.Equal(t, "EXPIRED", r.status)
			require.Equal(t, "EXPIRED", r.reason)
			require.EqualValues(t, 112, r.expiry)
			meta.count(t, 1)
			journal := meta.s.JournalLen()
			require.NoError(t, reconcile())
			require.Equal(t, journal, meta.s.JournalLen())
			require.Equal(t, 3, h.finalizes)
		})
	}
}

func TestSP253RecoveryProposalDenials(t *testing.T) {
	for _, name := range []string{"missing-owner", "zero-timelock", "absent-purpose", "zero-window"} {
		t.Run(name, func(t *testing.T) {
			f := qualGovernedActionNew(t)
			f.p.class = []byte(administrativeTransferClass)
			h := &sp253ArmHost{qualGovernedActionHost: f.h, binding: administrativeTransferBinding{source: sp253Address(1), destination: sp253Address(2), shard: 1, purpose: "admitted-recovery", authorizationClass: "HOLDER_RECOVERY"}}
			f.g.host = h
			f.initialize(t)
			switch name {
			case "missing-owner":
				f.g.host = f.h
			case "zero-timelock":
				f.h.minimum = 0
			case "absent-purpose":
				h.resolveErr = errAdministrativeTransfer
			case "zero-window":
				f.h.minimum = 1
				f.p.earliest = 100
			}
			f.h.envelope, _, _ = f.expected(100)
			f.denied(t, func() error { _, err := f.g.propose(f.x, f.p); return err })
			f.count(t, 0)
		})
	}
	_, _, err := administrativeTransferProjection(nil, nil)
	require.Error(t, err)
}
