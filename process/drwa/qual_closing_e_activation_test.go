package drwa

import (
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Closing item of SP2-33 (and of SP2-31's "complete readiness-acknowledgement
// sequence"): activation through activateFromReadinessOwned itself, after a
// full registration, with the production convergence host, canonical-final
// phase acknowledgements of every shard, and E10's readiness bound into the
// host. Fixtures, each because another row owns its production form: the
// registration ingress's proofs and activation host (SP2-38), the family
// owner, the prices (entry 25.1), the shards' binding source.

const closingEToken = "TOKEN-abcdef"

type closingEActivation struct {
	t         *testing.T
	f         *qualRegistrationAdmissionFixture
	x         *qualActivationFixture
	w         *sp232World
	roles     *sp233Roles
	readiness *BurnForAllReadiness
	records   *convergenceRecords
	tr        convergenceTransition
	binding   []byte
}

// closingEActivationNew registers the token with its bootstrap phase created
// by the registration, as the product does, and builds the metachain owners
// of SP2-32 and SP2-33 over the registration's own store.
func closingEActivationNew(t *testing.T) *closingEActivation {
	t.Helper()
	f := qualRegistrationAdmission(t, core.FungibleESDT)
	t.Cleanup(f.end)
	base := newCanonicalTestFixture(t, 0, core.MetachainShardId)
	hasher := base.reader.accounts.args.Hasher
	require.IsType(t, blake2b.NewBlake2b(), hasher, "one hasher on both chains and in the registration records")
	c := &closingEActivation{t: t, f: f, roles: &sp233Roles{granted: map[string]bool{}}}
	c.w = &sp232World{t: t, prices: &sp232Prices{price: sp232Price()}, domain: sp232Domain, limits: sp223Ample(), accounts: f.store,
		meta: &sp223World{t: t, store: f.store, hasher: hasher, block: &sp223Block{epoch: 10, hash: base.bHash, header: base.w.Consumer},
			owner: &sp223Owner{admitted: map[string]struct{}{}}, limits: sp223Ample(), reader: base.reader}}
	c.hosts()

	phase := qualConvergenceNew(t, 3)
	qualBootstrapReadinessPhase(phase, f.owner, f.body.networkDomain, f.verify.body, nil)
	c.tr = phase.tr
	var err error
	_, c.binding, err = c.records.encode(c.tr)
	require.NoError(t, err)
	b, err := c.w.meta.host.decode(c.binding)
	require.NoError(t, err)
	c.w.meta.owner.admitted[sp223BindingID(*b)] = struct{}{}
	f.owner, err = f.owner.withConvergence(c.records, func(token []byte) (convergenceTransition, error) {
		require.Equal(t, []byte(closingEToken), token)
		return c.tr, nil
	})
	require.NoError(t, err)
	prior := f.admit
	f.admit, err = f.owner.WithRegistrationAdmission(prior.source, prior.domain, prior.enableEpoch, prior.limits, prior.verifier, f.proofs)
	require.NoError(t, err)
	require.NoError(t, f.register(t, qualRegistrationCreator(t, closingEToken)))

	// Activation's own owners, as the existing activation test builds them;
	// the registration is committed and the containment owner is the new one.
	c.x = qualActivationAfterRegistration(t, f)
	c.hosts()
	for id := uint32(0); id < 3; id++ {
		shard := sp232ShardNew(t, id)
		// The registered token is a member of every shard's registry.
		_, err = shard.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, &vmcommon.ContractCallInput{
			VMInput: vmcommon.VMInput{CallerAddr: core.ESDTSCAddress, CallValue: big0(), CallType: asyncCall,
				Arguments: [][]byte{[]byte(closingEToken), {0, 0, 0, 0, 0, 0, 0, 1}, make([]byte, 8)}},
			RecipientAddr: registryDeltaSystemAddress(id), Function: RegistryDeltaFunctionName})
		require.NoError(t, err)
		shard.commit()
		c.w.shards = append(c.w.shards, shard)
	}
	return c
}

// hosts builds the production convergence host, the SP2-32 and SP2-33 owners
// and the bound host over the registration's store and its current
// containment owner.
func (c *closingEActivation) hosts() {
	c.t.Helper()
	meta := c.w.meta
	codec, err := newRegistrationRecords(meta.store, &marshal.GogoProtoMarshalizer{}, meta.hasher, 4096)
	require.NoError(c.t, err)
	owners := map[string]ConvergenceFamilyOwner{ConvergenceFamilyBootstrap: meta.owner}
	meta.host, err = NewConvergenceHost(ArgsConvergenceHost{Accounts: meta.store, Records: codec, Reader: meta.reader, Block: meta.block,
		Limits: meta.limits, EvidenceBytes: 1 << 20, Owners: owners})
	require.NoError(c.t, err)
	c.w.build()
	c.readiness, err = NewBurnForAllReadiness(ArgsBurnForAllReadiness{Accounts: meta.store, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: meta.hasher, Domain: func() []byte { return sp232Domain }, Effects: c.w.effects, Funding: c.w.funding, Roles: c.roles,
		Block: meta.block, Flags: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(), Limits: c.w.limits, RecordBytes: 4096, Shards: 3})
	require.NoError(c.t, err)
	bound, err := NewBurnBoundConvergenceHost(meta.host, c.readiness)
	require.NoError(c.t, err)
	c.records, err = newConvergenceRecords(meta.store, c.f.boundary, &marshal.GogoProtoMarshalizer{}, meta.hasher, 4096, 3, bound)
	require.NoError(c.t, err)
}

// inBlock runs metachain work inside the registration's containment owner, as
// a native operation of a block.
func (c *closingEActivation) inBlock(work func() error) error {
	return c.f.boundary.Execute(func() (*vmcommon.VMOutput, error) { return nil, work() })
}

func (c *closingEActivation) activate() error {
	ctx, err := c.f.hook.EvaluatedHeaderTimeContext()
	require.NoError(c.t, err)
	return c.f.boundary.executeOwned(func(operation *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		out, activationErr := c.x.a.activateFromReadinessOwned(operation, ctx, c.records, c.tr, c.x.genesis,
			[]byte("synthetic-complete-activation-proof"))
		return []*vmcommon.VMOutput{out}, activationErr
	})
}

func (c *closingEActivation) activationRecord() []byte {
	return qualRegistryValue(c.t, c.f.store, registrationActivationPrefix+closingEToken)
}

func TestQualClosingEActivationThroughTheReadinessRouteIsHeldByE10(t *testing.T) {
	c := closingEActivationNew(t)
	token := []byte(closingEToken)
	deny := qualRecordFrame(token, c.f.owner.id, []byte("BootstrapDeny"))
	require.Equal(t, deny, c.activationRecord())
	refused := func(label string, want error) {
		t.Helper()
		err := c.activate()
		require.ErrorIs(t, err, want, label)
		require.Equal(t, deny, c.activationRecord(), label+": still BootstrapDeny")
	}

	// The phase's own acknowledgements of every shard, canonically final.
	refused("phase not acknowledged", errConvergence)
	for shard := uint32(0); shard < 3; shard++ {
		ack := sp223Acknowledge(t, shard, 40+uint64(shard), c.binding)
		c.w.meta.block.hash, c.w.meta.block.header = ack.f.bHash, ack.f.w.Consumer
		require.NoError(t, c.records.acknowledge(c.tr, shard, ack.origin, ack.evidence(t, c.binding)))
	}
	// Every other predicate of activation now holds: only E10 is missing.
	refused("burn readiness never opened", ErrBurnForAllNotReady)

	var legs []vmcommon.OutputTransfer
	require.NoError(t, c.inBlock(func() error {
		output := &vmcommon.VMOutput{}
		_, err := c.readiness.Open(output, BurnForAllReadinessRequest{TokenID: token, Family: []byte(core.FungibleESDT),
			Origin: c.w.hash("registration"), Binding: "CURRENT_CEB", Epoch: 2}, 100000)
		legs = sp232Transfers(output)
		return err
	}))
	require.Len(t, legs, 3)
	refused("opened, no shard acknowledged", ErrBurnForAllNotReady)
	ids, err := c.readiness.Effects(token)
	require.NoError(t, err)
	for i, shard := range []uint32{1, 2, 0} {
		_, err = c.w.shards[shard].deliver(legs[shard])
		require.NoError(t, err)
		c.w.shards[shard].settle()
		refused("applied on the shard, not acknowledged", ErrBurnForAllNotReady)
		evidence := c.w.evidence(c.w.shards[shard], ids[0], shard)
		require.NoError(t, c.inBlock(func() error {
			_, ackErr := c.w.effects.Acknowledge(ids[0], shard, evidence, 35)
			return ackErr
		}))
		if i < 2 {
			refused("a shard's false-state acknowledgement is missing", ErrBurnForAllNotReady)
		}
	}
	// The metachain role alone still blocks it.
	c.roles.granted[closingEToken] = true
	refused("metachain burn-for-all role present", ErrBurnForAllNotReady)
	c.roles.granted[closingEToken] = false

	require.NoError(t, c.activate())
	record, err := c.f.owner.records.unframe(c.activationRecord(), 4)
	require.NoError(t, err)
	require.Equal(t, token, record[0])
	require.Equal(t, []byte("Active"), record[2])
	_, progress, err := c.records.observe(c.tr)
	require.NoError(t, err)
	require.Equal(t, "COMPLETE", progress.status)
}

// Closing item of SP2-31: "Activation was run through writeActivationInHeader
// ... not through a complete readiness-acknowledgement sequence". Here the
// whole route runs: registration, the bootstrap phase acknowledged by every
// shard, E10 ready, and then the admission is withdrawn before activation.
// activateFromReadinessOwned refuses, the activation host is not asked, the
// phase stays pending and the token stays BootstrapDeny. Without the
// withdrawal the same world activates.
func TestQualClosingEWithdrawalRefusesActivationThroughTheReadinessRoute(t *testing.T) {
	activated := 0
	for _, mode := range []string{"withdrawn", "withdrawn, then the node restarts", "not withdrawn",
		"not withdrawn, then the node restarts"} {
		withdraw := strings.HasPrefix(mode, "withdrawn")
		w231 := qualSP231New(t, 200, true)
		created := 0
		require.NoError(t, w231.register(&created))
		f := w231.f
		base := newCanonicalTestFixture(t, 0, core.MetachainShardId)
		hasher := base.reader.accounts.args.Hasher
		c := &closingEActivation{t: t, f: f, roles: &sp233Roles{granted: map[string]bool{}}}
		c.x = w231.activation(true)
		c.w = &sp232World{t: t, prices: &sp232Prices{price: sp232Price()}, domain: sp232Domain, limits: sp223Ample(), accounts: f.store,
			meta: &sp223World{t: t, store: f.store, hasher: hasher, block: &sp223Block{epoch: 10, hash: base.bHash, header: base.w.Consumer},
				owner: &sp223Owner{admitted: map[string]struct{}{}}, limits: sp223Ample(), reader: base.reader}}
		c.hosts()
		phase := qualConvergenceNew(t, 3)
		qualBootstrapReadinessPhase(phase, f.owner, f.body.networkDomain, f.verify.body, nil)
		c.tr = phase.tr
		var err error
		_, c.binding, err = c.records.encode(c.tr)
		require.NoError(t, err)
		b, err := c.w.meta.host.decode(c.binding)
		require.NoError(t, err)
		c.w.meta.owner.admitted[sp223BindingID(*b)] = struct{}{}
		require.NoError(t, c.records.create(c.tr))
		for shard := uint32(0); shard < 3; shard++ {
			ack := sp223Acknowledge(t, shard, 40+uint64(shard), c.binding)
			c.w.meta.block.hash, c.w.meta.block.header = ack.f.bHash, ack.f.w.Consumer
			require.NoError(t, c.records.acknowledge(c.tr, shard, ack.origin, ack.evidence(t, c.binding)))
		}
		// E10 ready on every shard.
		token := []byte(closingEToken)
		var legs []vmcommon.OutputTransfer
		require.NoError(t, c.inBlock(func() error {
			output := &vmcommon.VMOutput{}
			_, openErr := c.readiness.Open(output, BurnForAllReadinessRequest{TokenID: token, Family: []byte(core.FungibleESDT),
				Origin: c.w.hash("registration"), Binding: "CURRENT_CEB", Epoch: 2}, 100000)
			legs = sp232Transfers(output)
			return openErr
		}))
		ids, err := c.readiness.Effects(token)
		require.NoError(t, err)
		for id := uint32(0); id < 3; id++ {
			shard := sp232ShardNew(t, id)
			_, err = shard.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, &vmcommon.ContractCallInput{
				VMInput: vmcommon.VMInput{CallerAddr: core.ESDTSCAddress, CallValue: big0(), CallType: asyncCall,
					Arguments: [][]byte{token, {0, 0, 0, 0, 0, 0, 0, 1}, make([]byte, 8)}},
				RecipientAddr: registryDeltaSystemAddress(id), Function: RegistryDeltaFunctionName})
			require.NoError(t, err)
			shard.commit()
			c.w.shards = append(c.w.shards, shard)
			_, err = shard.deliver(legs[id])
			require.NoError(t, err)
			shard.settle()
			evidence := c.w.evidence(shard, ids[0], id)
			require.NoError(t, c.inBlock(func() error {
				_, ackErr := c.w.effects.Acknowledge(ids[0], id, evidence, 35)
				return ackErr
			}))
		}
		require.NoError(t, c.readiness.Verify(token))
		deny := qualRecordFrame(token, f.owner.id, []byte("BootstrapDeny"))
		require.Equal(t, deny, c.activationRecord())

		restart := func() {
			if !strings.HasSuffix(mode, "then the node restarts") {
				return
			}
			// Nothing of the old process is kept: the block is committed, the
			// store reopened at its committed root, and the hook, the
			// containment owner, the registration, admission, withdrawal and
			// activation owners, the convergence host and records and the
			// readiness owner are all built again over it.
			_, _, err = f.boundary.Commit()
			require.NoError(t, err)
			f.end()
			f.store = qualSP224Reopen(t, f.store)
			f.hook, _ = qualT42Hook(t, f.store, core.MetachainShardId, true)
			_, end := qualT42Install(t, f.hook, core.MetachainShardId, 1)
			f.end = end
			f.boundary, err = NewRollbackContainment(f.store)
			require.NoError(t, err)
			c.x = w231.activation(true)
			c.w.accounts, c.w.meta.store = f.store, f.store
			c.hosts()
			require.NoError(t, c.readiness.Verify(token), "E10's readiness is durable")
			require.Equal(t, deny, c.activationRecord())
		}
		if !withdraw {
			restart()
			require.NoError(t, c.activate(), mode)
			activated++
			record, unframeErr := f.owner.records.unframe(c.activationRecord(), 4)
			require.NoError(t, unframeErr)
			require.Equal(t, []byte("Active"), record[2])
			continue
		}
		w231.withdrawn()
		restart()
		asked := c.x.h.calls
		err = c.activate()
		require.ErrorIs(t, err, errScopedAdmission, "the covered transition is refused after the withdrawal")
		require.Equal(t, asked, c.x.h.calls, "the activation host is not asked")
		require.Equal(t, deny, c.activationRecord())
		_, progress, err := c.records.observe(c.tr)
		require.NoError(t, err)
		require.Equal(t, "PENDING", progress.status)
		require.Equal(t, "CONSUMED", w231.intentStatus(), "the registration that executed first stands")
	}
	require.Equal(t, 2, activated, "both not-withdrawn modes activate, one of them after the restart")
}
