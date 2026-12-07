package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
)

// sp238Joined is ONE world from a registered token to its activation through
// the real processor: the lease world's own metachain store is the store on
// which the registration's real legs are driven, three real execution shards
// apply them and the bootstrap-state call, the presenter credits the shards
// from the evidence of both of their items, and the activation transaction
// then runs through the processor into the entry, whose host binds the
// shards' readiness.
type sp238Joined struct {
	e     *sp238Entry
	chain *sp238Chain
	roles *sp233Roles
	// phase is the bootstrap phase's owner over the lease's own store.
	phase *BootstrapReadinessOrigin
	// oneRecord: shard 2 holds only the phase's item and is not credited.
	oneRecord bool
	// byDrivers: the seed stops when the shards' native state is ready; the
	// replication, the callbacks and the presentations are then driver
	// transactions and results through the world's processor.
	byDrivers bool
	// The R1 qualification may install its rooted consumer after every
	// producing shard has settled, before any phase evidence is presented.
	beforePresent func(*sp238Chain)
}

func sp238JoinedNew(t *testing.T, oneRecord bool) *sp238Joined {
	t.Helper()
	return sp238JoinedOf(t, &sp238Joined{oneRecord: oneRecord})
}

func sp238JoinedOf(t *testing.T, j *sp238Joined) *sp238Joined {
	t.Helper()
	j.roles = &sp233Roles{granted: map[string]bool{}}
	epoch := qualCandidateEpochs(t, qualDRWACandidateFixtures["enableEpochs.toml"].body).EnableEpochs.SupernovaEnableEpoch
	prices := &sp232Prices{price: sp232Price()}
	j.e = sp238EntryNew(t, &sp238Entry{token: []byte(sp232Token), family: core.SemiFungibleESDT,
		credit: func(e *sp238Entry, accounts state.AccountsAdapter, tr convergenceTransition) {
			// The full world of SP2-32/33 and the drivers, over this store.
			store := &qualNativeStore{AccountsAdapter: accounts}
			_, err := store.Commit()
			require.NoError(t, err)
			base := newCanonicalTestFixture(t, 0, core.MetachainShardId)
			meta := &sp223World{t: t, store: store, hasher: base.reader.accounts.args.Hasher,
				block: &sp223Block{epoch: epoch, hash: base.bHash, header: base.w.Consumer},
				owner: &sp223Owner{admitted: map[string]struct{}{}}, limits: sp223Ample(), reader: base.reader}
			meta.build()
			w232 := &sp232World{t: t, meta: meta, prices: prices, domain: sp232Domain, limits: sp223Ample()}
			w232.genesisRoot, w232.accounts = meta.root(), meta.store
			w232.build()
			for id := uint32(0); id < 3; id++ {
				w232.shards = append(w232.shards, sp232ShardNew(t, id))
			}
			w233 := &sp233World{sp232World: w232, roles: j.roles, dynamic: true}
			w233.rebuild()
			drivers := &sp238Drivers{sp233World: w233, families: &sp238Families{family: core.SemiFungibleESDT}}
			m := &marshal.GogoProtoMarshalizer{}
			delta, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: drivers.accounts, Marshaller: m, Hasher: meta.hasher, Block: meta.block,
				Prices: &sp238Prices{}, Limits: drivers.limits, RecordBytes: 4096})
			require.NoError(t, err)
			drivers.members, err = NewRegistrationEffectsOwner(ArgsRegistrationEffects{Accounts: drivers.accounts, Marshaller: m, Hasher: meta.hasher,
				Block: meta.block, Funding: delta, Gas: func() uint64 { return 0 }, Shards: 3, Limits: drivers.limits, RecordBytes: 4096})
			require.NoError(t, err)
			drivers.drivers, err = NewRegistrationDrivers(ArgsRegistrationDrivers{Members: drivers.members, Readiness: drivers.readiness,
				Effects: drivers.effects, Families: drivers.families})
			require.NoError(t, err)
			_, err = delta.Accept(RegistryDeltaCarrierClass, registryDeltaEffect(e.token, 0), 3, sp279Total(sp279Delta, 3))
			require.NoError(t, err)
			require.NoError(t, drivers.members.Withhold(drivers.accounts, e.token, 0, nil))
			for _, shard := range drivers.shards {
				shard.binding.held[sp232Context("PREPARED_CEB", 1, nil, nil, nil)] = struct{}{}
			}
			_, err = store.Commit()
			require.NoError(t, err)

			c := sp238ChainOver(t, drivers, registrationApprovalBounds{bytes: 4096, fieldBytes: 2048, roleBytes: 64, familyBytes: 64, maxMembers: 8, maxValidity: 100})
			j.chain = c
			require.Equal(t, e.binding, c.binding, "the phase the entry will complete is the phase this chain credits")
			// Registration created the phase; the shards' native state becomes
			// ready; the bootstrap state is replicated and applied; the
			// presenter credits.
			require.NoError(t, c.records.create(c.tr))
			_, err = store.Commit()
			require.NoError(t, err)
			c.ready()
			_, err = store.Commit()
			require.NoError(t, err)
			c.presenter, err = NewPhaseAcknowledgements(ArgsPhaseAcknowledgements{Accounts: store, Marshaller: m, Hasher: meta.hasher,
				RecordBytes: 4096, Shards: 3, Host: meta.host})
			require.NoError(t, err)
			require.NoError(t, c.presenter.SetPhase(ConvergenceFamilyBootstrap, bootstrapReadinessPhase, c.phase, c.origin))
			if j.byDrivers {
				return
			}
			output := &vmcommon.VMOutput{}
			_, err = c.origin.Replicate(output, c.token, sp279Total(sp238BootstrapPrice, 3))
			require.NoError(t, err)
			_, err = store.Commit()
			require.NoError(t, err)
			_, err = NewPhaseAcknowledgements(ArgsPhaseAcknowledgements{Accounts: store, Marshaller: m, Hasher: meta.hasher,
				RecordBytes: 4096, Shards: 3, Host: meta.host})
			require.NoError(t, err)
			for shard := uint32(0); shard < 3; shard++ {
				s := c.shards[shard]
				if j.oneRecord && shard == 2 {
					codec, codecErr := newRegistrationRecords(s.store, m, meta.hasher, 4096)
					require.NoError(t, codecErr)
					writer, writerErr := NewConvergenceAckWriter(codec, 2)
					require.NoError(t, writerErr)
					require.NoError(t, writer.Acknowledge(c.binding))
				} else {
					require.NoError(t, c.deliver(shard, output.OutputAccounts[string(registryDeltaSystemAddress(shard))].OutputTransfers[0]))
				}
				s.settle()
			}
			if j.beforePresent != nil {
				j.beforePresent(c)
			}
			for shard := uint32(0); shard < 3; shard++ {
				presentErr := c.present(shard)
				if j.oneRecord && shard == 2 {
					require.Error(t, presentErr, "a shard with only one of the two items is not credited")
					continue
				}
				require.NoError(t, presentErr, "shard %d", shard)
				_, err = store.Commit()
				require.NoError(t, err)
			}
		},
		hostOver: func(e *sp238Entry, phase *BootstrapReadinessOrigin) convergenceHost {
			// The node's owners rebuilt over the lease's own store object, from
			// the state the chain left: the production convergence host with
			// the bootstrap family's owner, and the readiness owner bound into
			// its completion.
			store, m := e.r.w.store, &marshal.GogoProtoMarshalizer{}
			j.phase = phase
			meta := j.chain.meta
			block := &sp223Block{epoch: e.r.w.header.Epoch, hash: meta.block.hash, header: meta.block.header}
			codec, err := newRegistrationRecords(store, m, meta.hasher, 4096)
			require.NoError(t, err)
			host, err := NewConvergenceHost(ArgsConvergenceHost{Accounts: store, Records: codec, Reader: meta.reader, Block: block,
				Limits: sp223Ample(), EvidenceBytes: 1 << 20, Owners: map[string]ConvergenceFamilyOwner{ConvergenceFamilyBootstrap: phase}})
			require.NoError(t, err)
			funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: store, Marshaller: m, Hasher: meta.hasher, Block: block, Prices: prices,
				Limits: sp223Ample(), RecordBytes: 4096})
			require.NoError(t, err)
			effects, err := NewAdminEffects(ArgsAdminEffects{Accounts: store, Marshaller: m, Hasher: meta.hasher,
				Domain: func() []byte { return sp232Domain }, Funding: funding, Block: block, Evidence: host, Limits: sp223Ample(), RecordBytes: 4096, Shards: 3})
			require.NoError(t, err)
			readiness, err := NewBurnForAllReadiness(ArgsBurnForAllReadiness{Accounts: store, Marshaller: m, Hasher: meta.hasher,
				Domain: func() []byte { return sp232Domain }, Effects: effects, Funding: funding, Roles: j.roles, Block: block,
				Flags: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.DynamicESDTFlag), Limits: sp223Ample(), RecordBytes: 4096, Shards: 3})
			require.NoError(t, err)
			require.NoError(t, readiness.Verify(e.token), "the shards' native state is ready in the lease's store")
			bound, err := NewBurnBoundConvergenceHost(host, readiness)
			require.NoError(t, err)
			return bound
		}})
	return j
}

// ONE world, from the registration's real legs to the activation through the
// real processor. Three shards credited through the presenter from the
// evidence of both of their items: the activation transaction completes the
// phase on the host that binds the shards' readiness, and the token is
// Active with the completed phase's commitment. With one shard holding only
// one of the two items, that shard is never credited, and the activation is
// refused at the entry as an ordinary denial, the token left in
// BootstrapDeny. And with the burn-for-all role granted again on the
// metachain after the shards were credited, the activation is refused too:
// the readiness is checked at activation, not remembered.
func TestQualSP238OneWorldFromTheRegistrationsLegsToActivation(t *testing.T) {
	j := sp238JoinedNew(t, false)
	code, err := j.e.r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	fields := qualA38Split(j.e.value(append([]byte(registrationActivationPrefix), j.e.token...)))
	require.Len(t, fields, 4)
	require.Equal(t, "Active", string(fields[2]))
	phase := qualA38Split(j.e.value(j.e.phaseKey))
	require.Equal(t, "COMPLETE", string(phase[1]))
	require.Equal(t, phase[4], fields[3], "the Active record's commitment is the completed phase's")
	// The classified setup reader consumes the actual retained activation
	// and native convergence parent from this existing joined component.
	// No new records, evidence or transaction are made here; retain the
	// existing completed activation before checking its read-only parent.
	store := j.e.r.w.store
	_, err = store.Commit()
	require.NoError(t, err)
	host := j.e.args.Host.(*BurnBoundConvergenceHost).ConvergenceHost
	boundary, err := NewRollbackContainment(store)
	require.NoError(t, err)
	r, err := newConvergenceRecords(store, boundary, j.phase.codec.marshaller, j.phase.codec.hasher, 4096, 3, host)
	require.NoError(t, err)
	tr, err := j.phase.transition(j.e.token)
	require.NoError(t, err)
	before, journal := qualSP224State(t, store)
	commitment, err := completedActivationBootstrap(r, tr)
	require.NoError(t, err)
	require.Equal(t, fields[3], commitment)
	after, afterJournal := qualSP224State(t, store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
	f1ReadFaults(t, store.qualNativeStore, func() error {
		_, readErr := completedActivationBootstrap(r, tr)
		return readErr
	})

	require.Equal(t, qualRecordFrame(j.e.token, qualA38U64(1), []byte("SETUP")), j.e.value(append([]byte(lifecycleRecordPrefix), qualRecordFrame(j.e.token)...)))

	partial := sp238JoinedNew(t, true)
	partial.e.refused("one shard holds only one of the two items")
	phase = qualA38Split(partial.e.value(partial.e.phaseKey))
	require.Equal(t, []byte{3}, phase[2], "two of three shards credited")

	later := sp238JoinedNew(t, false)
	later.roles.granted[string(later.e.token)] = true
	later.e.refused("the burn-for-all role was granted again before activation")
}

// phaseOver returns the bootstrap phase's owner over the lease's own store.
func (j *sp238Joined) phaseOver(t *testing.T) *BootstrapReadinessOrigin {
	t.Helper()
	phase, err := NewBootstrapReadinessOrigin(ArgsBootstrapReadinessOrigin{Accounts: j.e.r.w.store, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: j.chain.meta.hasher, RecordBytes: 4096, FieldBytes: 2048, RoleBytes: 64, MaxMembers: 8, Shards: 3})
	require.NoError(t, err)
	return phase
}
