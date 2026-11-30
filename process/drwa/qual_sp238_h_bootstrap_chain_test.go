package drwa

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type sp238ChainPrices struct{}

func (*sp238ChainPrices) IsInterfaceNil() bool { return false }
func (*sp238ChainPrices) CarrierPrice(class string) (CarrierPrice, error) {
	if class != BootstrapStateCarrierClass {
		return CarrierPrice{}, ErrCarrierFunding
	}
	return sp238ChainPrice, nil
}

// sp238ChainPrice is the BootstrapState price of the chain worlds; only the
// maximum test (qual_sp238_h_bootstrap_maximum_test.go) sets another, never
// in parallel, and restores it with t.Cleanup.
var sp238ChainPrice = sp238BootstrapPrice

// sp238Chain is one world from a registered token to its completed bootstrap
// readiness phase: the metachain with the production convergence host, the
// readiness owner of the shards' native state bound into completion, and
// three execution shards with their own states, on which the registration's
// real admin legs were applied by the real destination.
type sp238Chain struct {
	*sp238Drivers
	token     []byte
	phase     *BootstrapReadinessOrigin
	origin    *BootstrapStateOrigin
	presenter *PhaseAcknowledgements
	tr        convergenceTransition
	binding   []byte
	owners    []*BootstrapState
	// phaseDrivers, when set, carries the presentations as driver calls.
	phaseDrivers *PhaseDrivers
}

// ready brings the shards' native state to readiness through the real driver
// operations: every shard acknowledged the member, both effects' legs applied
// on every shard and acknowledged with evidence.
func (c *sp238Chain) ready() {
	t := c.t
	ample := uint64(1 << 20)
	c.acknowledgeMember(0, 1, 2)
	output, _, err := c.drivers.Drive(sp238Call(RegistrationReadinessFunctionName, c.token), ample)
	require.NoError(t, err)
	legs := sp232Transfers(output)
	require.Len(t, legs, 6)
	ids, err := c.readiness.Effects(c.token)
	require.NoError(t, err)
	for shard := uint32(0); shard < 3; shard++ {
		c.apply(shard, legs[shard])
		c.apply(shard, legs[3+shard])
	}
	for effect := range ids {
		for shard := uint32(0); shard < 3; shard++ {
			evidence := c.evidence(c.shards[shard], ids[effect], shard)
			_, _, err = c.drivers.Drive(sp238Call(AdminEffectAcknowledgeFunctionName, ids[effect], sp238Index(shard), evidence), ample)
			require.NoError(t, err)
		}
	}
	require.NoError(t, c.readiness.Verify(c.token))
}

// sp238ChainFamily, when set, is the token family of the chain worlds built
// while it is set: the metachain's token record and the intent name it.
var sp238ChainFamily string

// sp238ChainEdit, when set, edits the fields of the chain world's bootstrap
// intent before the world is built; only the maximum test sets it, never in
// parallel, and restores it with t.Cleanup.
var sp238ChainEdit func(t *testing.T, intent [][]byte)

func sp238ChainNew(t *testing.T) *sp238Chain {
	t.Helper()
	drivers := sp238DriversNew(t)
	if sp238ChainFamily != "" {
		drivers.families.family = sp238ChainFamily
	}
	// The token's consumed intent and association on the metachain, with the
	// family the world's metachain record gives.
	v := sp238VerifierNew(t)
	intent := qualA38Split(v.ctx.intentBody)
	intent[4] = []byte(drivers.families.family)
	if sp238ChainEdit != nil {
		sp238ChainEdit(t, intent)
	}
	body := qualRecordFrame(intent...)
	digest := qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT_PAYLOAD/v1"), body))
	id := qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT/v1"), v.ctx.network, v.ctx.issuer, v.ctx.programme, intent[3], digest))
	manager := bytes.Repeat([]byte{0x22}, 32)
	token := []byte(sp232Token)
	qualRecordPut(t, drivers.meta.store, append([]byte(registrationIntentPrefix), id...), qualRecordFrame(body, []byte("CONSUMED"), token))
	qualRecordPut(t, drivers.meta.store, append([]byte(registrationAssociationPrefix), token...), qualRecordFrame(token, id, digest, body, manager))
	// The Activation record the registration writes in the same journal
	// (fixture completion; DEFECTS item 56: the replication requires it).
	qualRecordPut(t, drivers.meta.store, append([]byte(registrationActivationPrefix), token...), qualRecordFrame(token, id, []byte("BootstrapDeny")))
	_, err := drivers.meta.store.Commit()
	require.NoError(t, err)
	return sp238ChainOver(t, drivers, v.x.codec.bounds)
}

// sp238ChainOver builds the chain's owners over a metachain world whose
// store already holds the token's consumed intent and association.
func sp238ChainOver(t *testing.T, drivers *sp238Drivers, bounds registrationApprovalBounds) *sp238Chain {
	t.Helper()
	c := &sp238Chain{sp238Drivers: drivers, token: []byte(sp232Token)}
	var err error
	m := &marshal.GogoProtoMarshalizer{}
	c.phase, err = NewBootstrapReadinessOrigin(ArgsBootstrapReadinessOrigin{Accounts: c.meta.store, Marshaller: m, Hasher: c.meta.hasher,
		RecordBytes: 4096, FieldBytes: bounds.fieldBytes, RoleBytes: bounds.roleBytes, MaxMembers: bounds.maxMembers, Shards: 3})
	require.NoError(t, err)
	// The production host of the world, with the bootstrap family's owner.
	c.meta.host.args.Owners[ConvergenceFamilyBootstrap] = c.phase
	c.tr, err = c.phase.phaseTransition(c.token)
	require.NoError(t, err)
	_, c.binding, err = c.records.encode(c.tr)
	require.NoError(t, err)
	funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: c.accounts, Marshaller: m, Hasher: c.meta.hasher, Block: c.meta.block,
		Prices: &sp238ChainPrices{}, Limits: c.limits, RecordBytes: 4096})
	require.NoError(t, err)
	c.origin, err = NewBootstrapStateOrigin(ArgsBootstrapStateOrigin{Phase: c.phase, Funding: funding, Members: c.members, Readiness: c.readiness})
	require.NoError(t, err)
	for _, shard := range c.shards {
		shard := shard
		owner, ownerErr := NewBootstrapState(ArgsBootstrapState{Accounts: shard.store, Marshaller: m, Hasher: c.meta.hasher, Shard: shard.id, Shards: 3,
			RecordBytes: 4096, FieldBytes: bounds.fieldBytes, RoleBytes: bounds.roleBytes, MaxMembers: bounds.maxMembers,
			Dependencies: sp238Gate(t, shard.store), Applied: shard.function,
			TypeRequired: func() bool {
				native, getErr := shard.builtIns.Get(core.ESDTSetTokenType)
				return getErr == nil && native.IsActive()
			}})
		require.NoError(t, ownerErr)
		c.owners = append(c.owners, owner)
	}
	return c
}

// deliver gives one emitted bootstrap-state call to its shard's owner.
func (c *sp238Chain) deliver(shard uint32, transfer vmcommon.OutputTransfer) error {
	fields := strings.Split(string(transfer.Data), "@")
	arguments := make([][]byte, len(fields)-1)
	for i, field := range fields[1:] {
		var err error
		if arguments[i], err = hex.DecodeString(field); err != nil {
			return err
		}
	}
	_, err := c.owners[shard].Function().ProcessBuiltinFunction(nil, nil, &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{
		CallerAddr: bytes.Clone(core.ESDTSCAddress), CallValue: big.NewInt(0), GasProvided: transfer.GasLimit, CallType: vmData.AsynchronousCall,
		Arguments: arguments}, RecipientAddr: registryDeltaSystemAddress(shard), Function: fields[0]})
	return err
}

// present presents one shard's acknowledgement with the evidence of both of
// its items and the four values read here from the shard's own state.
func (c *sp238Chain) present(shard uint32) error {
	t, s := c.t, c.shards[shard]
	h := qualA38Hash
	ackKey := append([]byte(convergenceAckPrefix), h(c.binding)...)
	stateKey := append([]byte(bootstrapStateAckPrefix), h(c.binding)...)
	typeKey := append([]byte(adminTokenKeyPrefix), c.token...)
	ids, err := c.readiness.Effects(c.token)
	require.NoError(t, err)
	var applied [][]byte
	for _, id := range ids {
		key, value, appliedErr := s.function.AppliedLeg(id)
		require.NoError(t, appliedErr)
		applied = append(applied, key, value)
	}
	c.meta.block.hash, c.meta.block.header = s.f.bHash, s.f.w.Consumer
	if len(s.value(core.SystemAccountAddress, stateKey)) == 0 || len(s.value(core.SystemAccountAddress, ackKey)) == 0 {
		// One of the two items is not in the shard's state: no evidence of it
		// can be built; the presenter offers the other item's evidence twice.
		present := ackKey
		if len(s.value(core.SystemAccountAddress, ackKey)) == 0 {
			present = stateKey
		}
		evidence := sp223Evidence(t, s.witness(present))
		return c.acknowledge(shard, s.f.hash(s.f.w.Account.ExecutedHeader), evidence,
			[][]byte{evidence, h(qualRecordFrame(typeKey, s.value(core.SystemAccountAddress, typeKey))), {0}, qualRecordFrame(applied...),
				h(qualRecordFrame(shardMemberKey(c.token), []byte{1}))})
	}
	extra := [][]byte{sp223Evidence(t, s.witness(stateKey)), h(qualRecordFrame(typeKey, s.value(core.SystemAccountAddress, typeKey))), {0},
		qualRecordFrame(applied...), h(qualRecordFrame(shardMemberKey(c.token), []byte{1}))}
	return c.acknowledge(shard, s.f.hash(s.f.w.Account.ExecutedHeader), sp223Evidence(t, s.witness(ackKey)), extra)
}

// acknowledge presents through the presenter, or, when the world has the
// driver operations, through the driver call any account sends.
func (c *sp238Chain) acknowledge(shard uint32, local, evidence []byte, extra [][]byte) error {
	if c.phaseDrivers == nil {
		return c.presenter.Acknowledge(ConvergenceFamilyBootstrap, bootstrapReadinessPhase, c.token, shard, local, evidence, extra)
	}
	arguments := append([][]byte{[]byte(ConvergenceFamilyBootstrap), []byte(bootstrapReadinessPhase), c.token, sp238Index(shard), local, evidence}, extra...)
	output, remaining, err := c.phaseDrivers.Drive(sp238Call(PhaseAcknowledgeFunctionName, arguments...), 1000)
	if err == nil {
		// The price of one acknowledgement in these tests' drivers.
		require.Equal(c.t, uint64(1000-sp238AcknowledgePrice), remaining)
		require.Empty(c.t, output.OutputAccounts)
	}
	return err
}

func (c *sp238Chain) status() (string, int) {
	_, progress, err := c.records.observe(c.tr)
	require.NoError(c.t, err)
	credited := 0
	for _, entry := range progress.acks {
		if len(entry) != 0 {
			credited++
		}
	}
	return progress.status, credited
}

// One world, from a registered token to the completion activation performs:
// the metachain replicates the bootstrap state only once the shards' native
// state is ready; every shard applies the call over its own state, with the
// applied-leg items the real admin-effect destination wrote; the presenter
// credits each shard from the evidence of both of its items; and the phase
// completes through the host that binds the shards' readiness — the
// completion activation's entry performs. A shard that holds only one of the
// two items is never credited, and the phase does not complete.
func TestQualSP238BootstrapChainFromReplicationToCompletion(t *testing.T) {
	for _, incomplete := range []bool{false, true} {
		c := sp238ChainNew(t)
		total := sp279Total(sp238BootstrapPrice, 3)

		// Registration created the phase.
		require.NoError(t, c.records.create(c.tr))
		_, err := c.meta.store.Commit()
		require.NoError(t, err)
		// Before the shards' native state is ready nothing is replicated.
		blocked := &vmcommon.VMOutput{}
		_, err = c.origin.Replicate(blocked, c.token, total)
		require.Error(t, err, "the member is not acknowledged and the native state not ready")
		require.Empty(t, blocked.OutputAccounts)
		require.Error(t, c.records.complete(c.tr), "and the phase does not complete")

		c.ready()
		output := &vmcommon.VMOutput{}
		_, err = c.origin.Replicate(output, c.token, total)
		require.NoError(t, err)
		_, err = c.meta.store.Commit()
		require.NoError(t, err)
		c.presenter, err = NewPhaseAcknowledgements(ArgsPhaseAcknowledgements{Accounts: c.meta.store, Marshaller: &marshal.GogoProtoMarshalizer{},
			Hasher: c.meta.hasher, RecordBytes: 4096, Shards: 3, Host: c.meta.host})
		require.NoError(t, err)
		require.NoError(t, c.presenter.SetPhase(ConvergenceFamilyBootstrap, bootstrapReadinessPhase, c.phase, c.origin))

		for shard := uint32(0); shard < 3; shard++ {
			s := c.shards[shard]
			if len(s.value(core.SystemAccountAddress, shardMemberKey(c.token))) == 0 {
				// This world's shards did not apply the registry delta of the
				// token; the member item is planted as that delta leaves it.
				qualRecordPut(t, s.store, shardMemberKey(c.token), []byte{1})
				t.Logf("SP2-38_CHAIN shard %d: member item planted", shard)
			}
			if incomplete && shard == 2 {
				// Shard 2 holds only the phase's item, written beside the owner.
				codec, codecErr := newRegistrationRecords(s.store, &marshal.GogoProtoMarshalizer{}, c.meta.hasher, 4096)
				require.NoError(t, codecErr)
				writer, writerErr := NewConvergenceAckWriter(codec, 2)
				require.NoError(t, writerErr)
				require.NoError(t, writer.Acknowledge(c.binding))
			} else {
				transfer := output.OutputAccounts[string(registryDeltaSystemAddress(shard))].OutputTransfers[0]
				require.NoError(t, c.deliver(shard, transfer), "shard %d applies the call over its own state", shard)
			}
			s.settle()
		}
		for shard := uint32(0); shard < 3; shard++ {
			err = c.present(shard)
			if incomplete && shard == 2 {
				require.Error(t, err, "a shard with only one of the two items is not credited")
				continue
			}
			require.NoError(t, err, "shard %d", shard)
			_, err = c.meta.store.Commit()
			require.NoError(t, err)
		}
		if incomplete {
			status, credited := c.status()
			require.Equal(t, "PENDING", status)
			require.Equal(t, 2, credited)
			require.Error(t, c.records.complete(c.tr), "no partial acknowledgement completes the phase")
			status, _ = c.status()
			require.Equal(t, "PENDING", status)
			continue
		}
		status, credited := c.status()
		require.Equal(t, "PENDING", status)
		require.Equal(t, 3, credited)
		require.NoError(t, c.records.complete(c.tr), "through the host that binds the shards' readiness")
		t.Logf("SP2-38_CHAIN three shards credited through the presenter; phase completed through the readiness-bound host")
		status, _ = c.status()
		require.Equal(t, "COMPLETE", status)
	}
}

// AR-26 and Part A L2369-2370 through the REAL chain, for every family a
// registration admits (with the dynamic flag, under which every family has a
// type leg): the registration's real type and burn-normalisation legs are
// applied on three shards by the real admin-effect destination and
// acknowledged with evidence; the bootstrap state is replicated; each shard
// acknowledges over its own state, whose native global item is the family's
// own type with burn-for-all clear, as the real leg left it; the presenter
// credits each shard from the evidence of both items, the metachain checking
// the carried applied-leg items against the registration's effects; and the
// phase completes through the host that binds the shards' readiness.
func TestQualSP238BootstrapChainOfEveryFamily(t *testing.T) {
	families := []string{core.FungibleESDT, core.NonFungibleESDTv2, core.MetaESDT, core.SemiFungibleESDT, core.DynamicNFTESDT,
		core.DynamicSFTESDT, core.DynamicMetaESDT}
	require.Len(t, burnReadinessTypeByte, len(families))
	commitments := map[string]string{}
	for _, family := range families {
		sp238ChainFamily = family
		c := sp238ChainNew(t)
		sp238ChainFamily = ""
		// The metachain's token record and the stored intent name this family.
		require.Equal(t, family, c.families.family)
		intent, _, intentErr := c.phase.codec.registeredToken(c.token)
		require.NoError(t, intentErr)
		require.Equal(t, family, string(intent.body.requestedTokenFamily))
		require.NoError(t, c.records.create(c.tr), family)
		_, err := c.meta.store.Commit()
		require.NoError(t, err)
		c.ready()
		ids, err := c.readiness.Effects(c.token)
		require.NoError(t, err)
		require.Len(t, ids, 2, "%s: a type effect and the burn-normalisation effect", family)
		output := &vmcommon.VMOutput{}
		_, err = c.origin.Replicate(output, c.token, sp279Total(sp238BootstrapPrice, 3))
		require.NoError(t, err, family)
		_, err = c.meta.store.Commit()
		require.NoError(t, err)
		c.presenter, err = NewPhaseAcknowledgements(ArgsPhaseAcknowledgements{Accounts: c.meta.store, Marshaller: &marshal.GogoProtoMarshalizer{},
			Hasher: c.meta.hasher, RecordBytes: 4096, Shards: 3, Host: c.meta.host})
		require.NoError(t, err)
		require.NoError(t, c.presenter.SetPhase(ConvergenceFamilyBootstrap, bootstrapReadinessPhase, c.phase, c.origin))
		typeKey := append([]byte(adminTokenKeyPrefix), c.token...)
		for shard := uint32(0); shard < 3; shard++ {
			s := c.shards[shard]
			// The native global item as the real type leg left it.
			require.Equal(t, []byte{0, burnReadinessTypeByte[family]}, s.value(core.SystemAccountAddress, typeKey), "%s shard %d", family, shard)
			if len(s.value(core.SystemAccountAddress, shardMemberKey(c.token))) == 0 {
				qualRecordPut(t, s.store, shardMemberKey(c.token), []byte{1})
			}
			require.NoError(t, c.deliver(shard, output.OutputAccounts[string(registryDeltaSystemAddress(shard))].OutputTransfers[0]), "%s shard %d", family, shard)
			s.settle()
		}
		for shard := uint32(0); shard < 3; shard++ {
			require.NoError(t, c.present(shard), "%s shard %d", family, shard)
			_, err = c.meta.store.Commit()
			require.NoError(t, err)
		}
		require.NoError(t, c.records.complete(c.tr), family)
		_, progress, err := c.records.observe(c.tr)
		require.NoError(t, err)
		require.Equal(t, "COMPLETE", progress.status, family)
		// Each family's phase has its own commitment: the family is bound.
		previous, met := commitments[string(progress.commitment)]
		require.False(t, met, "%s completes with the commitment of %s", family, previous)
		commitments[string(progress.commitment)] = family
	}
}
