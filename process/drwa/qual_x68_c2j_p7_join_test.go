package drwa

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// P7 is a synthetic, in-process/localnet-only join. It supplies no authentic
// source, production admission, network execution, or positive-admission
// credit. A predecessor remains unavailable until its exact reviewed tip is
// integrated; the join must not substitute a value or silently skip it.
var errC2JPendingJoinEdge = errors.New("C2J join edge pending reviewed producer")

type c2jJoinEdge interface {
	VerifyC2JJoinEdge(token []byte) error
}

type c2jJoinSkeleton struct {
	edges map[string]c2jJoinEdge
}

func (j c2jJoinSkeleton) verify(edge string, token []byte) error {
	owner := j.edges[edge]
	if owner == nil || len(token) == 0 {
		return fmt.Errorf("%w: %s", errC2JPendingJoinEdge, edge)
	}
	return owner.VerifyC2JJoinEdge(token)
}

var c2jPendingJoinEdges = []string{
	"P1-C8-SOURCE-AUTH/X54",
	"P1-C8-CREDIT-KEYS/X54",
	"P1-C8-FUNDED-CARRIER/X54",
	"P1-C8-GAS/X54",
	"P1-D2-CURRENT-C01-BIND/X57-X60",
	"P2-C01-CURRENT-NATIVE-DIGEST-BIND/X60",
	"P2-U02-PRODUCT-ACTION/X55",
	"P3-C7-18-ACTIVATE/X39-X57",
	"P2-HOLDER-SUCCESS-POSITIVE-FACTORY/X48-X49-X58",
	"P2-HOLDER-RESOURCE-INPUTS/X49-X40-X58",
	"P2-HOLDER-D01-SAME-HEADER/X49-X58",
	"P3-HOLDER-ELIGIBLE-H01-H06/X55",
	"P4-C9-VALUE/X36-U07-D16",
	"P4-U07-INSTALLED-QUIESCENCE/X36",
	"P3-C9-TERMINAL/X36",
	"P4-C9-EMERGENCY-CURRENT-HEAD-PAYER/X46",
	"P4-28-JOINED-F09-ORDER/X50",
	"P5-LIVE-ACTIVATION-ACK/X39-X38",
	"P5-P7-ADMIN-PHASE-BIND/X38-X55",
	"P5-U10-LIVE-C7-BIND/X58-X39",
	"P5-O280-CURRENT-C01-AND-ACK/X38-X60",
	"P6-C3-04-OPEN-PREDECESSORS/X43",
	"P1-D01-S04-PRODUCTION-INSTALL/X58",
	"P1-D01-S04-PROGRAMME-BIND/X58",
	"P1-D01-S04-CURRENT-INITIAL/X53-X58",
	"P3-O251-OUTCOME/X40",
}

// This adapter invokes U10's installed exact-wire reader for the current
// P7 body. Its activation source is test-only until C7 supplies that owner.
type x68JoinedO280Q02 struct {
	codec *registrationRecords
	raw   []byte
	calls int
}

func (q *x68JoinedO280Q02) VerifyDerivedHashes(token []byte, epoch uint64, raw, d1, d2, profile []byte) error {
	q.calls++
	if !bytes.Equal(raw, q.raw) {
		return errDerivedCEBHashReadback
	}
	_, err := readDerivedCEBHashes(q.codec, &x58SyntheticActivatedCEB{raw: q.raw}, token, epoch, d1, d2, profile)
	return err
}

type x68JoinedO280Admin struct {
	origin *SetupOrigin
	calls  int
}

func (a *x68JoinedO280Admin) VerifyAllShardAdmin(token []byte, epoch uint64, cebHash, d1Hash []byte) error {
	a.calls++
	return a.origin.VerifyShardAdminState(token, epoch, cebHash, 0, d1Hash)
}

// The accepted C1 native context hook is joined to the same evaluated shard
// header and token registration effect used by the P7 lifecycle. The source
// here only observes the hook; it supplies no canonical metachain history.
func c2jVerifyC1AtJoinedHeader(t *testing.T, shard *sp238SSetupShard, token []byte) {
	t.Helper()
	header := qualT42Header(shard.shard, 1).(data.ShardHeaderHandler)
	marshaller, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	hash, err := core.CalculateHash(marshaller, hasher, header)
	require.NoError(t, err)
	evaluatedHash, evaluatedShard := shard.node.context.HeaderIdentity()
	require.Equal(t, shard.shard, evaluatedShard)
	require.Equal(t, evaluatedHash, hash, "C1 must use the joined shard's evaluated header")
	require.Equal(t, []byte{1}, shard.node.value(shardMemberKey(token)), "C1 must use the joined token's delivered registry member")

	source := &c2jSelectedMetaSource{active: true}
	owner := &FinalityImport{args: ArgsFinalityImport{SelfShardID: shard.shard, Source: source,
		Marshaller: marshaller, Hasher: hasher, RecipientEvidenceBytes: 1024,
		Activation: func(uint32, uint64) error { return nil }}}
	require.False(t, owner.SelectedMetaContextActive(header), "a header alone cannot trigger C1 retention")
	owner.registrationApplication = &registrationAckShardApplication{
		executing: bytes.Clone(hash), items: []registrationFreshApplication{{key: bytes.Clone(token)}},
	}
	require.True(t, owner.SelectedMetaContextActive(header))
	require.NoError(t, owner.CaptureValidatedMetaContext(header, hash, hash, 0))
	require.NoError(t, owner.PrepareSelectedMetaContext(header, hash, hash, 0, nil, 0))
	require.NoError(t, owner.CompleteSelectedMetaContext(header, hash, nil, 0))
	require.Equal(t, []string{"capture", "capture", "prepare", "complete"}, source.calls,
		"commit preparation rechecks the retained source from the validated predecessor")
	require.ErrorIs(t, owner.PrepareSelectedMetaContext(header, hash, hash, 0, nil, 0), ErrFinalityImport,
		"C1 cannot commit again without a validated capture")
}

// U07's native value reader observes the P7 token, CEB and original
// metachain phase credits before OPEN. The joined three-origin inventory is
// deliberately absent on this held owner, so OPEN must still refuse.
func c2jVerifyU07AtJoinedHeader(t *testing.T, o *sp238SOps, token []byte) {
	t.Helper()
	w := o.m
	// U02's protected-role fixture uses a separate carrier funding owner.
	// Reopen the same native accumulator for the setup origin's own funding.
	effects, err := NewOpenEffects(ArgsOpenEffects{
		Accounts: o.accounts, Marshaller: w.origin.codec.marshaller, Hasher: w.meta.hasher,
		RecordBytes: w.origin.codec.maxBytes,
	})
	require.NoError(t, err)
	admin, err := NewAdminEffects(ArgsAdminEffects{
		Accounts: o.accounts, Marshaller: w.origin.codec.marshaller, Hasher: w.meta.hasher,
		Domain: o.ops.args.Registration.args.Domain, Funding: w.funding, Block: w.meta.block,
		Evidence: w.host, Limits: w.meta.limits, RecordBytes: w.origin.codec.maxBytes, Shards: 3,
	})
	require.NoError(t, err)
	require.NoError(t, admin.SetOpenEffects(effects))
	args := o.ops.args
	args.NativeAdminHistory = admin
	held, err := NewSetupOperations(args)
	require.NoError(t, err)
	held.RequirePreOpenInventory()
	held.nativeOpenOwnersRequired = true
	require.NoError(t, held.SetControlCompletion(o.ops.control))
	require.NoError(t, held.BindNativeSetupValueHistory(effects))
	require.Nil(t, held.preOpenOwners, "U07 local value alone cannot install the joined OPEN inventory")
	require.NotNil(t, held.nativeValueHistory)
	root, journal := qualSP224State(t, o.accounts)
	inventory, err := held.nativeValueHistory.ReadPreOpenEffectInventory(token, 1, w.ceb.hash)
	require.NoError(t, err)
	require.Equal(t, token, inventory.Token)
	require.Equal(t, w.ceb.hash, inventory.CEBHash)
	require.Empty(t, inventory.Effects)
	require.True(t, validSetupOriginInventory(inventory, token, 1, w.ceb.hash, 3))
	require.ErrorIs(t, held.verifyPreOpenInventory(token, 1, w.ceb.hash), errSetupControlCompletion,
		"the local empty value inventory cannot admit OPEN without all three installed origins")
	after, afterJournal := qualSP224State(t, o.accounts)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

// U08's installed emergency history observes the same P7 token and CEB. The
// synthetic head and funding are fixture inputs, not a current admitted payer.
func c2jVerifyU08AtJoinedHeader(t *testing.T, o *sp238SOps, token, cebHash []byte) {
	t.Helper()
	require.Equal(t, o.i.token, token)
	require.Equal(t, o.m.ceb.hash, cebHash)
	require.NotNil(t, o.ops.preOpenOwners)
	history, ok := o.ops.preOpenOwners.Emergency.(*emergencyReplication)
	require.True(t, ok, "U08 must use the installed native emergency history")
	root, journal := qualSP224State(t, o.accounts)
	head, err := history.owner.CurrentTokenEmergencyHead(token)
	require.NoError(t, err)
	require.NotNil(t, head)
	require.Equal(t, token, head.Token)
	require.False(t, head.Active)
	require.True(t, head.MaskEmpty)
	inventory, err := history.ReadPreOpenEffectInventory(token, 1, cebHash)
	require.NoError(t, err)
	require.Equal(t, token, inventory.Token)
	require.Equal(t, cebHash, inventory.CEBHash)
	require.Len(t, inventory.Effects, 3)
	after, afterJournal := qualSP224State(t, o.accounts)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

// The P7 head and target ACKs are synthetic inputs, while these three
// histories are read from their native owners over the same metachain store.
// This readback does not satisfy the separately named authentic P7 edge.
func c2jVerifyNativePreOpenInventory(t *testing.T, o *sp238SOps, token, cebHash []byte) {
	t.Helper()
	w := o.m
	admin := w.nativeAdmin.owner
	require.Same(t, o.effects, admin.open)
	installed, err := NewSetupOperations(o.ops.args)
	require.NoError(t, err)
	installed.RequirePreOpenInventory()
	require.NoError(t, installed.SetControlCompletion(o.ops.control))
	require.NoError(t, installed.SetOpenEffects(o.effects))
	value := &nativePreOpenValueHistory{origin: w.origin, effects: o.effects}
	emergency := o.ops.preOpenOwners.Emergency
	require.IsType(t, &emergencyReplication{}, emergency)
	require.NoError(t, installed.SetPreOpenEffectOwners(SetupPreOpenEffectOwners{
		Administrative: admin, Value: value, Emergency: emergency,
	}))
	require.Same(t, admin, installed.preOpenOwners.Administrative)
	require.Same(t, value, installed.preOpenOwners.Value)
	require.Same(t, emergency, installed.preOpenOwners.Emergency)
	root, journal := qualSP224State(t, o.accounts)
	require.NoError(t, installed.verifyPreOpenInventory(token, 1, cebHash))
	after, afterJournal := qualSP224State(t, o.accounts)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

// TestC2JOneTokenJoinedProofSkeleton uses the existing installed owners for
// the lifecycle, origin-only SETUP denial, all-shard OPEN, and post-OPEN
// holder refusal. The positive investor proof remains deliberately closed:
// every unreviewed predecessor has a named fail-closed assertion below.
func TestC2JOneTokenJoinedProofSkeleton(t *testing.T) {
	t.Run("accepted D1 native producer is installed", func(t *testing.T) {
		world := x38D1WorldNew(t, nil)
		preimage, err := world.codec.produceNativeD1AdminPreimage(world.reader, world.consent, world.body, world.selection)
		require.NoError(t, err)
		require.NotEmpty(t, preimage.bytes)
		require.Len(t, preimage.digest, world.codec.hasher.Size())
	})

	// The reviewed SP241 fixture now installs D01 on the original holder
	// importer. Exercise each installed-owner refusal and its no-mutation
	// assertions; this is component credit, not P7 same-token enrollment.
	t.Run("reviewed SP241 D01 installed owner", func(t *testing.T) {
		t.Run("selected admission", TestQualR24SP241D01SelectedAdmissionSYNTHETIC)
		t.Run("applied plane", TestQualR24SP241D01AppliedPlaneSYNTHETIC)
		t.Run("pending final", TestQualR24SP241D01PendingFinalSYNTHETIC)
		t.Run("owning lifecycle", TestQualR24SP241D01OwningLifecycleSYNTHETIC)
	})

	// These are interface assertions, not completion credit. Each missing
	// producer refuses under its own stable edge name and no edge is skipped.
	join := c2jJoinSkeleton{edges: make(map[string]c2jJoinEdge)}
	for _, edge := range c2jPendingJoinEdges {
		edge := edge
		t.Run("PENDING "+edge, func(t *testing.T) {
			err := join.verify(edge, []byte("C2J-abcdef"))
			require.ErrorIs(t, err, errC2JPendingJoinEdge, edge)
			require.Contains(t, err.Error(), edge)
		})
	}

	profile := f1PendingProfile(t)
	var joinedToken []byte
	var joinedCEBRaw, joinedCEBHash, joinedProgramme []byte
	var joinedOrigin *SetupOrigin
	var joinedShards []*sp238SSetupShard
	phaseObservations := make(map[string]int)
	prepareRegistry := func(o *sp238SOps) {
		joinedToken = bytes.Clone(o.i.token)
		joinedCEBRaw = bytes.Clone(o.m.ceb.raw)
		joinedCEBHash = bytes.Clone(o.m.ceb.hash)
		joinedProgramme = bytes.Clone(o.m.ceb.body.programID)
		joinedOrigin = o.m.origin
		// SYNTHETIC, in-process zero-original selection ADMITted only for
		// this P7 readback by X65 R1. It cannot credit the authentic edge.
		o.setupWithQuiescence = func(shard *sp238SSetupShard) *SetupShard {
			n := shard.node
			setup := shard.setup(false)
			codec := sp238SCodec(t, n.store)
			hash, id := n.context.HeaderIdentity()
			require.Equal(t, n.shard, id)
			_, epoch, _, _, err := n.context.ExecutionCoordinates()
			require.NoError(t, err)
			raw, err := codec.marshaller.Marshal(qualT42Header(id, 1))
			require.NoError(t, err)
			require.Equal(t, hash, codec.hasher.Compute(string(raw)))
			funding, err := NewCarrierFunding(ArgsCarrierFunding{
				Accounts: n.store, Marshaller: codec.marshaller, Hasher: codec.hasher,
				Block:  &sp223Block{hash: hash, header: raw, epoch: epoch},
				Prices: &sp232Prices{price: sp279Old}, Limits: sp223Ample(), RecordBytes: codec.maxBytes,
			})
			require.NoError(t, err)
			holder, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{
				Accounts: n.store, Marshaller: codec.marshaller, Hasher: codec.hasher,
				Coordinator: n.coord, RecordBytes: codec.maxBytes, Dependencies: n.gate, Setup: setup,
			})
			require.NoError(t, err)
			require.NoError(t, holder.SetHeaderTimeSource(n.hook))
			require.NoError(t, holder.SetFence(n.gate))
			current, err := NewNativeDirectPositionContext(setup, holder)
			require.NoError(t, err)
			owner := &NativeDirectHolderOwner{args: ArgsNativeDirectHolderOwner{
				Setup: setup, Current: current, ValueFunding: funding,
				DirectSource: &claudeDirectFTSourceOwner{},
			}}
			require.NoError(t, owner.BindNativeFirstOpenValueQuiescence())
			require.Same(t, shard.effects, setup.args.Effects)
			return setup
		}
		o.afterQuiescenceReadiness = func(shard *sp238SSetupShard, setup *SetupShard) {
			count, root, err := setup.quiescence.OpenEffects(joinedToken)
			require.NoError(t, err)
			require.Zero(t, count)
			require.Equal(t, common.EmptyTrieHash, root)
			require.Same(t, shard.effects, setup.args.Effects)
		}
		account, err := o.m.origin.codec.state.systemAccount()
		require.NoError(t, err)
		count, err := registrationCount(account)
		require.NoError(t, err)
		require.EqualValues(t, 1, count, "the joined path has exactly one registered token")
		member, _, err := account.RetrieveValue(registryEntryKey(count - 1))
		require.NoError(t, err)
		require.Equal(t, joinedToken, member)
		gas, err := carrierLegGas(sp238ERegistryDeltaMaximum)
		require.NoError(t, err)
		output := &vmcommon.VMOutput{}
		require.NoError(t, emitRegistryDelta(output, member, count-1, 3, gas, sp238ERegistryDeltaMaximum.Destination))
		o.m.registryDeltas = sp232Transfers(output)
		require.Len(t, o.m.registryDeltas, 3)
		// The selected action below is the reviewed U02 test-only response.
		// The protected manager, shard effect and native readback remain real.
		o.m.nativeRoleHistory = true
		o.afterReadiness = func(o *sp238SOps, shard *sp238SSetupShard) {
			require.Equal(t, joinedToken, o.i.token)
			phaseObservations["SETUP"]++
			if f09HeldAt(t, o, shard, "SETUP", profile.PositiveAmountBytes, profile.DirectHolderTransferGas) {
				phaseObservations["SETUP origin denial"]++
			}
		}
	}

	f1SetupThroughOpenWithRegistry(t, true, []byte("preserve-and-close"), prepareRegistry,
		func(o *sp238SOps, shard *sp238SSetupShard) {
			require.Equal(t, joinedToken, o.i.token)
			if shard.node.shard == 0 {
				c2jVerifyU07AtJoinedHeader(t, o, joinedToken)
				phaseObservations["U07 local empty inventory"]++
			}
			require.NotNil(t, o.m.nativeAdmin, "U02 must reach the protected native manager owner")
			reader, err := systemSmartContracts.NewDRWABurnRoleReader(o.accounts, o.m.origin.codec.marshaller)
			require.NoError(t, err)
			record, err := reader.TokenAdminRecord(joinedToken)
			require.NoError(t, err)
			require.Equal(t, vm.DRWAManagerAddress, record.Owner)
			require.Len(t, record.Roles, 1)
			require.Equal(t, o.m.ceb.body.supplyOrigin, record.Roles[0].Address)
			require.Equal(t, [][]byte{[]byte(core.ESDTRoleLocalMint)}, record.Roles[0].Roles)
			inventory, err := o.m.nativeAdmin.owner.ReadPreOpenEffectInventory(joinedToken, 1, o.m.ceb.hash)
			require.NoError(t, err)
			require.Len(t, inventory.Effects, 1)
			require.Equal(t, []uint32{o.m.ceb.body.supplyOriginShard}, inventory.Effects[0].Targets)
			phaseObservations["U02 protected manager readback"]++
			root, journal := qualSP224State(t, o.accounts)
			require.ErrorIs(t, o.m.origin.VerifyShardAdminState(joinedToken, 1, o.m.ceb.hash,
				shard.node.shard, o.m.ceb.body.expectedTokenAdminStateHash), ErrSetupAdminState,
				"the installed P5 origin refuses this joined token before a canonically credited all-shard admin phase")
			after, afterJournal := qualSP224State(t, o.accounts)
			require.Equal(t, root, after, "P5 readback cannot write")
			require.Equal(t, journal, afterJournal, "P5 readback cannot journal")
			phaseObservations["P5 joined missing-phase refusal"]++
			phaseObservations["SETUP_SEALED"]++
			if f09HeldAt(t, o, shard, "SETUP_SEALED", profile.PositiveAmountBytes, profile.DirectHolderTransferGas) {
				phaseObservations["SETUP_SEALED origin denial"]++
			}
		}, func(o *sp238SOps, shards []*sp238SSetupShard) {
			require.Equal(t, joinedToken, o.i.token)
			joinedShards = shards
			c2jVerifyU08AtJoinedHeader(t, o, joinedToken, joinedCEBHash)
			phaseObservations["U08 joined synthetic history"]++
			require.NoError(t, o.m.origin.VerifyOpenControlCompletion(joinedToken, 1, o.m.ceb.hash))
			// X43's installed OPEN consumer already ran its pre-commit
			// inventory callback. Read the same token/current CEB again.
			root, journal := qualSP224State(t, o.accounts)
			require.NoError(t, o.ops.verifyPreOpenInventory(joinedToken, 1, o.m.ceb.hash))
			c2jVerifyNativePreOpenInventory(t, o, joinedToken, o.m.ceb.hash)
			require.ErrorIs(t, join.verify("P4-U07-INSTALLED-QUIESCENCE/X36", joinedToken), errC2JPendingJoinEdge,
				"in-process native readback cannot satisfy the authentic P7 source gate")
			after, afterJournal := qualSP224State(t, o.accounts)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
			phaseObservations["X43 synthetic OPEN consumer"]++
			for _, shard := range shards {
				phaseObservations["OPEN"]++
				c2jVerifyC1AtJoinedHeader(t, shard, joinedToken)
				phaseObservations["C1 joined context"]++
				if f09HeldAt(t, o, shard, "OPEN", profile.PositiveAmountBytes, profile.DirectHolderTransferGas) {
					phaseObservations["OPEN origin denial"]++
				}

				codec := sp238SCodec(t, shard.node.store)
				holder, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{
					Accounts: shard.node.store, Marshaller: codec.marshaller, Hasher: codec.hasher,
					Coordinator: shard.node.coord, RecordBytes: codec.maxBytes,
					Dependencies: shard.node.gate, Setup: shard.node.withSetup(),
				})
				require.NoError(t, err)
				require.NoError(t, holder.SetHeaderTimeSource(shard.node.hook))
				require.NoError(t, holder.SetFence(shard.node.gate))
				// X48's registered native class is constructed against this
				// shard's evaluated header and P7 token. Without the selected
				// original/resource and D01 owners it cannot supply success.
				writer, err := NewHolderNativeWriter(holder)
				require.NoError(t, err)
				require.NoError(t, writer.BindNativeRecordOwners(nil, nil, nil))
				require.Same(t, writer.decision, writer.FinalityClasses()[HolderDecisionKeyPrefix])
				class, ok := writer.decision.owner().(*holderNativeClassOwner)
				require.True(t, ok)
				root, journal := qualSP224State(t, shard.node.store)
				source, required, err := class.nativeHolderSuccessSource(nil)
				require.ErrorIs(t, err, ErrHolderDecisionAdmission)
				require.Nil(t, source)
				require.False(t, required)
				investor := sp232Holder(shard.shard, 7)
				_, err = holder.Admit(HolderDecisionRequest{
					Class: HolderEligibilityDecision, Token: joinedToken, Holder: investor, CEBEpoch: 1,
				})
				require.ErrorIs(t, err, ErrHolderDecisionAdmission,
					"positive investor admission stays closed before the separate owner decision")
				after, afterJournal := qualSP224State(t, shard.node.store)
				require.Equal(t, root, after)
				require.Equal(t, journal, afterJournal)
				phaseObservations["X48 joined native writer refusal"]++
				phaseObservations["investor joined refusal"]++
			}
		})
	require.Len(t, joinedShards, 3)
	t.Run("P1-U01-POSITIVE-INITIAL-READBACK/X53 SYNTHETIC", func(t *testing.T) {
		x53P7VerifyInitialReadback(t, joinedShards[0], joinedToken)
	})
	t.Run("P1-U01-AUTHENTIC-INITIAL-SOURCE remains unavailable", func(t *testing.T) {
		require.ErrorIs(t, join.verify("P1-U01-AUTHENTIC-INITIAL-SOURCE", joinedToken), errC2JPendingJoinEdge)
	})

	require.NotEmpty(t, joinedToken)
	require.Equal(t, map[string]int{
		"SETUP": 3, "SETUP origin denial": 1,
		"SETUP_SEALED": 3, "SETUP_SEALED origin denial": 1, "P5 joined missing-phase refusal": 3,
		"U02 protected manager readback": 3,
		"U07 local empty inventory":      1,
		"U08 joined synthetic history":   1,
		"X43 synthetic OPEN consumer":    1,
		"OPEN":                           3, "OPEN origin denial": 1, "C1 joined context": 3,
		"investor joined refusal":          3,
		"X48 joined native writer refusal": 3,
	}, phaseObservations)

	t.Run("reviewed F5 builder selection cannot replace current P7 CEB", func(t *testing.T) {
		selected := x60C01Prepare(t)
		codec := sp238CEBCodec(t)
		current, err := decodeCEB(codec, joinedCEBRaw)
		require.NoError(t, err)
		require.Equal(t, joinedToken, current.token)
		bound, err := x60C01BindAvailableLeaves(codec, current, selected, x60C01NativeParameters{
			shard: current.supplyOriginShard, adminDigest: current.expectedTokenAdminStateHash,
			terminalDigest: current.terminalSemanticsHash,
		})
		require.NoError(t, err)
		require.Equal(t, joinedToken, bound.token)
		proposal, err := encodeCEB(codec, bound)
		require.NoError(t, err)
		require.NotEqual(t, joinedCEBRaw, proposal)
		proposalHash := codec.hasher.Compute(string(proposal))
		commitment, err := LocalDependencyCommitment(codec.hasher, bound.references())
		require.NoError(t, err)
		gate := joinedOrigin.args.Seal.Dependencies()
		require.NotNil(t, gate)
		root, journal := qualSP224State(t, gate.codec.state.accounts)
		require.ErrorIs(t, gate.VerifyCurrent(joinedToken, 1, proposalHash, commitment), errCurrentLocalDependency,
			"F5's selected structural body has no current native C01 pointer on the P7 token")
		after, afterJournal := qualSP224State(t, gate.codec.state.accounts)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
	})

	t.Run("reviewed D2 synthetic preimage and current P7 refusal", func(t *testing.T) {
		codec, body, profile, active, expectedPreimage, expectedDigest := x57D2Fixture(t)
		preimage, digest, err := deriveTerminalSemantics(codec, active, profile, body)
		require.NoError(t, err)
		require.Equal(t, expectedPreimage, preimage)
		require.Equal(t, expectedDigest, digest)
		joinedBody, err := decodeCEB(sp238CEBCodec(t), joinedCEBRaw)
		require.NoError(t, err)
		require.Equal(t, joinedToken, joinedBody.token)
		_, _, err = deriveTerminalSemantics(codec, active, profile, joinedBody)
		require.ErrorIs(t, err, errTerminalD2,
			"the admitted synthetic profile has no current C01 binding to the P7 CEB")
	})

	// U10 consumes the actual current CEB bytes from this P7 token. The
	// independently reviewed D1/D2 fixtures are not current C01 leaves, so
	// the installed exact-wire reader must refuse their cross-package join.
	t.Run("reviewed U10 refuses unbound D1 D2 on joined CEB", func(t *testing.T) {
		d1World := x38D1WorldNew(t, nil)
		d1, err := d1World.codec.produceNativeD1AdminPreimage(d1World.reader, d1World.consent, d1World.body, d1World.selection)
		require.NoError(t, err)
		_, _, d2Profile, _, d2Preimage, _ := x57D2Fixture(t)
		require.NotEmpty(t, joinedCEBRaw)
		_, err = readDerivedCEBHashes(sp238CEBCodec(t), &x58SyntheticActivatedCEB{raw: joinedCEBRaw},
			joinedToken, 1, d1.bytes, d2Preimage, d2Profile.ID)
		require.ErrorIs(t, err, errDerivedCEBHashReadback)
	})

	t.Run("reviewed O280 closure refuses unbound current C01", func(t *testing.T) {
		d1World := x38D1WorldNew(t, nil)
		d1, err := d1World.codec.produceNativeD1AdminPreimage(d1World.reader, d1World.consent, d1World.body, d1World.selection)
		require.NoError(t, err)
		_, _, d2Profile, _, d2Preimage, _ := x57D2Fixture(t)
		q02 := &x68JoinedO280Q02{codec: sp238CEBCodec(t), raw: bytes.Clone(joinedCEBRaw)}
		admin := &x68JoinedO280Admin{origin: joinedOrigin}
		activation := &x38O280SyntheticActivation{token: bytes.Clone(joinedToken), epoch: 1,
			raw: bytes.Clone(joinedCEBRaw), hash: bytes.Clone(joinedCEBHash)}
		err = x38O280Close(q02.codec, activation, admin, q02, d1.bytes, d2Preimage, d2Profile.ID)
		require.ErrorIs(t, err, errX38O280Close)
		require.ErrorIs(t, err, errDerivedCEBHashReadback, "the installed U10 reader must refuse unbound D1/D2")
		require.Equal(t, 1, q02.calls)
		require.Zero(t, admin.calls, "O280 cannot credit P5 after U10 refusal")
	})

	// D01 is pretoken. The reviewed fixture's programme differs from this P7
	// programme, so the programme binding remains named PENDING. Its installed
	// original owner must still refuse absent production inputs
	// before either preparation or charge and without a state write.
	t.Run("reviewed D01 pretoken owner refuses uninstalled inputs", func(t *testing.T) {
		require.NotEmpty(t, joinedProgramme)
		require.NotEqual(t, []byte("synthetic-sp2-03-programme-1"), joinedProgramme)
		w := qualClaudeR31D01NewWorld(t, "synthetic-sp2-03-programme-1")
		before, journal := qualSP224State(t, w.store)
		prepared, charged := 0, 0
		err := w.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			out, e := w.producer.stageD01Record(op, w.ctx, nil, func(uint64) error {
				charged++
				return nil
			}, func() ([]byte, []byte, error) {
				prepared++
				return nil, nil, nil
			})
			require.Nil(t, out)
			require.ErrorIs(t, e, errD01Enrollment)
			return nil, nil
		})
		require.ErrorIs(t, err, errD01Enrollment)
		after, entries := qualSP224State(t, w.store)
		require.Equal(t, before, after)
		require.Equal(t, journal, entries)
		require.Zero(t, prepared)
		require.Zero(t, charged)
	})
}
