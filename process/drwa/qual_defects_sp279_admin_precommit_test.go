package drwa

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/holders"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

const (
	sp279AdminCrashChild  = "DRWA_QUAL_SP279_ADMIN_PRECOMMIT_CHILD"
	sp279AdminCrashExit   = 74
	sp279AdminCrashMarker = "SP279 admin: exact dirty open, history, funding, member and legs verified before exit"
	sp279AdminCrashKey    = "fixture/SP279/admin/precommit/unrelated"
)

type sp279AdminCrashExpected struct {
	request AdminEffectRequest
	open    *OpenAdminEffect
	funded  *CarrierFundingState
	raw     []byte
	history []byte
	member  []byte
	contrib []byte
	legs    [][]byte
	output  *vmcommon.VMOutput
	cost    uint64
}

// Independently frame the retained identity, history and native output
// expected from the two established SP2-32 fixture requests.
func sp279AdminCrashExpect(t *testing.T, req AdminEffectRequest, price CarrierPrice, previous []byte) sp279AdminCrashExpected {
	t.Helper()
	h := blake2b.NewBlake2b()
	hash := func(fields ...[]byte) []byte { return h.Compute(string(qualRecordFrame(fields...))) }
	fn, args, err := parsers.NewCallArgsParser().ParseData(string(req.Payload))
	require.NoError(t, err)
	normalized := hash(append([][]byte{[]byte("DRWA/ADMIN/NORMALIZED/candidate1"), sp232Domain, []byte(fn)}, args...)...)
	epoch := binary.BigEndian.AppendUint64(nil, req.Epoch)
	id := hash([]byte("DRWA/EFFECT/ADMINOP/v1"), sp232Domain, req.Origin, normalized, epoch, req.ActionID)
	targets := [][]byte{[]byte("ACK_SET")}
	var shards []byte
	for _, leg := range req.Legs {
		shard := binary.BigEndian.AppendUint32(nil, leg.Shard)
		targets = append(targets, qualRecordFrame(shard, leg.Target, leg.Result))
		shards = append(shards, shard...)
	}
	policy := qualRecordFrame(targets...)
	contextID := hash([]byte("DRWA/ADMIN_CONTEXT/v1"), sp232Domain, id, []byte(req.Operation), epoch,
		req.ActionID, req.PlanDigest, h.Compute(string(policy)), normalized)
	commitment := hash([]byte("DRWA/OPEN_EFFECT_IDENTITY/v1"), sp232Domain, id, []byte(adminEffectKind),
		req.TokenID, req.Origin, epoch, contextID, policy)
	legs := uint32(len(req.Legs))
	require.Contains(t, []uint32{1, 3}, legs)
	ack := []byte{0}
	open := &OpenAdminEffect{EffectID: id, TokenID: req.TokenID, TokenType: req.TokenType, Origin: req.Origin,
		Epoch: req.Epoch, ContextHash: contextID, Commitment: commitment, Legs: legs, Acknowledged: ack}
	raw := qualRecordFrame([]byte(openEffectTag), id, []byte(adminEffectKind), req.TokenID, req.TokenType, req.Origin,
		core.ESDTSCAddress, epoch, contextID, policy, commitment, binary.BigEndian.AppendUint32(nil, legs), ack, []byte(adminEffectPending))
	preimage := []byte(carrierPriceTag + AdminEffectCarrierClass)
	for _, entry := range []uint64{price.Source, price.Destination, price.Success, price.Refund, price.Completion} {
		preimage = binary.BigEndian.AppendUint64(preimage, entry)
	}
	funded := &CarrierFundingState{Identity: h.Compute(string(preimage)), Price: price, Legs: legs, Phase: CarrierOpen, Outcomes: make([]byte, 32)}
	legGas := price.Destination + max(price.Success, price.Refund)
	expected := sp279AdminCrashExpected{request: req, open: open, funded: funded, raw: raw,
		history: qualRecordFrame(req.TokenID, id, previous, commitment, shards, make([]byte, int(legs)*h.Size())),
		member:  append([]byte(openEffectsMemberPrefix), hash(req.TokenID, id)...),
		contrib: hash([]byte(openEffectMemberTag), req.TokenID, id, commitment),
		output:  &vmcommon.VMOutput{OutputAccounts: make(map[string]*vmcommon.OutputAccount)},
		cost:    price.Source + uint64(legs)*legGas}
	require.Positive(t, expected.cost)
	for i, leg := range req.Legs {
		legID := hash([]byte("DRWA/ADMIN/LEG/candidate1"), sp232Domain, id, binary.BigEndian.AppendUint32(nil, uint32(i)))
		e := adminEffectEnvelope{effectID: id, legID: legID, operation: []byte(req.Operation), origin: req.Origin,
			openCommitment: commitment, tokenID: req.TokenID, tokenType: req.TokenType, binding: []byte(req.Binding), cebEpoch: req.Epoch,
			actionID: req.ActionID, planDigest: req.PlanDigest, normalizedDigest: normalized, discriminator: []byte(fn), payload: req.Payload,
			targetShard: leg.Shard, targetKey: leg.Target, predecessor: leg.Predecessor, result: leg.Result,
			gasVersion: funded.Identity, workLimit: price.Destination}
		require.Nil(t, req.PlanStep)
		envelope := sp232Frame(sp232Domain, e)
		expected.legs = append(expected.legs, envelope)
		address := registryDeltaSystemAddress(leg.Shard)
		expected.output.OutputAccounts[string(address)] = &vmcommon.OutputAccount{Address: address, BalanceDelta: big.NewInt(0),
			OutputTransfers: []vmcommon.OutputTransfer{{Index: uint32(i), Value: big.NewInt(0), GasLimit: legGas,
				Data:      []byte(AdminEffectFunctionName + "@" + hex.EncodeToString(envelope)),
				AsyncData: []byte("@" + hex.EncodeToString(legID) + "@" + hex.EncodeToString(id)),
				CallType:  vmData.AsynchronousCall, SenderAddress: core.ESDTSCAddress}}}
	}
	return expected
}

type sp279AdminCrashOwner struct {
	w              *sp279World
	admin          *AdminEffects
	open           *OpenEffects
	prior, pending sp279AdminCrashExpected
}

func sp279AdminCrashBind(t *testing.T, store *qualNativeStore) sp279AdminCrashOwner {
	t.Helper()
	prices, raw, ordinary := r41SP279MeasuredPrices(t)
	provider, _ := r41SP279NativeMeasuredNotifier(t, prices, raw, ordinary)
	fixture := sp232New(t)
	price := prices[AdminEffectCarrierClass]
	prior := sp279AdminCrashExpect(t, fixture.grant(1, core.ESDTRoleLocalMint), price, make([]byte, 32))
	pending := sp279AdminCrashExpect(t, fixture.limited(), price, prior.open.EffectID)
	require.NotEqual(t, prior.open.EffectID, pending.open.EffectID)
	require.Equal(t, prior.open.TokenID, pending.open.TokenID)
	w := &sp279World{t: t, store: store, hasher: blake2b.NewBlake2b(),
		block: &sp223Block{epoch: 10, hash: []byte("block"), header: []byte("header")}, limits: sp223Ample(), prices: provider}
	w.build()
	admin, err := NewAdminEffects(ArgsAdminEffects{Accounts: store, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: w.hasher, Domain: func() []byte { return sp232Domain }, Funding: w.funding, Block: w.block,
		Evidence: &registrationAckNoEvidence{}, Limits: w.limits, RecordBytes: 4096, Shards: 3})
	require.NoError(t, err)
	open, err := NewOpenEffects(ArgsOpenEffects{Accounts: store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: w.hasher, RecordBytes: 4096})
	require.NoError(t, err)
	require.NoError(t, admin.SetOpenEffects(open))
	return sp279AdminCrashOwner{w: w, admin: admin, open: open, prior: prior, pending: pending}
}

func (a sp279AdminCrashOwner) check(t *testing.T, pending bool) {
	t.Helper()
	read := func(key []byte) []byte { return qualRegistryValue(t, a.w.store, string(key)) }
	for i, want := range []sp279AdminCrashExpected{a.prior, a.pending} {
		held, err := a.admin.Read(want.open.EffectID)
		require.NoError(t, err)
		funding, err := a.w.funding.Read(AdminEffectCarrierClass, want.open.EffectID)
		require.NoError(t, err)
		openKey := append([]byte(openEffectPrefix), want.open.EffectID...)
		historyKey := append([]byte(adminHistoryPrefix+"entry@"), want.open.EffectID...)
		present := i == 0 || pending
		if present {
			require.Equal(t, want.open, held)
			require.Equal(t, want.funded, funding)
			require.Equal(t, want.raw, read(openKey))
			require.Equal(t, want.history, read(historyKey))
			require.Equal(t, want.open.Commitment, read(want.member))
		} else {
			require.Nil(t, held)
			require.Nil(t, funding)
			require.Empty(t, read(openKey))
			require.Empty(t, read(historyKey))
			require.Empty(t, read(want.member))
		}
		for leg, envelope := range want.legs {
			value, err := a.admin.Leg(want.open.EffectID, uint32(leg))
			key := append([]byte(openEffectLegPrefix), a.w.hasher.Compute(string(binary.BigEndian.AppendUint32(bytes.Clone(want.open.EffectID), uint32(leg))))...)
			if present {
				require.NoError(t, err)
				require.Equal(t, envelope, value)
				require.Equal(t, envelope, read(key))
			} else {
				require.True(t, err == ErrAdminEffectNotOpen)
				require.Nil(t, value)
				require.Empty(t, read(key))
			}
		}
	}
	token := a.prior.open.TokenID
	count, head := uint64(1), a.prior.open.EffectID
	xor := bytes.Clone(a.prior.contrib)
	if pending {
		count, head = 2, a.pending.open.EffectID
		for i := range xor {
			xor[i] ^= a.pending.contrib[i]
		}
	}
	require.Equal(t, append(binary.BigEndian.AppendUint64(nil, count), head...), read(append([]byte(adminHistoryPrefix+"head@"), token...)))
	setKey := append([]byte(openEffectsPrefix), qualRecordFrame(token)...)
	require.Equal(t, qualRecordFrame([]byte(openEffectsTag), token, binary.BigEndian.AppendUint64(nil, count), xor), read(setKey))
	n, root, err := a.open.Read(token)
	require.NoError(t, err)
	require.Equal(t, count, n)
	require.Nil(t, root)
	require.Equal(t, []byte("unrelated native record"), read([]byte(sp279AdminCrashKey)))
}

func (a sp279AdminCrashOwner) prepare(t *testing.T, want sp279AdminCrashExpected) {
	t.Helper()
	out := &vmcommon.VMOutput{}
	id, left, err := a.admin.Open(out, want.request, want.cost)
	require.NoError(t, err)
	require.Equal(t, want.open.EffectID, id)
	require.Zero(t, left)
	require.Equal(t, want.output, out)
}

// Source journal interruption, not outer block publication or canonical root
// selection. The locally emitted test VMOutput is never sent to a receiver.
func TestQualDefectsSP279AdminPrecommitProcessExit(t *testing.T) {
	if os.Getenv(sp279AdminCrashChild) == "1" {
		path := os.Getenv("DRWA_QUAL_SP279_ADMIN_PRECOMMIT_PATH")
		require.NotEmpty(t, path)
		base, err := hex.DecodeString(os.Getenv("DRWA_QUAL_SP279_ADMIN_PRECOMMIT_ROOT"))
		require.NoError(t, err)
		require.NotEmpty(t, base)
		balanced, err := strconv.ParseBool(os.Getenv("DRWA_QUAL_SP279_ADMIN_PRECOMMIT_BALANCED"))
		require.NoError(t, err)
		store, _ := qualConvergenceDiskOpen(t, path, balanced)
		require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(base)))
		a := sp279AdminCrashBind(t, store)
		require.Equal(t, base, a.w.root())
		require.Zero(t, store.JournalLen())
		a.check(t, false)
		a.prepare(t, a.pending)
		require.NotEqual(t, base, a.w.root())
		require.Positive(t, store.JournalLen())
		a.check(t, true)
		fmt.Println(sp279AdminCrashMarker)
		os.Exit(sp279AdminCrashExit) // no Commit, RevertToSnapshot or Close
	}

	for _, balanced := range []bool{false, true} {
		t.Run("balanced="+strconv.FormatBool(balanced), func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "meta")
			store, closeStore := qualConvergenceDiskOpen(t, path, balanced)
			protected, err := newProtectedState(store)
			require.NoError(t, err)
			require.NoError(t, protected.provisionGenesis())
			qualRecordPut(t, store, []byte(scopedAdmissionPrefix+"exempt"), make([]byte, 16))
			budget := binary.BigEndian.AppendUint64(nil, 1)
			budget = binary.BigEndian.AppendUint64(budget, uint64(len(sp223BudgetKey)+32))
			budget = binary.BigEndian.AppendUint64(budget, 10)
			budget = binary.BigEndian.AppendUint64(budget, 0)
			qualRecordPut(t, store, []byte(sp223BudgetKey), budget)
			qualRecordPut(t, store, []byte(sp279AdminCrashKey), []byte("unrelated native record"))
			a := sp279AdminCrashBind(t, store)
			require.NoError(t, a.open.Initialize(a.prior.open.TokenID))
			_, err = store.Commit()
			require.NoError(t, err)
			a.prepare(t, a.prior)
			a.check(t, false)
			base, err := store.Commit()
			require.NoError(t, err)
			require.Equal(t, base, a.w.root())
			require.Zero(t, store.JournalLen())
			closeStore()

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestQualDefectsSP279AdminPrecommitProcessExit$", "-test.count=1")
			cmd.Env = append(os.Environ(), sp279AdminCrashChild+"=1",
				"DRWA_QUAL_SP279_ADMIN_PRECOMMIT_PATH="+path,
				"DRWA_QUAL_SP279_ADMIN_PRECOMMIT_ROOT="+hex.EncodeToString(base),
				"DRWA_QUAL_SP279_ADMIN_PRECOMMIT_BALANCED="+strconv.FormatBool(balanced), "TMPDIR="+dir)
			report, err := cmd.CombinedOutput()
			require.NoError(t, ctx.Err())
			var ended *exec.ExitError
			require.ErrorAs(t, err, &ended, "%s", report)
			require.Equal(t, sp279AdminCrashExit, ended.ExitCode(), "%s", report)
			require.Equal(t, 1, bytes.Count(report, []byte(sp279AdminCrashMarker)), "%s", report)
			require.NotContains(t, string(report), "WARNING: DATA RACE")
			t.Log(sp279AdminCrashMarker)

			store, closeStore = qualConvergenceDiskOpen(t, path, balanced)
			require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(base)))
			a = sp279AdminCrashBind(t, store)
			unchanged := func() {
				t.Helper()
				require.Equal(t, base, a.w.root())
				require.Zero(t, store.JournalLen())
				a.check(t, false)
			}
			unchanged()
			out := &vmcommon.VMOutput{}
			left, err := a.admin.Redrive(out, a.pending.open.EffectID, 0, a.pending.cost)
			require.True(t, err == ErrAdminEffectNotOpen)
			require.Zero(t, left)
			require.Equal(t, &vmcommon.VMOutput{}, out)
			unchanged()
			id, left, err := a.admin.Open(out, a.pending.request, a.pending.cost-1)
			require.True(t, err == ErrCarrierUnderfunded)
			require.Nil(t, id)
			require.Zero(t, left)
			require.Equal(t, &vmcommon.VMOutput{}, out)
			unchanged()
			a.prepare(t, a.pending)
			a.check(t, true)
			root, err := store.Commit()
			require.NoError(t, err)
			require.NotEqual(t, base, root)
			require.Equal(t, root, a.w.root())
			require.Zero(t, store.JournalLen())
			closeStore()

			store, closeStore = qualConvergenceDiskOpen(t, path, balanced)
			require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
			a = sp279AdminCrashBind(t, store)
			require.Equal(t, root, a.w.root())
			require.Zero(t, store.JournalLen())
			a.check(t, true)
			closeStore()
		})
	}
}
