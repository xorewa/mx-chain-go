package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// P06: this is a synthetic native component fixture, not evidence of an
// operational appointment, canonical network finality or live admission.
func TestQualR38SP232OriginOwnerAvailability(t *testing.T) {
	w := sp232New(t)
	args := w.effects.args
	root, journal, calls := bytes.Clone(w.metaRoot()), w.meta.store.JournalLen(), w.prices.calls
	unchanged := func() {
		t.Helper()
		require.Equal(t, root, w.metaRoot())
		require.Equal(t, journal, w.meta.store.JournalLen())
		require.Equal(t, calls, w.prices.calls)
	}
	for _, tc := range []struct {
		name string
		omit func(*ArgsAdminEffects)
		err  error
	}{
		{"domain", func(a *ArgsAdminEffects) { a.Domain = nil }, ErrInvalidAdminEffect},
		{"funding", func(a *ArgsAdminEffects) { a.Funding = nil }, ErrInvalidAdminEffect},
		{"block source", func(a *ArgsAdminEffects) { a.Block = nil }, ErrInvalidAdminEffect},
		{"evidence reader", func(a *ArgsAdminEffects) { a.Evidence = nil }, ErrInvalidAdminEffect},
		{"retained records", func(a *ArgsAdminEffects) { a.Limits.Records = 0 }, ErrInvalidAdminEffect},
		{"retained bytes", func(a *ArgsAdminEffects) { a.Limits.RetainedBytes = 0 }, ErrInvalidAdminEffect},
		{"records per epoch", func(a *ArgsAdminEffects) { a.Limits.NewRecordsPerEpoch = 0 }, ErrInvalidAdminEffect},
		{"record limit", func(a *ArgsAdminEffects) { a.RecordBytes = 0 }, errInvalidRegistrationRecord},
		{"marshaller", func(a *ArgsAdminEffects) { a.Marshaller = nil }, errInvalidRegistrationRecord},
		{"hasher", func(a *ArgsAdminEffects) { a.Hasher = nil }, errInvalidRegistrationRecord},
		{"account store", func(a *ArgsAdminEffects) { a.Accounts = nil }, state.ErrNilAccountsAdapter},
	} {
		t.Run(tc.name, func(t *testing.T) {
			missing := args
			tc.omit(&missing)
			owner, err := NewAdminEffects(missing)
			require.ErrorIs(t, err, tc.err)
			require.Nil(t, owner)
			unchanged()
		})
	}

	owner, err := NewAdminEffects(args)
	require.NoError(t, err)
	require.Same(t, args.Accounts, owner.codec.state.accounts)
	require.Same(t, args.Funding, owner.args.Funding)
	require.Same(t, args.Evidence, owner.args.Evidence)
	require.Same(t, args.Block, owner.args.Block)
	require.Equal(t, sp232Domain, owner.args.Domain())
	unchanged()

	accumulator, err := NewOpenEffects(ArgsOpenEffects{
		Accounts: args.Accounts, Marshaller: args.Marshaller, Hasher: args.Hasher, RecordBytes: args.RecordBytes,
	})
	require.NoError(t, err)
	require.ErrorIs(t, owner.SetOpenEffects(nil), ErrInvalidAdminEffect)
	require.Nil(t, owner.open)
	unchanged()
	require.NoError(t, owner.SetOpenEffects(accumulator))
	require.Same(t, accumulator, owner.open)
	require.Same(t, owner, accumulator.adminHistory)
	unchanged()
	require.ErrorIs(t, owner.SetOpenEffects(accumulator), ErrInvalidAdminEffect)
	require.Same(t, accumulator, owner.open)
	require.Same(t, owner, accumulator.adminHistory)
	unchanged()
}

// Part A 6292-6300: the canonical metadata and one leg's original envelope
// are retained and recovered without constructing a second authorization.
// Synthetic plan identity and pricing use the existing component fixture.
func TestQualR38SP232OriginEnvelopeProvenanceAcrossRecovery(t *testing.T) {
	w := sp232New(t)
	bind := func() *OpenEffects {
		t.Helper()
		a := w.effects.args
		accumulator, err := NewOpenEffects(ArgsOpenEffects{
			Accounts: a.Accounts, Marshaller: a.Marshaller, Hasher: a.Hasher, RecordBytes: a.RecordBytes,
		})
		require.NoError(t, err)
		require.NoError(t, w.effects.SetOpenEffects(accumulator))
		return accumulator
	}
	accumulator := bind()
	req := w.grant(1, core.ESDTRoleLocalBurn)
	step := uint64(4)
	req.Operation, req.Binding, req.Epoch = "DRWAApplyRequalificationAdmin", "PREPARED_CEB", 9
	req.ActionID, req.PlanDigest, req.PlanStep = w.hash("governed action"), w.hash("requalification plan"), &step
	require.NoError(t, accumulator.Initialize(req.TokenID))

	// Build the expected fields from the input and independently framed
	// preimages, not from decoded candidate output.
	id, leg := w.effectID(req), req.Legs[0]
	epoch := binary.BigEndian.AppendUint64(nil, req.Epoch)
	normalized := w.normalized(core.BuiltInFunctionSetESDTRole, req.TokenID, []byte(core.ESDTRoleLocalBurn))
	policy := qualRecordFrame([]byte("ACK_SET"), qualRecordFrame(binary.BigEndian.AppendUint32(nil, leg.Shard), leg.Target, leg.Result))
	digest := func(fields ...[]byte) []byte { return w.hash(string(qualRecordFrame(fields...))) }
	context := digest([]byte("DRWA/ADMIN_CONTEXT/v1"), sp232Domain, id, []byte(req.Operation), epoch,
		req.ActionID, req.PlanDigest, w.hash(string(policy)), normalized)
	commitment := digest([]byte("DRWA/OPEN_EFFECT_IDENTITY/v1"), sp232Domain, id, []byte(adminEffectKind),
		req.TokenID, req.Origin, epoch, context, policy)
	legID := digest([]byte("DRWA/ADMIN/LEG/candidate1"), sp232Domain, id, binary.BigEndian.AppendUint32(nil, 0))
	priceBytes := append([]byte(carrierPriceTag), AdminEffectCarrierClass...)
	for _, entry := range []uint64{100, 40, 7, 9, 30} {
		priceBytes = binary.BigEndian.AppendUint64(priceBytes, entry)
	}
	want := sp232Frame(sp232Domain, adminEffectEnvelope{
		effectID: id, legID: legID, operation: []byte(req.Operation), origin: req.Origin,
		openCommitment: commitment, tokenID: req.TokenID, tokenType: req.TokenType, binding: []byte(req.Binding),
		cebEpoch: req.Epoch, actionID: req.ActionID, planDigest: req.PlanDigest, planStep: binary.BigEndian.AppendUint64(nil, step),
		normalizedDigest: normalized, discriminator: []byte(core.BuiltInFunctionSetESDTRole), payload: req.Payload,
		targetShard: leg.Shard, targetKey: leg.Target, predecessor: leg.Predecessor, result: leg.Result,
		gasVersion: w.hash(string(priceBytes)), workLimit: 40,
	})
	expectedOpen := &OpenAdminEffect{
		EffectID: id, TokenID: req.TokenID, TokenType: req.TokenType, Origin: req.Origin, Epoch: req.Epoch,
		ContextHash: context, Commitment: commitment, Legs: 1, Acknowledged: []byte{0},
	}
	expectedTransfer := vmcommon.OutputTransfer{
		Index: 0, Value: big.NewInt(0), GasLimit: sp232LegGas,
		Data:      []byte(AdminEffectFunctionName + "@" + hex.EncodeToString(want)),
		AsyncData: []byte("@" + hex.EncodeToString(legID) + "@" + hex.EncodeToString(id)),
		CallType:  vmData.AsynchronousCall, SenderAddress: core.ESDTSCAddress,
	}
	assertOutput := func(out *vmcommon.VMOutput) {
		t.Helper()
		address := registryDeltaSystemAddress(leg.Shard)
		require.Len(t, out.OutputAccounts, 1)
		account := out.OutputAccounts[string(address)]
		require.NotNil(t, account)
		require.Equal(t, address, account.Address)
		require.NotNil(t, account.BalanceDelta)
		require.Zero(t, account.BalanceDelta.Sign())
		require.Equal(t, []vmcommon.OutputTransfer{expectedTransfer}, account.OutputTransfers)
	}
	readback := func() {
		t.Helper()
		open, err := w.effects.Read(id)
		require.NoError(t, err)
		require.Equal(t, expectedOpen, open)
		raw, err := w.effects.Leg(id, 0)
		require.NoError(t, err)
		require.Equal(t, want, raw)
		count, _, err := accumulator.Read(req.TokenID)
		require.NoError(t, err)
		require.EqualValues(t, 1, count)
	}
	output := &vmcommon.VMOutput{}
	got, left, err := w.effects.Open(output, req, 154)
	require.NoError(t, err)
	require.Equal(t, id, got)
	require.EqualValues(t, 5, left)
	assertOutput(output)
	readback()
	w.restart()
	accumulator = bind()
	readback()

	// A temporarily unavailable domain source must leave the retained work
	// untouched. After restoration the legitimate same leg is redriven.
	beforeRoot, beforeJournal := bytes.Clone(w.metaRoot()), w.meta.store.JournalLen()
	beforeFunding := *w.fundingState(id)
	beforeCalls := w.prices.calls
	w.domain = nil
	denied := &vmcommon.VMOutput{}
	left, err = w.effects.Redrive(denied, id, 0, 154)
	require.ErrorIs(t, err, ErrInvalidAdminEffect)
	require.Zero(t, left)
	require.Empty(t, denied.OutputAccounts)
	require.Equal(t, beforeRoot, w.metaRoot())
	require.Equal(t, beforeJournal, w.meta.store.JournalLen())
	require.Equal(t, beforeCalls, w.prices.calls)
	w.domain = sp232Domain
	readback()
	require.Equal(t, &beforeFunding, w.fundingState(id))

	redrive := &vmcommon.VMOutput{}
	left, err = w.effects.Redrive(redrive, id, 0, 154)
	require.NoError(t, err)
	require.EqualValues(t, 5, left)
	assertOutput(redrive)
	readback()
	beforeFunding.Redrives++
	require.Equal(t, &beforeFunding, w.fundingState(id))
	require.Equal(t, beforeCalls, w.prices.calls)

	// The established synthetic binding supplies the exact plan for the
	// destination's native owner. No network finality is claimed.
	shard := w.shards[leg.Shard]
	shard.binding.held[sp232Context(req.Binding, req.Epoch, req.ActionID, req.PlanDigest, req.PlanStep)] = struct{}{}
	delivered, err := shard.deliver(sp232Transfers(redrive)[0])
	require.NoError(t, err)
	require.Equal(t, [][]byte{[]byte(AdminEffectFunctionName), id, legID}, delivered.ReturnData)
	require.Equal(t, sp232Roles(core.ESDTRoleLocalBurn), shard.roles())
	seen := shard.binding.last
	require.Equal(t, req.Origin, seen.Origin)
	require.Equal(t, id, seen.EffectID)
	require.Equal(t, req.Operation, seen.Operation)
	require.Equal(t, req.TokenID, seen.TokenID)
	require.Equal(t, req.TokenType, seen.TokenType)
	require.Equal(t, leg.Shard, seen.TargetShard)
	require.Equal(t, leg.Target, seen.Target)
	require.NotNil(t, seen.PlanStep)
	require.Equal(t, step, *seen.PlanStep)
}
