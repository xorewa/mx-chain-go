package drwa

import (
	"bytes"
	"encoding/binary"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/holders"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// O29.1/29.2, AM-002/004/005: an admin answer pays only the retained
// answer work; the separately funded canonical presenter has not acted.
// Existing synthetic request and destination fixtures, not native admission
// or authenticated return. The source evidence reader can only deny.
func TestQualDefectsSP279AdminAnswerRetainsSeparateResourcesOnDisk(t *testing.T) {
	for _, balanced := range []bool{false, true} {
		mode := "ordinary-data-trie"
		if balanced {
			mode = "balanced-data-trie"
		}
		t.Run(mode, func(t *testing.T) {
			prices, raw, ordinary := r41SP279MeasuredPrices(t)
			provider, upgrade := r41SP279NativeMeasuredNotifier(t, prices, raw, ordinary)
			price := prices[AdminEffectCarrierClass]
			require.Positive(t, price.Success)
			require.Positive(t, price.Completion)
			leg := price.Destination + max(price.Success, price.Refund)
			total := price.Source + 3*leg
			world := sp232New(t)
			request := world.limited()
			require.Len(t, request.Legs, 3)
			path := filepath.Join(t.TempDir(), "meta")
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
			_, err = store.Commit()
			require.NoError(t, err)
			w := &sp279World{t: t, store: store, hasher: blake2b.NewBlake2b(),
				block:  &sp223Block{epoch: 10, hash: []byte("block"), header: []byte("header")},
				limits: sp223Ample(), prices: provider}
			var admin *AdminEffects
			var open *OpenEffects
			bind := func() {
				t.Helper()
				w.store = store
				w.prices, err = NewGasScheduleCarrierPricing(provider.schedule)
				require.NoError(t, err)
				w.build()
				admin, err = NewAdminEffects(ArgsAdminEffects{Accounts: store, Marshaller: &marshal.GogoProtoMarshalizer{},
					Hasher: w.hasher, Domain: func() []byte { return world.domain }, Funding: w.funding,
					Block: w.block, Evidence: &registrationAckNoEvidence{}, Limits: w.limits, RecordBytes: 4096, Shards: 3})
				require.NoError(t, err)
				open, err = NewOpenEffects(ArgsOpenEffects{Accounts: store, Marshaller: &marshal.GogoProtoMarshalizer{},
					Hasher: w.hasher, RecordBytes: 4096})
				require.NoError(t, err)
				require.NoError(t, admin.SetOpenEffects(open))
			}
			bind()
			require.NoError(t, open.Initialize(request.TokenID))
			// An independent registry reservation remains untouched by admin work.
			registryEffect := registryDeltaEffect([]byte("ABCDEFGHIJ-0a1b2c"), 0)
			regPrice := prices[RegistryDeltaCarrierClass]
			regTotal := regPrice.Source + 3*(regPrice.Destination+regPrice.Completion)
			reservation, err := w.funding.Accept(RegistryDeltaCarrierClass, registryEffect, 3, regTotal)
			require.NoError(t, err)
			require.Zero(t, reservation.Remaining)
			wantRegistry := &CarrierFundingState{Identity: bytes.Clone(reservation.Identity), Price: regPrice,
				Legs: 3, Phase: CarrierOpen, Outcomes: make([]byte, 32)}
			_, err = store.Commit()
			require.NoError(t, err)
			base := w.root()
			// No completion amount is part of the admitted admin leg price.
			out := &vmcommon.VMOutput{}
			id, left, err := admin.Open(out, request, total-1)
			require.True(t, err == ErrCarrierUnderfunded)
			require.Nil(t, id)
			require.Zero(t, left)
			require.Equal(t, &vmcommon.VMOutput{}, out)
			require.Equal(t, base, w.root())
			require.Zero(t, store.JournalLen())
			count, _, err := open.Read(request.TokenID)
			require.NoError(t, err)
			require.Zero(t, count)
			id, left, err = admin.Open(out, request, total)
			require.NoError(t, err)
			require.Zero(t, left)
			transfers := sp232Transfers(out)
			require.Len(t, transfers, 3)
			for _, transfer := range transfers {
				require.Equal(t, leg, transfer.GasLimit)
			}
			wantOpen, err := admin.Read(id)
			require.NoError(t, err)
			require.NotNil(t, wantOpen)
			require.Equal(t, id, wantOpen.EffectID)
			require.Equal(t, request.TokenID, wantOpen.TokenID)
			require.EqualValues(t, 3, wantOpen.Legs)
			require.Equal(t, []byte{0}, wantOpen.Acknowledged)
			state := w.state(AdminEffectCarrierClass, string(id))
			require.NotNil(t, state)
			require.NotEmpty(t, state.Identity)
			wantAdmin := CarrierFundingState{Identity: bytes.Clone(state.Identity), Price: price,
				Legs: 3, Phase: CarrierOpen, Outcomes: make([]byte, 32)}
			check := func() {
				t.Helper()
				current, err := admin.Read(id)
				require.NoError(t, err)
				require.Equal(t, wantOpen, current)
				require.Equal(t, &wantAdmin, w.state(AdminEffectCarrierClass, string(id)))
				require.Equal(t, wantRegistry, w.state(RegistryDeltaCarrierClass, string(registryEffect)))
				count, root, err := open.Read(request.TokenID)
				require.NoError(t, err)
				require.EqualValues(t, 1, count)
				require.Nil(t, root) // O77: no root for a nonempty open set
			}
			check()
			committed, err := store.Commit()
			require.NoError(t, err)
			upgrade()
			w.block.epoch = 11
			reopen := func() {
				t.Helper()
				closeStore()
				store, closeStore = qualConvergenceDiskOpen(t, path, balanced)
				require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(committed)))
				bind()
				require.Equal(t, committed, w.root())
				require.Zero(t, store.JournalLen())
				check()
			}
			unchanged := func() {
				t.Helper()
				require.Equal(t, committed, w.root())
				require.Zero(t, store.JournalLen())
				check()
			}
			reopen()
			quote, err := w.funding.Quote(AdminEffectCarrierClass, 3)
			require.True(t, err == ErrCarrierFunding)
			require.Zero(t, quote)
			unchanged()
			for shard := uint32(0); shard < 3; shard++ {
				answer, err := world.shards[shard].deliver(transfers[shard])
				require.NoError(t, err)
				require.Equal(t, vmcommon.Ok, answer.ReturnCode)
				require.Equal(t, max(price.Success, price.Refund), answer.GasRemaining)
				require.Equal(t, [][]byte{[]byte(AdminEffectFunctionName), id, world.envelope(transfers[shard]).legID}, answer.ReturnData)
				// Fixture transport of the observed local output, not a
				// canonical receipt or independently authenticated callback.
				short := sp238EAnswer(shard, price.Success-1, answer.ReturnData...)
				used, err := admin.Answer(short)
				require.True(t, err == ErrInvalidAdminEffect)
				require.Zero(t, used)
				unchanged()
				valid := sp238EAnswer(shard, answer.GasRemaining, answer.ReturnData...)
				used, err = admin.Answer(valid)
				require.NoError(t, err)
				require.Equal(t, price.Success, used)
				unchanged()
				used, err = admin.Answer(valid)
				require.NoError(t, err)
				require.Equal(t, price.Success, used)
				unchanged()
				// The separate presenter's gas alone is not canonical
				// evidence. The existing unavailable reader must refuse.
				progress, err := admin.Acknowledge(id, shard, nil, price.Completion)
				require.True(t, err == ErrRegistrationAckUnavailable)
				require.Equal(t, AdminEffectProgress{}, progress)
				unchanged()
				// Redrive must reserve Source+leg, not Completion.
				retry := &vmcommon.VMOutput{}
				remaining, err := admin.Redrive(retry, id, shard, price.Source+leg-1)
				require.True(t, err == ErrCarrierUnderfunded)
				require.Zero(t, remaining)
				require.Equal(t, &vmcommon.VMOutput{}, retry)
				unchanged()
				remaining, err = admin.Redrive(retry, id, shard, price.Source+leg)
				require.NoError(t, err)
				require.Zero(t, remaining)
				emitted := sp232Transfers(retry)
				require.Len(t, emitted, 1)
				expected := transfers[shard]
				expected.Index = 0
				require.Equal(t, expected, emitted[0])
				wantAdmin.Redrives++
				check()
				newRoot, err := store.Commit()
				require.NoError(t, err)
				require.NotEqual(t, committed, newRoot)
				committed = bytes.Clone(newRoot)
				reopen()
			}
			require.Equal(t, uint64(3), wantAdmin.Redrives)
			unchanged()
		})
	}
}
