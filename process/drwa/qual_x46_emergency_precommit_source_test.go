package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// TEST ONLY fixture values and tariff. This checks the original transaction's
// accounting/output boundary, not finality-safe delivery or C9 admission.
func TestX46EmergencyPrecommitSourceCarriesGas(t *testing.T) {
	build := func(t *testing.T) (*f1EmergencyNode, *emergencyReplication, EmergencyHeadSubject) {
		w := f1EmergencyNew(t, core.MetachainShardId, nil, qualSP227Rosters(t))
		r := &emergencyReplication{owner: w.o, funding: w.funding}
		require.NoError(t, r.bindHistory())
		token := []byte("RWA-abcdef")
		return w, r, EmergencyHeadSubject{Token: token, Subject: token, Scope: EmergencyTokenScope}
	}
	identity := func(w *f1EmergencyNode) EmergencyFundingIdentity {
		return EmergencyFundingIdentity{Payer: bytes.Repeat([]byte{0x46}, len(core.ESDTSCAddress)),
			OriginalHash: w.o.codec.hasher.Compute("TEST ONLY X46 original"), GasPrice: 1}
	}
	t.Run("paid original", func(t *testing.T) {
		w, r, s := build(t)
		b := w.n.next(false)
		require.NoError(t, w.n.begin(b))
		candidate, predecessor, err := w.o.proposal(w.proposal(s, EmergencyInitialize, 0))
		require.NoError(t, err)
		cold := f1EmergencyNew(t, core.MetachainShardId, nil, qualSP227Rosters(t))
		coldReplication := &emergencyReplication{owner: cold.o, funding: cold.funding}
		require.NoError(t, coldReplication.bindHistory())
		_, _, err = coldReplication.precommitHistoryWrite(s, &candidate, predecessor)
		require.Error(t, err, "a valid candidate still needs an executing native source block")
		_, _, err = r.precommitHistoryWrite(s, nil, predecessor)
		require.ErrorIs(t, err, ErrEmergencyHead)
		invalidSubject := s
		invalidSubject.Token = nil
		_, _, err = r.precommitHistoryWrite(invalidSubject, &candidate, predecessor)
		require.ErrorIs(t, err, ErrEmergencyHead)
		invalidHead := candidate
		invalidHead.head.Profile = nil
		_, _, err = r.precommitHistoryWrite(s, &invalidHead, predecessor)
		require.ErrorIs(t, err, ErrEmergencyHead)
		_, _, err = r.precommitHistoryWrite(s, &candidate, bytes.Repeat([]byte{1}, 1<<20))
		require.Error(t, err, "a predecessor larger than the native record ceiling cannot be precommitted")
		var nilReplication *emergencyReplication
		_, err = nilReplication.stageTokenPrepaid(identity(w), w.proposal(s, EmergencyInitialize, 0), 1000)
		require.ErrorIs(t, err, ErrEmergencyHead)
		wrongScope := w.proposal(s, EmergencyInitialize, 0)
		wrongScope.Scope = "invalid"
		_, err = r.stageTokenPrepaid(identity(w), wrongScope, 1000)
		require.ErrorIs(t, err, ErrEmergencyHead)
		_, err = r.stageTokenPrepaid(identity(w), w.proposal(s, EmergencyInitialize, 0), 1000, 1, 2)
		require.ErrorIs(t, err, ErrEmergencyHead)
		beforeRoot, beforeJournal := w.n.root(), w.n.store.JournalLen()
		_, err = r.stageTokenPrepaid(identity(w), w.proposal(s, EmergencyInitialize, 0), 1000, 1000)
		require.ErrorIs(t, err, ErrCarrierUnderfunded, "pre-stage measurement cannot exceed selected source gas")
		require.Equal(t, beforeRoot, w.n.root())
		require.Equal(t, beforeJournal, w.n.store.JournalLen())
		out, err := r.stageTokenPrepaid(identity(w), w.proposal(s, EmergencyInitialize, 0), 1000)
		require.NoError(t, err)
		_, _, err = r.precommitHistoryWrite(s, &candidate, predecessor)
		require.ErrorIs(t, err, ErrEmergencyHead, "a second source precommit cannot overwrite the reserved slot")
		require.Equal(t, uint64(930), out.GasRemaining) // 63 source/fanout + 7 finalization, fixture only.
		require.Len(t, out.OutputAccounts, 3)
		for shard := uint32(0); shard < 3; shard++ {
			account := out.OutputAccounts[string(registryDeltaSystemAddress(shard))]
			require.NotNil(t, account)
			require.Len(t, account.OutputTransfers, 1)
			require.Equal(t, uint64(20), account.OutputTransfers[0].GasLimit)
		}
		_, _, err = r.history(s, w.p.profile.FirstVersion)
		require.ErrorIs(t, err, ErrEmergencyHead, "prepaid history is not canonical before source promotion")
		w.finalize(b)
		head, err := w.o.CurrentHead(s)
		require.NoError(t, err)
		require.NotNil(t, head)
		require.False(t, head.Active)
		_, history, err := r.history(s, head.Version)
		require.NoError(t, err)
		require.Equal(t, EmergencyInitialize, history.candidate.operation)
		leg, err := r.candidateLeg(&history.candidate)
		require.NoError(t, err)
		custody, err := w.funding.ReadEmergencyReserve(leg.effect)
		require.NoError(t, err)
		require.Equal(t, s.Token, custody.Token)
		require.Equal(t, head.Version, custody.Version)
		require.Equal(t, uint64(63), custody.Total)
		require.Equal(t, uint64(20), custody.LegGas)
		require.Equal(t, uint32(3), custody.Legs)
		require.Equal(t, make([]byte, 24), custody.Unspent)
		require.Equal(t, identity(w).Payer, custody.Payer)
		require.Equal(t, identity(w).OriginalHash, custody.OriginalHash)
		require.Equal(t, uint64(1), custody.GasPrice)
		subjectKey, err := w.o.key(s)
		require.NoError(t, err)
		finalRaw, _, err := w.o.heads.final(subjectKey)
		require.NoError(t, err)
		var nilHistory *emergencyReplication
		require.ErrorIs(t, nilHistory.promotePrepaidHistory(finalRaw, b.GetEpoch()), ErrEmergencyHead)
		finalFields, err := w.o.codec.unframe(finalRaw, 5)
		require.NoError(t, err)
		finalFields[0] = []byte("invalid final head")
		malformedFinal, err := w.o.codec.frame(finalFields...)
		require.NoError(t, err)
		require.Error(t, r.promotePrepaidHistory(malformedFinal, b.GetEpoch()),
			"a framed but invalid final head cannot promote prepaid source history")
		require.NoError(t, r.promotePrepaidHistory(finalRaw, b.GetEpoch()),
			"repeating the exact native final item cannot add a history write")
		require.Error(t, r.promotePrepaidHistory([]byte("forged final item"), b.GetEpoch()))
		historyKey, err := r.historyKey(s, head.Version)
		require.NoError(t, err)
		account, err := w.funding.codec.state.systemAccount()
		require.NoError(t, err)
		checkpoint := w.n.store.JournalLen()
		retainedRaw, _, err := account.RetrieveValue(historyKey)
		require.NoError(t, err)
		fields, err := w.funding.codec.unframe(retainedRaw, 3)
		require.NoError(t, err)
		mismatch, err := w.funding.codec.frame([]byte("different final item"), fields[1], []byte{0})
		require.NoError(t, err)
		require.NoError(t, account.SaveKeyValue(historyKey, mismatch))
		require.NoError(t, w.o.args.Accounts.SaveAccount(account))
		require.ErrorIs(t, r.promotePrepaidHistory(finalRaw, b.GetEpoch()), ErrEmergencyHead,
			"the retained source item must match canonical finality exactly")
		require.NoError(t, w.n.store.RevertToSnapshot(checkpoint))
		account, err = w.funding.codec.state.systemAccount()
		require.NoError(t, err)
		pendingMarker, err := w.funding.codec.frame(fields[0], fields[1], []byte{0})
		require.NoError(t, err)
		require.NoError(t, account.SaveKeyValue(historyKey, pendingMarker))
		require.NoError(t, w.o.args.Accounts.SaveAccount(account))
		selectedAccounts := r.funding.codec.state.accounts
		r.funding.codec.state.accounts = &sp223Faults{qualNativeStore: w.n.store, at: 0, kind: "load"}
		require.Error(t, r.promotePrepaidHistory(finalRaw, b.GetEpoch()),
			"a native account-load failure cannot mark source history prepaid")
		r.funding.codec.state.accounts = selectedAccounts
		require.NoError(t, w.n.store.RevertToSnapshot(checkpoint))
		account, err = w.funding.codec.state.systemAccount()
		require.NoError(t, err)
		invalidMarker, err := w.funding.codec.frame(fields[0], fields[1], []byte{2})
		require.NoError(t, err)
		require.NoError(t, account.SaveKeyValue(historyKey, invalidMarker))
		require.NoError(t, w.o.args.Accounts.SaveAccount(account))
		require.ErrorIs(t, r.promotePrepaidHistory(finalRaw, b.GetEpoch()), ErrEmergencyHead,
			"an invalid prepaid marker cannot be promoted")
		require.NoError(t, w.n.store.RevertToSnapshot(checkpoint))
		account, err = w.funding.codec.state.systemAccount()
		require.NoError(t, err)
		require.NoError(t, account.SaveKeyValue(historyKey, nil))
		require.NoError(t, w.o.args.Accounts.SaveAccount(account))
		r.prepaidRequired = true
		require.ErrorIs(t, r.promotePrepaidHistory(finalRaw, b.GetEpoch()), ErrEmergencyHead,
			"an installed paid route requires the exact precommitted history")
		require.NoError(t, w.n.store.RevertToSnapshot(checkpoint))
		r.prepaidRequired = false
		inventory, err := r.ReadPreOpenEffectInventory(s.Token, w.p.context.CEBEpoch, w.p.context.CEBHash)
		require.Error(t, err)
		require.Nil(t, inventory)
	})
	t.Run("one gas short", func(t *testing.T) {
		w, r, s := build(t)
		b := w.n.next(false)
		require.NoError(t, w.n.begin(b))
		root, journal := w.n.root(), w.n.store.JournalLen()
		out, err := r.stageTokenPrepaid(identity(w), w.proposal(s, EmergencyInitialize, 0), 69)
		require.Error(t, err)
		require.Nil(t, out)
		require.Equal(t, root, w.n.root())
		require.Equal(t, journal, w.n.store.JournalLen())
	})
}
