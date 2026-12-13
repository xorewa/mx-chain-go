package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/stretchr/testify/require"
)

// The installed writer runs in the existing labelled factory fixture. Measure
// the native retained charge across a committed-root reload of the same store.
func TestQualF1SP267OpenIntentRetainedChargeAfterTrieReload(t *testing.T) {
	const arm = "EXPIRED-RETAINED"
	r, meter, endOriginalEvaluation := sp267World(t, nil)
	db := r.w.node.user
	intentKey, wantIntent, wantBudget := sp267Open(t, r, meter, arm)
	leaves := sp267CommitLeaves(t, r)
	committedRoot, err := db.RootHash()
	require.NoError(t, err)
	require.NoError(t, db.RecreateTrie(holders.NewDefaultRootHashesHolder(committedRoot)))

	endOriginalEvaluation()
	r.w.owners.EndBlock(true)
	expiry := uint64(r.intent.Expiry)
	require.Greater(t, expiry, uint64(qualSP238BlockTime))
	require.Equal(t, uint64(5_000_000), expiry)
	for _, observation := range []struct {
		name    string
		at      uint64
		expired bool
	}{
		{name: "at-expiry", at: expiry},
		{name: "after-expiry", at: expiry + 1, expired: true},
	} {
		t.Run(observation.name, func(t *testing.T) {
			nonce, round := uint64(51), uint64(501)
			if observation.expired {
				nonce++
				round++
			}
			header := &block.MetaBlockV3{Nonce: nonce, Round: round, Epoch: sp267Epoch,
				TimestampMs: observation.at, ChainID: []byte("inert-chain")}
			hook := r.w.node.hook
			install, end, err := hook.BeginDRWAHeaderEvaluationForHeader(header)
			require.NoError(t, err)
			defer end()
			require.NoError(t, install(header))
			context, err := hook.EvaluatedHeaderTimeContext()
			require.NoError(t, err)
			nativeTime, epoch, release, err := context.Lease()
			require.NoError(t, err)
			release()
			require.Equal(t, observation.at, uint64(nativeTime))
			require.Equal(t, uint32(sp267Epoch), epoch)
			require.Equal(t, observation.expired, uint64(nativeTime) > expiry)

			fees, refunds := len(r.w.fees), len(r.w.refundGas)
			sp267MeasureWork(t, meter, arm, observation.name, func() {
				require.Equal(t, wantIntent, r.value(intentKey))
				require.Equal(t, wantBudget, r.value(sp267BudgetKey))
			})
			require.Len(t, r.w.fees, fees)
			require.Len(t, r.w.refundGas, refunds)
			root, err := db.RootHash()
			require.NoError(t, err)
			require.Equal(t, committedRoot, root)
			require.Zero(t, db.JournalLen())
			t.Logf("SP267 expiry evaluated_ms=%d expiry_ms=%d gas=0 additional_records=0 additional_charged_bytes=0 additional_epoch_rate=0",
				nativeTime, expiry)

			if observation.expired {
				raw, marshalErr := r.w.source.ProtoMarshalizer.Marshal(header)
				require.NoError(t, marshalErr)
				require.NoError(t, r.w.owners.BeginBlock(header, r.hash(raw)))
				defer r.w.owners.EndBlock(false)
				registration := r.registrationCall()
				sp267Refuse(t, r, meter, arm, "post-expiry-registration", 1000, registration, "DRWA registration refused")
				sp267Refuse(t, r, meter, arm, "repeat", 1000, registration, "DRWA registration refused")
				require.NoError(t, db.RecreateTrie(holders.NewDefaultRootHashesHolder(committedRoot)))
				require.Equal(t, leaves, r17SP267RegistrationLeaves(t, db))
				require.Equal(t, wantIntent, r.value(intentKey))
				require.Equal(t, wantBudget, r.value(sp267BudgetKey))
				require.Zero(t, db.JournalLen())
			}
		})
	}
}
