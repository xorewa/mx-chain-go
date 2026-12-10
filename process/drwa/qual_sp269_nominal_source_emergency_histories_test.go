package drwa

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// S11 uses the actual GAS arming, native source journal, administrative
// receiver ingress and canonical unused reconciliation owners. The frozen
// transfer semantics, header authority, source debit and output are supplied
// by the existing TEST_ONLY host; no actual destination credit is inferred.
func TestQualSP269NominalSourcePersistentHistory(t *testing.T) {
	for _, terminal := range []string{"CONSUMED", "CLOSED_UNUSED"} {
		t.Run(terminal, func(t *testing.T) {
			const shard uint32 = 1
			meta, h, id := sp253Executable(t, shard)
			observeMeta := func(status string, count int) {
				t.Helper()
				roots, _, err := meta.g.boundary.Commit()
				require.NoError(t, err)
				require.Len(t, roots, 1)
				require.NoError(t, meta.s.RecreateTrie(holders.NewDefaultRootHashesHolder(roots[0])))
				meta.reopen(t, meta.s)
				meta.g.host = h
				sp269NominalActionRead(t, meta.g, id, status)
				meta.count(t, count)
				require.Zero(t, meta.s.JournalLen())
				t.Logf("S11 meta status=%s active_count=%d root=%x emits=%d finalizes=%d authority=TEST_ONLY", status, count, roots[0], h.emits, h.finalizes)
			}
			observeMeta("EXECUTABLE", 1)
			require.NoError(t, meta.g.start(meta.x, id, []byte("synthetic-current-start")))
			observeMeta("IN_PROGRESS", 1)
			p := h.projection
			require.Equal(t, id, p.action)
			require.EqualValues(t, 112, p.expiry)
			source := sp253Source(t, shard, p)
			observeSource := func(status, reason string, effect []byte, balance int64, expectedEffects int) {
				t.Helper()
				roots, outputs, err := source.owner.Commit()
				require.NoError(t, err)
				require.Len(t, roots, 1)
				require.NoError(t, source.store.RecreateTrie(holders.NewDefaultRootHashesHolder(roots[0])))
				source.reopen(t, source.store)
				source.assertState(t, status, reason, effect)
				qualAssertContainmentBalance(t, source.store, balance)
				account, err := source.store.GetExistingAccount(qualContainmentAddress)
				require.NoError(t, err)
				require.Equal(t, expectedEffects, source.host.effectCalls)
				require.Zero(t, source.store.JournalLen())
				for _, out := range outputs {
					if out == nil {
						continue
					}
					if out.ReturnMessage == "native-effect" {
						require.Equal(t, vmcommon.Ok, out.ReturnCode)
						require.EqualValues(t, 44, out.GasRemaining)
						require.Equal(t, big.NewInt(2), out.GasRefund)
						require.Equal(t, [][]byte{[]byte("native-return"), []byte("STARTED")}, out.ReturnData)
					}
					t.Logf("S11 source status=%s return_code=%v gas_remaining=%d gas_refund=%v return_data=%x output_account_count=%d output_supplier=TEST_ONLY",
						status, out.ReturnCode, out.GasRemaining, out.GasRefund, out.ReturnData, len(out.OutputAccounts))
					for _, acc := range out.OutputAccounts {
						t.Logf("S11 source output_address=%x balance=%v balance_delta=%v nonce=%d output_transfers=%+v output_supplier=TEST_ONLY", acc.Address, acc.Balance, acc.BalanceDelta, acc.Nonce, acc.OutputTransfers)
					}
				}
				t.Logf("S11 source shard=%d status=%s reason=%s token=%x source=%x action=%x digest=%x expiry=%d effect=%x fixture_account=%x balance=%s effect_calls=%d ack_calls=%d admissions=%d grant=%x root=%x journal=%d authority=TEST_ONLY debit=TEST_ONLY",
					shard, status, reason, p.token, p.source, p.action, p.digest, p.expiry, effect, qualContainmentAddress, account.(state.UserAccountHandler).GetBalance(), source.host.effectCalls, source.host.ackCalls, source.host.admissionCalls, qualRegistryValue(t, source.store, string(source.key)), roots[0], source.store.JournalLen())
			}
			observeSource("OPEN", "", nil, 100, 0)
			if terminal == "CONSUMED" {
				coordinator, err := sharding.NewMultiShardCoordinator(3, shard)
				require.NoError(t, err)
				require.NoError(t, source.records.submitAdministrativeTransfer(source.context, coordinator, sp253Address(2), p.source, p.body, p, []byte("synthetic-canonical-proof")))
				observeSource(terminal, "", source.host.effect, 100-3, 1)
				// No terminal outcome is invented for the separate meta
				// owner: receiver settlement is not supplied by this fixture.
				observeMeta("IN_PROGRESS", 1)
			} else {
				source.context = qualGovernedContext(t, source.clock, shard, 112)
				require.NoError(t, source.close("EXPIRED"))
				observeSource(terminal, "EXPIRED", nil, 100, 0)
				reader, proof := sp253Witness(t, meta, source, shard)
				meta.x = qualGovernedContext(t, meta.c, core.MetachainShardId, 200)
				require.NoError(t, meta.g.reconcileAdministrativeTransferUnused(meta.x, reader, id, proof))
				observeMeta("EXPIRED", 0)
			}
		})
	}
}

// S13 positive canonical emergency-head sequence. Each persisted canonical
// head becomes the predecessor of the following operation. Certificate and
// header inputs are the existing labelled TEST_ONLY authority suppliers.
func TestQualSP269NominalEmergencyPersistentHistory(t *testing.T) {
	w := f1EmergencyNew(t, core.MetachainShardId, nil, qualSP227Rosters(t))
	token := []byte("RWA-abcdef")
	subject := EmergencyHeadSubject{Token: token, Scope: EmergencyTokenScope, Subject: token}
	key, err := w.o.key(subject)
	require.NoError(t, err)
	var previous *EmergencyHead
	for i, s := range []struct {
		name, op string
		mask     uint64
	}{
		{"initialize", EmergencyInitialize, 0}, {"add", EmergencyAdd, 1}, {"broaden", EmergencyAdd, 3},
		{"narrow", EmergencyRelease, 1}, {"lift", EmergencyRelease, 0},
	} {
		header := w.n.next(false)
		require.NoError(t, w.n.begin(header))
		proposal := w.proposal(subject, s.op, s.mask)
		require.NoError(t, w.stage(proposal))
		pending := w.n.value("pending", key)
		require.NotEmpty(t, pending)
		roles := sp254Floor(s.op, w.f.s.v.highImpact)
		if s.op == EmergencyInitialize {
			roles = nil
		}
		t.Logf("S13 step=%d operation=%s certificate_floor_supplier=%+v plane_supplier=%s lifecycle_supplier=%s authorization_commitment=%x TEST_ONLY", i, s.name, roles, w.p.context.Plane, w.p.context.Lifecycle, w.o.codec.hasher.Compute(string(proposal.Authorization)))
		during, err := w.o.CurrentHead(subject)
		require.NoError(t, err)
		require.Equal(t, previous, during)
		t.Logf("S13 step=%d operation=%s stage=pending previous_version=%d previous_id=%x pending=%x authority_version=%x authorization=TEST_ONLY root=%x journal=%d",
			i, s.name, proposal.PreviousVersion, proposal.PreviousID, pending, proposal.AuthorityVersion, w.n.root(), w.n.faults.JournalLen())
		w.finalize(header)
		w = sp254Reopen(t, w)
		got, err := w.o.CurrentHead(subject)
		require.NoError(t, err)
		require.NotNil(t, got)
		require.Equal(t, uint64(i+1), got.Version)
		require.Equal(t, s.mask, got.Mask)
		require.Equal(t, s.mask != 0, got.Active)
		require.Equal(t, subject, got.EmergencyHeadSubject)
		require.NotEmpty(t, got.RestrictionID)
		if previous != nil {
			require.NotEqual(t, previous.RestrictionID, got.RestrictionID)
		}
		require.Empty(t, w.n.value("pending", key))
		projection, err := w.o.CurrentTokenEmergencyHead(token)
		require.NoError(t, err)
		require.Equal(t, s.mask == 0, projection.MaskEmpty)
		require.Equal(t, s.mask != 0, projection.Active)
		t.Logf("S13 step=%d operation=%s stage=canonical version=%d restriction_id=%x mask=%d active=%t authority_version=%x profile=%x activated_at=%x lifted_at=%x lifecycle_supplier=%s canonical=%x root=%x journal=%d authority=TEST_ONLY monetary=not-supplied-by-head-owner",
			i, s.name, got.Version, got.RestrictionID, got.Mask, got.Active, got.AuthorityVersion, got.Profile, got.ActivatedAt, got.LiftedAt, w.p.context.Lifecycle, w.n.value("final", key), w.n.root(), w.n.faults.JournalLen())
		previous = got
	}
}
