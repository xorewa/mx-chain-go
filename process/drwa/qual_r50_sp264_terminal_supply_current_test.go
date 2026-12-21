package drwa

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

func qualR50PresealSupply(t *testing.T, profile, missing string) (*qualNativeStore, *SupplyEvidenceWriter, terminalReadbackHead) {
	t.Helper()
	store, roots, _, _, h := qualR50LocalTerminalFixture(t, profile, 1, missing)
	c := roots.codec
	h.lifecycle = "WIND_DOWN"
	h.binding.Action = c.hasher.Compute("TEST ONLY current retirement GAS")
	k, e := lifecycleSealKey(c, h.binding.Token)
	require.NoError(t, e)
	v, e := lifecycleSealRecord(c, h.binding.Token, h.binding.CEBEpoch, h.lifecycle)
	require.NoError(t, e)
	if missing != "lifecycle" {
		qualRecordPut(t, store, k, v)
	}
	_, e = store.Commit()
	require.NoError(t, e)
	w, e := NewSupplyEvidenceWriter(c, roots, 1)
	require.NoError(t, e)
	return store, w, h
}

func TestQualR50SP264TerminalSupplyCurrentNative(t *testing.T) {
	for _, profile := range []string{syntheticBurnAndRetire, syntheticPreserveAndClose} {
		t.Run(profile, func(t *testing.T) {
			store, w, h := qualR50PresealSupply(t, profile, "")
			_, e := readCurrentLocalTerminalSupply(w, h)
			require.ErrorIs(t, e, errSupplyEvidence)
			// Actual SP2-78 origin item, created at a labelled TEST ONLY closure.
			// Its presence does not establish remote finality or exclude later writes.
			require.NoError(t, w.Attest(h.binding))
			_, e = store.Commit()
			require.NoError(t, e)
			want := big.NewInt(0)
			if profile == syntheticPreserveAndClose {
				want = big.NewInt(7)
			}
			root, j := qualSP224State(t, store)
			v, e := readCurrentLocalTerminalSupply(w, h)
			require.NoError(t, e)
			// Round 57: every read of this node's state keeps its class.
			qualR57EveryPositionNodeLocal(t, store, func() error { _, e := readCurrentLocalTerminalSupply(w, h); return e }, "terminal supply current")
			require.Equal(t, want, v.liveSupply)
			require.Equal(t, big.NewInt(10), v.cumulativeIssued)
			require.Equal(t, h.binding, v.binding)
			after, j2 := qualSP224State(t, store)
			require.Equal(t, root, after)
			require.Equal(t, j, j2)
			reopened := qualSP224Reopen(t, store)
			c, e := newRegistrationRecords(reopened, w.records.marshaller, w.records.hasher, w.records.maxBytes)
			require.NoError(t, e)
			leaves, e := newRootLeafRecords(c, w.leaves.maxAmountBytes)
			require.NoError(t, e)
			w2, e := NewSupplyEvidenceWriter(c, leaves, 1)
			require.NoError(t, e)
			got, e := readCurrentLocalTerminalSupply(w2, h)
			require.NoError(t, e)
			require.Equal(t, v, got)
			// A different closure has no retained item; never infer last-use from a
			// quantity alone. The real owning freshness/finality service is still owed.
			newer := h
			newer.binding.Closure++
			_, e = readCurrentLocalTerminalSupply(w2, newer)
			require.ErrorIs(t, e, errSupplyEvidence)
			if profile == syntheticPreserveAndClose {
				// TEST ONLY subsequent native supply-owner record from
				// a different completed preseal observation. The retained
				// SP2-78 item must no longer match the current local bytes.
				account, e := c.state.systemAccount()
				require.NoError(t, e)
				raw, e := readTerminalLocalRecord(leaves, account, supplyStatePrefix, h.binding.Token)
				require.NoError(t, e)
				value, e := leaves.decodeSupplyRecord(raw)
				require.NoError(t, e)
				value.accounting.liveSupply = big.NewInt(6)
				next, e := leaves.encodeSupplyRecord(value)
				require.NoError(t, e)
				key, e := leaves.outerKey(supplyStatePrefix, h.binding.Token)
				require.NoError(t, e)
				qualRecordPut(t, reopened, key, next)
				_, e = reopened.Commit()
				require.NoError(t, e)
				_, e = readCurrentLocalTerminalSupply(w2, h)
				require.ErrorIs(t, e, errSupplyEvidence)
			}
		})
	}
}
func TestQualR50SP264TerminalSupplyCurrentUnavailable(t *testing.T) {
	for _, missing := range []string{"membership", "lifecycle", "CEB", "CEB body", "activation", "supply"} {
		t.Run(missing, func(t *testing.T) {
			store, w, h := qualR50PresealSupply(t, syntheticPreserveAndClose, missing)
			root, j := qualSP224State(t, store)
			got, e := readCurrentLocalTerminalSupply(w, h)
			require.Error(t, e)
			require.Equal(t, localTerminalSupplyMatch{}, got)
			after, j2 := qualSP224State(t, store)
			require.Equal(t, root, after)
			require.Equal(t, j, j2)
		})
	}
	_, w, h := qualR50PresealSupply(t, syntheticBurnAndRetire, "")
	_, other, _ := qualR50PresealSupply(t, syntheticBurnAndRetire, "")
	_, e := NewSupplyEvidenceWriter(w.records, other.leaves, 1)
	require.ErrorIs(t, e, errSupplyEvidence)
	_, e = readCurrentLocalTerminalSupply(nil, h)
	require.ErrorIs(t, e, errSupplyEvidence)
	for _, modify := range []func(*terminalReadbackHead){
		func(h *terminalReadbackHead) { h.binding.OriginShard = core.MetachainShardId },
		func(h *terminalReadbackHead) { h.lifecycle = "WIND_DOWN_SEALED" },
		func(h *terminalReadbackHead) { h.binding.Closure = 0 },
		func(h *terminalReadbackHead) { h.family = core.NonFungible },
	} {
		candidate := h
		modify(&candidate)
		_, e = readCurrentLocalTerminalSupply(w, candidate)
		require.ErrorIs(t, e, errSupplyEvidence)
	}
}
