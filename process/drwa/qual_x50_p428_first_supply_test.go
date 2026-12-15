package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

func p428Prepare(t *testing.T, w *qualOwnedSupplyWriter, body supplyActionBody) (*qualF1SupplyPolicy, *sp248ProgrammeFixture, supplyActionCertificate, supplyActionCertificate) {
	t.Helper()
	mint := w.input(body.function, w.origin, w.origin, w.token, []byte{20})
	policy, programme, _, _ := sp248Prepare(t, w, body, mint)
	// Option A's selected cap is 1,000 units. Reissue test-only PA and SA
	// certificates against that cap rather than weakening the 5-unit F09 case.
	policy.p.cumulativeCap = big.NewInt(1000)
	pa, paKeys := qualF1SupplySet(t, "PA")
	sa, saKeys := qualF1SupplySet(t, "SA")
	policy.p.pa, policy.p.sa = pa, sa
	return policy, programme,
		qualF1SupplyProof(t, w, body, policy.p, scopedPA, pa, paKeys),
		qualF1SupplyProof(t, w, body, policy.p, scopedSA, sa, saKeys)
}

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// The CEB/hash stand in for the pending C7-18 current head and Q02-derived
// digest; activation and action certificates are in-process parameters.
// This proves the native origin write and local fence,
// not operational admission or the pending C7-18 and Q02 integrations.
func TestQualX50P428FirstSupplyCurrentFenceAndOrigin(t *testing.T) {
	t.Run("first credit and SETUP delivery denial", func(t *testing.T) {
		w, holder := f09World(t)
		body := qualF1SupplyBody(t, w.qualOwnedSupplyWriter, supplyOrdinaryIncrease, core.BuiltInFunctionESDTLocalMint, 0, 0, 20)
		mint := w.input(body.function, w.origin, w.origin, w.token, []byte{20})
		policy, programme, pa, sa := p428Prepare(t, w.qualOwnedSupplyWriter, body)
		initial := bytes.Clone(w.host.supply)
		require.NoError(t, sp248Execute(t, w.qualOwnedSupplyWriter, body, mint, policy, programme, pa, sa))
		w.refresh(t)
		require.NotEqual(t, initial, w.host.supply, "native first supply writes the origin SupplyState")
		require.EqualValues(t, 20, w.recordsSupply(t).accounting.cumulativeIssued.Uint64())
		require.EqualValues(t, 20, f09Balance(t, w, w.origin))
		require.Zero(t, f09Balance(t, w, holder))
		require.EqualValues(t, 20, w.position(0, w.origin))
		require.Zero(t, w.position(0, holder))
		for _, mode := range []string{"plain", "source", "destination"} {
			var reached bool
			err := f09Unchanged(t, w, func() error {
				var e error
				reached, e = f09Transfer(t, w, holder, 1, mode)
				return e
			})
			require.ErrorIs(t, err, errSetupLocalState, mode)
			require.False(t, reached, mode)
		}
	})

	t.Run("different current CEB refuses without effects", func(t *testing.T) {
		w, holder := f09World(t)
		body := qualF1SupplyBody(t, w.qualOwnedSupplyWriter, supplyOrdinaryIncrease, core.BuiltInFunctionESDTLocalMint, 0, 0, 20)
		body.cebHash = w.reader.current.current.codec.hasher.Compute("SYNTHETIC other CEB")
		mint := w.input(body.function, w.origin, w.origin, w.token, []byte{20})
		policy, programme, pa, sa := p428Prepare(t, w.qualOwnedSupplyWriter, body)
		require.Error(t, f09Unchanged(t, w, func() error {
			return sp248Execute(t, w.qualOwnedSupplyWriter, body, mint, policy, programme, pa, sa)
		}))
		require.Zero(t, f09Balance(t, w, w.origin))
		require.Zero(t, f09Balance(t, w, holder))
	})

	t.Run("different origin SupplyState refuses without effects", func(t *testing.T) {
		w, holder := f09World(t)
		state := *w.recordsSupply(t)
		state.origin = bytes.Clone(holder)
		raw, err := w.reader.records.encodeSupplyRecord(&state)
		require.NoError(t, err)
		key, _ := qualSetupKeys()
		qualRecordPut(t, &qualNativeStore{AccountsAdapter: w.db}, key, raw)
		w.refresh(t)
		body := qualF1SupplyBody(t, w.qualOwnedSupplyWriter, supplyOrdinaryIncrease, core.BuiltInFunctionESDTLocalMint, 0, 0, 20)
		mint := w.input(body.function, w.origin, w.origin, w.token, []byte{20})
		policy, programme, pa, sa := p428Prepare(t, w.qualOwnedSupplyWriter, body)
		require.ErrorIs(t, f09Unchanged(t, w, func() error {
			return sp248Execute(t, w.qualOwnedSupplyWriter, body, mint, policy, programme, pa, sa)
		}), errSetupLocalState)
		require.Zero(t, f09Balance(t, w, w.origin))
		require.Zero(t, f09Balance(t, w, holder))
	})

	t.Run("seal fence refuses first supply without effects", func(t *testing.T) {
		w, holder := f09World(t)
		body := qualF1SupplyBody(t, w.qualOwnedSupplyWriter, supplyOrdinaryIncrease, core.BuiltInFunctionESDTLocalMint, 0, 0, 20)
		mint := w.input(body.function, w.origin, w.origin, w.token, []byte{20})
		policy, programme, pa, sa := p428Prepare(t, w.qualOwnedSupplyWriter, body)
		sp248Phase(t, w.qualOwnedSupplyWriter, "Active", "SETUP_SEALED")
		require.Error(t, f09Unchanged(t, w, func() error {
			return sp248Execute(t, w.qualOwnedSupplyWriter, body, mint, policy, programme, pa, sa)
		}))
		require.Zero(t, f09Balance(t, w, w.origin))
		require.Zero(t, f09Balance(t, w, holder))
	})
}
