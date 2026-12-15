package drwa

// SYNTHETIC in-process boundary evidence for a proposed Fungible profile
// maximum. The selected profile currently omits PositiveAmountBytes; this
// test gives no production permission or authentic-source admission.

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

type x40WidthPriceProbe struct {
	delegate CarrierPriceSource
	calls    int
}

func (p *x40WidthPriceProbe) IsInterfaceNil() bool { return p == nil }
func (p *x40WidthPriceProbe) CarrierPrice(class string) (CarrierPrice, error) {
	p.calls++
	return p.delegate.CarrierPrice(class)
}

func TestC2JO251SyntheticFungibleAmountBoundary(t *testing.T) {
	key, payer := x40Q01R3SyntheticSigner(t)
	fee, builtInCost, _, _ := x40Q01R3NativeEconomics(t)
	price := CarrierPrice{Source: 1000, Destination: 300, Success: 70, Refund: 90, Completion: 200}
	// R1 candidate, not an installed profile value: the existing synthetic
	// setup's physical amount width is 32 bytes. Derive its exact maximum.
	maximum := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))
	for _, tc := range []struct {
		name     string
		quantity *big.Int
		width    int
		admit    bool
	}{
		{name: "maximum", quantity: maximum, width: 32, admit: true},
		{name: "maximum plus one", quantity: new(big.Int).Add(maximum, big.NewInt(1)), width: 33},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newClaudeDirectFTSourceWorldWithOptions(t, nil, true, &x40SourceOriginalOptions{
				key: key, address: payer, fee: fee, balance: big.NewInt(1_000_000_000_000_000_000),
				gasPrice: fee.MinGasPrice(), gasExtra: builtInCost + 1590,
				price: &price, quantity: tc.quantity,
			})
			require.Equal(t, tc.quantity.Bytes(), w.input().Arguments[1])
			require.Equal(t, tc.width, len(w.input().Arguments[1]))
			require.LessOrEqual(t, tc.width, core.MaxLenForESDTIssueMint)
			resources, err := NewNativeDirectFTRecipientResources(ArgsNativeDirectFTRecipientResources{
				Setup: w.setup, Funding: w.funding, Source: w.source, DataBytes: 512, BaselineBytes: 64})
			require.NoError(t, err)
			schedule := &sp279Notifier{schedule: sp279Schedule(map[string]CarrierPrice{directFTKind: price})}
			owner, err := NewNativeDirectFTSourceCarrierOwner(ArgsNativeDirectFTSourceCarrierOwner{
				Setup: w.setup, Holder: w.c.a, Funding: w.funding, GasSchedule: schedule,
				Continuation: resources, RecordBytes: claudeDirectFTLimits.recordBytes,
				AmountBytes: 32, // proposed test-only cap until R1 ADMIT
			})
			require.NoError(t, err)
			probe := &x40WidthPriceProbe{delegate: w.funding.args.Prices}
			w.funding.args.Prices = probe
			_, err = owner.VerifyNativeDirectFTSource(w.selected().header, w.binding, w.auth,
				&nativeOriginalHolderPolicy{}, w.destination, w.quantity, directHolderHeads{})
			if tc.admit {
				require.NoError(t, err)
				require.Equal(t, 1, probe.calls)
			} else {
				require.ErrorIs(t, err, errDirectHolderRoute)
				require.Zero(t, probe.calls, "over-width amount must stop at the source-owner guard before pricing")
			}
			t.Logf("X40_AMOUNT_BOUNDARY proposal_max=%s quantity=%s encoded_bytes=%d owner_admit=%t native_ceiling=%d",
				maximum, tc.quantity, tc.width, tc.admit, core.MaxLenForESDTIssueMint)
		})
	}
}
