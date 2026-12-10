package drwa

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestQualR24SP248TDExactCatalogue(t *testing.T) {
	for n := 1; n <= 6; n++ {
		p := fmt.Sprintf("synthetic-sp2-03-programme-%d", n)
		d, err := syntheticTerminalDesignFor(p)
		require.NoError(t, err)
		require.Equal(t, n%2 == 1, d.requireZeroLiveSupply, "TD04")
		if n%2 == 1 {
			require.Equal(t, "PROGRAM_WIND_DOWN", d.collectionPurpose, "TD05")
		} else {
			require.Empty(t, d.collectionPurpose)
		}
		if n == 2 {
			// O199 public fixture PROGRAMME2_PUBLIC_MANIFEST.json:18 (T01.2).
			require.Equal(t, "4bee7444875488423d448d81cfe065d6132f5b4eda1c26b81bd1355d95940e3b", d.fixedOrigin, "TD07_TD08")
			require.Empty(t, d.originLabel, "TD15")
		} else {
			require.Empty(t, d.fixedOrigin)
			require.Equal(t, p+"-origin", d.originLabel, "TD15_TD16")
		}
	}
}

type qualORRefusalOwner struct{ calls int }

func (o *qualORRefusalOwner) IsInterfaceNil() bool { return o == nil }
func (o *qualORRefusalOwner) WithOriginControl(redemptionControlSubject, redemptionControlRequest, func(redemptionControlObservation) error) error {
	o.calls++
	return errSupplyAccounting
}
func TestQualR24SP248ORRefusesMissingApproval(t *testing.T) {
	_, codec := qualRemainingCodec(t)
	owner := &qualORRefusalOwner{}
	require.ErrorIs(t, withOpenRedemptionApproval(codec, owner, redemptionControlSubject{}, 1, redemptionControlRequest{}, 1, nil), errSupplyAccounting, "OR01")
	require.Zero(t, owner.calls, "missing approval callback refuses before any controller activity")
}
