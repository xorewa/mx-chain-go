package drwa

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

func TestRepairDetachedPositionReporting(t *testing.T) {
	q, ok := new(big.Int).SetString("1267650600228229401496703217721", 10)
	require.True(t, ok)
	binaryQ := new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 100), big.NewInt(12345))
	a := &initializedPositionState{token: []byte("example"), family: core.Fungible, quantity: q, root: []byte("first representation"), version: 1}
	b := &initializedPositionState{token: []byte("example"), family: core.Fungible, quantity: binaryQ, root: []byte("second representation"), version: 2}
	require.Equal(t, repairPositionReport{true, true, true}, reportRepairPosition(a, b))
	other := &initializedPositionState{token: []byte("example"), family: core.Fungible, quantity: big.NewInt(25)}
	require.Equal(t, repairPositionReport{true, true, false}, reportRepairPosition(a, other))
	require.Equal(t, repairPositionReport{}, reportRepairPosition(a, nil))
	require.Equal(t, "1267650600228229401496703217721", q.String())
	require.Equal(t, q, binaryQ)
}

func TestRepairDetachedResourceReporting(t *testing.T) {
	first := &currentLocalView{
		keys:      [][]byte{[]byte("a"), []byte("bbb")},
		materials: [][]byte{[]byte("four"), []byte("xy")},
	}
	second := &currentLocalView{
		keys:      [][]byte{[]byte("cc")},
		materials: [][]byte{[]byte("three")},
	}
	bounds := repairInterpretationObservationBounds{3, 17}
	wantFirst := repairInterpretationObservation{2, 4, 6}
	wantSecond := repairInterpretationObservation{1, 2, 5}
	wantTotal := repairInterpretationObservation{3, 6, 11}
	for _, tc := range []struct {
		name  string
		views []*currentLocalView
		want  []repairInterpretationObservation
	}{
		{"original", []*currentLocalView{first, second}, []repairInterpretationObservation{wantFirst, wantSecond}},
		{"reordered", []*currentLocalView{second, first}, []repairInterpretationObservation{wantSecond, wantFirst}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parts, total, err := reportRepairInterpretationObservations(tc.views, bounds)
			require.NoError(t, err)
			require.Equal(t, tc.want, parts)
			require.Equal(t, wantTotal, total)
		})
	}
	parts, total, err := reportRepairInterpretationObservations(nil, bounds)
	require.ErrorIs(t, err, errRepairInterpretationObservation)
	require.Nil(t, parts)
	require.Equal(t, repairInterpretationObservation{}, total)
	// An absent observation has no measurement to report.
	parts, total, err = reportRepairInterpretationObservations([]*currentLocalView{nil}, bounds)
	require.ErrorIs(t, err, errRepairInterpretationObservation)
	require.Nil(t, parts)
	require.Equal(t, repairInterpretationObservation{}, total)
}
