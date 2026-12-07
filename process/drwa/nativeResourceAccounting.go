package drwa

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/process"
)

// ErrNativeResourceObservation indicates that the native measurement input
// was not available. It is not an admission or carrier-funding error.
var ErrNativeResourceObservation = errors.New("native resource accounting observation unavailable")

// NativeResourceAccounting contains the unconverted, block-scoped counters
// of the existing gas and fee owners. Gas counters are in gas units and fee
// counters in native smallest currency units. The gas schedule digest is an
// evidence identifier of the observed map, not a retained carrier price ID.
// This is an in-process measurement, not a protocol record or funding input
// eligible for admission. In particular, zero is not proof of no work.
type NativeResourceAccounting struct {
	ScheduleSHA256      [sha256.Size]byte
	Provided            uint64
	ProvidedAsScheduled uint64
	Refunded            uint64
	Penalized           uint64
	AccumulatedFees     *big.Int
	DeveloperFees       *big.Int
}

// ObserveNativeResourceAccounting reads the native owners used by block
// processing and associates their observations with the native schedule of
// this pricing owner. The caller must use a quiescent accounting boundary:
// this does not synchronize the independent owners or concurrent epoch changes.
// No price, resource reserve, payer, state write or admission is derived from
// these observations. This read-only path is for engineering measurements.
func (p *GasScheduleCarrierPricing) ObserveNativeResourceAccounting(gas process.GasHandler, fees process.TransactionFeeHandler) (NativeResourceAccounting, error) {
	if p == nil || check.IfNil(p.schedule) || check.IfNil(gas) || check.IfNil(fees) {
		return NativeResourceAccounting{}, ErrNativeResourceObservation
	}
	schedule := p.schedule.LatestGasSchedule()
	if len(schedule) == 0 {
		return NativeResourceAccounting{}, ErrNativeResourceObservation
	}
	// encoding/json sorts string map keys, making this diagnostic digest
	// independent of iteration order. It is not a canonical protocol codec.
	encoded, err := json.Marshal(schedule)
	if err != nil {
		return NativeResourceAccounting{}, err
	}
	accumulated, developer := fees.GetAccumulatedFees(), fees.GetDeveloperFees()
	if accumulated == nil || developer == nil {
		return NativeResourceAccounting{}, ErrNativeResourceObservation
	}
	return NativeResourceAccounting{
		ScheduleSHA256:      sha256.Sum256(encoded),
		Provided:            gas.TotalGasProvided(),
		ProvidedAsScheduled: gas.TotalGasProvidedAsScheduled(),
		Refunded:            gas.TotalGasRefunded(),
		Penalized:           gas.TotalGasPenalized(),
		AccumulatedFees:     new(big.Int).Set(accumulated),
		DeveloperFees:       new(big.Int).Set(developer),
	}, nil
}
