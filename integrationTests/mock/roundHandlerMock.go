package mock

import (
	"sync/atomic"
	"time"
)

// RoundHandlerMock -
type RoundHandlerMock struct {
	index               atomic.Int64
	TimeStampField      time.Time
	TimeDurationField   time.Duration
	RemainingTimeField  time.Duration
	BeforeGenesisCalled func() bool
}

// BeforeGenesis -
func (mock *RoundHandlerMock) BeforeGenesis() bool {
	if mock.BeforeGenesisCalled != nil {
		return mock.BeforeGenesisCalled()
	}
	return false
}

// RevertOneRound -
func (rndm *RoundHandlerMock) RevertOneRound() {
	rndm.index.Add(-1)
	rndm.TimeStampField = rndm.TimeStampField.Add(-rndm.TimeDurationField)
}

// Index -
func (mock *RoundHandlerMock) Index() int64 {
	return mock.index.Load()
}

// SetIndex sets the mocked round for concurrent integration-node consumers.
func (mock *RoundHandlerMock) SetIndex(index int64) {
	mock.index.Store(index)
}

// IndexForCurrentTime -
func (mock *RoundHandlerMock) IndexForCurrentTime() int64 {
	return mock.Index()
}

// UpdateRound -
func (mock *RoundHandlerMock) UpdateRound(time.Time, time.Time) {
}

// TimeStamp -
func (mock *RoundHandlerMock) TimeStamp() time.Time {
	return mock.TimeStampField
}

// TimeDuration -
func (mock *RoundHandlerMock) TimeDuration() time.Duration {
	if mock.TimeDurationField.Seconds() == 0 {
		return time.Second
	}

	return mock.TimeDurationField
}

// TimeDurationForRound -
func (mock *RoundHandlerMock) TimeDurationForRound(_ uint64) time.Duration {
	return mock.TimeDuration()
}

// RemainingTime -
func (mock *RoundHandlerMock) RemainingTime(_ time.Time, _ time.Duration) time.Duration {
	return mock.RemainingTimeField
}

// GetTimeStampForRound -
func (mock *RoundHandlerMock) GetTimeStampForRound(round uint64) uint64 {
	return round * uint64(mock.TimeDuration().Milliseconds())
}

// IsInterfaceNil -
func (mock *RoundHandlerMock) IsInterfaceNil() bool {
	return mock == nil
}
