package mock

import (
	"sync"

	"github.com/multiversx/mx-chain-core-go/core"
)

// GasScheduleNotifierMock -
type GasScheduleNotifierMock struct {
	notifyMu    sync.Mutex // serializes callbacks in registration and change order
	stateMu     sync.RWMutex
	GasSchedule map[string]map[string]uint64
	Handlers    []core.GasScheduleSubscribeHandler
}

// NewGasScheduleNotifierMock -
func NewGasScheduleNotifierMock(gasSchedule map[string]map[string]uint64) *GasScheduleNotifierMock {
	g := &GasScheduleNotifierMock{
		GasSchedule: gasSchedule,
		Handlers:    make([]core.GasScheduleSubscribeHandler, 0),
	}
	return g
}

// RegisterNotifyHandler -
func (g *GasScheduleNotifierMock) RegisterNotifyHandler(handler core.GasScheduleSubscribeHandler) {
	g.notifyMu.Lock()
	defer g.notifyMu.Unlock()
	// Invoke callbacks outside the state lock: a callback may read the schedule.
	handler.GasScheduleChange(g.LatestGasSchedule())
	g.stateMu.Lock()
	g.Handlers = append(g.Handlers, handler)
	g.stateMu.Unlock()
}

// LatestGasSchedule -
func (g *GasScheduleNotifierMock) LatestGasSchedule() map[string]map[string]uint64 {
	g.stateMu.RLock()
	defer g.stateMu.RUnlock()
	return g.GasSchedule
}

// UnRegisterAll -
func (g *GasScheduleNotifierMock) UnRegisterAll() {
}

// ChangeGasSchedule -
func (g *GasScheduleNotifierMock) ChangeGasSchedule(gasSchedule map[string]map[string]uint64) {
	g.notifyMu.Lock()
	defer g.notifyMu.Unlock()
	g.stateMu.Lock()
	g.GasSchedule = gasSchedule
	handlers := g.Handlers
	g.stateMu.Unlock()
	for _, handler := range handlers {
		handler.GasScheduleChange(gasSchedule)
	}
}

// IsInterfaceNil -
func (g *GasScheduleNotifierMock) IsInterfaceNil() bool {
	return g == nil
}
