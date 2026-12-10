package drwa

import (
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// TEST ONLY immutable plan/work and fresh origin evidence supplier. No
// role change, native burn, capability or finality is authorized here.
type qualR50TerminalWork struct {
	work               terminalAdminCapabilityWork
	supply             verifiedOriginSupplyState
	workErr, supplyErr error
	supplyReads        int
}

func (s *qualR50TerminalWork) IsInterfaceNil() bool { return s == nil }
func (s *qualR50TerminalWork) ReadTerminalCapabilityWork(terminalAdminLastUseStep) (terminalAdminCapabilityWork, error) {
	return s.work, s.workErr
}
func (s *qualR50TerminalWork) ReadTerminalBurnSupply(terminalAdminLastUseStep) (verifiedOriginSupplyState, error) {
	s.supplyReads++
	return s.supply, s.supplyErr
}

func TestQualR50SP261TerminalAdminLastUse(t *testing.T) {
	roots, fixture := qualR50TerminalFixture(t, core.Fungible, syntheticBurnAndRetire)
	head := fixture.head
	head.lifecycle = "WIND_DOWN"
	head.binding.Action = roots.codec.hasher.Compute("TEST ONLY action")
	step := terminalAdminLastUseStep{binding: head.binding, planHash: roots.codec.hasher.Compute("TEST ONLY immutable plan"),
		semanticsHash: head.semanticsHash, index: 2, capability: core.ESDTRoleLocalBurn}
	work := terminalAdminCapabilityWork{binding: step.binding, planHash: step.planHash, semanticsHash: step.semanticsHash,
		index: step.index, capability: step.capability, complete: true, workCommitment: roots.codec.hasher.Compute("TEST ONLY completed use")}
	supply := verifiedOriginSupplyState{binding: step.binding, origin: head.origin, hash: roots.codec.hasher.Compute("TEST ONLY verified origin record"), family: head.family, liveSupply: big.NewInt(0)}
	s := &qualR50TerminalWork{work: work, supply: supply}
	require.NoError(t, readTerminalAdminLastUse(head, step, s))
	require.Equal(t, 1, s.supplyReads)
	s.supply.liveSupply = big.NewInt(1)
	require.ErrorIs(t, readTerminalAdminLastUse(head, step, s), errTerminalAdminLastUse)
	s.supply.liveSupply = nil
	require.ErrorIs(t, readTerminalAdminLastUse(head, step, s), errTerminalAdminLastUse)
	s.supply = supply
	s.supplyErr = errors.New("TEST ONLY canonical supply unavailable")
	require.ErrorIs(t, readTerminalAdminLastUse(head, step, s), errTerminalAdminLastUse)
	// Unrelated roles do not wait for unrelated burn work.
	mintStep, mintWork := step, work
	mintStep.capability, mintWork.capability = core.ESDTRoleLocalMint, core.ESDTRoleLocalMint
	s.work = mintWork
	reads := s.supplyReads
	require.NoError(t, readTerminalAdminLastUse(head, mintStep, s))
	require.Equal(t, reads, s.supplyReads)
	// Preserve retains rights/positions and needs no zero supply for role
	// removal; still requires its own complete last-use record.
	pc := head
	pc.profile = syntheticPreserveAndClose
	s.work = work
	require.NoError(t, readTerminalAdminLastUse(pc, step, s))
	require.Equal(t, reads, s.supplyReads)
	s.work.complete = false
	require.ErrorIs(t, readTerminalAdminLastUse(pc, step, s), errTerminalAdminLastUse)
	require.ErrorIs(t, readTerminalAdminLastUse(head, step, nil), errTerminalAdminLastUse)
	for _, modify := range []func(*terminalAdminCapabilityWork){
		func(w *terminalAdminCapabilityWork) { w.remaining = 1 },
		func(w *terminalAdminCapabilityWork) { w.workCommitment = nil },
		func(w *terminalAdminCapabilityWork) { w.index++ },
	} {
		s.work = work
		modify(&s.work)
		require.ErrorIs(t, readTerminalAdminLastUse(head, step, s), errTerminalAdminLastUse)
	}
	s.work = work
	s.workErr = errors.New("TEST ONLY retained work unavailable")
	require.ErrorIs(t, readTerminalAdminLastUse(head, step, s), errTerminalAdminLastUse)
	head.lifecycle = "WIND_DOWN_SEALED"
	require.ErrorIs(t, readTerminalAdminLastUse(head, step, s), errTerminalAdminLastUse)
}
