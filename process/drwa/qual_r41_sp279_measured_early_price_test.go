package drwa

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

// Reuse the accepted SP2-38 work measurements, but take all conversion
// coefficients from the pinned native configuration, independently of its
// measurement helpers. These are provisional synthetic estimates only (owner
// entry 50 B1); no production tariff or default is written.
func r41SP279MeasuredPrices(t *testing.T) (map[string]CarrierPrice, []byte, map[string]map[string]uint64) {
	t.Helper()
	nodeConfig := filepath.Join("..", "..", "cmd", "node", "config")
	epochs, err := common.LoadEpochConfig(filepath.Join(nodeConfig, "enableEpochs.toml"))
	require.NoError(t, err)
	require.Len(t, epochs.GasSchedule.GasScheduleByEpochs, 1)
	path := filepath.Join(nodeConfig, "gasSchedules", epochs.GasSchedule.GasScheduleByEpochs[0].FileName)
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	schedule, err := common.LoadGasScheduleConfig(path)
	require.NoError(t, err)
	require.NotContains(t, schedule, CarrierCostSection)
	cost := func(section, field string) uint64 {
		t.Helper()
		require.Contains(t, schedule[section], field)
		return schedule[section][field]
	}
	priced := func(w sp238Work) uint64 {
		return uint64(w.Writes)*cost(common.BuiltInCost, "SaveKeyValue") +
			uint64(w.WrittenBytes)*(cost("BaseOperationCost", "PersistPerByte")+cost("BaseOperationCost", "StorePerByte")) +
			uint64(w.Reads)*cost(common.BuiltInCost, "TrieLoadPerNode") +
			uint64(w.ReadBytes)*cost("BaseOperationCost", "DataCopyPerByte")
	}
	economics, err := common.LoadEconomicsConfig(filepath.Join(nodeConfig, "economics.toml"))
	require.NoError(t, err)
	perByte, err := strconv.ParseUint(economics.FeeSettings.GasPerDataByte, 10, 64)
	require.NoError(t, err)
	require.NotEmpty(t, economics.FeeSettings.GasLimitSettings)
	minGas, err := strconv.ParseUint(economics.FeeSettings.GasLimitSettings[0].MinGasLimit, 10, 64)
	require.NoError(t, err)
	for _, setting := range economics.FeeSettings.GasLimitSettings {
		require.Equal(t, strconv.FormatUint(minGas, 10), setting.MinGasLimit)
	}
	answer := func(carried int, read sp238Work) uint64 {
		return minGas + uint64(carried)*perByte + priced(read)
	}

	const token = "ABCDEFGHIJ-0a1b2c"
	reg := sp238ERegistryDeltaMeasure(t, token, core.DynamicSFTESDT)
	registry := CarrierPrice{Source: priced(reg.source), Destination: priced(reg.destination), Completion: priced(reg.completion)}
	require.Equal(t, sp238ERegistryDeltaMaximum, registry)
	admin := sp238EAdminMeasure(t, token, core.DynamicSFTESDT, bytes.Repeat([]byte{0xd0}, 32))
	effect := CarrierPrice{
		Source:      priced(admin.opening) / 2,
		Destination: max(priced(admin.typeLeg)+priced(admin.typeBinding), priced(admin.burnLeg)+priced(admin.burnBinding)),
		Success:     max(answer(admin.typeCarried, admin.typeRead), answer(admin.burnCarried, admin.burnRead)),
		Completion:  max(priced(admin.first), priced(admin.second), priced(admin.last)),
	}
	require.Equal(t, sp238EAdminMaximum, effect)
	return map[string]CarrierPrice{RegistryDeltaCarrierClass: registry, AdminEffectCarrierClass: effect}, raw, schedule
}

// The actual native gas notifier reads the measured synthetic descriptor from
// a test-only file. The next epoch uses the unmodified ordinary schedule.
// No production configuration file or policy is changed.
func r41SP279NativeMeasuredNotifier(t *testing.T, prices map[string]CarrierPrice, raw []byte, ordinary map[string]map[string]uint64) (*GasScheduleCarrierPricing, func()) {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "ordinary.toml"), raw, 0600))
	entries := sp279Schedule(prices)[CarrierCostSection]
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)
	var section bytes.Buffer
	fmt.Fprintf(&section, "\n[%s]\n", CarrierCostSection)
	for _, name := range names {
		fmt.Fprintf(&section, "%s = %d\n", name, entries[name])
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "measured.toml"), append(bytes.Clone(raw), section.Bytes()...), 0600))
	epochs := forking.NewGenericEpochNotifier()
	t.Cleanup(epochs.UnRegisterAll)
	notifier, err := forking.NewGasScheduleNotifier(forking.ArgsNewGasScheduleNotifier{
		GasScheduleConfig: config.GasScheduleConfig{GasScheduleByEpochs: []config.GasScheduleByEpochs{
			{StartEpoch: 0, FileName: "measured.toml"},
			{StartEpoch: 11, FileName: "ordinary.toml"},
		}},
		ConfigDir: dir, EpochNotifier: epochs, WasmVMChangeLocker: &sync.RWMutex{},
	})
	require.NoError(t, err)
	t.Cleanup(notifier.UnRegisterAll)
	active := notifier.LatestGasScheduleCopy()
	require.Equal(t, entries, active[CarrierCostSection])
	delete(active, CarrierCostSection)
	require.Equal(t, ordinary, active, "measured descriptor changes no ordinary tariff")
	provider, err := NewGasScheduleCarrierPricing(notifier)
	require.NoError(t, err)
	return provider, func() {
		epochs.CheckEpoch(&block.Header{Epoch: 11})
		require.Equal(t, ordinary, notifier.LatestGasScheduleCopy())
	}
}

func TestQualR41SP279MeasuredEarlyPricesThroughNativeNotifier(t *testing.T) {
	prices, raw, ordinary := r41SP279MeasuredPrices(t)
	provider, upgrade := r41SP279NativeMeasuredNotifier(t, prices, raw, ordinary)
	w := sp279World_(t, sp223Ample(), nil)
	w.prices = provider
	w.build()
	const legs = uint32(3)
	states := make(map[string]*CarrierReservation)
	for _, class := range []string{RegistryDeltaCarrierClass, AdminEffectCarrierClass} {
		price := prices[class]
		active, err := provider.CarrierPrice(class)
		require.NoError(t, err)
		require.Equal(t, price, active)
		leg := price.Destination + max(price.Success, price.Refund)
		if class == RegistryDeltaCarrierClass {
			leg += price.Completion
		}
		total := price.Source + uint64(legs)*leg
		quoted, err := w.funding.Quote(class, legs)
		require.NoError(t, err)
		require.Equal(t, total, quoted)
		effect := []byte("measured " + class)
		w.unchanged("insufficient measured reservation", ErrCarrierUnderfunded, func() error {
			_, err := w.funding.Accept(class, effect, legs, total-1)
			return err
		})
		reserved, err := w.funding.Accept(class, effect, legs, total)
		require.NoError(t, err)
		require.Equal(t, price, reserved.Price)
		require.Equal(t, leg, reserved.LegGas)
		require.Equal(t, total, reserved.Total)
		require.Zero(t, reserved.Remaining)
		states[class] = reserved
		t.Logf("synthetic measured %s: %+v, leg=%d source+3*leg=%d", class, price, leg, total)
	}
	upgrade()
	w.block.epoch = 11
	w.restart()
	for _, class := range []string{RegistryDeltaCarrierClass, AdminEffectCarrierClass} {
		old := states[class]
		_, err := w.funding.Quote(class, legs)
		require.ErrorIs(t, err, ErrCarrierFunding, "no default tariff under the ordinary schedule")
		effect := []byte("measured " + class)
		retained, err := w.funding.Read(class, effect)
		require.NoError(t, err)
		require.Equal(t, old.Identity, retained.Identity)
		require.Equal(t, old.Price, retained.Price)
		require.Equal(t, CarrierOpen, retained.Phase)
		// The separate registered outcome or presenter uses the retained
		// completion price, independently of the active schedule.
		result, err := w.funding.Outcome(class, effect, 0, old.Price.Completion)
		require.NoError(t, err)
		require.Equal(t, CarrierOutcomeResult{Applied: true, Completion: old.Price.Completion}, result)
	}
}
