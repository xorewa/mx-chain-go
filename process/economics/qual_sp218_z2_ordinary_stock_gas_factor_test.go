package economics

import (
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

// The configured factor is part of the static economics representation.
// Compare the ordinary stock rows with the getter; no transaction is evaluated.
func TestQualSP218OrdinaryStockGasFactorRepresentation(t *testing.T) {
	cfg, normalized := loadOrdinaryStockEconomics(t)
	for _, stock := range cfg.FeeSettings.GasLimitSettings {
		require.Equal(t, stock.MaxGasHigherFactorAccepted,
			strconv.FormatUint(normalized.getGasHigherFactorAccepted(stock.EnableEpoch), 10))
	}
}
