package node

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa"
)

// Contract section 6 (Claude A's list from the CI-form coverage of
// ca41e66ef5): *nodeRunner.Start, 8/9 in its changed blocks. The uncovered
// statement is L185, the refusal of a DRWA startup record with storage
// cleanup. MEASURED here: that combination is refused by Start, with
// drwa.ErrDeploymentIdentity, before anything is created - but by
// ValidateDRWAStartupMode at L175 (its L134-137 refuse CleanupStorage with a
// startup record), so L185 is not reached for any configuration that reaches
// it (a FlagsConfig nil there would be refused at L136 too, and a nil one at
// L184 would not be read). Evidence for the per-line proof (owner decision 114
// item 1); the behaviour - refused, nothing started - is what this test holds.
func TestQualCICovStartRefusesAStartupRecordWithStorageCleanup(t *testing.T) {
	for name, startup := range map[string]*config.DRWAInitialProgrammeStartup{
		"an original startup": {},
		"a persisted startup": {Persisted: true},
	} {
		t.Run(name, func(t *testing.T) {
			cfgs := &config.Configs{
				GeneralConfig:               &config.Config{},
				FlagsConfig:                 &config.ContextFlagsConfig{CleanupStorage: true},
				ImportDbConfig:              &config.ImportDbConfig{},
				DRWAInitialProgrammeStartup: startup,
			}
			runner := &nodeRunner{configs: cfgs}
			require.ErrorIs(t, runner.Start(), drwa.ErrDeploymentIdentity)
			require.ErrorIs(t, ValidateDRWAStartupMode(cfgs), drwa.ErrDeploymentIdentity, "the same refusal, from the mode check Start asks first")
		})
	}
}
