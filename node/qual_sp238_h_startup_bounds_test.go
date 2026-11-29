package node

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/config"
	factoryMocks "github.com/multiversx/mx-chain-go/node/mock/factory"
	"github.com/multiversx/mx-chain-go/process/drwa"
)

// SP2-38: the metachain node of a deployment owns the bootstrap readiness
// family when its limits carry the bounds of authority bodies (field bytes,
// role bytes, members). A node started through the production path cannot be
// without them: the startup loader refuses a limit set that lacks any of the
// three before it reads anything else, so no such node reaches the factory.
func TestQualSP238StartupRefusesLimitsWithoutAuthorityBodyBounds(t *testing.T) {
	valid := qualStageALimits()
	require.NoError(t, valid.Validate())
	require.Positive(t, valid.FieldBytes)
	require.Positive(t, valid.RoleBytes)
	require.GreaterOrEqual(t, valid.Members, 5)
	components := &factoryMocks.CoreComponentsMock{IntMarsh: &marshal.GogoProtoMarshalizer{}, Hash: blake2b.NewBlake2b()}
	for label, change := range map[string]func(*config.DRWAInitialProgrammeLimits){
		"no field bound":    func(l *config.DRWAInitialProgrammeLimits) { l.FieldBytes = 0 },
		"no role bound":     func(l *config.DRWAInitialProgrammeLimits) { l.RoleBytes = 0 },
		"no member bound":   func(l *config.DRWAInitialProgrammeLimits) { l.Members = 0 },
		"four members":      func(l *config.DRWAInitialProgrammeLimits) { l.Members = 4 },
		"none of the three": func(l *config.DRWAInitialProgrammeLimits) { l.FieldBytes, l.RoleBytes, l.Members = 0, 0, 0 },
	} {
		limits := *qualStageALimits()
		change(&limits)
		require.Error(t, limits.Validate(), label)
		for _, persisted := range []bool{true, false} {
			cfg := qualB15LoadedNodeConfigs(t)
			cfg.DRWAInitialProgrammeStartup = &config.DRWAInitialProgrammeStartup{Persisted: persisted, Limits: limits}
			programmes, startup, candidate, err := loadManagedInitialProgrammeData(cfg, components)
			require.ErrorIs(t, err, drwa.ErrInitialProgrammeLimits, label)
			require.Nil(t, programmes, label)
			require.Nil(t, startup, label)
			require.Nil(t, candidate, label)
		}
	}
}
