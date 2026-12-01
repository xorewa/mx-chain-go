package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// A failed read is not an absent record, and malformed retained state must
// not be treated as proof of the no-effect condition.
type fix64ReadFailure struct {
	state.UserAccountHandler
	err error
}

func (a *fix64ReadFailure) RetrieveValue([]byte) ([]byte, uint32, error) {
	return nil, 0, a.err
}

func TestFix64RegistrationCancellationFundingIntegrity(t *testing.T) {
	for _, scenario := range []string{"phase-frame", "phase-binding", "phase-progress", "funding-record"} {
		t.Run(scenario, func(t *testing.T) {
			x := qualT46New(t, core.FungibleESDT)
			t.Cleanup(x.f.end)
			funding, effect := fix64FundingFixture(t, x)
			r := x.f.owner.records
			intent, _, err := r.registeredToken(x.token)
			require.NoError(t, err)
			lineage, err := r.frame(intent.body.networkDomain, x.token, x.f.owner.id, intent.digest, []byte("CONSUMED"))
			require.NoError(t, err)
			identity, err := r.frame([]byte(ConvergenceFamilyBootstrap), x.f.owner.id, []byte(bootstrapReadinessPhase), lineage)
			require.NoError(t, err)
			key := append([]byte(convergencePrefix), identity...)
			switch scenario {
			case "phase-frame":
				qualRecordPut(t, x.f.store, key, []byte("invalid phase frame"))
			case "phase-binding", "phase-progress":
				fields, err := r.unframe(qualRegistryValue(t, x.f.store, string(key)), 5)
				require.NoError(t, err)
				if scenario == "phase-binding" {
					fields[0] = []byte("invalid phase binding")
				} else {
					fields[4] = []byte("invalid phase commitment")
				}
				qualRecordPut(t, x.f.store, key, qualRecordFrame(fields...))
			case "funding-record":
				_, key, _, _, err := funding.load(BootstrapStateCarrierClass, effect)
				require.NoError(t, err)
				qualRecordPut(t, x.f.store, key, []byte("invalid funding record"))
			}
			_, err = x.f.store.Commit()
			require.NoError(t, err)
			root, err := x.f.store.RootHash()
			require.NoError(t, err)
			root = bytes.Clone(root)
			journal := x.f.store.JournalLen()
			require.Error(t, x.cancel(x.f.owner.id))
			after, err := x.f.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			require.Equal(t, journal, x.f.store.JournalLen())
		})
	}
}

func TestFix64RegistrationCancellationFundingReadFailure(t *testing.T) {
	x := qualT46New(t, core.FungibleESDT)
	t.Cleanup(x.f.end)
	r := x.f.owner.records
	intent, _, err := r.registeredToken(x.token)
	require.NoError(t, err)
	account, err := r.state.systemAccount()
	require.NoError(t, err)
	readErr := errors.New("synthetic phase read failure")
	require.ErrorIs(t, requireTerminalBootstrapFunding(r, &fix64ReadFailure{UserAccountHandler: account, err: readErr}, x.token, intent, x.f.owner.id, x.f.owner.shards), readErr)
	// A frame exceeding its configured bound fails closed, before any read.
	original := r.maxBytes
	t.Cleanup(func() { r.maxBytes = original })
	r.maxBytes = 1
	require.Error(t, requireTerminalBootstrapFunding(r, account, x.token, intent, x.f.owner.id, x.f.owner.shards))
	r.maxBytes = original
	lineage, err := r.frame(intent.body.networkDomain, x.token, x.f.owner.id, intent.digest, []byte("CONSUMED"))
	require.NoError(t, err)
	r.maxBytes = len(lineage)
	require.Error(t, requireTerminalBootstrapFunding(r, account, x.token, intent, x.f.owner.id, x.f.owner.shards))
}
