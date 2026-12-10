package drwa

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// IA11 read-side preparation only: use the existing synthetic lifecycle fixture
// and real local initialization writer and account store. A readable SupplyState
// does not qualify any programme policy, controller, claim history, or admission.
func TestQualFresh19SP248IA11NativeFamilyReadPreparation(t *testing.T) {
	families := []core.ESDTType{
		core.Fungible, core.NonFungibleV2, core.SemiFungible, core.MetaFungible,
		core.DynamicNFT, core.DynamicSFT, core.DynamicMeta,
	}
	for _, family := range families {
		for _, preserve := range []bool{false, true} {
			t.Run(fmt.Sprintf("family%d/preserve%t", family, preserve), func(t *testing.T) {
				w := qualOwnedSupplyNewPlan(t, family, preserve)
				w.begin(t)
				var view lifecycleReadView
				require.NoError(t, w.owner.executeOwned(func(*rollbackOperation) ([]*vmcommon.VMOutput, error) {
					_, err := w.reader.current.withCurrent(w.setup.context, w.token, 1, w.setup.hash,
						func(v lifecycleReadView) (*vmcommon.VMOutput, error) {
							view = cloneLifecycleReadView(v)
							return nil, nil
						})
					return nil, err
				}))
				require.Equal(t, uint32(family), view.tokenType)
				require.Equal(t, "SETUP", view.lifecycle)
				require.Equal(t, w.origin, view.supplyOrigin)
				require.Equal(t, w.args.ShardCoordinator.SelfId(), view.supplyOriginShard)
				if preserve {
					require.Equal(t, []byte("preserve-and-close"), view.closurePlan)
				} else {
					require.Equal(t, []byte("burn-and-retire"), view.closurePlan)
				}
				key, _ := qualSetupKeys()
				expected := w.read(t, key)
				require.NotEmpty(t, expected)
				root, journal := qualSP224State(t, w.db)
				root = bytes.Clone(root)
				unchanged := func() {
					t.Helper()
					after, afterJournal := qualSP224State(t, w.db)
					require.Equal(t, root, after)
					require.Equal(t, journal, afterJournal)
					require.Equal(t, expected, w.read(t, key))
					require.Empty(t, w.owner.outputs)
				}
				read := func() []byte {
					t.Helper()
					var raw []byte
					err := w.owner.executeOwned(func(*rollbackOperation) ([]*vmcommon.VMOutput, error) {
						var e error
						raw, e = w.reader.readNativeSupplyProgrammeState(w.setup.context, view)
						return nil, e
					})
					require.NoError(t, err)
					require.Equal(t, expected, raw)
					unchanged()
					return raw
				}
				raw := read()
				record, err := w.reader.records.decodeSupplyRecord(raw)
				require.NoError(t, err)
				require.Equal(t, family, record.family)
				require.Equal(t, w.token, record.token)
				require.Equal(t, w.origin, record.origin)
				require.Equal(t, view.supplyOriginShard, record.originShard)
				require.Zero(t, record.accounting.cumulativeIssued.Sign())
				require.Zero(t, record.accounting.liveSupply.Sign())
				require.Zero(t, record.accounting.nextSupplyNonce)

				// The same initialized native record cannot act as a programme
				// policy when that independent owner is missing or held.
				digest := w.reader.current.current.codec.hasher.Compute("labelled synthetic IA11 read-only observation")
				for _, policy := range []supplyProgrammePolicyOwner{nil, heldSupplyProgrammePolicyOwner{}} {
					reader := &nativeSupplyProgrammeReader{reader: w.reader, policy: policy}
					var observation supplyProgrammeObservation
					err := w.owner.executeOwned(func(*rollbackOperation) ([]*vmcommon.VMOutput, error) {
						var e error
						observation, e = reader.ReadSupplyProgramme(w.setup.context, view, digest)
						return nil, e
					})
					require.ErrorIs(t, err, errSupplyAccounting)
					require.Equal(t, supplyProgrammeObservation{}, observation)
					unchanged()
				}
				require.Equal(t, expected, read())
			})
		}
	}
}
