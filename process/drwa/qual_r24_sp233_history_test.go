package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The family and role facts in this qualification are test-scoped; the
// retained origin history, applied-leg evidence, funding and native shard
// item are produced by their actual owners on committed stores.
func TestQualR24SP233EveryFamilyWithRetainedNativeHistory(t *testing.T) {
	for i, family := range sp233Families {
		t.Run(family, func(t *testing.T) {
			w := sp233New(t, true)
			families := &sp238Families{family: family}
			token := []byte(sp232Token)
			qualRecordPut(t, w.meta.store, []byte(reservedManagerKey), ReservedManagerAddress())
			reader := &sp234MaterializationReader{sp233Roles: w.roles,
				record: vm.DRWATokenAdminRecord{Owner: ReservedManagerAddress(),
					TokenType: []byte(family), CanAddSpecialRoles: true,
					CanTransferNFTCreateRole: family != core.FungibleESDT}}
			install := func() *OpenEffects {
				open, err := NewOpenEffects(ArgsOpenEffects{Accounts: w.accounts, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: w.meta.hasher, RecordBytes: 4096})
				require.NoError(t, err)
				require.NoError(t, w.effects.SetOpenEffects(open))
				args := w.args()
				args.Families = families
				args.Roles = reader
				w.readiness, err = NewBurnForAllReadiness(args)
				require.NoError(t, err)
				return open
			}
			open := install()
			require.NoError(t, open.Initialize(token))
			// Native family observation is required before any leg or
			// funding reservation. A missing source fails without writes.
			families.err = errSP232
			w.denied("family source unavailable", func() error {
				_, err := w.readiness.Open(&vmcommon.VMOutput{}, w.request(family), 1<<20)
				return err
			})
			families.err = nil
			families.family = sp233Families[(i+1)%len(sp233Families)]
			w.denied("authoritative family differs", func() error {
				_, err := w.readiness.Open(&vmcommon.VMOutput{}, w.request(family), 1<<20)
				return err
			})
			families.family = family
			typeLegs, unsetLegs := w.open(family)
			lag := uint32(i % 3)
			for shard := uint32(0); shard < 3; shard++ {
				if shard == lag {
					continue
				}
				w.apply(shard, typeLegs[shard])
				w.apply(shard, unsetLegs[shard])
				require.Equal(t, []byte{0, burnReadinessTypeByte[family]}, w.item(shard))
				w.acknowledge(shard)
			}
			w.sp232World.restart()
			open = install()
			w.notReady("lagging retained ACK set")
			require.ErrorIs(t, w.readiness.VerifyRegistrationMaterialization(token, []byte(family)), ErrBurnForAllNotReady)
			w.apply(lag, typeLegs[lag])
			w.apply(lag, unsetLegs[lag])
			w.shards[lag].restart()
			w.notReady("local false item is not a canonical credit")
			w.acknowledge(lag)
			w.sp232World.restart()
			open = install()
			require.NoError(t, w.readiness.Verify(token))
			require.NoError(t, w.readiness.VerifyRegistrationMaterialization(token, []byte(family)))
			count, root, err := open.Read(token)
			require.NoError(t, err)
			require.Zero(t, count)
			require.NotEmpty(t, root)
			for shard := uint32(0); shard < 3; shard++ {
				require.Equal(t, []byte{0, burnReadinessTypeByte[family]}, w.shards[shard].value(core.SystemAccountAddress, sp233ItemKey))
			}
		})
	}
}
