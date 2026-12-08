package headertime

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	epochs "github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
)

func TestQualRev17TypedLeasePanicCleanup(t *testing.T) {
	for _, stage := range []string{"validation", "activation", "conversion"} {
		t.Run(stage, func(t *testing.T) {
			flags := epochs.NewEnableEpochsHandlerStub()
			armed, checks := false, 0
			sentinel := errors.New("synthetic typed lease dependency panic")
			flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool {
				if armed {
					checks++
					if stage == "activation" || stage == "conversion" && checks == 2 {
						panic(sentinel)
					}
				}
				return flag == common.SupernovaFlag
			}
			clock, err := NewEvaluatedHeaderTime(flags, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b())
			require.NoError(t, err)
			acquired, released := 0, 0
			ctx, err := clock.BeginBound(&block.HeaderV3{Epoch: 10, TimestampMs: 1234567}, func() (func(), error) {
				acquired++
				return func() { released++ }, nil
			}, func() error {
				if armed && stage == "validation" {
					panic(sentinel)
				}
				return nil
			})
			require.NoError(t, err)
			armed = true
			require.PanicsWithValue(t, sentinel, func() { _, _, _, _ = ctx.Lease() })
			require.Equal(t, 1, acquired)
			require.Equal(t, 1, released)
			require.True(t, clock.mut.TryLock(), "clock read lock must be released")
			clock.mut.Unlock()

			armed = false
			ms, epoch, release, err := ctx.Lease()
			require.NoError(t, err)
			require.EqualValues(t, 1234567, ms)
			require.EqualValues(t, 10, epoch)
			require.Equal(t, 2, acquired)
			require.Equal(t, 1, released, "successful lease transfers ownership")
			require.False(t, clock.mut.TryLock(), "lease must retain the clock read lock")
			release()
			require.Equal(t, 2, released)
			require.True(t, clock.mut.TryLock())
			clock.mut.Unlock()
		})
	}
}
