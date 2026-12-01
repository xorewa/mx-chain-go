package drwa

import (
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Exercise routine unsuccessful user requests on both halves of the existing
// native processor fixture. The sender's shard charges the fee and advances
// the nonce; the metachain answers the call and returns any attached value.
func TestQualF3OrdinaryDRWARefusalAccounting(t *testing.T) {
	cases := []struct {
		name  string
		build func(*testing.T) *closingLeaseWorld
	}{
		{"registration incorrect issuing fee", func(t *testing.T) *closingLeaseWorld {
			r := sp238RegistrationNew(t, 999, nil)
			r.install()
			return r.w
		}},
		{"bootstrap intent attached value", func(t *testing.T) *closingLeaseWorld {
			r := sp238IntentNew(t, 1, nil)
			r.install()
			return r.w
		}},
		{"activation awaiting last shard", func(t *testing.T) *closingLeaseWorld {
			return sp238EntryNew(t, &sp238Entry{credited: 2}).r.w
		}},
		{"withdrawal attached value", func(t *testing.T) *closingLeaseWorld {
			r := sp238WithdrawalNew(t, 1, nil, nil)
			r.arm(4000000)
			return r.w
		}},
		{"authority installation already completed", func(t *testing.T) *closingLeaseWorld {
			e := sp238EntryNew(t, &sp238Entry{rawData: func(e *sp238Entry, _ []byte) []byte {
				return []byte(fmt.Sprintf("%s@%x@%x", ProgrammeAuthorityInstallFunctionName, e.token, qualRecordFrame(nil, nil)))
			}})
			r := e.r
			installation, err := NewProgrammeAuthorityInstallation((&sp238Installation{sp238Registration: r}).args())
			require.NoError(t, err)
			args := sp238DriversNew(t).drivers.args
			args.Installation = installation
			r.w.candidate.drivers, err = NewRegistrationDrivers(args)
			require.NoError(t, err)
			return r.w
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := c.build(t)
			require.Equal(t, core.ESDTSCAddress, w.tx.RcvAddr)
			source := lanetSourceRun(t, c.name, w, lanetSource(t, w), w.tx)
			require.NoError(t, source.err)
			require.Equal(t, vmcommon.Ok.String(), source.Code)
			require.Equal(t, source.SenderNonce[0]+1, source.SenderNonce[1])
			totalFee := lanetBig(t, source.TxFee)
			charged := new(big.Int).Sub(lanetBig(t, source.SenderBefore), lanetBig(t, source.SenderAfter))
			require.Equal(t, new(big.Int).Add(totalFee, w.tx.Value), charged)

			// The metachain owns the DRWA state; its whole root must remain
			// unchanged, independently of the source shard's fee and nonce.
			before, _ := qualSP224State(t, w.store.qualNativeStore)
			meta := lanetMetaRun(t, c.name, w)
			require.NoError(t, meta.err)
			require.Equal(t, vmcommon.UserError.String(), meta.Code)
			require.Equal(t, meta.SenderBefore, meta.SenderAfter)
			require.Equal(t, meta.SenderNonce[0], meta.SenderNonce[1])
			require.Equal(t, totalFee, new(big.Int).Add(lanetBig(t, source.Fees), lanetBig(t, meta.Fees)))
			returned := big.NewInt(0)
			for _, result := range meta.Handed {
				require.True(t, result.ToSender)
				require.Zero(t, result.GasLimit)
				returned.Add(returned, lanetBig(t, result.Value))
			}
			require.Equal(t, w.tx.Value, returned)
			after, _ := qualSP224State(t, w.store.qualNativeStore)
			require.Equal(t, before, after)
		})
	}
}
