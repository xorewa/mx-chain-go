package drwa

import (
	"errors"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type f4DestinationFactors struct {
	marked      bool
	epoch       uint64
	eligibility holderEligibilityFact
	crime       holderFinancialCrimeFact
	err         error
}

func (f *f4DestinationFactors) CurrentDestinationHolderFactors(_, _ []byte, _ uint64) (bool, uint64, *holderEligibilityFact, *holderFinancialCrimeFact, error) {
	return f.marked, f.epoch, &f.eligibility, &f.crime, f.err
}
func (f *f4DestinationFactors) IsInterfaceNil() bool { return f == nil }

// Real evaluated native header and current CEB reader across each local
// shard; typed holder-head reader remains test-only. No native cross-shard
// delivery, refund or canonicality is inferred from this fixture.
func TestQualF4SP243DestinationHeaderFactors(t *testing.T) {
	for shard := uint32(0); shard < 3; shard++ {
		for _, mode := range []string{"current", "expired", "withdrawn", "wrong holder", "old control", "uncleared", "missing marked", "read error", "lag", "wrong shard", "sealed", "no reader", "no header", "source header", "foreign same shard header", "stale header"} {
			t.Run(mode, func(t *testing.T) {
				lifecycle := "OPEN"
				if mode == "sealed" {
					lifecycle = "SETUP_SEALED"
				}
				w := sp241SNewOn(t, shard, "burn-and-retire", lifecycle)
				header := w.n.context
				at, err := header.Milliseconds()
				require.NoError(t, err)
				require.Positive(t, uint64(at))
				expected := holderFactorIdentity{token: []byte(sp238SToken), holder: w.holder, cebEpoch: 1, holderControlEpoch: 3}
				facts := &f4DestinationFactors{marked: true, epoch: 3,
					eligibility: holderEligibilityFact{identity: expected, canonicalFinal: true, mayHold: true, mayReceive: true, validUntil: uint64(at)},
					crime:       holderFinancialCrimeFact{identity: expected, canonicalFinal: true, cleared: true, clearanceValidUntil: uint64(at)}}
				var source destinationHolderFactSource = facts
				recipient, epoch := w.holder, uint64(1)
				switch mode {
				case "expired":
					facts.eligibility.validUntil--
				case "withdrawn":
					facts.eligibility.mayReceive = false
				case "wrong holder":
					facts.eligibility.identity.holder = sp241SHolder(t, (shard+1)%3)
				case "old control":
					facts.epoch++
				case "uncleared":
					facts.crime.cleared = false
				case "missing marked":
					facts.marked = false
				case "read error":
					facts.err = errors.New("fixture unavailable head")
				case "lag":
					epoch++
				case "wrong shard":
					recipient = sp241SHolder(t, (shard+1)%3)
				case "no reader":
					source = nil
				case "no header":
					header = nil
				case "source header", "foreign same shard header":
					sourceShard := shard
					if mode == "source header" {
						sourceShard = (shard + 1) % 3
					}
					foreign, _ := qualT42Hook(t, w.n.store, sourceShard, true)
					var end func()
					header, end = qualT42Install(t, foreign, sourceShard, uint64(at))
					defer end()
				case "stale header":
					require.NoError(t, w.n.hook.SetCurrentHeader(qualT42Header(shard, uint64(at))))
				}
				root, journal := w.n.root(), w.n.store.JournalLen()
				err = w.n.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
					return nil, checkOwnedDestinationHolderFactors(op, w.n.reader, header, expected.token, epoch,
						w.ceb.hash, w.ceb.commitment(t), recipient, source)
				})
				if mode == "current" {
					require.NoError(t, err)
				} else {
					require.Error(t, err)
				}
				require.Equal(t, root, w.n.root())
				require.Equal(t, journal, w.n.store.JournalLen())
			})
		}
	}
}
