package drwa

import (
	"encoding/binary"
	"errors"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// S5/P08 v3: Architecture L2415-2460 explicitly initializes zero
// SupplyState only at the supply origin and, for preserve-and-close,
// PositionTrackingState on every execution shard. These records precede
// readiness; initialization by itself does not implement a canonical ACK.
// Root and resource providers here are the existing synthetic fixtures.
type sp217InitializationState struct {
	supply, position bool
}

func sp217InitializationNext(s, required sp217InitializationState, resources bool) (sp217InitializationState, bool) {
	// A shard without required local records has no initialization work.
	if required == (sp217InitializationState{}) {
		return s, true
	}
	// Exactly one initialization, with resources; never reset an existing
	// initialized record.
	if s != (sp217InitializationState{}) || !resources {
		return s, false
	}
	return required, true
}

func TestQualSP217SetupInitializationModelV3(t *testing.T) {
	for _, family := range []core.ESDTType{core.Fungible, core.NonFungibleV2, core.SemiFungible, core.MetaFungible, core.DynamicNFT, core.DynamicSFT, core.DynamicMeta} {
		for _, origin := range []bool{false, true} {
			for _, preserve := range []bool{false, true} {
				required := sp217InitializationState{supply: origin, position: preserve}
				states := []sp217InitializationState{{}}
				if required != (sp217InitializationState{}) {
					states = append(states, required)
				}
				for _, state := range states {
					for _, resources := range []bool{false, true} {
						t.Run(fmt.Sprintf("%s/origin=%t/preserve=%t/initialized=%t/resources=%t", family, origin, preserve, state != (sp217InitializationState{}), resources), func(t *testing.T) {
							f, init, host := qualSetupNew(t, uint32(family), preserve, origin)
							store := f.x.f.store
							sk, pk := qualSetupKeys()
							check := func(s sp217InitializationState) {
								if s.supply {
									var nonceRoot []byte
									if family != core.Fungible {
										nonceRoot = qualSetupRoot()
									}
									// Exact initial zero quantities, nonce,
									// origin and family in the local encoding.
									require.Equal(t, qualRecordFrame([]byte{0, 0, 0, 1}, []byte("TOKEN-abcdef"),
										binary.BigEndian.AppendUint32(nil, uint32(family)), f.h.fields.supplyOrigin,
										binary.BigEndian.AppendUint32(nil, f.h.fields.supplyOriginShard),
										nil, nil, nonceRoot, make([]byte, 8)), qualActivationValue(t, store, sk))
								} else {
									require.Empty(t, qualActivationValue(t, store, sk))
								}
								if s.position {
									require.Equal(t, qualRecordFrame([]byte{0, 0, 0, 1}, []byte("TOKEN-abcdef"),
										binary.BigEndian.AppendUint32(nil, uint32(family)), []byte{1},
										qualSetupRoot(), nil, make([]byte, 8)), qualActivationValue(t, store, pk))
								} else {
									require.Empty(t, qualActivationValue(t, store, pk))
								}
								require.Equal(t, qualRecordFrame([]byte("TOKEN-abcdef"), binary.BigEndian.AppendUint64(nil, 1), []byte("SETUP")),
									qualActivationValue(t, store, append([]byte(lifecycleRecordPrefix), qualRecordFrame([]byte("TOKEN-abcdef"))...)))
							}
							apply := func(available bool) error {
								host.reserveError = nil
								if !available {
									host.reserveError = errors.New("synthetic initialization resource unavailable")
								}
								return qualSetupExecute(f, init)
							}

							check(sp217InitializationState{})
							if state != (sp217InitializationState{}) {
								require.NoError(t, apply(true))
							}
							check(state)
							root, err := store.RootHash()
							require.NoError(t, err)
							journal := store.JournalLen()
							next, admitted := sp217InitializationNext(state, required, resources)
							err = apply(resources)
							if admitted {
								require.NoError(t, err)
							} else {
								require.Error(t, err)
								after, e := store.RootHash()
								require.NoError(t, e)
								require.Equal(t, root, after)
								require.Equal(t, journal, store.JournalLen())
							}
							check(next)

							// Every unfinished local initialization can
							// reach its required record set in one lawful
							// step when the resource prerequisite is met.
							if next != required {
								progress, ok := sp217InitializationNext(next, required, true)
								require.True(t, ok)
								require.Equal(t, required, progress)
								require.NoError(t, apply(true))
								check(progress)
							}
						})
					}
				}
			}
		}
	}
}
