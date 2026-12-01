package drwa

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

// Owner entry 133 item 8: valid operations sharing one OPEN intent are
// decided in canonical order. Use the real metachain processor on the
// miniblock's originals under one evaluated header to assert the exact
// return class, then execute the same ordering in the actual preprocessor
// in a fresh world to verify that it does not abort the miniblock.
func TestQualF1Item8CanonicalCancellationRegistration(t *testing.T) {
	for _, tc := range []struct {
		name        string
		cancelFirst bool
	}{
		{"cancellation first", true},
		{"registration first", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			build := func() *lanetBlock {
				return lanetBlockBuildSeeded(t, func(b *lanetBlock) {
					r, bw := b.r, b.bw
					c := &sp238Withdrawal{sp238Registration: r, scope: r.ctx.admission.scope}
					cancellation := []byte(IntentCancellationFunctionName + "@" + hexEncode(r.ctx.intentID) + "@" +
						hexEncode(c.signed(c.cancellationRequest(), "cancellation", 0, 950, 1040, r.keys["REGISTER_TOKEN_ADMISSION"], 0, 2, 4)))
					registration := lanetRegistrationData(r, nil)
					for n := uint64(0); n < 2; n++ {
						if (n == 0) == tc.cancelFirst {
							tx, receipt, hash := bw.sign(cancellation, big.NewInt(0), 60000000, n, false)
							b.entries = append(b.entries, lanetBlockEntry{"cancel", tx, receipt, hash})
						} else {
							tx, receipt, hash := bw.sign(registration, big.NewInt(1000), 60000000, n, false)
							b.entries = append(b.entries, lanetBlockEntry{"register", tx, receipt, hash})
						}
					}
				}, nil, func(r *sp238Registration, accounts state.AccountsAdapter) {
					sp238Put(t, accounts, []byte(genesisPlaneKey), append(append([]byte("NORMAL"), make([]byte, 8)...), make([]byte, 32)...))
				}, func(r *sp238Registration) {
					op, err := r.w.candidate.ingress.IntentCancellationOperation(3000000, 100)
					require.NoError(t, err)
					r.w.candidate.operations = &leaseOperations{run: map[string]LeaseOperation{IntentCancellationFunctionName: op}}
				})
			}
			assertWinner := func(b *lanetBlock) {
				r := b.r
				codec, err := newRegistrationRecords(r.w.store, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
				require.NoError(t, err)
				intent, err := codec.intent(r.ctx.intentID)
				require.NoError(t, err)
				require.NotNil(t, intent)
				if tc.cancelFirst {
					require.Equal(t, qualRecordFrame(r.ctx.intentBody, []byte("CANCELLED"), nil), r.stored())
					require.Empty(t, intent.tokenID)
					require.Zero(t, r.count(), "no token registration")
					require.Empty(t, r.w.candidate.view.added, "no new member in the registration view")
					return
				}
				token := intent.tokenID
				require.True(t, vmcommon.ValidateToken(token))
				require.Equal(t, qualRecordFrame(r.ctx.intentBody, []byte("CONSUMED"), token), r.stored())
				require.EqualValues(t, 1, r.count())
				require.Equal(t, []byte{1}, r.system(append([]byte(registryMemberKeyPrefix), token...)))
				associated, manager, err := codec.registeredToken(token)
				require.NoError(t, err)
				require.Equal(t, r.ctx.intentBody, associated.encoded)
				require.Equal(t, ReservedManagerAddress(), manager)
				require.Equal(t, qualRecordFrame(token, r.ctx.intentID, []byte("BootstrapDeny")), r.system(append([]byte(registrationActivationPrefix), token...)))
			}

			b := build()
			require.Equal(t, "OPEN", b.r.status())
			require.Zero(t, b.r.count())
			meta := lanetMetaOf(t, b.bw.w)
			first, err := meta.process(b.entries[0].tx, b.entries[0].receipt)
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, first)
			assertWinner(b)
			before := b.r.stored()
			second, err := meta.process(b.entries[1].tx, b.entries[1].receipt)
			require.NoError(t, err, "ordinary denial, not fatal processor error")
			require.Equal(t, vmcommon.UserError, second)
			require.Equal(t, before, b.r.stored(), "losing operation must not change the intent")
			assertWinner(b)

			block := build()
			result := block.run(t, 1)
			require.Empty(t, result.Err)
			require.False(t, result.IsDRWA)
			require.Equal(t, 2, result.Index, "whole miniblock executed")
			require.Equal(t, "successor (transferOwnership executed)", result.AAAOwner)
			assertWinner(block)
		})
	}
}
