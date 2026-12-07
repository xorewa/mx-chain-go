package drwa

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/stretchr/testify/require"
)

// Entry 264: detached synthetic codec specimens only. No protected record
// is stored, no effect is executed and no native membership is asserted.
func TestQualR24SP281CPhysicalCodecRoundtrip(t *testing.T) {
	hasher := blake2b.NewBlake2b()
	codec := &registrationRecords{hasher: hasher, marshaller: &marshal.GogoProtoMarshalizer{}, maxBytes: 4096}
	digest := func(s string) []byte { return hasher.Compute("synthetic-codec-only/" + s) }
	domain := digest("domain")
	limits := directFTRecordLimits{recordBytes: 4096, amountBytes: 16}
	for _, mode := range []struct {
		name             string
		guarded, relayed bool
	}{{"plain", false, false}, {"guarded", true, false}, {"relayed", false, true}, {"both", true, true}} {
		t.Run(mode.name, func(t *testing.T) {
			sender, receiver := bytes.Repeat([]byte{0x41}, 32), bytes.Repeat([]byte{0x42}, 32)
			original := digest("ordinary transaction label")
			roles := nativeValidation.NativeOriginalSourceFacts{OriginalHash: original, SourceShard: 0, Sender: sender,
				FeePayer: sender, Guarded: mode.guarded, Relayed: mode.relayed}
			if mode.guarded {
				roles.Guardian = bytes.Repeat([]byte{0x43}, 32)
			}
			if mode.relayed {
				roles.Relayer = bytes.Repeat([]byte{0x44}, 32)
				roles.FeePayer = roles.Relayer
			}
			r := &directFTSourceRecord{
				identity: valueEffectIdentity{class: directFTKind, token: []byte("FIXTURE-abcdef")}, roles: roles,
				origin: SourceReceiptCoordinates{Shard: 0, Epoch: 1, Nonce: 2, Round: 3}, destination: receiver,
				cebEpoch: 4, quantity: big.NewInt(5), nativePayloadDigest: digest("payload"),
				priceIdentity: digest("price"), receiptIdentity: original, destinationGas: 6,
				successGas: 7, refundGas: 8, completionGas: 9,
			}
			raw, identity, err := encodeDirectFTSourceRecord(codec, domain, r, limits)
			require.NoError(t, err)
			require.NotEmpty(t, raw)
			got, err := decodeDirectFTSourceRecord(codec, domain, raw, limits)
			require.NoError(t, err)
			require.Equal(t, identity, got.identity)
			require.Equal(t, roles.SourceShard, got.roles.SourceShard)
			require.Equal(t, roles.Guarded, got.roles.Guarded)
			require.Equal(t, roles.Relayed, got.roles.Relayed)
			require.True(t, bytes.Equal(roles.OriginalHash, got.roles.OriginalHash))
			require.True(t, bytes.Equal(roles.Sender, got.roles.Sender))
			require.True(t, bytes.Equal(roles.FeePayer, got.roles.FeePayer))
			require.True(t, bytes.Equal(roles.Guardian, got.roles.Guardian))
			require.True(t, bytes.Equal(roles.Relayer, got.roles.Relayer))
			require.Equal(t, r.origin, got.origin)
			require.Equal(t, receiver, got.destination)
			require.Equal(t, r.cebEpoch, got.cebEpoch)
			require.Equal(t, r.quantity, got.quantity)
			require.Equal(t, r.nativePayloadDigest, got.nativePayloadDigest)
			require.Equal(t, r.priceIdentity, got.priceIdentity)
			require.Equal(t, r.receiptIdentity, got.receiptIdentity)
			require.Equal(t, []uint64{6, 7, 8, 9}, []uint64{got.destinationGas, got.successGas, got.refundGas, got.completionGas})
			again, againID, err := encodeDirectFTSourceRecord(codec, domain, got, limits)
			require.NoError(t, err)
			require.Equal(t, raw, again)
			require.Equal(t, identity, againID)
			if mode.name == "plain" {
				// Unavailable or inconsistent ordinary codec inputs must
				// provide neither a body nor a derived identity.
				for _, change := range []func(*directFTSourceRecord){
					func(x *directFTSourceRecord) { x.quantity = new(big.Int) },
					func(x *directFTSourceRecord) { x.roles.Guarded = true },
					func(x *directFTSourceRecord) { x.roles.FeePayer = nil },
				} {
					bad := *r
					change(&bad)
					body, id, e := encodeDirectFTSourceRecord(codec, domain, &bad, limits)
					require.Error(t, e)
					require.Nil(t, body)
					require.Empty(t, id.class)
				}
				parsed, e := decodeDirectFTSourceRecord(codec, digest("other fixture domain"), raw, limits)
				require.Error(t, e)
				require.Nil(t, parsed)
				// Each real serialization call may report storage/codec
				// availability failure. No partial encoding may escape.
				cause := errors.New("synthetic serializer unavailable")
				counter := &f2CovMarshalFault{Marshalizer: codec.marshaller, err: cause}
				copyCodec := *codec
				copyCodec.marshaller = counter
				_, _, e = encodeDirectFTSourceRecord(&copyCodec, domain, r, limits)
				require.NoError(t, e)
				require.Positive(t, counter.calls)
				for at := 1; at <= counter.calls; at++ {
					copyCodec.marshaller = &f2CovMarshalFault{Marshalizer: codec.marshaller, failAt: at, err: cause}
					partial, id, e := encodeDirectFTSourceRecord(&copyCodec, domain, r, limits)
					require.Error(t, e)
					require.Nil(t, partial)
					require.Empty(t, id.class)
				}
				counter = &f2CovMarshalFault{Marshalizer: codec.marshaller, err: cause}
				copyCodec.marshaller = counter
				_, e = decodeDirectFTSourceRecord(&copyCodec, domain, raw, limits)
				require.NoError(t, e)
				require.Positive(t, counter.calls)
				for at := 1; at <= counter.calls; at++ {
					copyCodec.marshaller = &f2CovMarshalFault{Marshalizer: codec.marshaller, failAt: at, err: cause}
					parsed, e := decodeDirectFTSourceRecord(&copyCodec, domain, raw, limits)
					require.Error(t, e)
					require.Nil(t, parsed)
				}
			}
			// Serialization limits are byte limits, not permission to write.
			// Small record bounds fail without producing any partial record.
			for _, bound := range []int{16, 32, 64, 96, 128, 192, 256, 384, 512} {
				max := directFTRecordLimits{recordBytes: bound, amountBytes: 16}
				if bound >= len(raw) {
					continue
				}
				partial, id, e := encodeDirectFTSourceRecord(codec, domain, r, max)
				require.Error(t, e)
				require.Nil(t, partial)
				require.Empty(t, id.class)
				parsed, e := decodeDirectFTSourceRecord(codec, domain, raw, max)
				require.Error(t, e)
				require.Nil(t, parsed)
			}
		})
	}
}
