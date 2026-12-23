package drwa

import (
	"bytes"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmdata "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// C17 R58: an envelope-named result whose arguments, gated-direct context or
// source origin are not the one canonical shape is not a recipient envelope.
// It is left to ordinary processing (not selected, no record, no error), as a
// different name is; only a missing selector wiring is this node's fault.
func TestC17R58RecipientEnvelopeRefusesNonCanonicalArgumentsContextAndOrigin(t *testing.T) {
	coord, err := sharding.NewMultiShardCoordinator(3, 2)
	require.NoError(t, err)
	address := func(shard uint32) []byte {
		for i := 1; i < 256; i++ {
			a := bytes.Repeat([]byte{1}, len(core.SystemAccountAddress))
			a[len(a)-1] = byte(i)
			if coord.ComputeId(a) == shard && !core.IsSmartContractAddress(a) {
				return a
			}
		}
		t.Fatal("address not found")
		return nil
	}
	source, destination := address(1), address(2)
	hasher := blake2b.NewBlake2b()
	codec := &registrationRecords{marshaller: &marshal.GogoProtoMarshalizer{}, hasher: hasher, maxBytes: 8192}
	parser := smartContract.NewArgumentParser()
	original, mini := hasher.Compute("c17 original"), hasher.Compute("c17 mini")
	frame := func(fields ...[]byte) []byte {
		b, e := codec.frameBatch(true, fields...)
		require.NoError(t, e)
		return b
	}
	originFields := func() [][]byte {
		return [][]byte{directFTU32(1), directFTU32(9), certificateNumber(17), certificateNumber(21), original, certificateNumber(0)}
	}
	token, quantity := []byte("TOKEN-abcdef"), []byte{5}
	contextFields := func(origin []byte) [][]byte {
		return [][]byte{[]byte(directFTContextTag), directFTU32(1), hasher.Compute("c17 effect"), []byte(directFTKind), origin,
			token, directFTU32(uint32(core.Fungible)), certificateNumber(0), quantity, nil, source, destination,
			certificateNumber(4), []byte("gated-direct"), nil, hasher.Compute("c17 price"),
			certificateNumber(100), certificateNumber(10), certificateNumber(10), certificateNumber(10), nil}
	}
	payload := []byte(fmt.Sprintf("ESDTTransfer@%x@%x", token, quantity))
	result := func(data []byte) *smartContractResult.SmartContractResult {
		return &smartContractResult.SmartContractResult{SndAddr: source, RcvAddr: destination, Value: big.NewInt(0),
			Data: data, PrevTxHash: original, OriginalTxHash: original, CallType: vmdata.DirectCall}
	}
	envelopeData := func(context []byte) []byte {
		return []byte(fmt.Sprintf("%s@%x", recipientEnvelopeKind, frame([]byte(recipientEnvelopeTag), directFTU32(1), payload, context, nil)))
	}
	projection := map[string]recipientEnvelopeOrigin{string(mini): {producer: 1, epoch: 9, nonce: 17, round: 21}}
	classified := func(got []byte) (bool, error) {
		require.Equal(t, token, got)
		return true, nil
	}
	selectIt := func(scr *smartContractResult.SmartContractResult) (bool, *recipientEnvelopeSelection, error) {
		return selectRecipientEnvelope(scr, mini, projection, codec, parser, coord, classified)
	}

	// Control: the canonical envelope is selected with its source coordinates.
	selected, record, err := selectIt(result(envelopeData(frame(contextFields(frame(originFields()...))...))))
	require.NoError(t, err)
	require.True(t, selected)
	require.Empty(t, record.pendingReason)
	require.Equal(t, uint32(1), record.sourceShard)
	require.Equal(t, uint64(4), record.cebEpoch)
	require.Equal(t, 0, record.quantity.Cmp(big.NewInt(5)))

	cases := map[string][]byte{
		"no argument":        []byte(recipientEnvelopeKind),
		"two arguments":      []byte(fmt.Sprintf("%s@%x@%x", recipientEnvelopeKind, []byte{1}, []byte{2})),
		"undecodable hex":    []byte(recipientEnvelopeKind + "@zz"),
		"unframed context":   envelopeData([]byte("not a frame batch")),
		"unframed origin":    envelopeData(frame(contextFields([]byte("not a frame batch"))...)),
		"context of 20 only": envelopeData(frame(contextFields(frame(originFields()...))[:20]...)),
	}
	contextMutations := map[string]func([][]byte){
		"context tag":          func(c [][]byte) { c[0] = []byte("OTHER-CONTEXT") },
		"context version":      func(c [][]byte) { c[1] = directFTU32(2) },
		"short effect":         func(c [][]byte) { c[2] = []byte("short effect") },
		"other kind":           func(c [][]byte) { c[3] = []byte("other-kind") },
		"invalid token":        func(c [][]byte) { c[5] = []byte("not a token") },
		"non-fungible token":   func(c [][]byte) { c[6] = directFTU32(uint32(core.NonFungible)) },
		"nonzero nonce":        func(c [][]byte) { c[7] = certificateNumber(1) },
		"empty quantity":       func(c [][]byte) { c[8] = nil },
		"leading zero amount":  func(c [][]byte) { c[8] = []byte{0, 5} },
		"field nine present":   func(c [][]byte) { c[9] = []byte{1} },
		"short source":         func(c [][]byte) { c[10] = c[10][1:] },
		"short destination":    func(c [][]byte) { c[11] = c[11][1:] },
		"short CEB epoch":      func(c [][]byte) { c[12] = directFTU32(4) },
		"zero CEB epoch":       func(c [][]byte) { c[12] = certificateNumber(0) },
		"not gated-direct":     func(c [][]byte) { c[13] = []byte("ungated-direct") },
		"field fourteen":       func(c [][]byte) { c[14] = []byte{1} },
		"short price":          func(c [][]byte) { c[15] = []byte("short price") },
		"short gas sixteen":    func(c [][]byte) { c[16] = directFTU32(100) },
		"short gas seventeen":  func(c [][]byte) { c[17] = directFTU32(10) },
		"short gas eighteen":   func(c [][]byte) { c[18] = directFTU32(10) },
		"short gas nineteen":   func(c [][]byte) { c[19] = directFTU32(10) },
		"field twenty present": func(c [][]byte) { c[20] = []byte{1} },
	}
	for name, mutate := range contextMutations {
		fields := contextFields(frame(originFields()...))
		mutate(fields)
		cases["context "+name] = envelopeData(frame(fields...))
	}
	originMutations := map[string]func([][]byte){
		"short shard":     func(o [][]byte) { o[0] = []byte{0, 1} },
		"short epoch":     func(o [][]byte) { o[1] = []byte{9} },
		"short nonce":     func(o [][]byte) { o[2] = directFTU32(17) },
		"short round":     func(o [][]byte) { o[3] = directFTU32(21) },
		"short original":  func(o [][]byte) { o[4] = []byte("short original") },
		"nonzero trailer": func(o [][]byte) { o[5] = certificateNumber(1) },
	}
	for name, mutate := range originMutations {
		fields := originFields()
		mutate(fields)
		cases["origin "+name] = envelopeData(frame(contextFields(frame(fields...))...))
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			selected, record, err := selectIt(result(data))
			require.NoError(t, err)
			require.False(t, selected, "a non-canonical envelope is left to ordinary processing")
			require.Nil(t, record)
		})
	}

	for name, call := range map[string]func() (bool, *recipientEnvelopeSelection, error){
		"no result": func() (bool, *recipientEnvelopeSelection, error) {
			return selectRecipientEnvelope(nil, mini, projection, codec, parser, coord, classified)
		},
		"no codec": func() (bool, *recipientEnvelopeSelection, error) {
			return selectRecipientEnvelope(result(nil), mini, projection, nil, parser, coord, classified)
		},
		"no parser": func() (bool, *recipientEnvelopeSelection, error) {
			return selectRecipientEnvelope(result(nil), mini, projection, codec, nil, coord, classified)
		},
		"no coordinator": func() (bool, *recipientEnvelopeSelection, error) {
			return selectRecipientEnvelope(result(nil), mini, projection, codec, parser, nil, classified)
		},
		"no classifier": func() (bool, *recipientEnvelopeSelection, error) {
			return selectRecipientEnvelope(result(nil), mini, projection, codec, parser, coord, nil)
		},
	} {
		t.Run(name+" is this node's wiring", func(t *testing.T) {
			selected, record, err := call()
			require.False(t, selected)
			require.Nil(t, record)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
			require.Contains(t, err.Error(), "recipient envelope selection")
		})
	}
}
