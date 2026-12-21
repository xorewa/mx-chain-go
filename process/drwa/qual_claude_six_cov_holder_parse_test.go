package drwa

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"testing"

	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// covSixRemappedCoordinator keeps the node's own shard but places one address
// in another shard: a holder-admission coordinator that disagrees with the
// setup coordinator about where an account lives.
type covSixRemappedCoordinator struct {
	vmcommon.Coordinator
	address []byte
	shard   uint32
}

func (c *covSixRemappedCoordinator) ComputeId(address []byte) uint32 {
	if bytes.Equal(address, c.address) {
		return c.shard
	}
	return c.Coordinator.ComputeId(address)
}

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// The holder-decision parser checks sender and receiver against the holder
// admission's own shard, independently of the selector, which uses the setup
// owner's coordinator. A same-shard original parses; a cross-shard original is
// not selected and is refused; and when the holder admission places the
// sender or the receiver in another shard, the parser refuses the original
// even though the selector admitted it.
func TestQualClaudeSixHolderDecisionParseChecksTheHolderAdmissionShard(t *testing.T) {
	w := sp241SNew(t, "preserve-and-close", "OPEN")
	container := builtInFunctions.NewBuiltInFunctionContainer()
	require.NoError(t, InstallNativeHolderDecisionOriginals(container, w.setup, w.a))
	header, err := w.setup.source.EvaluatedHeaderTimeContext()
	require.NoError(t, err)
	_, epoch, _, round, err := header.ExecutionCoordinates()
	require.NoError(t, err)
	o := &NativeDirectHolderOwner{args: ArgsNativeDirectHolderOwner{
		Setup: w.setup, Holder: w.a, NativeContainer: container,
		Source:     nativeValidation.NativeValidationSource{ArgsParser: smartContract.NewArgumentParser()},
		EnforcedAt: func(e uint32, r uint64) bool { return e == epoch && r == round },
	}}
	base, vectors := f2HolderVectors(t)
	var shape []byte
	for _, v := range vectors {
		if v.Kind == "proof_shape" && v.Name == "certificate-proof-shape-only" {
			shape, err = hex.DecodeString(v.Hex)
			require.NoError(t, err)
		}
	}
	require.Len(t, shape, 310)
	outer, err := w.a.codec.frame(shape)
	require.NoError(t, err)
	var call *nativeTx.Transaction
	var body []byte
	for _, v := range vectors {
		if v.Kind != "certificate_body" || v.Expected["refuse"] != nil {
			continue
		}
		var role string
		require.NoError(t, json.Unmarshal(v.Expected["role"], &role))
		if role != scopedCDA {
			continue
		}
		body = f2HolderVectorHex(t, f2HolderContext(base, v.Context)["certified_body"])
		call = &nativeTx.Transaction{SndAddr: w.holder, RcvAddr: w.holder, Value: new(big.Int),
			Data: []byte(NativeHolderEligibilityFunction + "@" + hex.EncodeToString(body) + "@" + hex.EncodeToString(outer))}
		break
	}
	require.NotNil(t, call)

	root, journal := qualSP224State(t, w.n.store)
	require.True(t, o.SelectHolderDecisionOriginal(call))
	record, err := o.parseHolderDecisionOriginal(call)
	require.NoError(t, err, "a same-shard original is parsed")
	require.Equal(t, NativeHolderEligibilityFunction, record.name)
	require.Equal(t, HolderEligibilityDecision, record.class)
	require.Equal(t, body, record.body)

	remote := *call
	remote.SndAddr = sp241SHolder(t, (w.n.shard+1)%3)
	require.False(t, o.SelectHolderDecisionOriginal(&remote))
	_, err = o.parseHolderDecisionOriginal(&remote)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission, "a cross-shard original is refused")

	selected := w.a.args.Coordinator
	defer func() { w.a.args.Coordinator = selected }()
	foreign := (w.n.shard + 1) % 3
	for name, address := range map[string][]byte{"sender": call.SndAddr, "receiver": call.RcvAddr} {
		t.Run(name, func(t *testing.T) {
			w.a.args.Coordinator = &covSixRemappedCoordinator{Coordinator: selected, address: address, shard: foreign}
			defer func() { w.a.args.Coordinator = selected }()
			require.Equal(t, selected.SelfId(), w.a.args.Coordinator.SelfId())
			require.True(t, o.SelectHolderDecisionOriginal(call), "the setup coordinator still selects it")
			parsed, parseErr := o.parseHolderDecisionOriginal(call)
			require.ErrorIs(t, parseErr, ErrHolderDecisionAdmission)
			require.Empty(t, parsed.name)
		})
	}
	w.a.args.Coordinator = selected
	_, err = o.parseHolderDecisionOriginal(call)
	require.NoError(t, err, "restoring the holder admission's coordinator restores the parse")
	after, at := qualSP224State(t, w.n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
}
