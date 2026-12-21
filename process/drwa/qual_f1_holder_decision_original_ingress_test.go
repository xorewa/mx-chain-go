package drwa

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"testing"

	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// Only the existing positive inert format vectors are parsed. The proof-shape
// specimen is not authority, the call data is not an authenticated original,
// and no native execution, signature verification or admission is performed.
func TestQualF1HolderDecisionOriginalCanonicalArguments(t *testing.T) {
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

	root, journal := qualSP224State(t, w.n.store)
	count := 0
	for _, v := range vectors {
		if v.Kind != "certificate_body" || v.Expected["refuse"] != nil {
			continue
		}
		var role string
		require.NoError(t, json.Unmarshal(v.Expected["role"], &role))
		name, class := NativeHolderEligibilityFunction, HolderEligibilityDecision
		if role == scopedFCA {
			name, class = NativeHolderFinancialCrimeFunction, HolderFinancialCrimeDecision
		} else {
			require.Equal(t, scopedCDA, role)
		}
		context := f2HolderContext(base, v.Context)
		body := f2HolderVectorHex(t, context["certified_body"])
		call := &nativeTx.Transaction{
			SndAddr: w.holder, RcvAddr: w.holder, Value: new(big.Int),
			Data: []byte(name + "@" + hex.EncodeToString(body) + "@" + hex.EncodeToString(outer)),
		}
		require.True(t, o.SelectHolderDecisionOriginal(call))
		record, err := o.parseHolderDecisionOriginal(call)
		require.NoError(t, err)
		require.Equal(t, name, record.name)
		require.Equal(t, class, record.class)
		require.Equal(t, body, record.body)
		require.Equal(t, outer, record.certificates)
		_, gotEpoch, _, gotRound, err := record.header.ExecutionCoordinates()
		require.NoError(t, err)
		require.Equal(t, epoch, gotEpoch)
		require.Equal(t, round, gotRound)

		// Owner 181 selects the plain same-shard experimental original.
		// The other carrier forms have not been selected for this writer.
		// Check the ordinary route-shape refusal only: these documents
		// are inert and never reach signature or native execution.
		// EMSEL: those forms are not selected at all, so they keep the
		// upstream built-in path and its public refusal; the parser still
		// refuses them on its own.
		remote := *call
		remote.SndAddr = sp241SHolder(t, (w.n.shard+1)%3)
		require.False(t, o.SelectHolderDecisionOriginal(&remote))
		_, err = o.parseHolderDecisionOriginal(&remote)
		require.ErrorIs(t, err, ErrHolderDecisionAdmission)
		relay := *call
		relay.RelayerAddr = sp241SHolder(t, w.n.shard)
		require.False(t, o.SelectHolderDecisionOriginal(&relay))
		_, err = o.parseHolderDecisionOriginal(&relay)
		require.ErrorIs(t, err, ErrHolderDecisionAdmission)
		count++
	}
	require.Equal(t, 6, count)
	after, at := qualSP224State(t, w.n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
}
