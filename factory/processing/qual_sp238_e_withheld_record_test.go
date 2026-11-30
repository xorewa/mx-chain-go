package processing

import (
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/testscommon/drwaBuilders"
)

// DEFECTS 76, RegistryDelta: the record of the native creator's WITHHELD
// results, as the real native creator produces them for each family, with
// the longest ticker (10: a 17-character token), on the factory-built
// metachain. The world is qualSP238RegisteringWith's, with the ticker SET;
// the registration is sent as qualSP238ERegisterByTransaction sends it.

func qualSP238ERegisteringWithTicker(t *testing.T, family string, ticker []byte) *qualSP238Registering {
	t.Helper()
	r := &qualSP238Registering{t: t, ticker: ticker}
	// SET (inputs no product code sets, beyond the lease world's own): the
	// bootstrap intent's price.
	r.w = qualSP238HLeaseNew(t, qualSP225GenesisStoreBudget(t, 100, 1<<20, 50), func(pcf *processComponentsFactory) {
		pcf.drwaRegistrationIngressInputs.intentGas = 5_000_000
	})
	w := r.w
	pcf := w.node.pcf
	// The native token flags are the lease world's: ONE handler, the one the
	// node and its ESDT contract were built with, read by the factory's
	// family support as well. This world sets none beside it.
	// SET: the deployment identity, opened as the identity owner's tests open
	// it (the product opens it in the factory's Create).
	identity := qualA77Identity(t)
	unit, err := pcf.drwaIdentityOwner.open(filepath.Join(t.TempDir(), "chain-specific"), qualA77IdentityParameters(), identity, qualA77IdentityFresh(identity))
	require.NoError(t, err)
	t.Cleanup(func() { _ = unit.Close() })
	qualSP238RegisteringOn(t, r, identity.Domain(), family, true)
	_, err = w.node.user.Commit()
	require.NoError(t, err)
	require.NoError(t, w.node.owner.BeginExecution())

	// SET: the metachain block in execution, opened on the import owner and
	// installed in the hook as the block processor does; an epoch and round
	// in which the node enforces DRWA.
	header := &block.MetaBlockV3{Nonce: 50, Round: 500, Epoch: 12, TimestampMs: qualSP238BlockTime, ChainID: []byte("inert-chain")}
	raw, err := w.source.ProtoMarshalizer.Marshal(header)
	require.NoError(t, err)
	require.NoError(t, w.owners.BeginBlock(header, w.source.Hasher.Compute(string(raw))))
	_, _, err = qualSP224Evaluate(t, w.node.hook, header)
	require.NoError(t, err)
	return r
}

func qualSP238EWithheldRecordOf(t *testing.T, family string, ticker []byte) (string, []byte) {
	t.Helper()
	r := qualSP238ERegisteringWithTicker(t, family, ticker)
	last, err, seen := r.send(0, r.intentCall())
	require.NoError(t, err)
	require.Equal(t, 0, last, "the intent: %q", seen)
	last, err, seen = r.send(1000, r.registrationCall())
	require.NoError(t, err)
	require.Equal(t, 0, last, "%q", seen)
	token := ""
	for _, line := range seen {
		require.False(t, strings.HasPrefix(line, "signalError|"), "%s: %q", family, line)
		if strings.HasPrefix(line, "upgradeProperties|") {
			token = strings.Split(line, "|")[1]
		}
	}
	require.NotEmpty(t, token)
	key := append([]byte(core.ProtectedKeyPrefix+"DRWA@registrationEffects@"), drwaBuilders.Frame([]byte(token))...)
	record := r.value(string(key[len(core.ProtectedKeyPrefix):]))
	require.NotEmpty(t, record, "%s: the withheld record", family)
	return token, record
}

// The real creator's withheld results and record, per family and ticker
// (run wh1-124117): for every family the same nine results, one per execution
// shard of each of three functions, with no sender, no asynchronous data and
// call type 0; the record's size, largest for DynamicSemiFungibleESDT with a
// 17-character token (1,108 bytes). process/drwa
// TestQualSP238TheRegistryDeltaPriceIsTheMaximumOfEveryInput measures with
// exactly these results and finds the same record.
func TestQualSP238EWithheldRecordSurvey(t *testing.T) {
	m := &marshal.GogoProtoMarshalizer{}
	sizes := map[string][2]int{
		core.FungibleESDT: {949, 1039}, core.NonFungibleESDTv2: {979, 1072}, core.SemiFungibleESDT: {973, 1066}, core.MetaESDT: {925, 1015},
		core.DynamicNFTESDT: {1012, 1102}, core.DynamicSFTESDT: {1018, 1108}, core.DynamicMetaESDT: {967, 1060},
	}
	functions := []string{"ESDTSetBurnRoleForAll", "ESDTSetBurnRoleForAll", "ESDTSetBurnRoleForAll", "ESDTSetTokenType", "ESDTSetTokenType",
		"ESDTSetTokenType", "ESDTUnSetBurnRoleForAll", "ESDTUnSetBurnRoleForAll", "ESDTUnSetBurnRoleForAll"}
	largest := 0
	for family, size := range sizes {
		for i, ticker := range []string{"TOKEN", "ABCDEFGHIJ"} {
			token, record := qualSP238EWithheldRecordOf(t, family, []byte(ticker))
			require.Len(t, token, len(ticker)+7)
			require.Len(t, record, size[i], "%s, ticker %s", family, ticker)
			largest = max(largest, len(record))
			fields := &batch.Batch{}
			require.NoError(t, m.Unmarshal(fields, record))
			require.Len(t, fields.Data, 10, "the ordinal and nine results")
			for n, item := range fields.Data[1:] {
				effect := &batch.Batch{}
				require.NoError(t, m.Unmarshal(effect, item))
				require.Len(t, effect.Data, 6)
				parts := strings.Split(string(effect.Data[2]), "@")
				require.Equal(t, functions[n], parts[0], "%s result %d", family, n)
				require.Equal(t, hex.EncodeToString([]byte(token)), parts[1])
				if functions[n] == "ESDTSetTokenType" {
					require.Equal(t, []string{parts[0], parts[1], hex.EncodeToString([]byte(family))}, parts)
				} else {
					require.Len(t, parts, 2)
				}
				require.Empty(t, effect.Data[3], "no asynchronous data")
				require.Equal(t, []byte{0}, effect.Data[4], "call type 0")
				require.Empty(t, effect.Data[5], "no sender")
			}
		}
	}
	require.Equal(t, 1108, largest)
}
