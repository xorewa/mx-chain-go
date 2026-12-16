package processing

import (
	"bytes"
	"math/big"
	"path/filepath"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/process/block/postprocess"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// This measures the installed registration's native fee callback and the real
// in-process fee accumulator. The factory fixture signs with a generated
// issuer because X65's selected public Step-01 issuer has no supplied private
// key. Identical-width actor bytes do not turn this into that exact original.
func TestX70A1Round47RegistrationFeeAccumulatorMeasurement(t *testing.T) {
	db, _, meter := s11MetaStore(t, false)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	qualSP225PopulateGenesisStore(t, db, 100, 1<<20, 50)
	fees := postprocess.NewFeeAccumulator()
	r := &qualSP238Registering{t: t}
	r.w = qualSP238HLeaseWithIngress(t, db, nil, fees, nil, func(pcf *processComponentsFactory) {
		pcf.drwaRegistrationIngressInputs.intentGas = 5_000_000
	})
	w := r.w
	pcf := w.node.pcf
	identity := qualA77Identity(t)
	unit, err := pcf.drwaIdentityOwner.open(filepath.Join(t.TempDir(), "chain-specific"), qualA77IdentityParameters(), identity, qualA77IdentityFresh(identity))
	require.NoError(t, err)
	t.Cleanup(func() { _ = unit.Close() })
	qualSP238RegisteringOn(t, r, identity.Domain(), core.FungibleESDT, true)
	_, err = w.node.user.Commit()
	require.NoError(t, err)
	require.NoError(t, w.node.owner.BeginExecution())
	header := &block.MetaBlockV3{Nonce: 50, Round: 500, Epoch: 12, TimestampMs: qualSP238BlockTime, ChainID: []byte("inert-chain")}
	raw, err := w.source.ProtoMarshalizer.Marshal(header)
	require.NoError(t, err)
	require.NoError(t, w.owners.BeginBlock(header, w.source.Hasher.Compute(string(raw))))
	_, end, err := qualSP224Evaluate(t, w.node.hook, header)
	require.NoError(t, err)
	defer end()

	sp267Open(t, r, meter, "CONSUMED")
	require.Equal(t, uint64(1), r.nonce)
	accumulatorBefore := new(big.Int).Set(fees.GetAccumulatedFees())
	const issueValue = int64(1000)
	observed := sp267Call(t, r, meter, "CONSUMED", "register", issueValue, r.registrationCall(), vmcommon.Ok)
	for _, line := range observed {
		require.False(t, strings.HasPrefix(line, "signalError|"), line)
		t.Logf("X70_C04_NATIVE_OUTCOME %s", line)
	}
	require.Equal(t, uint64(2), r.nonce)
	accumulatorAfter := fees.GetAccumulatedFees()
	registrationFee := new(big.Int).Sub(accumulatorAfter, accumulatorBefore)
	require.Equal(t, big.NewInt(59_819_999), registrationFee)
	require.Equal(t, big.NewInt(119_819_998), accumulatorAfter)
	require.Equal(t, big.NewInt(59_999_999), accumulatorBefore)
	var found bool
	for _, line := range observed {
		if strings.HasPrefix(line, "upgradeProperties|") {
			found = true
		}
	}
	require.True(t, found, "native registration created a token")
	// The native metachain fee callback is an actual measurement of this
	// in-process generated-signer fixture. Its zero gas-refund callback is
	// distinct from any economic source-shard refund or payer debit, which
	// this fixture cannot observe across shards.
	t.Logf("X70_C04_NATIVE_FEE generated_actor=%x registration_nonce=%d gas_limit=%d gas_price=%d issue_value=%d fee_accumulator_before=%s registration_fee=%s fee_accumulator_after=%s refund_gas_callback=0",
		r.issuer, uint64(1), sp267GasLimit, uint64(1), issueValue, accumulatorBefore, registrationFee, accumulatorAfter)
	account, err := w.node.user.GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	require.NotNil(t, account.(state.UserAccountHandler))
	require.True(t, bytes.Equal(r.issuer, r.intent.Issuer))
}
