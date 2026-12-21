package drwa

import (
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// The actual reserved entries are classifiers, not VM-callable decision
// writers. Their ordinary dispatch and unavailable original owner must leave
// the underlying account state unchanged at every enforcement boundary.
func TestQualR41CoverageHolderOriginalRefusal(t *testing.T) {
	w := sp241SNew(t, "preserve-and-close", "OPEN")
	container := builtInFunctions.NewBuiltInFunctionContainer()
	require.ErrorIs(t, InstallNativeHolderDecisionOriginals(nil, w.setup, w.a), ErrHolderDecisionAdmission)
	require.NoError(t, InstallNativeHolderDecisionOriginals(container, w.setup, w.a))
	require.Error(t, InstallNativeHolderDecisionOriginals(container, w.setup, w.a))
	enabled := true
	o := &NativeDirectHolderOwner{args: ArgsNativeDirectHolderOwner{
		Setup: w.setup, Holder: w.a, NativeContainer: container,
		Source:     nativeValidation.NativeValidationSource{ArgsParser: smartContract.NewArgumentParser()},
		EnforcedAt: func(uint32, uint64) bool { return enabled },
	}}
	before, journal := qualSP224State(t, w.n.store)
	originalSource := w.setup.source
	defer func() { w.setup.source = originalSource }()
	for _, name := range []string{NativeHolderEligibilityFunction, NativeHolderFinancialCrimeFunction} {
		fn, err := container.Get(name)
		require.NoError(t, err)
		require.False(t, fn.IsActive(), "off the user-callable built-in surface (owner entry 331, option E')")
		marked, ok := fn.(NativeOriginal)
		require.True(t, ok && marked.IsDRWANativeOriginal())
		output, err := fn.ProcessBuiltinFunction(nil, nil, &vmcommon.ContractCallInput{})
		require.ErrorIs(t, err, ErrHolderDecisionAdmission)
		require.Nil(t, output)
		w.setup.source = sp238HIssued{err: ErrHeaderTimeBeforeEnforcement}
		output, err = fn.ProcessBuiltinFunction(nil, nil, &vmcommon.ContractCallInput{})
		require.ErrorIs(t, err, ErrHeaderTimeBeforeEnforcement)
		require.Nil(t, output)
		w.setup.source = originalSource
	}
	require.False(t, o.SelectHolderDecisionOriginal(nil))
	ordinary := &nativeTx.Transaction{SndAddr: w.holder, RcvAddr: w.holder, Value: new(big.Int), Data: []byte("ordinary")}
	require.False(t, o.SelectHolderDecisionOriginal(ordinary))
	// Only inert format data is supplied; this test never establishes
	// authenticated original identity or an admitted certificate.
	outer, err := w.a.codec.frame([]byte("inert format document"))
	require.NoError(t, err)
	data := NativeHolderEligibilityFunction + "@01@" + hex.EncodeToString(outer)
	call := &nativeTx.Transaction{SndAddr: w.holder, RcvAddr: w.holder, Value: new(big.Int), Data: []byte(data)}
	require.True(t, o.SelectHolderDecisionOriginal(call))
	// Normal empty container during construction has no reservation.
	unavailableContainer := *o
	unavailableContainer.args.NativeContainer = builtInFunctions.NewBuiltInFunctionContainer()
	require.False(t, unavailableContainer.SelectHolderDecisionOriginal(call))

	for _, raw := range []string{
		NativeHolderEligibilityFunction,
		NativeHolderEligibilityFunction + "@01@",
		NativeHolderEligibilityFunction + "@nothex@00",
		NativeHolderEligibilityFunction + "@AB@" + hex.EncodeToString(outer),
		NativeHolderEligibilityFunction + "@01@00",
		NativeHolderEligibilityFunction + "@" + strings.Repeat("00", 2*holderSyntheticRecordBytes+1) + "@00",
	} {
		call.Data = []byte(raw)
		_, err = o.parseHolderDecisionOriginal(call)
		require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	}
	call.Data = []byte(data)
	// Ordinary source or destination outside the executing shard is
	// unsupported by this local parser. No remote carrier is asserted.
	call.RcvAddr = sp241SHolder(t, 1-w.n.shard)
	_, err = o.parseHolderDecisionOriginal(call)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	call.RcvAddr = w.holder
	call.Value.SetInt64(1)
	_, err = o.parseHolderDecisionOriginal(call)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	call.Value.SetInt64(0)
	enabled = false
	_, err = o.parseHolderDecisionOriginal(call)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	enabled = true
	w.setup.source = sp238HIssued{err: ErrHeaderTimeBeforeEnforcement}
	_, err = o.parseHolderDecisionOriginal(call)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	w.setup.source = originalSource
	// Missing original authentication is a typed refusal before invocation
	// of the terminal continuation or account journal.
	output, err := o.ExecuteHolderDecisionOriginal(call, nil, nil, nil)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Nil(t, output)
	output, err = o.ExecuteHolderDecisionOriginal(call, nil, nil, func(*vmcommon.VMOutput, func() error) error {
		t.Fatal("unavailable original must not enter terminal continuation")
		return nil
	})
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.Nil(t, output)
	after, at := qualSP224State(t, w.n.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, at)
}

// The output grammar is independent of any holder authorization. An ordinary
// empty successful observation is acceptable data; errors, other gas, refunds
// and return data are not the decision-only terminal output.
func TestQualR41CoverageHolderTerminalOutput(t *testing.T) {
	const gas = uint64(17)
	require.True(t, exactHolderDecisionOutput(&vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: gas}, gas))
	require.True(t, exactHolderDecisionOutput(&vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: gas, GasRefund: new(big.Int)}, gas))
	for _, output := range []*vmcommon.VMOutput{
		nil,
		{ReturnCode: vmcommon.UserError, GasRemaining: gas},
		{ReturnCode: vmcommon.Ok, GasRemaining: gas + 1},
		{ReturnCode: vmcommon.Ok, GasRemaining: gas, ReturnMessage: "ordinary message"},
		{ReturnCode: vmcommon.Ok, GasRemaining: gas, GasRefund: big.NewInt(1)},
		{ReturnCode: vmcommon.Ok, GasRemaining: gas, ReturnData: [][]byte{[]byte("ordinary return data")}},
	} {
		require.False(t, exactHolderDecisionOutput(output, gas))
	}
	// Two independently absent original contexts are not native ownership
	// evidence. These are empty, inactive contexts, never passed to a writer.
	var absent *nativeHolderDecisionExecution
	first, second := &nativeHolderDecisionExecution{}, &nativeHolderDecisionExecution{}
	require.True(t, absent.IsInterfaceNil())
	require.False(t, first.IsInterfaceNil())
	require.False(t, sameHolderOriginalSuccessOwner(absent, first))
	require.False(t, sameHolderOriginalSuccessOwner(first, second))
	require.True(t, sameHolderOriginalSuccessOwner(first, first))
	require.False(t, first.stillOriginal(nil, nil))
	_, err := first.verifyHolderOriginal(nil, nil, HolderDecisionRequest{})
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.ErrorIs(t, first.verifyHolderOriginalTerminal(nil, nil, holderNativeOriginalIdentity{}), ErrHolderDecisionAdmission)
}
