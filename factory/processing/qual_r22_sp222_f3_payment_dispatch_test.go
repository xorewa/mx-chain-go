package processing

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The optional source payment journal is not part of this candidate. Use
// the native factory's actual profile-only installation and system VM to
// check its whole-ingress hold, without introducing a payment owner. The
// optional source journal's historical exact test belongs to its own source.
func TestQualR22NativeRegistrationPaymentDispatch(t *testing.T) {
	installed := qualSP238IngressNode(t, true)
	native := qualSP238IngressNode(t, false)
	require.Nil(t, installed.pcf.drwaRegistrationIngressInputs)
	ingress, err := installed.pcf.newDRWARegistrationIngress()
	require.NoError(t, err)
	require.Nil(t, ingress)
	require.NoError(t, installed.pcf.installDRWARegistrationIngress(installed.owner))
	require.Nil(t, installed.pcf.DRWARegistrationIngress())
	require.NoError(t, installed.owner.BeginExecution())
	before, err := installed.user.RootHash()
	require.NoError(t, err)
	journal := installed.user.JournalLen()
	for _, fn := range []string{vm.DRWARegistrationFunction, vm.DRWABootstrapIntentFunction, drwa.RegistrationReadinessFunctionName} {
		t.Run(fn, func(t *testing.T) {
			// These reserved routes must remain unavailable in the absence
			// of a whole admitted ingress. No authenticated source is faked.
			input := func() *vmcommon.ContractCallInput {
				return qualSP225ESDTCall(fn, []byte("unadmitted fixture"))
			}
			want, wantErr := native.system.RunSmartContractCall(input())
			got, gotErr := installed.system.RunSmartContractCall(input())
			require.NoError(t, wantErr)
			require.NoError(t, gotErr)
			require.Equal(t, vmcommon.FunctionNotFound, got.ReturnCode)
			require.Equal(t, "invalid method to call", got.ReturnMessage)
			require.Equal(t, want, got)
			require.NoError(t, installed.system.(interface{ DRWAExecutionError() error }).DRWAExecutionError())
			now, err := installed.user.RootHash()
			require.NoError(t, err)
			require.Equal(t, before, now)
			require.Equal(t, journal, installed.user.JournalLen())
		})
	}
	// A deterministic content refusal retains its distinct ordinary class.
	t.Run("bootstrap_nonzero_value", func(t *testing.T) {
		input := qualSP225ESDTCall(vm.DRWABootstrapIntentFunction, []byte("unadmitted fixture"))
		input.CallValue = big.NewInt(1)
		got, err := installed.system.RunSmartContractCall(input)
		require.NoError(t, err)
		require.Equal(t, vmcommon.UserError, got.ReturnCode)
		require.Equal(t, "DRWA bootstrap intent requires zero attached value", got.ReturnMessage)
		require.Empty(t, got.OutputAccounts)
		require.NoError(t, installed.system.(interface{ DRWAExecutionError() error }).DRWAExecutionError())
		now, err := installed.user.RootHash()
		require.NoError(t, err)
		require.Equal(t, before, now)
		require.Equal(t, journal, installed.user.JournalLen())
	})
	// The incomplete switch is an exact construction refusal, not an
	// admitted operation and not a generic execution error.
	incomplete := qualSP238IngressNode(t, true)
	incomplete.pcf.drwaRegistrationIngressInputs = &drwaRegistrationIngressInputs{}
	incompleteRoot, err := incomplete.user.RootHash()
	require.NoError(t, err)
	incompleteJournal := incomplete.user.JournalLen()
	require.ErrorIs(t, incomplete.pcf.installDRWARegistrationIngress(incomplete.owner), drwa.ErrRegistrationIngress)
	require.Nil(t, incomplete.pcf.DRWARegistrationIngress())
	afterIncomplete, err := incomplete.user.RootHash()
	require.NoError(t, err)
	require.Equal(t, incompleteRoot, afterIncomplete)
	require.Equal(t, incompleteJournal, incomplete.user.JournalLen())
	// An ordinary issue still has its complete native output.
	issue := func() *vmcommon.ContractCallInput {
		input := qualSP225ESDTCall("issue", []byte("OrdinaryToken"), []byte("ORDINARY"), big.NewInt(1000).Bytes(), []byte{2})
		input.CallValue = big.NewInt(1000)
		return input
	}
	want, err := native.system.RunSmartContractCall(issue())
	require.NoError(t, err)
	got, err := installed.system.RunSmartContractCall(issue())
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, got.ReturnCode)
	require.Equal(t, want, got)
	// Use the already established native transaction matrix for the positive
	// account-state movement, not a raw VM output masquerading as a commit.
	qualSP225OrdinaryMatrixAsTransactions(t)
}
