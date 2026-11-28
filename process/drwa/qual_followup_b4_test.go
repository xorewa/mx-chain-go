package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
)

// Owner entry 50, B4: the creator-replacement leg does not send on the message
// the native built-in returns for the successor (entry 46.2); accepted "only
// subject to evidence that the omitted message has no required independent
// semantic effect".
//
// The evidence: after the leg, the omitted message is run by the unmodified
// native built-in on the successor, exactly as the baseline's result processor
// would run it (caller the old creator, arguments the token and the counter).
// It writes nothing: the successor's role item and counter item are byte for
// byte what the leg left, no other account is touched, nothing is sent
// further. Its only product is one log entry, a repetition of the grant entry
// the same-shard transfer already emitted. Lower and higher counters are run
// too, to show what the message would do where the leg's precondition (the
// successor on the creator's shard, written by the same native call) did not
// hold: it only ever raises the counter, and the leg has already written it.
func TestQualFollowupB4TheOmittedNativeMessageChangesNothing(t *testing.T) {
	for _, family := range sp235Families {
		t.Run(family.String(), func(t *testing.T) {
			w := sp236New(t, family)
			quantity := byte(3)
			if uniqueNonceFamily(family) {
				quantity = 1
			}
			for i := 0; i < 4; i++ {
				w.applied(w.create([]byte{quantity}))
			}
			old := bytes.Clone(w.origin)
			_, legs := w.meta.open(w.handover(old, w.successor, "creator replacement"))
			output, err := w.deliver(legs[0])
			require.NoError(t, err)
			require.Empty(t, output.OutputAccounts, "the leg withholds the native message")

			creator, err := nativeBuiltins.NewBuiltInFunctionsCreator(w.args)
			require.NoError(t, err)
			require.NoError(t, creator.CreateBuiltInFunctionContainer())
			native, err := creator.BuiltInFunctionContainer().Get(core.BuiltInFunctionESDTNFTCreateRoleTransfer)
			require.NoError(t, err)

			roles, counter := w.item(w.successor, w.rolesKey()), w.item(w.successor, w.nonceKey())
			oldRoles, oldCounter, record := w.item(old, w.rolesKey()), w.item(old, w.nonceKey()), w.supplyRecord()
			require.Equal(t, []byte{4}, counter)
			message := func(carried uint64) (*vmcommon.VMOutput, error) {
				account, loadErr := w.db.LoadAccount(w.successor)
				require.NoError(t, loadErr)
				// vm-common esdtNFTCreateRoleTransfer.go L155-160: the message.
				out, callErr := native.ProcessBuiltinFunction(nil, account.(vmcommon.UserAccountHandler), &vmcommon.ContractCallInput{
					VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(old), CallValue: big.NewInt(0), CallType: vmData.DirectCall,
						Arguments: [][]byte{bytes.Clone(w.token), big.NewInt(0).SetUint64(carried).Bytes()}},
					RecipientAddr: bytes.Clone(w.successor), Function: core.BuiltInFunctionESDTNFTCreateRoleTransfer})
				if callErr == nil {
					require.NoError(t, w.db.SaveAccount(account))
				}
				return out, callErr
			}
			same := func(label string) {
				require.Equal(t, roles, w.item(w.successor, w.rolesKey()), label)
				require.Equal(t, counter, w.item(w.successor, w.nonceKey()), label)
				require.Equal(t, oldRoles, w.item(old, w.rolesKey()), label)
				require.Equal(t, oldCounter, w.item(old, w.nonceKey()), label)
				require.Equal(t, record, w.supplyRecord(), label)
			}

			// The omitted message, and a lower counter: nothing is written.
			for _, carried := range []uint64{4, 3, 0} {
				out, callErr := message(carried)
				require.NoError(t, callErr)
				require.Equal(t, vmcommon.Ok, out.ReturnCode)
				require.Empty(t, out.OutputAccounts, "nothing is sent further")
				require.Zero(t, out.GasRemaining)
				require.Len(t, out.Logs, 1)
				require.Equal(t, []byte(core.BuiltInFunctionESDTNFTCreateRoleTransfer), out.Logs[0].Identifier)
				topics := out.Logs[0].Topics
				require.Equal(t, w.successor, out.Logs[0].Address, "the grant entry of the same-shard transfer, repeated")
				require.Equal(t, [][]byte{w.token, {}, {}, []byte("true")}, topics)
				same("carried counter")
			}
			// What the message is for in the baseline: a successor whose counter
			// is behind. Here the leg has already written it, so only a counter
			// the creator never had could change anything.
			_, err = message(5)
			require.NoError(t, err)
			require.Equal(t, []byte{5}, w.item(w.successor, w.nonceKey()), "the message only ever raises the counter")
		})
	}
}
