package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// SP2-18, the adversarial half (CASE_LIST.md, dca0d106...), O4 for the
// compliance writes that exist on a shard (O2's): an ordinary token A's
// native transfer applied between the setup seal of the regulated token and
// its creator-replacement leg, in one store with no commit between, in both
// orders of the two writes. A's transfer is the native ESDTTransfer built-in
// of the world's own native container (w.args), applied directly to the
// accounts - the same call on the same A pre-state in a world where neither
// write happens gives the same output and the same A balances. The two
// writes keep their own order's outcome (O2).

const qualSP218SOrdinaryToken = "ORDA-abcdef"

// qualSP218SUserPayable answers as the blockchain hook does for an address
// that is not a smart contract: payable. Both test accounts are user accounts.
type qualSP218SUserPayable struct{}

func (qualSP218SUserPayable) IsPayable(_, rcv []byte) (bool, error) {
	return !core.IsSmartContractAddress(rcv), nil
}
func (qualSP218SUserPayable) IsInterfaceNil() bool { return false }

func qualSP218SOrdinaryTransfer(t *testing.T, w *sp236World, from, to []byte) *vmcommon.VMOutput {
	t.Helper()
	creator, err := nativeBuiltins.NewBuiltInFunctionsCreator(w.args)
	require.NoError(t, err)
	require.NoError(t, creator.CreateBuiltInFunctionContainer())
	require.NoError(t, creator.SetPayableHandler(qualSP218SUserPayable{}))
	transfer, err := creator.BuiltInFunctionContainer().Get(core.BuiltInFunctionESDTTransfer)
	require.NoError(t, err)
	sender, err := w.db.LoadAccount(from)
	require.NoError(t, err)
	receiver, err := w.db.LoadAccount(to)
	require.NoError(t, err)
	output, err := transfer.ProcessBuiltinFunction(sender.(vmcommon.UserAccountHandler), receiver.(vmcommon.UserAccountHandler),
		&vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(from), CallValue: big.NewInt(0), GasProvided: 1_000_000,
			Arguments: [][]byte{[]byte(qualSP218SOrdinaryToken), big.NewInt(10).Bytes()}}, RecipientAddr: bytes.Clone(to), Function: core.BuiltInFunctionESDTTransfer})
	require.NoError(t, err)
	require.NoError(t, w.db.SaveAccount(sender))
	require.NoError(t, w.db.SaveAccount(receiver))
	return output
}

func qualSP218SOrdinaryBalance(t *testing.T, w *sp236World, address []byte) int64 {
	t.Helper()
	account, err := w.db.LoadAccount(address)
	require.NoError(t, err)
	raw, _, err := account.(vmcommon.UserAccountHandler).AccountDataHandler().RetrieveValue([]byte(core.ProtectedKeyPrefix + core.ESDTKeyIdentifier + qualSP218SOrdinaryToken))
	require.NoError(t, err)
	if len(raw) == 0 {
		return 0
	}
	value := &esdt.ESDigitalToken{}
	require.NoError(t, (&marshal.GogoProtoMarshalizer{}).Unmarshal(value, raw))
	return value.Value.Int64()
}

func TestQualSP218SOrdinaryTransferBetweenTwoComplianceWritesInOneBlock(t *testing.T) {
	alice, bob := bytes.Repeat([]byte{0x61}, 32), bytes.Repeat([]byte{0x62}, 32)
	for _, family := range sp235Families {
		t.Run(family.String(), func(t *testing.T) {
			type world struct {
				w       *sp236World
				seal    *LifecycleSeal
				binding []byte
				leg     vmcommon.OutputTransfer
			}
			build := func() world {
				w := sp236New(t, family)
				w.applied(w.create([]byte{1}))
				balance, err := (&marshal.GogoProtoMarshalizer{}).Marshal(&esdt.ESDigitalToken{Type: uint32(core.Fungible), Value: big.NewInt(100)})
				require.NoError(t, err)
				w.plant(alice, []byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier+qualSP218SOrdinaryToken), balance)
				store := &qualNativeStore{AccountsAdapter: w.db}
				binding := sp237SetupSealOn(t, store, w.meta.meta.hasher, string(w.token), 2)
				_, err = w.db.Commit()
				require.NoError(t, err)
				gate, _ := sp226Gate(t, w.db)
				seal, err := NewLifecycleSeal(ArgsLifecycleSeal{Accounts: w.db, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: w.meta.meta.hasher,
					Shard: w.shard, Shards: 3, RecordBytes: 4096, Dependencies: gate})
				require.NoError(t, err)
				require.NoError(t, seal.SetSetupReadiness(&sp238SReadySource{}))
				require.NoError(t, w.function.SetSealGate(seal))
				_, legs := w.meta.open(w.handover(bytes.Clone(w.origin), w.successor, "creator replacement around an ordinary transfer"))
				require.Len(t, legs, 1)
				return world{w: w, seal: seal, binding: binding, leg: legs[0]}
			}
			sealIt := func(x world) {
				output, err := x.seal.Function().ProcessBuiltinFunction(nil, nil, sp237Seal(x.w.shard, string(x.w.token), 2, "SETUP_SEALED", x.binding))
				require.NoError(t, err)
				require.Equal(t, vmcommon.Ok, output.ReturnCode)
			}

			// The baseline: A's transfer in a world where neither write happens.
			base := build()
			baseline := qualSP218SOrdinaryTransfer(t, base.w, alice, bob)
			want := [2]int64{qualSP218SOrdinaryBalance(t, base.w, alice), qualSP218SOrdinaryBalance(t, base.w, bob)}
			require.Equal(t, [2]int64{90, 10}, want)

			// The leg, A, the seal.
			x := build()
			record, old := x.w.supplyRecord(), bytes.Clone(x.w.origin)
			output, err := x.w.deliver(x.leg)
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, output.ReturnCode)
			require.Equal(t, baseline, qualSP218SOrdinaryTransfer(t, x.w, alice, bob), "A's output as in the baseline")
			sealIt(x)
			require.Equal(t, want, [2]int64{qualSP218SOrdinaryBalance(t, x.w, alice), qualSP218SOrdinaryBalance(t, x.w, bob)})
			require.Equal(t, bytes.Replace(record, old, x.w.successor, 1), x.w.supplyRecord(), "the leg's effect kept")

			// The seal, A, the leg.
			x = build()
			record = x.w.supplyRecord()
			sealIt(x)
			require.Equal(t, baseline, qualSP218SOrdinaryTransfer(t, x.w, alice, bob), "A's output as in the baseline")
			require.ErrorIs(t, x.w.refusedLeg("the leg after the seal and A", x.leg), ErrLifecycleSeal)
			require.Equal(t, want, [2]int64{qualSP218SOrdinaryBalance(t, x.w, alice), qualSP218SOrdinaryBalance(t, x.w, bob)})
			require.Equal(t, record, x.w.supplyRecord(), "the refused leg changed nothing")
		})
	}
}
