package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// These are local component-input validation cases, not authenticated
// originals or admission evidence. The accepted controls use the native
// parser/writer and real account store in the existing synthetic world.
func TestQualPre10SP235PositionPlanInputValidation(t *testing.T) {
	for _, family := range sp235Families {
		t.Run(family.String(), func(t *testing.T) {
			w := sp235Open(t, family)
			w.applied(w.create([]byte{1}))
			_, pk := qualSetupKeys()
			positions, err := w.reader.records.decodePositionRecord(w.read(t, pk))
			require.NoError(t, err)
			control := vmcommon.ESDTTransfer{ESDTTokenName: bytes.Clone(w.token), ESDTTokenType: uint32(family),
				ESDTTokenNonce: 1, ESDTValue: big.NewInt(1)}
			check := func(leg vmcommon.ESDTTransfer, want error) {
				op, err := newRouteNativeOperation(w.args, core.BuiltInFunctionMultiESDTNFTTransfer,
					func(vmcommon.AccountsAdapter) (vmcommon.PayableHandler, error) {
						return &routeOperationTestPayable{}, nil
					})
				require.NoError(t, err)
				p := &nativePositionTransfer{reader: w.reader, db: w.db, local: localSetupState{positions: positions},
					binding: positionTransferBinding{maxLegs: 4, maxKeys: 8}}
				root, journal := qualSP224State(t, w.db)
				root = bytes.Clone(root)
				err = p.prepare(op, w.origin, &vmcommon.ParsedESDTTransfers{RcvAddr: w.holder(), ESDTTransfers: []*vmcommon.ESDTTransfer{&leg}})
				if want != nil {
					require.ErrorIs(t, err, want)
					require.Empty(t, p.balances)
				} else {
					require.NoError(t, err)
					require.Len(t, p.balances, 2)
					for _, b := range p.balances {
						require.EqualValues(t, 1, b.nonce)
						if bytes.Equal(b.holder, w.origin) {
							require.Equal(t, []byte{1}, b.change.before)
							require.Empty(t, b.change.final)
						} else {
							require.Equal(t, w.holder(), b.holder)
							require.Empty(t, b.change.before)
							require.Equal(t, []byte{1}, b.change.final)
						}
					}
				}
				after, afterJournal := qualSP224State(t, w.db)
				require.Equal(t, root, after)
				require.Equal(t, journal, afterJournal)
				require.NoError(t, op.guard.finish())
			}
			check(control, nil)
			for _, change := range []func(*vmcommon.ESDTTransfer){
				func(v *vmcommon.ESDTTransfer) { v.ESDTTokenName = []byte("OTHER-abcdef") },
				func(v *vmcommon.ESDTTransfer) { v.ESDTTokenNonce = 0 },
				func(v *vmcommon.ESDTTransfer) { v.ESDTValue = big.NewInt(0) },
			} {
				invalid := control
				change(&invalid)
				check(invalid, errSetupLocalState)
				check(control, nil)
			}
			require.NoError(t, w.move(w.transferInput(w.holder(), sp235Leg{1, 1})))
			require.EqualValues(t, 0, w.position(1, w.origin))
			require.EqualValues(t, 1, w.position(1, w.holder()))
		})
	}
}

func TestQualPre10SP235SupplyPlanInputValidation(t *testing.T) {
	for _, family := range sp235Families {
		t.Run(family.String(), func(t *testing.T) {
			w := sp235New(t, family)
			w.begin(t)
			// A real first creation supplies the retained native and
			// accounting state used by the validation cases.
			w.applied(w.create([]byte{1}))
			sk, pk := qualSetupKeys()
			positions, err := w.reader.records.decodePositionRecord(w.read(t, pk))
			require.NoError(t, err)
			control := vmcommon.DRWASupplyEffect{TokenIdentifier: bytes.Clone(w.token), RoleAddress: bytes.Clone(w.origin),
				TokenType: uint32(family), Nonce: 2, PreviousNonce: 1, Quantity: big.NewInt(1)}
			for _, change := range []func(*vmcommon.DRWASupplyEffect){
				func(v *vmcommon.DRWASupplyEffect) { v.TokenIdentifier = []byte("OTHER-abcdef") },
				func(v *vmcommon.DRWASupplyEffect) { v.Nonce = 0 },
				func(v *vmcommon.DRWASupplyEffect) { v.PreviousNonce = 0 },
				func(v *vmcommon.DRWASupplyEffect) { v.Nonce, v.PreviousNonce = 1, 0 },
			} {
				invalid := control
				change(&invalid)
				op, err := newSupplyNativeOperation(w.args, core.BuiltInFunctionESDTNFTCreate)
				require.NoError(t, err)
				a, err := op.accounts.GetExistingAccount(w.origin)
				require.NoError(t, err)
				plan := &supplyNativeWrite{reader: w.reader, db: w.db,
					local:   localSetupState{supply: w.recordsSupply(t), positions: positions, supplyRaw: w.read(t, sk), positionRaw: w.read(t, pk)},
					binding: supplyWriteBinding{actionNonce: w.action, leafVersion: &w.leafVersion}}
				root, journal := qualSP224State(t, w.db)
				root = bytes.Clone(root)
				require.ErrorIs(t, plan.prepare(op, a.(vmcommon.UserAccountHandler), invalid), errSupplyAccounting)
				require.Nil(t, plan.successor)
				after, afterJournal := qualSP224State(t, w.db)
				require.Equal(t, root, after)
				require.Equal(t, journal, afterJournal)
				require.NoError(t, op.guard.finish())
			}
			out := w.applied(w.create([]byte{1}))
			require.Equal(t, [][]byte{{2}}, out.ReturnData)
			w.totals(2, 2)
			require.EqualValues(t, 1, w.leaf(1).live.Uint64())
			require.EqualValues(t, 1, w.leaf(2).live.Uint64())
		})
	}
}
