package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// S07/S14: native pre-terminal burn arithmetic on the burn-and-retire
// profile. Zero live supply does not itself authorize retirement or a seal.
// Profile, caps and role inputs are TEST_ONLY suppliers.
func TestQualSP269NominalNativeBurnHistory(t *testing.T) {
	w := qualOwnedSupplyNewPlan(t, core.SemiFungible, false)
	require.NoError(t, qualContainmentBalance(&qualNativeStore{AccountsAdapter: w.db}, 100))
	w.begin(t)
	supplyKey, positionKey := qualSetupKeys()
	nonceKey := qualA19Bytes(t, qualStructuralV1Data(t).NativeNodes["quantity_live5"].Key)
	tokenKey := append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), w.token...)
	tokenKey = append(tokenKey, 1)
	const capAmount int64 = 20
	issued, live := int64(0), int64(0)
	observe := func(version uint64, label string) {
		t.Helper()
		raw := w.read(t, supplyKey)
		s, err := w.reader.records.decodeSupplyRecord(raw)
		require.NoError(t, err)
		require.Equal(t, version, s.accounting.nextSupplyNonce)
		require.Zero(t, s.accounting.cumulativeIssued.Cmp(big.NewInt(issued)))
		require.Zero(t, s.accounting.liveSupply.Cmp(big.NewInt(live)))
		require.Empty(t, w.read(t, positionKey))
		a, err := w.db.GetExistingAccount(w.origin)
		require.NoError(t, err)
		account := a.(state.UserAccountHandler)
		require.Equal(t, big.NewInt(100), account.GetBalance())
		value, _, err := account.RetrieveValue(tokenKey)
		require.NoError(t, err)
		balance := new(big.Int)
		if len(value) > 0 {
			r := &esdt.ESDigitalToken{}
			require.NoError(t, w.args.Marshalizer.Unmarshal(r, value))
			require.NotNil(t, r.Value)
			balance.Set(r.Value)
		}
		require.Zero(t, balance.Cmp(big.NewInt(live)))
		var leaf []byte
		if version > 0 {
			leaves, err := w.db.ReadProtectedChildLeaves(core.SystemAccountAddress, supplyKey, raw, [][]byte{nonceKey})
			require.NoError(t, err)
			require.Len(t, leaves, 1)
			require.Equal(t, nonceKey, leaves[0].Key)
			leaf = leaves[0].Value
			n, err := w.reader.records.decodeNonceValue(core.SemiFungible, leaf)
			require.NoError(t, err)
			require.Zero(t, n.issued.Cmp(big.NewInt(issued)))
			require.Zero(t, n.live.Cmp(big.NewInt(live)))
		}
		root, err := w.db.RootHash()
		require.NoError(t, err)
		require.Zero(t, w.db.JournalLen())
		t.Logf("S07/S14 operation=%s version=%d issued=%s live=%s native_holder=%s egld=%s holder=%x token=%x supply_root=%x nonce_leaf=%x root=%x ceb=%x position_profile=untracked cap_supplier=%d authority=TEST_ONLY",
			label, version, s.accounting.cumulativeIssued, s.accounting.liveSupply, balance, account.GetBalance(), w.origin, w.token, s.nonceRoot, leaf, root, w.setup.hash, capAmount)
	}
	observe(0, "initial")
	for i, s := range []struct {
		name  string
		delta int64
	}{
		{"create", 7}, {"add", 5}, {"burn", -4}, {"burn", -8},
	} {
		if i > 0 {
			w.begin(t)
		}
		var input *vmcommon.ContractCallInput
		switch s.name {
		case "create":
			input = w.input(core.BuiltInFunctionESDTNFTCreate, w.origin, w.origin, w.token, big.NewInt(s.delta).Bytes(), []byte("name"), nil, nil, nil, []byte("uri"))
		case "add":
			input = w.input(core.BuiltInFunctionESDTNFTAddQuantity, w.origin, w.origin, w.token, []byte{1}, big.NewInt(s.delta).Bytes())
		case "burn":
			input = w.input(core.BuiltInFunctionESDTNFTBurn, w.origin, w.origin, w.token, []byte{1}, big.NewInt(-s.delta).Bytes())
		}
		require.NoError(t, w.supply(t, input, uint64(i), big.NewInt(capAmount)))
		roots, outputs, err := w.owner.Commit()
		require.NoError(t, err)
		require.Len(t, roots, 1)
		require.Len(t, outputs, 1)
		require.Equal(t, vmcommon.Ok, outputs[0].ReturnCode)
		require.NoError(t, w.db.RecreateTrie(holders.NewDefaultRootHashesHolder(bytes.Clone(roots[0]))))
		live += s.delta
		if s.delta > 0 {
			issued += s.delta
		}
		t.Logf("S07/S14 operation=%s gas_provided=%d gas_remaining=%d refund=%v outcome=%v token_nonce=1 authority=TEST_ONLY", s.name, input.GasProvided, outputs[0].GasRemaining, outputs[0].GasRefund, outputs[0].ReturnCode)
		observe(uint64(i+1), s.name)
	}
}
