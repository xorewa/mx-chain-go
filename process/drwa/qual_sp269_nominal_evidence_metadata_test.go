package drwa

import (
	"fmt"
	"math/big"
	"math/rand"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-go/common/holders"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// S3: extend only the retained local DynamicNFT construction projection.
// The schema and native role are the existing labelled positive suppliers,
// not actual policy or distributed P21 support.
func TestQualSP269NominalS3S9FullMetadataObservations(t *testing.T) {
	for _, seed := range []int64{42} {
		t.Run(fmt.Sprintf("seed-%d", seed), func(t *testing.T) {
			rng := rand.New(rand.NewSource(seed))
			f, addresses := f2MetadataDistribution(t, core.DynamicNFT)
			x, caller := f[2], addresses[2]
			f2MetadataRole(t, x.store, caller, core.ESDTRoleNFTUpdateAttributes)
			_, err := x.store.Commit()
			require.NoError(t, err)
			observe := func(expected string, step int) {
				t.Helper()
				account, err := x.store.GetExistingAccount(caller)
				require.NoError(t, err)
				record, absent, err := x.storage.GetESDTNFTTokenOnDestination(account.(vmcommon.UserAccountHandler), f2MetadataKey, 1)
				require.NoError(t, err)
				require.False(t, absent)
				require.Equal(t, uint32(core.DynamicNFT), record.Type)
				require.Zero(t, record.Value.Cmp(big.NewInt(1)))
				want := &esdt.MetaData{Nonce: 1, Name: []byte("initial"), Creator: make([]byte, 32),
					Royalties: 10, Hash: []byte("hash"), Attributes: []byte(expected), URIs: [][]byte{[]byte("uri")}}
				for i := range want.Creator {
					want.Creator[i] = 8
				}
				require.Equal(t, want, record.TokenMetaData)
				roleKey := append([]byte(core.ProtectedKeyPrefix+core.ESDTRoleIdentifier+core.ESDTKeyIdentifier), f2MetadataToken...)
				role, _, err := account.(vmcommon.UserAccountHandler).AccountDataHandler().RetrieveValue(roleKey)
				require.NoError(t, err)
				root, err := x.store.RootHash()
				require.NoError(t, err)
				t.Logf("S3/S9 seed=%d step=%d holder=%x token=%x nonce=%d family=%d quantity=%s metadata=%+v roles=%x root=%x journal=%d authority=TEST_ONLY",
					seed, step, caller, f2MetadataToken, record.TokenMetaData.Nonce, record.Type, record.Value, record.TokenMetaData, role, root, x.store.JournalLen())
			}
			observe("attrs", 0)
			for step := 1; step <= 3; step++ {
				want := []string{"model attributes A", "model attributes B"}[rng.Intn(2)]
				boundary, err := NewRollbackContainment(x.store)
				require.NoError(t, err)
				c := f2MetadataCase{function: core.BuiltInFunctionESDTNFTUpdateAttributes,
					role: core.ESDTRoleNFTUpdateAttributes, args: [][]byte{[]byte(want)}}
				view := lifecycleReadView{token: f2MetadataToken, tokenType: uint32(core.DynamicNFT),
					cebEpoch: 1, activation: "Active", lifecycle: "OPEN"}
				input := f2MetadataInput(c, caller)
				args := f2MetadataArgs(x.store, x.coordinator)
				err = boundary.Execute(func() (*vmcommon.VMOutput, error) {
					return runMetadataMutation(boundary.stores, view, nil, args, x.hook, input, sp217MetadataSchema{true})
				})
				require.NoError(t, err, "seed=%d prefix=%d", seed, step)
				roots, output, err := boundary.Commit()
				require.NoError(t, err)
				require.Len(t, output, 1)
				require.Equal(t, vmcommon.Ok, output[0].ReturnCode)
				require.NoError(t, x.store.RecreateTrie(holders.NewDefaultRootHashesHolder(roots[0])))
				t.Logf("S3/S9 operation=%s caller=%x epoch=%d lifecycle=%s role=%s gas_provided=%d gas_remaining=%d refund=%v return_code=%v authority=TEST_ONLY", c.function, caller, view.cebEpoch, view.lifecycle, c.role, input.GasProvided, output[0].GasRemaining, output[0].GasRefund, output[0].ReturnCode)
				observe(want, step)
			}
		})
	}
}
