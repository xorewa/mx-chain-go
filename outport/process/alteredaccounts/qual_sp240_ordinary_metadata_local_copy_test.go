package alteredaccounts

import (
	"bytes"
	"crypto/sha256"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/alteredAccount"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	outportcore "github.com/multiversx/mx-chain-core-go/data/outport"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/outport/process/alteredaccounts/shared"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Two independent ordinary local reporting inputs. The fixture explicitly
// supplies each snapshot; this does not model, execute or prove propagation.
func TestQualSP240OrdinaryMetadataLocalCopyReadback(t *testing.T) {
	const tokenID = "DISPLAY-abcdef"
	const nonce = uint64(513)
	addresses := [][]byte{[]byte("left"), []byte("rght")}
	encodedAddresses := []string{"6c656674", "72676874"}
	for _, family := range []struct {
		kind  core.ESDTType
		label string
	}{{core.NonFungibleV2, "NonFungibleESDTv2"}, {core.SemiFungible, "SemiFungibleESDT"},
		{core.MetaFungible, "MetaESDT"}, {core.DynamicNFT, "DynamicNonFungibleESDT"},
		{core.DynamicSFT, "DynamicSemiFungibleESDT"}, {core.DynamicMeta, "DynamicMetaESDT"}} {
		t.Run(family.label, func(t *testing.T) {
			earlier := &esdt.MetaData{Nonce: nonce, Name: []byte("Old"), Creator: []byte("make"),
				Royalties: 125, Hash: []byte{0, 1}, Attributes: []byte("blue"), URIs: [][]byte{[]byte("a"), []byte("b")}}
			later := &esdt.MetaData{Nonce: nonce, Name: []byte("New"), Creator: []byte("copy"),
				Royalties: 500, Hash: []byte{2, 0, 1}, Attributes: []byte{0, 255}, URIs: [][]byte{[]byte("b"), []byte("a"), []byte("b")}}
			encode := func(metadata *esdt.MetaData) []byte {
				raw, err := (&esdt.ESDigitalToken{Type: uint32(family.kind), Value: big.NewInt(1), TokenMetaData: metadata}).Marshal()
				require.NoError(t, err)
				return raw
			}
			oldWire, newWire := encode(earlier), encode(later)
			oldReport := &alteredAccount.TokenMetaData{Nonce: nonce, Name: "Old", Creator: "6d616b65",
				Royalties: 125, Hash: []byte{0, 1}, Attributes: []byte("blue"), URIs: [][]byte{[]byte("a"), []byte("b")}}
			newReport := &alteredAccount.TokenMetaData{Nonce: nonce, Name: "New", Creator: "636f7079",
				Royalties: 500, Hash: []byte{2, 0, 1}, Attributes: []byte{0, 255}, URIs: [][]byte{[]byte("b"), []byte("a"), []byte("b")}}

			pool := &outportcore.TransactionPool{Logs: []*transaction.LogData{{Log: &transaction.Log{Events: []*transaction.Event{{
				Address: addresses[0], Identifier: []byte(core.BuiltInFunctionESDTNFTTransfer),
				Topics: [][]byte{[]byte(tokenID), new(big.Int).SetUint64(nonce).Bytes(), {1}, addresses[1]},
			}}}}}}
			read := func(shard uint32, raw []byte, want *alteredAccount.TokenMetaData, phase string) []byte {
				original := bytes.Clone(raw)
				account := &state.UserAccountStub{Balance: big.NewInt(12), Address: addresses[shard]}
				args := getMockArgs()
				args.AddressConverter = testscommon.NewPubkeyConverterMock(4)
				args.ShardCoordinator = &mock.ShardCoordinatorStub{
					SelfIdCalled: func() uint32 { return shard },
					ComputeIdCalled: func(address []byte) uint32 {
						if bytes.Equal(address, addresses[0]) {
							return 0
						}
						require.Equal(t, addresses[1], address)
						return 1
					},
				}
				accountReads, tokenReads := 0, 0
				args.AccountsDB = &state.AccountsStub{LoadAccountCalled: func(address []byte) (vmcommon.AccountHandler, error) {
					require.Equal(t, addresses[shard], address)
					accountReads++
					return account, nil
				}}
				args.EsdtDataStorageHandler = &testscommon.EsdtStorageHandlerStub{
					GetESDTNFTTokenOnDestinationCalled: func(got vmcommon.UserAccountHandler, key []byte, gotNonce uint64) (*esdt.ESDigitalToken, bool, error) {
						require.Same(t, account, got)
						require.Equal(t, []byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier+tokenID), key)
						require.Equal(t, nonce, gotNonce)
						tokenReads++
						var source esdt.ESDigitalToken
						err := source.Unmarshal(bytes.Clone(raw))
						return &source, false, err
					},
				}
				provider, err := NewAlteredAccountsProvider(args)
				require.NoError(t, err)
				result, err := provider.ExtractAlteredAccountsFromPool(pool, shared.AlteredAccountsOptions{})
				require.NoError(t, err)
				require.Equal(t, 1, accountReads)
				require.Equal(t, 1, tokenReads)
				require.Len(t, result, 1)
				report := result[encodedAddresses[shard]]
				require.NotNil(t, report)
				require.Equal(t, "12", report.Balance)
				require.Len(t, report.Tokens, 1)
				expected := &alteredAccount.AccountTokenData{Identifier: tokenID, Nonce: nonce, Balance: "1", Type: family.label, MetaData: want}
				require.Equal(t, expected, report.Tokens[0])
				wire, err := report.Tokens[0].Marshal()
				require.NoError(t, err)
				var decoded alteredAccount.AccountTokenData
				require.NoError(t, decoded.Unmarshal(wire))
				require.Equal(t, expected, &decoded)
				require.Equal(t, original, raw)
				t.Logf("ORDINARY_LOCAL_COPY %s %d %s %x", family.label, shard, phase, sha256.Sum256(wire))
				return wire
			}

			left, right := bytes.Clone(oldWire), bytes.Clone(oldWire)
			retained := read(0, left, oldReport, "initial")
			require.Equal(t, retained, read(1, right, oldReport, "initial"))
			// Supplying a later local snapshot to one reader must not invent
			// a later result for the other reader's still-earlier snapshot.
			left = bytes.Clone(newWire)
			updated := read(0, left, newReport, "supplied-later")
			require.NotEqual(t, retained, updated)
			require.Equal(t, retained, read(1, right, oldReport, "retained-earlier"))
			right = bytes.Clone(newWire)
			require.Equal(t, updated, read(1, right, newReport, "supplied-later"))
			require.Equal(t, retained, read(0, oldWire, oldReport, "reopen-earlier"))
			require.Equal(t, updated, read(0, left, newReport, "reopen-later"))
		})
	}
}
