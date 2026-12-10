package processing

import (
	"bytes"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	vmBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// INV-0/P19: ordinary multi-nonce transfer across distinct execution shards.
// The factory-installed hooks consume the native source output on the
// receiving side, in memory only. This proves ordinary functional equivalence,
// not authentic regulated settlement or a canonical miniblock proof.
func TestQualPre10SP235OrdinaryCrossShardMultiNonce(t *testing.T) {
	raw, err := os.ReadFile("testdata/pre10_sp235_upstream_5123176d1f.json")
	require.NoError(t, err)
	var upstream map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &upstream))
	require.Len(t, upstream, 6)
	pre10SP235OrdinaryCrossShardMultiNonce(t, true, func(t *testing.T, family string, got []byte) {
		want, ok := upstream[family]
		require.True(t, ok)
		require.Equal(t, []byte(want), got, "exact pinned upstream observations")
	})
}

// The scenario is also compiled unchanged on pinned upstream. Only the test
// construction adapter differs: upstream has no DRWA registry to install.
func pre10SP235OrdinaryCrossShardMultiNonce(t *testing.T, enableCandidate bool, compare func(*testing.T, string, []byte)) {
	type pair struct{ source, destination *qualSP235Shard }
	build := func(enabled bool) pair {
		t.Helper()
		sc, err := sharding.NewMultiShardCoordinator(3, 0)
		require.NoError(t, err)
		dc, err := sharding.NewMultiShardCoordinator(3, 1)
		require.NoError(t, err)
		return pair{qualSP235ShardNodeWithCoordinator(t, enabled, sc), qualSP235ShardNodeWithCoordinator(t, enabled, dc)}
	}
	native, enabled := build(false), build(enableCandidate)
	receiver := bytes.Repeat([]byte{3}, 32)
	receiver[31] = 1
	for _, p := range []pair{native, enabled} {
		require.EqualValues(t, 0, p.source.pcf.bootstrapComponents.ShardCoordinator().ComputeId(p.source.sender))
		require.EqualValues(t, 1, p.destination.pcf.bootstrapComponents.ShardCoordinator().ComputeId(receiver))
		require.False(t, p.source.pcf.bootstrapComponents.ShardCoordinator().SameShard(p.source.sender, receiver))
	}
	root := func(n *qualSP235Shard) []byte {
		t.Helper()
		r, err := n.store.RootHash()
		require.NoError(t, err)
		return bytes.Clone(r)
	}
	require.Equal(t, root(native.source), root(enabled.source))
	require.Equal(t, root(native.destination), root(enabled.destination))

	for _, tc := range []struct {
		family string
		issued int64
	}{{"NFT", 1}, {"DNFT", 1}, {"SFT", 5}, {"META", 5}, {"DSFT", 5}, {"DMETA", 5}} {
		t.Run(tc.family, func(t *testing.T) {
			token := qualSP235Token(false, tc.family)
			send := func(p pair, firstQuantity int64) (*vmcommon.VMOutput, error) {
				return p.source.hook.ProcessBuiltInFunction(p.source.call(core.BuiltInFunctionMultiESDTNFTTransfer,
					p.source.sender, receiver, []byte{3},
					[]byte(token), []byte{3}, big.NewInt(firstQuantity).Bytes(),
					[]byte(token), []byte{1}, []byte{1},
					[]byte(token), []byte{2}, []byte{1}))
			}
			type quantity struct {
				Nonce                                             uint64
				SourceSender, SourceReceiver, DestinationReceiver int64
			}
			type account struct {
				Present bool
				Balance string
				Nonce   uint64
			}
			type observation struct {
				Phase                             string
				SourceRoot, DestinationRoot       []byte
				SourceJournal, DestinationJournal int
				Quantities                        []quantity
				Accounts                          []account
				Error                             string
				Result                            json.RawMessage
			}
			observations := [2][]observation{}
			accountRead := func(n *qualSP235Shard, address []byte) account {
				a, err := n.store.GetExistingAccount(address)
				if errors.Is(err, state.ErrAccNotFound) {
					return account{}
				}
				require.NoError(t, err)
				u := a.(state.UserAccountHandler)
				return account{true, u.GetBalance().String(), u.GetNonce()}
			}
			observe := func(i int, p pair, phase string, output *vmcommon.VMOutput, err error) {
				t.Helper()
				result, marshalErr := json.Marshal(output)
				require.NoError(t, marshalErr)
				o := observation{Phase: phase, SourceRoot: root(p.source), DestinationRoot: root(p.destination),
					SourceJournal: p.source.store.JournalLen(), DestinationJournal: p.destination.store.JournalLen(),
					Result: result}
				if err != nil {
					o.Error = err.Error()
				}
				for nonce := uint64(1); nonce <= 3; nonce++ {
					o.Quantities = append(o.Quantities, quantity{nonce, p.source.item(t, p.source.sender, token, nonce),
						p.source.item(t, receiver, token, nonce), p.destination.item(t, receiver, token, nonce)})
				}
				o.Accounts = []account{accountRead(p.source, p.source.sender), accountRead(p.source, receiver),
					accountRead(p.destination, receiver)}
				require.Equal(t, o.SourceRoot, root(p.source))
				require.Equal(t, o.DestinationRoot, root(p.destination))
				require.Equal(t, o.SourceJournal, p.source.store.JournalLen())
				require.Equal(t, o.DestinationJournal, p.destination.store.JournalLen())
				observations[i] = append(observations[i], o)
			}
			var nativeError string
			var failedRoot []byte
			var failedJournal int
			for i, p := range []pair{native, enabled} {
				for nonce := uint64(1); nonce <= 3; nonce++ {
					require.Equal(t, tc.issued, p.source.item(t, p.source.sender, token, nonce))
					require.Zero(t, p.destination.item(t, receiver, token, nonce))
				}
				before, journal := root(p.source), p.source.store.JournalLen()
				destinationBefore, destinationJournal := root(p.destination), p.destination.store.JournalLen()
				observe(i, p, "initial", nil, nil)
				out, err := send(p, tc.issued+1)
				require.ErrorIs(t, err, vmBuiltins.ErrInsufficientQuantityESDT)
				require.Nil(t, out)
				if i == 0 {
					nativeError, failedRoot, failedJournal = err.Error(), root(p.source), p.source.store.JournalLen()
				} else {
					require.EqualError(t, err, nativeError)
					require.Equal(t, failedRoot, root(p.source))
					require.Equal(t, failedJournal, p.source.store.JournalLen())
				}
				observe(i, p, "refusal", out, err)
				// The ordinary execution caller reverts a failed operation.
				require.NoError(t, p.source.store.RevertToSnapshot(journal))
				require.Equal(t, before, root(p.source))
				require.Equal(t, journal, p.source.store.JournalLen())
				require.Equal(t, destinationBefore, root(p.destination))
				require.Equal(t, destinationJournal, p.destination.store.JournalLen())
				observe(i, p, "restored", nil, nil)
			}
			destinationBefore, destinationJournal := root(native.destination), native.destination.store.JournalLen()
			require.Equal(t, destinationBefore, root(enabled.destination))
			require.Equal(t, destinationJournal, enabled.destination.store.JournalLen())
			want, err := send(native, 1)
			require.NoError(t, err)
			got, err := send(enabled, 1)
			require.NoError(t, err)
			require.Equal(t, want, got, "native result, gas, logs and output bytes")
			require.NotNil(t, got)
			require.Equal(t, vmcommon.Ok, got.ReturnCode)
			require.Equal(t, root(native.source), root(enabled.source))
			require.Equal(t, native.source.store.JournalLen(), enabled.source.store.JournalLen())
			sourceAfterDebit, sourceJournal := root(native.source), native.source.store.JournalLen()
			for _, p := range []pair{native, enabled} {
				require.Equal(t, destinationBefore, root(p.destination))
				require.Equal(t, destinationJournal, p.destination.store.JournalLen())
			}

			observe(0, native, "debit", want, nil)
			observe(1, enabled, "debit", got, nil)

			consume := func(p pair, output *vmcommon.VMOutput) *vmcommon.VMOutput {
				t.Helper()
				account := output.OutputAccounts[string(receiver)]
				require.NotNil(t, account)
				require.Len(t, account.OutputTransfers, 1)
				transfer := account.OutputTransfers[0]
				fn, args, err := parsers.NewCallArgsParser().ParseData(string(transfer.Data))
				require.NoError(t, err)
				require.Equal(t, core.BuiltInFunctionMultiESDTNFTTransfer, fn)
				require.Len(t, args, 10)
				require.Equal(t, []byte{3}, args[0])
				for i, nonce := range []byte{3, 1, 2} {
					require.Equal(t, []byte(token), args[1+i*3])
					require.Equal(t, []byte{nonce}, args[2+i*3])
				}
				input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{
					CallerAddr: bytes.Clone(p.source.sender), CallValue: big.NewInt(0), CallType: transfer.CallType,
					GasProvided: transfer.GasLimit, Arguments: args,
				}, RecipientAddr: bytes.Clone(receiver), Function: fn}
				result, err := p.destination.hook.ProcessBuiltInFunction(input)
				require.NoError(t, err)
				require.NotNil(t, result)
				require.Equal(t, vmcommon.Ok, result.ReturnCode)
				return result
			}
			wantDestination := consume(native, want)
			gotDestination := consume(enabled, got)
			require.Equal(t, wantDestination, gotDestination)
			require.Equal(t, root(native.destination), root(enabled.destination))
			require.Equal(t, native.destination.store.JournalLen(), enabled.destination.store.JournalLen())
			for _, p := range []pair{native, enabled} {
				require.Equal(t, sourceAfterDebit, root(p.source))
				require.Equal(t, sourceJournal, p.source.store.JournalLen())
				for nonce := uint64(1); nonce <= 3; nonce++ {
					require.Equal(t, tc.issued-1, p.source.item(t, p.source.sender, token, nonce))
					require.Zero(t, p.source.item(t, receiver, token, nonce))
					require.EqualValues(t, 1, p.destination.item(t, receiver, token, nonce))
				}
			}
			observe(0, native, "settled", wantDestination, nil)
			observe(1, enabled, "settled", gotDestination, nil)
			require.Len(t, observations[0], 5)
			require.Equal(t, observations[0], observations[1])
			for _, observed := range observations {
				raw, err := json.Marshal(observed)
				require.NoError(t, err)
				compare(t, tc.family, raw)
			}
		})
	}
	if enableCandidate {
		require.Positive(t, enabled.source.source.asked)
	}
}
