package processing

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	vmBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// Binary-keyed maps must not lose bytes through JSON's UTF-8 map keys.
func qualFresh19VMOutputBytes(t *testing.T, out *vmcommon.VMOutput) []byte {
	t.Helper()
	if out == nil {
		return nil
	}
	snapshot := *out
	if out.OutputAccounts != nil {
		snapshot.OutputAccounts = make(map[string]*vmcommon.OutputAccount, len(out.OutputAccounts))
		for key, account := range out.OutputAccounts {
			var copied *vmcommon.OutputAccount
			if account != nil {
				one := *account
				if account.StorageUpdates != nil {
					one.StorageUpdates = make(map[string]*vmcommon.StorageUpdate, len(account.StorageUpdates))
					for k, v := range account.StorageUpdates {
						one.StorageUpdates[hex.EncodeToString([]byte(k))] = v
					}
				}
				copied = &one
			}
			snapshot.OutputAccounts[hex.EncodeToString([]byte(key))] = copied
		}
	}
	b, err := json.Marshal(snapshot)
	require.NoError(t, err)
	return b
}

type qualFresh19RawBurnCase struct {
	name            string
	args            [][]byte
	systemRecipient bool
	err             error
}

func qualFresh19RawBurnCases() []qualFresh19RawBurnCase {
	return []qualFresh19RawBurnCase{
		{"ordinary", [][]byte{[]byte(qualSP225Ordinary), big.NewInt(1).Bytes()}, false, vmBuiltins.ErrAddressIsNotESDTSystemSC},
		{"zero", [][]byte{[]byte(qualSP225Ordinary), {0}}, false, vmBuiltins.ErrNegativeValue},
		{"empty_amount", [][]byte{[]byte(qualSP225Ordinary), {}}, false, vmBuiltins.ErrNegativeValue},
		{"missing_amount", [][]byte{[]byte(qualSP225Ordinary)}, false, vmBuiltins.ErrInvalidArguments},
		{"no_arguments", nil, false, vmBuiltins.ErrInvalidArguments},
		{"ordinary_valid_recipient", [][]byte{[]byte(qualSP225Ordinary), big.NewInt(1).Bytes()}, true, nil},
	}
}

type qualFresh19CallTranscript struct {
	Name                        string
	Epoch                       uint32
	Args                        [][]byte
	Recipient                   []byte
	BeforeRoot, AfterRoot       []byte
	BeforeBalance, AfterBalance int64
	Error                       string
	Output                      []byte
}

func qualFresh19AssertRawBurn(t *testing.T, tc qualFresh19RawBurnCase, out *vmcommon.VMOutput, err error, before, after int64, beforeRoot, afterRoot []byte, beforeJournal, afterJournal int) {
	t.Helper()
	if tc.err != nil {
		require.ErrorIs(t, err, tc.err)
		require.Nil(t, out)
		require.Equal(t, before, after)
		require.Equal(t, beforeRoot, afterRoot)
		require.Equal(t, beforeJournal, afterJournal)
		return
	}
	require.NoError(t, err)
	require.NotNil(t, out)
	require.Equal(t, vmcommon.Ok, out.ReturnCode)
	require.Len(t, out.Logs, 1)
	require.Equal(t, []byte(core.BuiltInFunctionESDTBurn), out.Logs[0].Identifier)
	require.Equal(t, before-1, after)
	require.NotEqual(t, beforeRoot, afterRoot)
}

func qualFresh19Transcript(t *testing.T, name string, epoch uint32, input *vmcommon.ContractCallInput, beforeRoot, afterRoot []byte, before, after int64, out *vmcommon.VMOutput, err error) qualFresh19CallTranscript {
	t.Helper()
	result := qualFresh19CallTranscript{Name: name, Epoch: epoch, Args: input.Arguments, Recipient: input.RecipientAddr,
		BeforeRoot: beforeRoot, AfterRoot: afterRoot, BeforeBalance: before, AfterBalance: after, Output: qualFresh19VMOutputBytes(t, out)}
	if err != nil {
		result.Error = err.Error()
	}
	return result
}

func qualFresh19TranscriptBytes(t *testing.T, v interface{}) []byte {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	require.NoError(t, err)
	return append(b, '\n')
}
