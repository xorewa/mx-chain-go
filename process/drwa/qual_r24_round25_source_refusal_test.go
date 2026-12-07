package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/sha256"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// TEST ONLY: parse the native ordinary transfer, then use the real account
// store to check the source gate's refusal before any protected owner is
// called. Neither the native amount nor account existence is admission.
func TestQualR24DirectFTSourceGateRefusesUnqualifiedSource(t *testing.T) {
	f := routeOperationTransferFixture(t, core.BuiltInFunctionESDTTransfer, "source")
	codec, err := newRegistrationRecords(f.store, f.args.Marshalizer, sha256.NewSha256(), 4096)
	require.NoError(t, err)
	reader := &setupLocalStateReader{current: &currentLifecycleReader{current: &currentLocalDependencies{codec: codec}}}
	parser, err := parsers.NewESDTTransferParser(f.args.Marshalizer)
	require.NoError(t, err)
	gate := &nativeDirectFTSourceGate{
		reader:     reader,
		binding:    positionTransferBinding{token: []byte("ORDINARY-abcdef")},
		accounting: &nativeValueSourceAccounting{source: f.source, destination: f.destination},
		quantity:   big.NewInt(10),
	}
	root, err := f.store.RootHash()
	require.NoError(t, err)
	root = bytes.Clone(root)
	journal := f.store.JournalLen()
	for _, tc := range []struct {
		name   string
		change func(*vmcommon.ParsedESDTTransfers)
	}{
		{"native FT without FINAL decisions", func(*vmcommon.ParsedESDTTransfers) {}},
		{"additional call", func(p *vmcommon.ParsedESDTTransfers) { p.CallFunction = "ordinaryCall" }},
		{"additional call argument", func(p *vmcommon.ParsedESDTTransfers) { p.CallArgs = [][]byte{{1}} }},
		{"different destination", func(p *vmcommon.ParsedESDTTransfers) { p.RcvAddr = f.source }},
		{"missing leg", func(p *vmcommon.ParsedESDTTransfers) { p.ESDTTransfers = nil }},
		{"nil leg", func(p *vmcommon.ParsedESDTTransfers) { p.ESDTTransfers[0] = nil }},
		{"wrong token", func(p *vmcommon.ParsedESDTTransfers) { p.ESDTTransfers[0].ESDTTokenName = []byte("OTHER-abcdef") }},
		{"wrong family", func(p *vmcommon.ParsedESDTTransfers) { p.ESDTTransfers[0].ESDTTokenType = uint32(core.SemiFungible) }},
		{"nonzero nonce", func(p *vmcommon.ParsedESDTTransfers) { p.ESDTTransfers[0].ESDTTokenNonce = 1 }},
		{"missing amount", func(p *vmcommon.ParsedESDTTransfers) { p.ESDTTransfers[0].ESDTValue = nil }},
		{"zero amount", func(p *vmcommon.ParsedESDTTransfers) { p.ESDTTransfers[0].ESDTValue = big.NewInt(0) }},
		{"different amount", func(p *vmcommon.ParsedESDTTransfers) { p.ESDTTransfers[0].ESDTValue = big.NewInt(11) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parsed, e := parser.ParseESDTTransfers(f.source, f.destination, f.input.Function, f.input.Arguments)
			require.NoError(t, e)
			tc.change(parsed)
			require.ErrorIs(t, gate.CheckTransfer(f.input.Function, f.source, parsed, f.input), errDirectHolderRoute)
			require.Nil(t, gate.identity)
			require.Nil(t, gate.accounting.reservation)
			require.Empty(t, gate.record)
		})
	}
	// A syntactically valid EOA that does not exist is not loaded or created.
	missing := bytes.Clone(f.source)
	missing[0] ^= 0x80
	_, err = f.store.GetExistingAccount(missing)
	require.ErrorIs(t, err, state.ErrAccNotFound)
	gate.accounting.source = missing
	parsed, err := parser.ParseESDTTransfers(missing, f.destination, f.input.Function, f.input.Arguments)
	require.NoError(t, err)
	require.ErrorIs(t, gate.CheckTransfer(f.input.Function, missing, parsed, f.input), state.ErrAccNotFound)
	_, err = f.store.GetExistingAccount(missing)
	require.ErrorIs(t, err, state.ErrAccNotFound)
	require.Nil(t, gate.identity)
	require.Nil(t, gate.accounting.reservation)
	after, err := f.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, f.store.JournalLen())
	require.Equal(t, int64(100), f.balance(t, f.source).Int64())
	require.Equal(t, int64(20), f.balance(t, f.destination).Int64())
}

// A signed native transaction is not itself source authorization; neither
// source readback nor terminal completion may substitute missing owners.
func TestQualR24DirectFTSourceAndTerminalUnavailable(t *testing.T) {
	qualNativeDirectHolderOwnerRefusesUnavailable(t, false, false, qualValueRemoteFTSource, false,
		func(owner *NativeDirectHolderOwner, tx *nativeTx.Transaction) {
			selected, err := owner.selectedOriginal(tx)
			require.NoError(t, err)
			signed, err := nativeValidation.AuthenticateLeaseOriginal(owner.args.Source, tx)
			require.NoError(t, err)
			require.Nil(t, signed.NativeSourceAuthorization())
			require.Nil(t, owner.args.DirectSource)
			input := &vmcommon.ContractCallInput{Function: selected.function, RecipientAddr: bytes.Clone(tx.RcvAddr),
				VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(tx.SndAddr), Arguments: cloneFields(selected.arguments),
					CallValue: big.NewInt(0), GasProvided: tx.GasLimit, GasPrice: tx.GasPrice}}
			out, err := owner.executeOriginalDirectFTSource(tx, input, selected, signed.NativeSourceAuthorization())
			require.ErrorIs(t, err, errDirectHolderRoute)
			require.Nil(t, out)
			held, err := owner.readSelectedLocalDirectFTSource(selected.header, tx, signed.NativeSourceAuthorization(), directFTRecordLimits{}, nil)
			require.ErrorIs(t, err, errDirectHolderRoute)
			require.Nil(t, held)
			source, original, err := owner.readNativeDirectFTCompletionOriginal(nil, nil, directFTRecordLimits{}, 4096)
			require.ErrorIs(t, err, errValueEffectCompletion)
			require.Nil(t, source)
			require.Nil(t, original)
			out, err = owner.completeNativeDirectFTSourceEffect(nil, selected.header, nil, directFTRecordLimits{}, 4096, directFTTerminalLimits{}, nil, tx.GasLimit)
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
			require.Nil(t, out)
			// The fixture also exercises the normal processor's paid refusal
			// with the original account, fees and native token balances.
		})
}

// An unadmitted structural identity cannot reserve funding, or persist a
// record not associated with an actual source accounting owner.
func TestQualR24DirectFTUnadmittedSourceAccounting(t *testing.T) {
	f := routeOperationTransferFixture(t, core.BuiltInFunctionESDTTransfer, "source")
	root, err := f.store.RootHash()
	require.NoError(t, err)
	root = bytes.Clone(root)
	journal := f.store.JournalLen()
	// Deliberately incomplete value identity: no source authorization,
	// effect, commitment, resource owner or protected record exists.
	identity := valueEffectIdentity{token: []byte("ORDINARY-abcdef")}
	accounting := &nativeValueSourceAccounting{token: identity.token, source: f.source, destination: f.destination, remote: true}
	gate := &nativeDirectFTSourceGate{identity: &identity, accounting: accounting}
	require.ErrorIs(t, gate.reserve(), errOrderedBatch)
	require.Nil(t, accounting.reservation)
	require.Nil(t, accounting.identity)
	require.Empty(t, gate.recordKey)
	require.Empty(t, gate.record)
	require.ErrorIs(t, gate.persistRecord(nil, nil), errDirectHolderRoute)
	after, err := f.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, f.store.JournalLen())
	require.Equal(t, int64(100), f.balance(t, f.source).Int64())
	require.Equal(t, int64(20), f.balance(t, f.destination).Int64())
}
