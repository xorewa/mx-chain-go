package drwa

import (
	"bytes"
	"errors"
	"math/big"
	"slices"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	native "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
)

var errMetadataMutation = errors.New("DRWA metadata mutation refused")

// metadataFields is an internal field inventory, not a schema or wire enum.
type metadataFields uint8

const (
	metadataName metadataFields = 1 << iota
	metadataCreator
	metadataRoyalties
	metadataHash
	metadataAttributes
	metadataURIs
	allMetadataFields = metadataName | metadataCreator | metadataRoyalties | metadataHash | metadataAttributes | metadataURIs
)

// metadataExpected derives the complete public result and touched fields of
// the seven native metadata calls. The native function still owns execution,
// validation, gas, versions, logs and persistence. In particular Update
// touches Creator even for an otherwise empty update.
func metadataExpected(function string, args [][]byte, caller []byte, before esdt.MetaData) (esdt.MetaData, metadataFields, string, error) {
	after := before
	bad := func() (esdt.MetaData, metadataFields, string, error) {
		return esdt.MetaData{}, 0, "", errMetadataMutation
	}
	switch function {
	case core.BuiltInFunctionESDTNFTUpdateAttributes:
		if len(args) != 3 {
			return bad()
		}
		after.Attributes = bytes.Clone(args[2])
		return after, metadataAttributes, core.ESDTRoleNFTUpdateAttributes, nil
	case core.BuiltInFunctionESDTNFTAddURI:
		if len(args) < 3 {
			return bad()
		}
		after.URIs = append(slices.Clone(before.URIs), args[2:]...)
		return after, metadataURIs, core.ESDTRoleNFTAddURI, nil
	case core.ESDTSetNewURIs:
		if len(args) < 3 {
			return bad()
		}
		after.URIs = args[2:]
		return after, metadataURIs, core.ESDTRoleSetNewURI, nil
	case core.ESDTModifyCreator:
		if len(args) < 2 {
			return bad()
		}
		after.Creator = bytes.Clone(caller)
		return after, metadataCreator, core.ESDTRoleModifyCreator, nil
	case core.ESDTModifyRoyalties:
		if len(args) < 3 {
			return bad()
		}
		value := new(big.Int).SetBytes(args[2])
		if !value.IsUint64() || value.Uint64() > uint64(core.MaxRoyalty) {
			return bad()
		}
		after.Royalties = uint32(value.Uint64())
		return after, metadataRoyalties, core.ESDTRoleModifyRoyalties, nil
	case core.ESDTMetaDataUpdate, core.ESDTMetaDataRecreate:
		if len(args) < 7 {
			return bad()
		}
		recreate := function == core.ESDTMetaDataRecreate
		touched := metadataCreator
		after.Creator = bytes.Clone(caller)
		if recreate || len(args[2]) != 0 {
			after.Name = bytes.Clone(args[2])
			touched |= metadataName
		}
		if recreate || len(args[3]) != 0 {
			value := new(big.Int).SetBytes(args[3])
			if !value.IsUint64() || value.Uint64() > uint64(core.MaxRoyalty) {
				return bad()
			}
			after.Royalties = uint32(value.Uint64())
			touched |= metadataRoyalties
		}
		if recreate || len(args[4]) != 0 {
			after.Hash = bytes.Clone(args[4])
			touched |= metadataHash
		}
		if recreate || len(args[5]) != 0 {
			after.Attributes = bytes.Clone(args[5])
			touched |= metadataAttributes
		}
		if recreate || len(args[6]) != 0 {
			after.URIs = args[6:]
			touched |= metadataURIs
		}
		if recreate {
			return after, touched, core.ESDTRoleNFTRecreate, nil
		}
		return after, touched, core.ESDTRoleNFTUpdate, nil
	default:
		return bad()
	}
}

func metadataMutableFamily(family uint32) bool {
	switch core.ESDTType(family) {
	case core.NonFungibleV2, core.DynamicNFT, core.DynamicSFT, core.DynamicMeta:
		return true
	default:
		return false
	}
}

func metadataSystemLocus(family uint32) bool {
	switch core.ESDTType(family) {
	case core.SemiFungible, core.MetaFungible, core.DynamicSFT, core.DynamicMeta:
		return true
	default:
		return false
	}
}

// metadataNativeMarshal retains dependency faults even when the native
// metadata function attempts to continue after serialization of an event.
type metadataNativeMarshal struct {
	marshal.Marshalizer
	guard *routeNativeGuard
}

func (m *metadataNativeMarshal) Marshal(obj interface{}) ([]byte, error) {
	data, err := m.Marshalizer.Marshal(obj)
	return data, m.guard.observe(err)
}
func (m *metadataNativeMarshal) Unmarshal(obj interface{}, data []byte) error {
	return m.guard.observe(m.Marshalizer.Unmarshal(obj, data))
}

// metadataMutationEvidence is a detached local read view. It is not a
// certificate, proof of finality, or public entrypoint. The admitted owner
// must verify the current CEB's exact mutation class, role binding, PA and
// authenticated account context, restrictions/holder factors, canonical
// nonce predecessor, complete schema and every touched field, before effect.
// Before carries the native version as well as public metadata.
type metadataMutationEvidence struct {
	token, cebHash, caller, before, result, position []byte
	arguments                                        [][]byte
	originalTx, currentTx, guardian, relayer         []byte
	gasPrice, gasProvided, gasLocked                 uint64
	callType                                         vmData.CallType
	function, role                                   string
	epoch, nonce                                     uint64
	family, shard                                    uint32
	touched                                          metadataFields
	systemLocus                                      bool
}

type metadataMutationHost interface {
	VerifyMetadataMutation(metadataMutationEvidence, *HeaderTimeContext) (metadataFields, error)
}

// executeMetadataMutation borrows the original candidate's journal and
// current-lifecycle owner. No public dispatch is installed here. A host with
// no admitted metadata proof/schema verifier is fail-closed.
func executeMetadataMutation(operation *rollbackOperation, reader *currentLifecycleReader, header *HeaderTimeContext,
	args native.ArgsCreateBuiltInFunctionContainer, input *vmcommon.ContractCallInput, epoch uint64, hash []byte) (*vmcommon.VMOutput, error) {
	if reader == nil || reader.current == nil || input == nil || len(input.Arguments) < 2 {
		return nil, errMetadataMutation
	}
	db := reader.current.codec.state.accounts
	hook, hasHook := reader.source.(vmcommon.BlockchainDataHook)
	host, hasHost := reader.host.(metadataMutationHost)
	if !hasHook || !hasHost || check.IfNil(hook) || args.Accounts != db || args.ShardCoordinator != reader.coordinator {
		return nil, errMetadataMutation
	}
	var output *vmcommon.VMOutput
	err := operation.withWrite(reader.boundary, db, func() error {
		var e error
		output, e = reader.withCurrent(header, input.Arguments[0], epoch, hash, func(view lifecycleReadView) (*vmcommon.VMOutput, error) {
			return runMetadataMutation(reader.boundary.stores, view, header, args, hook, input, host)
		})
		return e
	})
	if err != nil {
		return nil, err
	}
	return output, nil
}

// metadataRead uses the native metadata locus, not a parallel metadata DB.
// An absent record is not proof of nonce existence or a canonical predecessor.
func metadataRead(storage vmcommon.ESDTNFTStorageHandler, user vmcommon.UserAccountHandler, key []byte,
	nonce uint64, family uint32) (*esdt.ESDigitalToken, error) {
	var value *esdt.ESDigitalToken
	var err error
	if metadataSystemLocus(family) {
		value, err = storage.GetMetaDataFromSystemAccount(key, nonce)
	} else {
		var absent bool
		value, absent, err = storage.GetESDTNFTTokenOnDestination(user, key, nonce)
		if absent && err == nil {
			return nil, errMetadataMutation
		}
	}
	if err != nil {
		return nil, err
	}
	if value == nil || value.Type != family || value.TokenMetaData == nil || value.TokenMetaData.Nonce != nonce || value.Value == nil {
		return nil, errMetadataMutation
	}
	return value, nil
}

// metadataPosition snapshots the role holder's native position independently
// of the metadata locus. A system-account mutation may legitimately have no
// local role-holder position; the baseline built-in and the CEB decide.
func metadataPosition(storage vmcommon.ESDTNFTStorageHandler, user vmcommon.UserAccountHandler, key []byte,
	nonce uint64, family uint32, m marshal.Marshalizer) ([]byte, error) {
	value, absent, err := storage.GetESDTNFTTokenOnDestination(user, key, nonce)
	if err != nil || absent {
		return nil, err
	}
	if value == nil || value.Type != family || value.Value == nil {
		return nil, errMetadataMutation
	}
	return m.Marshal(&esdt.ESDigitalToken{Type: value.Type, Value: value.Value, Properties: value.Properties})
}

// runMetadataMutation is only called inside executeMetadataMutation's
// authenticated current view and borrowed rollback. It performs no independent
// commit or output publication. The enclosing current-lifecycle owner holds
// and revalidates the evaluated-header capability, including after native
// execution. A separate sampled native hook round is neither authority nor
// an independent time coordinate; native built-in internals remain upstream.
func runMetadataMutation(stores []state.AccountsAdapter, view lifecycleReadView, header *HeaderTimeContext,
	args native.ArgsCreateBuiltInFunctionContainer, hook vmcommon.BlockchainDataHook,
	input *vmcommon.ContractCallInput, host metadataMutationHost) (output *vmcommon.VMOutput, err error) {
	if !metadataMutableFamily(view.tokenType) || view.activation != "Active" ||
		(view.lifecycle != "SETUP" && view.lifecycle != "OPEN") ||
		input == nil || len(input.Arguments) < 2 || input.CallValue == nil || input.CallValue.Sign() != 0 ||
		!bytes.Equal(input.Arguments[0], view.token) || !bytes.Equal(input.CallerAddr, input.RecipientAddr) ||
		len(input.CallerAddr) != len(core.SystemAccountAddress) || vmcommon.IsSmartContractAddress(input.CallerAddr) ||
		args.ShardCoordinator.ComputeId(input.CallerAddr) != args.ShardCoordinator.SelfId() ||
		input.ReturnCallAfterError {
		return nil, errMetadataMutation
	}
	n := new(big.Int).SetBytes(input.Arguments[1])
	if !n.IsUint64() || n.Sign() == 0 {
		return nil, errMetadataMutation
	}
	nonce := n.Uint64()
	guard, accounts, err := newRouteNativeGuard(args.Accounts)
	if err != nil {
		return nil, err
	}
	defer func() {
		if observed := guard.finish(); observed != nil {
			output, err = nil, observed
		}
	}()
	accounts.AccountsAdapter = &supplyExistingAccounts{args.Accounts}
	args.Accounts = accounts
	args.Marshalizer = &metadataNativeMarshal{args.Marshalizer, guard}
	creator, err := native.NewBuiltInFunctionsCreator(args)
	if err != nil {
		return nil, err
	}
	if err = creator.CreateBuiltInFunctionContainer(); err != nil {
		return nil, err
	}
	if err = creator.SetBlockchainHook(hook); err != nil {
		return nil, err
	}
	function, err := creator.BuiltInFunctionContainer().Get(input.Function)
	if err != nil {
		return nil, err
	}
	account, err := accounts.GetExistingAccount(input.CallerAddr)
	if err != nil {
		return nil, err
	}
	user, ok := account.(vmcommon.UserAccountHandler)
	if !ok || check.IfNil(user) || len(user.GetCodeHash()) != 0 || !bytes.Equal(user.AddressBytes(), input.CallerAddr) {
		return nil, errMetadataMutation
	}
	key := append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), view.token...)
	actualFamily, err := creator.ESDTGlobalSettingsHandler().(vmcommon.GlobalMetadataHandler).GetTokenType(key)
	if err != nil {
		return nil, err
	}
	if actualFamily != view.tokenType {
		return nil, errMetadataMutation
	}
	storage := creator.NFTStorageHandler().(vmcommon.ESDTNFTStorageHandler)
	before, err := metadataRead(storage, user, key, nonce, view.tokenType)
	if err != nil {
		return nil, err
	}
	position, err := metadataPosition(storage, user, key, nonce, view.tokenType, args.Marshalizer)
	if err != nil {
		return nil, err
	}
	expected, touched, role, err := metadataExpected(input.Function, input.Arguments, input.CallerAddr, *before.TokenMetaData)
	if err != nil {
		return nil, err
	}
	prior, err := args.Marshalizer.Marshal(before)
	if err != nil {
		return nil, err
	}
	want, err := args.Marshalizer.Marshal(&expected)
	if err != nil {
		return nil, err
	}
	detachedArgs := make([][]byte, len(input.Arguments))
	for i, arg := range input.Arguments {
		detachedArgs[i] = bytes.Clone(arg)
	}
	evidence := metadataMutationEvidence{token: bytes.Clone(view.token), cebHash: bytes.Clone(view.cebHash), caller: bytes.Clone(input.CallerAddr),
		before: bytes.Clone(prior), result: bytes.Clone(want), position: bytes.Clone(position), arguments: detachedArgs, function: input.Function, role: role,
		epoch: view.cebEpoch, nonce: nonce, family: view.tokenType, shard: args.ShardCoordinator.SelfId(),
		touched: touched, systemLocus: metadataSystemLocus(view.tokenType),
		originalTx: bytes.Clone(input.OriginalTxHash), currentTx: bytes.Clone(input.CurrentTxHash),
		guardian: bytes.Clone(input.TxGuardian), relayer: bytes.Clone(input.RelayerAddr),
		gasPrice: input.GasPrice, gasProvided: input.GasProvided, gasLocked: input.GasLocked, callType: input.CallType}
	if guard.first != nil {
		return nil, guard.first
	}
	err = verifyRegistrationState(stores, func() error {
		mutable, e := host.VerifyMetadataMutation(evidence, header)
		if e != nil {
			return e
		}
		if mutable & ^allMetadataFields != 0 || touched&mutable != touched {
			return errMetadataMutation
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err = guard.admit(); err != nil {
		return nil, err
	}
	// Protected private metadata path: the original operation has admitted
	// the current CEB/lifecycle, exact schema/role/holder/PA evidence, and
	// the complete touched-field set before opening the native write guard.
	// This is not a public/native-hook route and cannot admit one.
	output, err = function.ProcessBuiltinFunction(user, user, input)
	if err != nil {
		return nil, err
	}
	if guard.first != nil {
		return nil, guard.first
	}
	if output == nil || output.ReturnCode != vmcommon.Ok {
		return nil, errMetadataMutation
	}
	if err = accounts.SaveAccount(user); err != nil {
		return nil, err
	}
	after, err := metadataRead(storage, user, key, nonce, view.tokenType)
	if err != nil {
		return nil, err
	}
	got, err := args.Marshalizer.Marshal(after.TokenMetaData)
	if err != nil {
		return nil, err
	}
	afterPosition, err := metadataPosition(storage, user, key, nonce, view.tokenType, args.Marshalizer)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(afterPosition, position) || !bytes.Equal(got, want) || before.Value.Cmp(after.Value) != 0 ||
		!bytes.Equal(before.Properties, after.Properties) {
		return nil, errMetadataMutation
	}
	return output, nil
}
