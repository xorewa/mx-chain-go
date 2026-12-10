package txsFee

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/integrationTests/vm"
	"github.com/multiversx/mx-chain-go/integrationTests/vm/txsFee/utils"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// Part A L75 and 13.2: paired ordinary execution component across the
// eight native variants. System effects here are native fixture inputs;
// this does not claim metachain emission or installed-world receipts.
// Installed-world pairing depends on SP2-13 and the 18.2 runner.
func TestQualBaseSP218OrdinaryDistributedMetadataRoleControl_MarkedRegulatedBExcluded(t *testing.T) {
	runOrdinaryDistributedMetadataRoleControl(t, false)
}

func TestQualR22SP251OrdinaryRoleMetadataReadback(t *testing.T) {
	runOrdinaryDistributedMetadataRoleControl(t, true)
}

func runOrdinaryDistributedMetadataRoleControl(t *testing.T, detached bool) {
	t.Helper()
	families := []struct {
		kind    string
		units   int64
		dynamic bool
	}{
		{core.FungibleESDT, 10, false},
		{core.NonFungibleESDT, 1, false},
		{core.NonFungibleESDTv2, 1, false},
		{core.SemiFungibleESDT, 10, false},
		{core.MetaESDT, 10, false},
		{core.DynamicNFTESDT, 1, true},
		{core.DynamicSFTESDT, 10, true},
		{core.DynamicMetaESDT, 10, true},
	}
	observations := make([]map[string]interface{}, 0, len(families))
	// Native enums are the expected decoded types, not a classification
	// inferred from the amount, nonce, family name or ordinary effects.
	wantTypes := map[string]uint32{
		core.FungibleESDT: uint32(core.Fungible), core.NonFungibleESDT: uint32(core.NonFungible),
		core.NonFungibleESDTv2: uint32(core.NonFungibleV2), core.SemiFungibleESDT: uint32(core.SemiFungible),
		core.MetaESDT: uint32(core.MetaFungible), core.DynamicNFTESDT: uint32(core.DynamicNFT),
		core.DynamicSFTESDT: uint32(core.DynamicSFT), core.DynamicMetaESDT: uint32(core.DynamicMeta),
	}
	typeRoots := make(map[string]string)
	typeRecords := make(map[string]string)
	for _, family := range families {
		t.Run(family.kind, func(t *testing.T) {
			ctx, err := vm.CreatePreparedTxProcessorWithVMs(config.EnableEpochs{}, 1)
			require.NoError(t, err)
			defer ctx.Close()
			require.NoError(t, ctx.BlockchainHook.(process.BlockChainHookHandler).SetCurrentHeader(&block.Header{Round: 7}))
			origin := []byte("12345678901234567890123456789012")
			holder := []byte("12345678901234567890123456789014")
			token := []byte("ORDINARY-abcdef")
			nonce := uint64(1)
			if family.kind == core.FungibleESDT {
				nonce = 0
			}
			for _, address := range [][]byte{origin, holder, core.ESDTSCAddress} {
				createAccWithBalance(t, ctx.Accounts, address, big.NewInt(100000000))
			}
			// The native token-type materialization is observed, not inferred
			// from the token name or manufactured token metadata.
			steps := make([]map[string]interface{}, 0)
			snapshot := func() map[string]interface{} {
				root, err := ctx.Accounts.Commit()
				require.NoError(t, err)
				accounts := make([]map[string]interface{}, 0, 4)
				for _, address := range [][]byte{origin, holder, core.ESDTSCAddress, core.SystemAccountAddress} {
					account, err := ctx.Accounts.GetExistingAccount(address)
					if err == state.ErrAccNotFound {
						accounts = append(accounts, map[string]interface{}{"address": address, "exists": false})
						continue
					}
					require.NoError(t, err)
					user := account.(state.UserAccountHandler)
					raw, err := ctx.Marshalizer.Marshal(user)
					require.NoError(t, err)
					entry := map[string]interface{}{"address": address, "exists": true, "record": raw, "balance": user.GetBalance().String(), "nonce": user.GetNonce()}
					keys := [][]byte{append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), token...), append([]byte(core.ProtectedKeyPrefix+core.ESDTRoleIdentifier+core.ESDTKeyIdentifier), token...)}
					if nonce != 0 {
						keys = append(keys, append(bytes.Clone(keys[0]), byte(1)))
					}
					records := make([]map[string]interface{}, 0, len(keys))
					for _, key := range keys {
						value, _, err := user.RetrieveValue(key)
						var readError interface{}
						if err != nil {
							require.ErrorIs(t, err, state.ErrNilTrie)
							readError = err.Error()
						}
						records = append(records, map[string]interface{}{"key": key, "value": bytes.Clone(value), "error": readError})
					}
					entry["nativeRecords"] = records
					if bytes.Equal(address, origin) || bytes.Equal(address, holder) {
						value, err := ctx.BlockchainHook.GetESDTToken(address, token, nonce)
						require.NoError(t, err)
						encoded, err := ctx.Marshalizer.Marshal(value)
						require.NoError(t, err)
						entry["token"] = encoded
						entry["quantity"] = value.Value.String()
						if detached {
							r22SP251AssertDetachedRoleMetadata(t, ctx, address, token, nonce, value, encoded, root)
						}
					}
					accounts = append(accounts, entry)
				}
				return map[string]interface{}{"root": bytes.Clone(root), "accounts": accounts}
			}
			step := func(name string, op func() (vmcommon.ReturnCode, error)) {
				t.Helper()
				ctx.CreateBlockStarted()
				ctx.TxsLogsProcessor.Clean()
				before := snapshot()
				code, err := op()
				require.NoError(t, err, name)
				require.Equal(t, vmcommon.Ok, code, name)
				intermediate := make([][]byte, 0)
				for _, item := range ctx.GetIntermediateTransactions(t) {
					raw, err := ctx.Marshalizer.Marshal(item)
					require.NoError(t, err)
					intermediate = append(intermediate, raw)
				}
				logs := make([]map[string]interface{}, 0)
				for _, item := range ctx.TxsLogsProcessor.GetAllCurrentLogs() {
					log := item.GetLogHandler()
					events := make([]map[string]interface{}, 0)
					for _, event := range log.GetLogEvents() {
						events = append(events, map[string]interface{}{"address": event.GetAddress(), "identifier": event.GetIdentifier(), "topics": event.GetTopics(), "data": event.GetData()})
					}
					logs = append(logs, map[string]interface{}{"hash": []byte(item.GetTxHash()), "address": log.GetAddress(), "events": events})
				}
				steps = append(steps, map[string]interface{}{"case": name, "before": before, "after": snapshot(), "code": code, "error": nil, "fee": ctx.TxFeeHandler.GetAccumulatedFees().String(), "developerFee": ctx.TxFeeHandler.GetDeveloperFees().String(), "gasRemaining": ctx.GetGasRemaining(), "intermediate": intermediate, "logs": logs})
			}
			effect := func(name string, address []byte, function string, args ...[]byte) {
				parts := [][]byte{[]byte(function)}
				for _, arg := range args {
					parts = append(parts, []byte(hex.EncodeToString(arg)))
				}
				step(name, func() (vmcommon.ReturnCode, error) {
					return ctx.TxProcessor.ProcessTransaction(vm.CreateTransaction(getNonce(ctx, core.ESDTSCAddress), big.NewInt(0), core.ESDTSCAddress, address, gasPrice, 100000, bytes.Join(parts, []byte("@"))))
				})
				if function == core.BuiltInFunctionSetESDTRole || function == core.BuiltInFunctionUnSetESDTRole {
					key := append([]byte(core.ProtectedKeyPrefix+core.ESDTRoleIdentifier+core.ESDTKeyIdentifier), token...)
					raw, _, err := getAccount(t, ctx, address).RetrieveValue(key)
					require.NoError(t, err)
					roles := &esdt.ESDTRoles{}
					if len(raw) != 0 {
						require.NoError(t, ctx.Marshalizer.Unmarshal(roles, raw))
					}
					if function == core.BuiltInFunctionSetESDTRole {
						require.Contains(t, roles.Roles, args[1])
					} else {
						require.NotContains(t, roles.Roles, args[1])
					}
				}
				if function == core.BuiltInFunctionESDTFreeze || function == core.BuiltInFunctionESDTUnFreeze {
					current, err := ctx.BlockchainHook.GetESDTToken(address, token, nonce)
					require.NoError(t, err)
					require.Equal(t, function == core.BuiltInFunctionESDTFreeze, builtInFunctions.ESDTUserMetadataFromBytes(current.Properties).Frozen)
				}
			}
			// Keep the earlier SP2-18 transcript unmodified. For SP2-51,
			// use an existing local native token type effect (component fixture,
			// not a metachain-emission or consensus receipt). Read the
			// committed global type through the native decoder and raw trie.
			if detached {
				typeKey := append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), token...)
				settings, err := builtInFunctions.NewESDTGlobalSettingsFunc(ctx.Accounts, ctx.Marshalizer, false, core.BuiltInFunctionESDTPause, func() bool { return true })
				require.NoError(t, err)
				wantType, ok := wantTypes[family.kind]
				require.True(t, ok)
				typeSetter, err := ctx.BlockchainHook.(process.BlockChainHookHandler).GetBuiltinFunctionsContainer().Get(core.ESDTSetTokenType)
				require.NoError(t, err)
				step("type_materialization", func() (vmcommon.ReturnCode, error) {
					// The existing native component writer owns its system
					// account save (creator numbering fixture). Exercise
					// that writer just for local ordinary fixture setup.
					output, err := typeSetter.ProcessBuiltinFunction(nil, nil, &vmcommon.ContractCallInput{
						VMInput: vmcommon.VMInput{CallerAddr: core.ESDTSCAddress, CallValue: big.NewInt(0),
							Arguments: [][]byte{token, []byte(family.kind)}},
						RecipientAddr: core.SystemAccountAddress, Function: core.ESDTSetTokenType,
					})
					if err != nil {
						return vmcommon.UserError, err
					}
					require.NotNil(t, output)
					return output.ReturnCode, nil
				})
				before := steps[0]["before"].(map[string]interface{})["root"].([]byte)
				after := steps[0]["after"].(map[string]interface{})["root"].([]byte)
				require.NotEqual(t, before, after)
				require.Zero(t, ctx.Accounts.JournalLen())
				system, err := ctx.Accounts.GetExistingAccount(core.SystemAccountAddress)
				require.NoError(t, err)
				raw, _, err := system.(state.UserAccountHandler).RetrieveValue(typeKey)
				require.NoError(t, err)
				require.NotEmpty(t, raw)
				actualType, err := settings.GetTokenType(typeKey)
				require.NoError(t, err)
				require.Equal(t, wantType, actualType)
				metadata := builtInFunctions.ESDTGlobalMetadataFromBytes(raw)
				require.NotZero(t, metadata.TokenType)
				require.Equal(t, raw, metadata.ToBytes())
				committed, err := ctx.Accounts.RootHash()
				require.NoError(t, err)
				require.Equal(t, after, committed)
				require.Zero(t, ctx.Accounts.JournalLen())
				require.NotContains(t, typeRoots, string(after))
				require.NotContains(t, typeRecords, string(raw))
				typeRoots[string(after)] = family.kind
				typeRecords[string(raw)] = family.kind
				steps[0]["committedNativeType"] = actualType
				steps[0]["committedNativeTypeRecord"] = bytes.Clone(raw)
			} else {
				step("type_materialization", func() (vmcommon.ReturnCode, error) {
					return ctx.TxProcessor.ProcessTransaction(setTokenTypeTx(core.ESDTSCAddress, 100000, token, family.kind))
				})
			}
			role := core.ESDTRoleNFTCreate
			if nonce == 0 {
				role = core.ESDTRoleLocalMint
			}
			effect("grant_native_role", origin, core.BuiltInFunctionSetESDTRole, token, []byte(role))
			if nonce == 0 {
				step("mint", func() (vmcommon.ReturnCode, error) {
					tx := vm.CreateTransaction(getNonce(ctx, origin), big.NewInt(0), origin, origin, gasPrice, 100000, []byte(core.BuiltInFunctionESDTLocalMint+"@"+hex.EncodeToString(token)+"@0a"))
					return ctx.TxProcessor.ProcessTransaction(tx)
				})
			} else {
				if family.units > 1 {
					effect("grant_quantity_role", origin, core.BuiltInFunctionSetESDTRole, token, []byte(core.ESDTRoleNFTAddQuantity))
				}
				step("create", func() (vmcommon.ReturnCode, error) {
					md := GetDefaultMetaData()
					md.TokenId = []byte(hex.EncodeToString(token))
					tx := createTokenTx(origin, origin, 100000, family.units, md)
					tx.Nonce = getNonce(ctx, origin)
					return ctx.TxProcessor.ProcessTransaction(tx)
				})
			}
			transfer := func(name string, sender, receiver []byte) {
				step(name, func() (vmcommon.ReturnCode, error) {
					tx := utils.CreateESDTTransferTx(getNonce(ctx, sender), sender, receiver, token, big.NewInt(1), gasPrice, 1000000)
					if nonce != 0 {
						tx = utils.CreateESDTNFTTransferTx(getNonce(ctx, sender), sender, receiver, token, nonce, big.NewInt(1), gasPrice, 1000000, "")
					}
					return ctx.TxProcessor.ProcessTransaction(tx)
				})
			}
			transfer("first_distribution", origin, holder)
			// Native System-SC role matrix (checkSpecialRolesAccordingToTokenType):
			// static SFT/Meta have creation, quantity, burn and transfer roles but
			// no metadata mutation roles. Fungible has no nonce metadata.
			if family.kind == core.NonFungibleESDT || family.kind == core.NonFungibleESDTv2 || family.dynamic {
				mutate := func(name, role string, tx *transaction.Transaction) {
					effect("grant_"+name, holder, core.BuiltInFunctionSetESDTRole, token, []byte(role))
					step(name, func() (vmcommon.ReturnCode, error) {
						tx.Nonce = getNonce(ctx, holder)
						return ctx.TxProcessor.ProcessTransaction(tx)
					})
					effect("revoke_"+name, holder, core.BuiltInFunctionUnSetESDTRole, token, []byte(role))
				}
				mutate("attributes_update", core.ESDTRoleNFTUpdateAttributes, vm.CreateTransaction(0, big.NewInt(0), holder, holder, gasPrice, 100000, []byte(core.BuiltInFunctionESDTNFTUpdateAttributes+"@"+hex.EncodeToString(token)+"@01@"+hex.EncodeToString([]byte("ordinary updated attributes")))))
				mutate("add_uri", core.ESDTRoleNFTAddURI, vm.CreateTransaction(0, big.NewInt(0), holder, holder, gasPrice, 100000, []byte(core.BuiltInFunctionESDTNFTAddURI+"@"+hex.EncodeToString(token)+"@01@"+hex.EncodeToString([]byte("ordinary URI")))))
				md := GetDefaultMetaData()
				md.TokenId = []byte(hex.EncodeToString(token))
				md.Nonce = []byte("01")
				md.Royalties = []byte("14")
				md.Attributes = []byte(hex.EncodeToString([]byte("ordinary updated metadata")))
				mutate("modify_creator", core.ESDTRoleModifyCreator, esdtModifyCreatorTx(holder, holder, 100000, md))
				mutate("modify_royalties", core.ESDTRoleModifyRoyalties, esdtModifyRoyaltiesTx(holder, holder, 100000, md))
				mutate("set_new_uris", core.ESDTRoleSetNewURI, esdtSetNewUrisTx(holder, holder, 100000, md))
				mutate("metadata_recreate", core.ESDTRoleNFTRecreate, esdtMetaDataRecreateTx(holder, holder, 100000, md))
				mutate("metadata_update", core.ESDTRoleNFTUpdate, esdtMetaDataUpdateTx(holder, holder, 100000, md))
			}
			controlArgs := [][]byte{token}
			if nonce != 0 {
				controlArgs = [][]byte{append(bytes.Clone(token), byte(1))}
			}
			effect("freeze_holder", holder, core.BuiltInFunctionESDTFreeze, controlArgs...)
			effect("unfreeze_holder", holder, core.BuiltInFunctionESDTUnFreeze, controlArgs...)
			effect("pause", core.SystemAccountAddress, core.BuiltInFunctionESDTPause, token)
			effect("unpause", core.SystemAccountAddress, core.BuiltInFunctionESDTUnPause, token)
			effect("grant_transfer_role", origin, core.BuiltInFunctionSetESDTRole, token, []byte(core.ESDTRoleTransfer))
			effect("set_limited_transfer", core.SystemAccountAddress, core.BuiltInFunctionESDTSetLimitedTransfer, token)
			effect("unset_limited_transfer", core.SystemAccountAddress, core.BuiltInFunctionESDTUnSetLimitedTransfer, token)
			effect("revoke_transfer_role", origin, core.BuiltInFunctionUnSetESDTRole, token, []byte(core.ESDTRoleTransfer))
			transfer("return_distribution", holder, origin)
			transfer("repeat_distribution", origin, holder)
			effect("revoke_native_role", origin, core.BuiltInFunctionUnSetESDTRole, token, []byte(role))
			finalOrigin, err := ctx.BlockchainHook.GetESDTToken(origin, token, nonce)
			require.NoError(t, err)
			finalHolder, err := ctx.BlockchainHook.GetESDTToken(holder, token, nonce)
			require.NoError(t, err)
			require.Equal(t, big.NewInt(family.units-1), finalOrigin.Value)
			require.Equal(t, big.NewInt(1), finalHolder.Value)
			if nonce != 0 && family.units > 1 {
				effect("revoke_quantity_role", origin, core.BuiltInFunctionUnSetESDTRole, token, []byte(core.ESDTRoleNFTAddQuantity))
			}
			effect("freeze_before_wipe", holder, core.BuiltInFunctionESDTFreeze, controlArgs...)
			effect("wipe_holder", holder, core.BuiltInFunctionESDTWipe, controlArgs...)
			wiped, err := ctx.BlockchainHook.GetESDTToken(holder, token, nonce)
			require.NoError(t, err)
			require.Zero(t, wiped.Value.Sign())
			observations = append(observations, map[string]interface{}{"family": family.kind, "steps": steps})
		})
	}
	require.Len(t, observations, len(families))
	if detached {
		require.Len(t, typeRoots, len(families))
		require.Len(t, typeRecords, len(families))
	}
	raw, err := json.MarshalIndent(observations, "", "  ")
	require.NoError(t, err)
	if path := os.Getenv("BASE_SP218_METADATA_REFERENCE"); path != "" {
		expected, err := os.ReadFile(path)
		require.NoError(t, err)
		require.True(t, bytes.Equal(expected, raw), "ordinary distributed metadata/role/control projection differs")
	}
	if path := os.Getenv("BASE_SP218_METADATA_OBSERVATION"); path != "" {
		require.NoError(t, os.WriteFile(path, raw, 0600))
	}
}

// Pair actual source and receiving processors. A native transfer's emitted
// SCR (rather than a reconstructed payload) is delivered for nonce families.
// Fungible transfers use the unchanged original on the receiving shard.
func TestQualBaseSP218OrdinaryCrossShardMetadata_MarkedRegulatedBExcluded(t *testing.T) {
	families := []string{core.FungibleESDT, core.NonFungibleESDT, core.NonFungibleESDTv2, core.SemiFungibleESDT, core.MetaESDT, core.DynamicNFTESDT, core.DynamicSFTESDT, core.DynamicMetaESDT}
	observations := make([]map[string]interface{}, 0, len(families))
	for _, family := range families {
		t.Run(family, func(t *testing.T) {
			source, err := vm.CreatePreparedTxProcessorWithVMsMultiShard(0, config.EnableEpochs{}, 1)
			require.NoError(t, err)
			defer source.Close()
			destination, err := vm.CreatePreparedTxProcessorWithVMsMultiShard(1, config.EnableEpochs{}, 1)
			require.NoError(t, err)
			defer destination.Close()
			origin := []byte("12345678901234567890123456789010")
			holder := []byte("12345678901234567890123456789011")
			token := []byte("ORDINARY-abcdef")
			require.Equal(t, uint32(0), source.ShardCoordinator.ComputeId(origin))
			require.Equal(t, uint32(1), destination.ShardCoordinator.ComputeId(holder))
			nonce := uint64(1)
			units := int64(1)
			if family == core.FungibleESDT {
				nonce, units = 0, 10
			}
			if family == core.SemiFungibleESDT || family == core.MetaESDT || family == core.DynamicSFTESDT || family == core.DynamicMetaESDT {
				units = 10
			}
			for _, ctx := range []*vm.VMTestContext{source, destination} {
				require.NoError(t, ctx.BlockchainHook.(process.BlockChainHookHandler).SetCurrentHeader(&block.Header{Round: 7}))
				if nonce != 0 {
					systemAddress := bytes.Clone(core.SystemAccountAddress)
					systemAddress[len(systemAddress)-1] = byte(ctx.ShardCoordinator.SelfId())
					utils.ProcessSCRResult(t, ctx, &smartContractResult.SmartContractResult{
						SndAddr: core.ESDTSCAddress, RcvAddr: systemAddress, Value: big.NewInt(0),
						Data: setTokenTypeTx(core.ESDTSCAddress, 0, token, family).Data,
					}, vmcommon.Ok, nil)
				}
			}
			createAccWithBalance(t, source.Accounts, origin, big.NewInt(100000000))
			createAccWithBalance(t, destination.Accounts, holder, big.NewInt(100000000))
			if nonce == 0 {
				utils.CreateAccountWithESDTBalance(t, source.Accounts, origin, big.NewInt(0), token, 0, big.NewInt(units), uint32(core.Fungible))
			} else {
				roles := [][]byte{[]byte(core.ESDTRoleNFTCreate)}
				if units > 1 {
					roles = append(roles, []byte(core.ESDTRoleNFTAddQuantity))
				}
				utils.SetESDTRoles(t, source.Accounts, origin, token, roles)
				md := GetDefaultMetaData()
				md.TokenId = []byte(hex.EncodeToString(token))
				code, err := source.TxProcessor.ProcessTransaction(createTokenTx(origin, origin, 100000, units, md))
				require.NoError(t, err)
				require.Equal(t, vmcommon.Ok, code)
			}
			snapshot := func() []map[string]interface{} {
				result := make([]map[string]interface{}, 0, 2)
				for i, ctx := range []*vm.VMTestContext{source, destination} {
					address := [][]byte{origin, holder}[i]
					root, err := ctx.Accounts.Commit()
					require.NoError(t, err)
					user := getAccount(t, ctx, address)
					account, err := ctx.Marshalizer.Marshal(user)
					require.NoError(t, err)
					value, err := ctx.BlockchainHook.GetESDTToken(address, token, nonce)
					require.NoError(t, err)
					raw, err := ctx.Marshalizer.Marshal(value)
					require.NoError(t, err)
					result = append(result, map[string]interface{}{"shard": i, "root": bytes.Clone(root), "account": account, "token": raw, "quantity": value.Value.String(), "balance": user.GetBalance().String(), "nonce": user.GetNonce()})
				}
				return result
			}
			steps := make([]map[string]interface{}, 0)
			step := func(name string, ctx *vm.VMTestContext, op func() (vmcommon.ReturnCode, error)) {
				ctx.CreateBlockStarted()
				ctx.TxsLogsProcessor.Clean()
				before := snapshot()
				code, err := op()
				require.NoError(t, err, name)
				require.Equal(t, vmcommon.Ok, code, name)
				outputs := make([][]byte, 0)
				for _, item := range ctx.GetIntermediateTransactions(t) {
					raw, err := ctx.Marshalizer.Marshal(item)
					require.NoError(t, err)
					outputs = append(outputs, raw)
				}
				logs := make([]map[string]interface{}, 0)
				for _, item := range ctx.TxsLogsProcessor.GetAllCurrentLogs() {
					log := item.GetLogHandler()
					events := make([]map[string]interface{}, 0)
					for _, event := range log.GetLogEvents() {
						events = append(events, map[string]interface{}{"address": event.GetAddress(), "identifier": event.GetIdentifier(), "topics": event.GetTopics(), "data": event.GetData()})
					}
					logs = append(logs, map[string]interface{}{"hash": []byte(item.GetTxHash()), "address": log.GetAddress(), "events": events})
				}
				steps = append(steps, map[string]interface{}{"case": name, "before": before, "after": snapshot(), "code": code, "error": nil, "fee": ctx.TxFeeHandler.GetAccumulatedFees().String(), "developerFee": ctx.TxFeeHandler.GetDeveloperFees().String(), "gasRemaining": ctx.GetGasRemaining(), "intermediate": outputs, "logs": logs})
			}
			transfer := func(name string, src, dst *vm.VMTestContext, sender, receiver []byte) {
				tx := utils.CreateESDTTransferTx(getNonce(src, sender), sender, receiver, token, big.NewInt(1), gasPrice, 1000000)
				if nonce != 0 {
					tx = utils.CreateESDTNFTTransferTx(getNonce(src, sender), sender, receiver, token, nonce, big.NewInt(1), gasPrice, 1000000, "")
				}
				step(name+"_source", src, func() (vmcommon.ReturnCode, error) { return src.TxProcessor.ProcessTransaction(tx) })
				if nonce == 0 {
					step(name+"_destination", dst, func() (vmcommon.ReturnCode, error) { return dst.TxProcessor.ProcessTransaction(tx) })
				} else {
					var matching []*smartContractResult.SmartContractResult
					for _, item := range src.GetIntermediateTransactions(t) {
						if bytes.Equal(item.GetRcvAddr(), receiver) {
							scr, ok := item.(*smartContractResult.SmartContractResult)
							require.True(t, ok)
							matching = append(matching, scr)
						}
					}
					require.Len(t, matching, 1)
					step(name+"_destination", dst, func() (vmcommon.ReturnCode, error) { return dst.ScProcessor.ProcessSmartContractResult(matching[0]) })
				}
			}
			transfer("first_distribution", source, destination, origin, holder)
			if family == core.NonFungibleESDT || family == core.NonFungibleESDTv2 {
				utils.SetESDTRoles(t, destination.Accounts, holder, token, [][]byte{[]byte(core.ESDTRoleNFTUpdateAttributes)})
				step("holder_metadata_update", destination, func() (vmcommon.ReturnCode, error) {
					tx := vm.CreateTransaction(getNonce(destination, holder), big.NewInt(0), holder, holder, gasPrice, 100000, []byte(core.BuiltInFunctionESDTNFTUpdateAttributes+"@"+hex.EncodeToString(token)+"@01@"+hex.EncodeToString([]byte("distributed attributes"))))
					return destination.TxProcessor.ProcessTransaction(tx)
				})
			} else if family == core.DynamicNFTESDT || family == core.DynamicSFTESDT || family == core.DynamicMetaESDT {
				utils.SetESDTRoles(t, destination.Accounts, holder, token, [][]byte{[]byte(core.ESDTRoleNFTUpdate)})
				step("holder_metadata_update", destination, func() (vmcommon.ReturnCode, error) {
					md := GetDefaultMetaData()
					md.TokenId = []byte(hex.EncodeToString(token))
					md.Nonce = []byte("01")
					md.Attributes = []byte(hex.EncodeToString([]byte("distributed attributes")))
					tx := esdtMetaDataUpdateTx(holder, holder, 100000, md)
					tx.Nonce = getNonce(destination, holder)
					return destination.TxProcessor.ProcessTransaction(tx)
				})
			}
			transfer("return_distribution", destination, source, holder, origin)
			transfer("repeat_distribution", source, destination, origin, holder)
			current := snapshot()
			require.Equal(t, big.NewInt(units-1).String(), current[0]["quantity"])
			require.Equal(t, "1", current[1]["quantity"])
			observations = append(observations, map[string]interface{}{"family": family, "steps": steps})
		})
	}
	require.Len(t, observations, len(families))
	raw, err := json.MarshalIndent(observations, "", "  ")
	require.NoError(t, err)
	if path := os.Getenv("BASE_SP218_METADATA_CROSS_REFERENCE"); path != "" {
		expected, err := os.ReadFile(path)
		require.NoError(t, err)
		require.True(t, bytes.Equal(expected, raw), "ordinary cross-shard metadata projection differs")
	}
	if path := os.Getenv("BASE_SP218_METADATA_CROSS_OBSERVATION"); path != "" {
		require.NoError(t, os.WriteFile(path, raw, 0600))
	}
}
