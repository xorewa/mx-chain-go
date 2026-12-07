package drwa

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	native "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

type f2MetadataCase struct {
	function, role string
	fields         metadataFields
	args           [][]byte
}

var f2MetadataToken = []byte("TOKEN-abcdef")
var f2MetadataKey = append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), f2MetadataToken...)
var f2MetadataCases = []f2MetadataCase{
	{core.BuiltInFunctionESDTNFTUpdateAttributes, core.ESDTRoleNFTUpdateAttributes, metadataAttributes, [][]byte{[]byte("changed attributes")}},
	{core.BuiltInFunctionESDTNFTAddURI, core.ESDTRoleNFTAddURI, metadataURIs, [][]byte{[]byte("additional URI")}},
	{core.ESDTSetNewURIs, core.ESDTRoleSetNewURI, metadataURIs, [][]byte{[]byte("replacement URI")}},
	{core.ESDTModifyCreator, core.ESDTRoleModifyCreator, metadataCreator, nil},
	{core.ESDTModifyRoyalties, core.ESDTRoleModifyRoyalties, metadataRoyalties, [][]byte{{25}}},
	{core.ESDTMetaDataUpdate, core.ESDTRoleNFTUpdate, metadataCreator | metadataName, [][]byte{[]byte("updated name"), nil, nil, nil, nil}},
	{core.ESDTMetaDataRecreate, core.ESDTRoleNFTRecreate, allMetadataFields, [][]byte{[]byte("recreated"), {50}, []byte("new hash"), []byte("new attrs"), []byte("new uri")}},
}

func f2MetadataInitial() *esdt.MetaData {
	return &esdt.MetaData{Nonce: 1, Name: []byte("initial"), Creator: bytes.Repeat([]byte{8}, 32),
		Royalties: 10, Hash: []byte("hash"), Attributes: []byte("attrs"), URIs: [][]byte{[]byte("uri")}}
}

func f2MetadataResult(c f2MetadataCase, caller []byte) *esdt.MetaData {
	m := f2MetadataInitial()
	switch c.function {
	case core.BuiltInFunctionESDTNFTUpdateAttributes:
		m.Attributes = []byte("changed attributes")
	case core.BuiltInFunctionESDTNFTAddURI:
		m.URIs = append(m.URIs, []byte("additional URI"))
	case core.ESDTSetNewURIs:
		m.URIs = [][]byte{[]byte("replacement URI")}
	case core.ESDTModifyCreator:
		m.Creator = caller
	case core.ESDTModifyRoyalties:
		m.Royalties = 25
	case core.ESDTMetaDataUpdate:
		m.Creator, m.Name = caller, []byte("updated name")
	case core.ESDTMetaDataRecreate:
		m.Creator, m.Name, m.Royalties = caller, []byte("recreated"), 50
		m.Hash, m.Attributes, m.URIs = []byte("new hash"), []byte("new attrs"), [][]byte{[]byte("new uri")}
	}
	return m
}

type f2MetadataPolicy struct {
	t                *testing.T
	c                f2MetadataCase
	caller           []byte
	family           core.ESDTType
	deny             error
	calls            int
	immutableCreator bool
	verifyHook       func()
	*qualLifecycleHost
}

func (p *f2MetadataPolicy) VerifyMetadataMutation(e metadataMutationEvidence, _ *HeaderTimeContext) (metadataFields, error) {
	p.calls++
	require.Equal(p.t, p.c.function, e.function)
	require.Equal(p.t, p.c.role, e.role)
	require.Equal(p.t, p.c.fields, e.touched)
	require.Equal(p.t, p.caller, e.caller)
	require.Equal(p.t, uint32(p.family), e.family)
	require.Equal(p.t, f2MetadataToken, e.token)
	require.Equal(p.t, uint64(1), e.nonce)
	m := &marshal.GogoProtoMarshalizer{}
	var prior esdt.ESDigitalToken
	require.NoError(p.t, m.Unmarshal(&prior, e.before))
	require.Equal(p.t, f2MetadataInitial(), prior.TokenMetaData)
	var result esdt.MetaData
	require.NoError(p.t, m.Unmarshal(&result, e.result))
	require.Equal(p.t, f2MetadataResult(p.c, p.caller), &result)
	if p.verifyHook != nil {
		p.verifyHook()
	}
	if p.immutableCreator {
		return allMetadataFields & ^metadataCreator, p.deny
	}
	return allMetadataFields, p.deny
}

func f2MetadataArgs(store state.AccountsAdapter, coord vmcommon.Coordinator) native.ArgsCreateBuiltInFunctionContainer {
	args := routeBuiltinArgs(store, coord, qualContainmentAddress)
	args.EnableEpochsHandler.(*enableEpochsHandlerMock.EnableEpochsHandlerStub).AddActiveFlags(native.DynamicEsdtFlag, native.FixCorrectSmallIntAndGasLimitsFlag)
	return args
}

func f2MetadataSetType(t *testing.T, store state.AccountsAdapter, family core.ESDTType) {
	t.Helper()
	_, err := store.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	settings, err := native.NewESDTGlobalSettingsFunc(store, &marshal.GogoProtoMarshalizer{}, true, core.BuiltInFunctionESDTPause, func() bool { return true })
	require.NoError(t, err)
	require.NoError(t, settings.SetTokenType(f2MetadataKey, uint32(family)))
}

func f2MetadataRole(t *testing.T, store state.AccountsAdapter, addr []byte, roles ...string) {
	t.Helper()
	account, err := store.LoadAccount(addr)
	require.NoError(t, err)
	roleBytes := make([][]byte, len(roles))
	for i, r := range roles {
		roleBytes[i] = []byte(r)
	}
	encoded, err := (&marshal.GogoProtoMarshalizer{}).Marshal(&esdt.ESDTRoles{Roles: roleBytes})
	require.NoError(t, err)
	roleKey := append([]byte(core.ProtectedKeyPrefix+core.ESDTRoleIdentifier+core.ESDTKeyIdentifier), f2MetadataToken...)
	require.NoError(t, account.(vmcommon.UserAccountHandler).AccountDataHandler().SaveKeyValue(roleKey, encoded))
	require.NoError(t, store.SaveAccount(account))
}

func f2MetadataInput(c f2MetadataCase, addr []byte) *vmcommon.ContractCallInput {
	return &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: addr, CallValue: new(big.Int), GasProvided: 100000,
		Arguments: append([][]byte{bytes.Clone(f2MetadataToken), {1}}, c.args...)}, RecipientAddr: addr, Function: c.function}
}

func f2MetadataDistribution(t *testing.T, family core.ESDTType) ([]*qualTransitionMultiFixture, [][]byte) {
	t.Helper()
	f := make([]*qualTransitionMultiFixture, 3)
	addr := make([][]byte, 3)
	for i := range f {
		f[i] = qualTransitionMulti(t, uint32(i), native.DynamicEsdtFlag)
		addr[i] = bytes.Repeat([]byte{byte(i + 4)}, 32)
		addr[i][31] = byte(i)
		require.Equal(t, uint32(i), f[i].coordinator.ComputeId(addr[i]))
		f2MetadataSetType(t, f[i].store, family)
		require.NoError(t, f[i].hook.SetCurrentHeader(&block.Header{Round: 17}))
	}
	key := append(bytes.Clone(f2MetadataKey), 1)
	q := int64(9)
	single := family == core.NonFungibleV2 || family == core.DynamicNFT
	if single {
		q = 1
	}
	m := f2MetadataInitial()
	value := &esdt.ESDigitalToken{Type: uint32(family), Value: big.NewInt(q), TokenMetaData: m}
	if family == core.SemiFungible || family == core.MetaFungible || family == core.DynamicSFT || family == core.DynamicMeta {
		f[0].seedNonce(t, core.SystemAccountAddress, key, value)
		value.TokenMetaData = nil
	}
	f[0].seedNonce(t, addr[0], key, value)
	if single {
		// Unique units visit all three shards sequentially, never duplicate.
		for _, pair := range [][2]int{{0, 1}, {1, 2}} {
			input, wire := f[pair[0]].sendNonce(t, core.BuiltInFunctionMultiESDTNFTTransfer, addr[pair[0]], addr[pair[1]], f2MetadataToken, 1)
			require.Equal(t, m, wire.TokenMetaData)
			f[pair[1]].receiveNonce(t, input)
		}
	} else {
		for i := 1; i <= 2; i++ {
			input, wire := f[0].sendNonce(t, core.BuiltInFunctionMultiESDTNFTTransfer, addr[0], addr[i], f2MetadataToken, 3)
			require.Equal(t, m, wire.TokenMetaData)
			f[i].receiveNonce(t, input)
		}
	}
	for i := range f {
		root, err := f[i].store.Commit()
		require.NoError(t, err)
		require.NoError(t, f[i].store.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
		holder, err := f[i].store.GetExistingAccount(addr[i])
		require.NoError(t, err)
		value, absent, err := f[i].storage.GetESDTNFTTokenOnDestination(holder.(vmcommon.UserAccountHandler), f2MetadataKey, 1)
		require.NoError(t, err)
		if single && i != 2 {
			require.True(t, absent)
			require.Zero(t, value.Value.Sign())
		} else {
			require.False(t, absent)
			require.Equal(t, uint32(family), value.Type)
			require.Equal(t, m, value.TokenMetaData)
			if single {
				require.Equal(t, big.NewInt(1), value.Value)
			} else {
				require.Equal(t, big.NewInt(3), value.Value)
			}
		}
	}
	return f, addr
}

func TestF2SP240NativeDistributedMetadata(t *testing.T) {
	for _, family := range []core.ESDTType{core.NonFungibleV2, core.DynamicNFT, core.SemiFungible, core.MetaFungible, core.DynamicSFT, core.DynamicMeta} {
		for _, c := range f2MetadataCases {
			t.Run(family.String()+"/"+c.function, func(t *testing.T) {
				f, addr := f2MetadataDistribution(t, family)
				i := 2
				caller := addr[i]
				f2MetadataRole(t, f[i].store, caller, c.role)
				root, err := f[i].store.Commit()
				require.NoError(t, err)
				boundary, err := NewRollbackContainment(f[i].store)
				require.NoError(t, err)
				args := f2MetadataArgs(f[i].store, f[i].coordinator)
				input := f2MetadataInput(c, caller)
				host := &f2MetadataPolicy{t: t, c: c, caller: caller, family: family}
				view := lifecycleReadView{token: f2MetadataToken, tokenType: uint32(family), cebEpoch: 1, activation: "Active", lifecycle: "OPEN"}
				err = boundary.Execute(func() (*vmcommon.VMOutput, error) {
					return runMetadataMutation(boundary.stores, view, nil, args, f[i].hook, input, host)
				})
				if family == core.SemiFungible || family == core.MetaFungible {
					require.ErrorIs(t, err, errMetadataMutation)
					require.Zero(t, host.calls)
					got, e := f[i].store.RootHash()
					require.NoError(t, e)
					require.Equal(t, root, got)
					require.Zero(t, f[i].store.JournalLen())
					return
				}
				require.NoError(t, err)
				require.Equal(t, 1, host.calls)
				roots, output, err := boundary.Commit()
				require.NoError(t, err)
				require.Len(t, output, 1)
				require.Equal(t, vmcommon.Ok, output[0].ReturnCode)
				require.NoError(t, f[i].store.RecreateTrie(holders.NewDefaultRootHashesHolder(roots[0])))
				user, err := f[i].store.GetExistingAccount(caller)
				require.NoError(t, err)
				got, _, err := f[i].storage.GetESDTNFTTokenOnDestination(user.(vmcommon.UserAccountHandler), f2MetadataKey, 1)
				require.NoError(t, err)
				require.Equal(t, f2MetadataResult(c, caller), got.TokenMetaData)
				require.Equal(t, uint32(family), got.Type)
				if family == core.NonFungibleV2 || family == core.DynamicNFT {
					require.Equal(t, big.NewInt(1), got.Value)
				} else {
					require.Equal(t, big.NewInt(3), got.Value)
				}
			})
		}
	}
}

func TestF2SP240MetadataRoleAndPolicyDenial(t *testing.T) {
	c := f2MetadataCases[5] // Update implicitly changes Creator.
	for _, mode := range []string{"policy", "immutable creator", "role", "phase", "bad arguments", "gas", "wrong native type", "absent metadata", "save fault", "nil accounts", "bad gas config", "unknown function", "missing account", "missing nonce", "zero nonce", "decode fault", "prior marshal", "schema marshal", "position marshal", "late marshal", "nil hook", "after schema marshal", "after position marshal", "after decode fault"} {
		t.Run(mode, func(t *testing.T) {
			f, addr := f2MetadataDistribution(t, core.DynamicNFT)
			x, caller := f[2], addr[2]
			if mode != "role" {
				f2MetadataRole(t, x.store, caller, c.role)
			}
			if mode == "wrong native type" {
				f2MetadataSetType(t, x.store, core.DynamicSFT)
			}
			if mode == "absent metadata" {
				x.seedNonce(t, caller, append(bytes.Clone(f2MetadataKey), 1), &esdt.ESDigitalToken{Type: uint32(core.DynamicNFT), Value: big.NewInt(1)})
			}
			root, err := x.store.Commit()
			require.NoError(t, err)
			b, err := NewRollbackContainment(x.store)
			require.NoError(t, err)
			policy := &f2MetadataPolicy{t: t, c: c, caller: caller, family: core.DynamicNFT}
			input := f2MetadataInput(c, caller)
			view := lifecycleReadView{token: f2MetadataToken, tokenType: uint32(core.DynamicNFT), cebEpoch: 1, activation: "Active", lifecycle: "SETUP"}
			args := f2MetadataArgs(x.store, x.coordinator)
			hook := vmcommon.BlockchainDataHook(x.hook)
			switch mode {
			case "nil hook":
				hook = nil
			case "nil accounts":
				args.Accounts = nil
			case "bad gas config":
				args.GasMap = nil
			case "unknown function":
				input.Function = "unknown"
			case "missing account":
				input.CallerAddr = bytes.Repeat([]byte{10}, 32)
				input.RecipientAddr = input.CallerAddr
			case "missing nonce":
				input.Arguments[1] = []byte{2}
			case "zero nonce":
				input.Arguments[1] = nil
			case "decode fault", "prior marshal", "schema marshal", "position marshal", "late marshal", "after schema marshal", "after position marshal", "after decode fault":
				base := &marshal.GogoProtoMarshalizer{}
				fail := errors.New("fixture metadata codec fault")
				tokenCalls, metadataCalls, decodeCalls := 0, 0, 0
				args.Marshalizer = &marshallerMock.MarshalizerStub{
					MarshalCalled: func(obj interface{}) ([]byte, error) {
						switch obj.(type) {
						case *esdt.ESDigitalToken:
							tokenCalls++
							if mode == "position marshal" && tokenCalls == 1 || mode == "prior marshal" && tokenCalls == 2 || mode == "late marshal" && tokenCalls == 4 || mode == "after position marshal" && tokenCalls == 5 {
								return nil, fail
							}
						case *esdt.MetaData:
							metadataCalls++
							if mode == "schema marshal" || mode == "after schema marshal" && metadataCalls == 2 {
								return nil, fail
							}
						}
						return base.Marshal(obj)
					},
					UnmarshalCalled: func(obj interface{}, raw []byte) error {
						if _, ok := obj.(*esdt.ESDigitalToken); ok {
							decodeCalls++
							if mode == "decode fault" || mode == "after decode fault" && decodeCalls == 4 {
								return fail
							}
						}
						return base.Unmarshal(obj, raw)
					},
				}
			case "policy":
				policy.deny = errors.New("fixture denies Creator mutability")
			case "immutable creator":
				policy.immutableCreator = true
			case "phase":
				view.lifecycle = "REQUALIFYING"
			case "bad arguments":
				input.Arguments = input.Arguments[:2]
			case "gas":
				input.GasProvided = 0
			case "save fault":
				x.store.saveErr = errors.New("fixture save fault")
			}
			err = b.Execute(func() (*vmcommon.VMOutput, error) {
				return runMetadataMutation(b.stores, view, nil, args, hook, input, policy)
			})
			x.store.saveErr = nil
			require.Error(t, err)
			got, e := x.store.RootHash()
			require.NoError(t, e)
			require.Equal(t, root, got)
			require.Zero(t, x.store.JournalLen())
		})
	}
}

// Ordinary-token dispatcher classification must preserve native result, gas,
// events and state. Both sides execute the actual pinned factory, not the
// DRWA metadata component.
func TestF2SP240OrdinaryDifferential(t *testing.T) {
	for _, family := range []core.ESDTType{core.NonFungibleV2, core.DynamicNFT, core.DynamicSFT, core.DynamicMeta} {
		for _, c := range f2MetadataCases {
			t.Run(family.String()+"/"+c.function, func(t *testing.T) {
				var roots [][]byte
				var outputs []*vmcommon.VMOutput
				for _, admission := range []bool{false, true} {
					f, addr := f2MetadataDistribution(t, family)
					x, caller := f[2], addr[2]
					f2MetadataRole(t, x.store, caller, c.role)
					_, err := x.store.Commit()
					require.NoError(t, err)
					args := f2MetadataArgs(x.store, x.coordinator)
					creator, err := native.NewBuiltInFunctionsCreator(args)
					require.NoError(t, err)
					require.NoError(t, creator.CreateBuiltInFunctionContainer())
					require.NoError(t, creator.SetBlockchainHook(x.hook))
					fn, err := creator.BuiltInFunctionContainer().Get(c.function)
					require.NoError(t, err)
					input := f2MetadataInput(c, caller)
					if admission {
						gate := NewBuiltInAdmission(&qualSP225Classifier{regulated: map[string]bool{}})
						require.NoError(t, gate.AdmitBuiltIn(fn, input))
					}
					require.NoError(t, x.hook.GetBuiltinFunctionsContainer().Add(c.function, fn))
					meter, off := sp238Metered(x.store.qualNativeStore)
					var output *vmcommon.VMOutput
					work := meter.measure(t, func() error {
						var runErr error
						output, runErr = x.hook.ProcessBuiltInFunction(input)
						return runErr
					})
					off()
					require.NotNil(t, output)
					require.Equal(t, vmcommon.Ok, output.ReturnCode)
					require.LessOrEqual(t, output.GasRemaining, input.GasProvided)
					t.Logf("SP2-67 ordinary metadata family=%s operation=%s admission=%t gas_used=%d native_work=%+v",
						family.String(), c.function, admission, input.GasProvided-output.GasRemaining, work)
					outputs = append(outputs, output)
					root, err := x.store.Commit()
					require.NoError(t, err)
					roots = append(roots, root)
				}
				require.Equal(t, outputs[0], outputs[1])
				require.Equal(t, roots[0], roots[1])
			})
		}
	}
}

func TestF2SP240ExpectedInventory(t *testing.T) {
	for _, c := range f2MetadataCases {
		t.Run(c.function, func(t *testing.T) {
			_, _, _, err := metadataExpected(c.function, nil, nil, *f2MetadataInitial())
			require.ErrorIs(t, err, errMetadataMutation)
		})
	}
	_, _, _, err := metadataExpected(vmcommon.ESDTAddMetadata, nil, nil, *f2MetadataInitial())
	require.ErrorIs(t, err, errMetadataMutation)
	allArgs := [][]byte{f2MetadataToken, {1}, []byte("name"), {1}, []byte("hash"), []byte("attrs"), []byte("uri")}
	_, fields, _, err := metadataExpected(core.ESDTMetaDataUpdate, allArgs, qualContainmentAddress, *f2MetadataInitial())
	require.NoError(t, err)
	require.Equal(t, allMetadataFields, fields)
	// An otherwise empty Update still explicitly touches Creator.
	_, fields, _, err = metadataExpected(core.ESDTMetaDataUpdate, [][]byte{f2MetadataToken, {1}, nil, nil, nil, nil, nil}, qualContainmentAddress, *f2MetadataInitial())
	require.NoError(t, err)
	require.Equal(t, metadataCreator, fields)
	_, _, _, err = metadataExpected(core.ESDTModifyRoyalties, [][]byte{f2MetadataToken, {1}, {0xff, 0xff}}, qualContainmentAddress, *f2MetadataInitial())
	require.ErrorIs(t, err, errMetadataMutation)
	allArgs[3] = []byte{0xff, 0xff}
	_, _, _, err = metadataExpected(core.ESDTMetaDataUpdate, allArgs, qualContainmentAddress, *f2MetadataInitial())
	require.ErrorIs(t, err, errMetadataMutation)
}

func TestF2SP240CurrentOwner(t *testing.T) {
	for _, mode := range []string{"current", "no host", "closed", "wrong store", "no reader", "stale header", "header replaced during policy"} {
		t.Run(mode, func(t *testing.T) {
			f, _, _ := qualSetupNew(t, uint32(core.DynamicNFT), false, true)
			c := f2MetadataCases[0]
			caller := f.h.fields.supplyOrigin
			store := f.x.f.store
			f2MetadataSetType(t, store, core.DynamicNFT)
			f2MetadataRole(t, store, caller, c.role)
			a, err := store.GetExistingAccount(caller)
			require.NoError(t, err)
			raw, err := (&marshal.GogoProtoMarshalizer{}).Marshal(&esdt.ESDigitalToken{Type: uint32(core.DynamicNFT), Value: big.NewInt(1), TokenMetaData: f2MetadataInitial()})
			require.NoError(t, err)
			require.NoError(t, a.(vmcommon.UserAccountHandler).AccountDataHandler().SaveKeyValue(append(bytes.Clone(f2MetadataKey), 1), raw))
			require.NoError(t, store.SaveAccount(a))
			policy := &f2MetadataPolicy{t: t, c: c, caller: caller, family: core.DynamicNFT, qualLifecycleHost: f.h}
			if mode != "no host" {
				f.r.host = policy
				f.r.current.host = policy
			}
			if mode == "stale header" || mode == "header replaced during policy" {
				hook := f.r.source.(*hooks.BlockChainHookImpl)
				invalidate := func() {
					// The native raw install is not a DRWA typed operation.
					require.NoError(t, hook.SetCurrentHeader(qualT42Header(f.r.coordinator.SelfId(), 2)))
				}
				if mode == "stale header" {
					invalidate()
				} else {
					policy.verifyHook = invalidate
				}
			}
			if mode == "closed" {
				qualRecordPut(t, store, append([]byte(lifecycleRecordPrefix), qualRecordFrame(f2MetadataToken)...), qualRecordFrame(f2MetadataToken, []byte{0, 0, 0, 0, 0, 0, 0, 1}, []byte("REQUALIFYING")))
			}
			root, err := store.RootHash()
			require.NoError(t, err)
			journal := store.JournalLen()
			args := f2MetadataArgs(store, f.r.coordinator)
			if mode == "wrong store" {
				args.Accounts = qualRegistrationStore(t, 0)
			}
			reader := f.r
			if mode == "no reader" {
				reader = nil
			}
			err = f.r.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				out, e := executeMetadataMutation(op, reader, f.context, args, f2MetadataInput(c, caller), 1, f.hash)
				return []*vmcommon.VMOutput{out}, e
			})
			if mode == "current" {
				require.NoError(t, err)
				require.Equal(t, 1, policy.calls)
			} else {
				require.Error(t, err)
				if mode == "header replaced during policy" {
					require.Equal(t, 1, policy.calls)
				} else {
					require.Zero(t, policy.calls)
				}
				if mode == "stale header" || mode == "header replaced during policy" {
					require.ErrorIs(t, err, ErrInactiveHeaderTime)
				}
				got, e := store.RootHash()
				require.NoError(t, e)
				require.Equal(t, root, got)
				require.Equal(t, journal, store.JournalLen())
			}
		})
	}
}

func TestF2SP240DynamicSystemMetadataNonHolder(t *testing.T) {
	for _, family := range []core.ESDTType{core.DynamicSFT, core.DynamicMeta} {
		t.Run(family.String(), func(t *testing.T) {
			f, _ := f2MetadataDistribution(t, family)
			x := f[2]
			caller := bytes.Repeat([]byte{18}, 32)
			c := f2MetadataCases[4]
			f2MetadataRole(t, x.store, caller, c.role)
			_, err := x.store.Commit()
			require.NoError(t, err)
			b, err := NewRollbackContainment(x.store)
			require.NoError(t, err)
			policy := &f2MetadataPolicy{t: t, c: c, caller: caller, family: family}
			view := lifecycleReadView{token: f2MetadataToken, tokenType: uint32(family), cebEpoch: 1, activation: "Active", lifecycle: "OPEN"}
			err = b.Execute(func() (*vmcommon.VMOutput, error) {
				return runMetadataMutation(b.stores, view, nil, f2MetadataArgs(x.store, x.coordinator), x.hook, f2MetadataInput(c, caller), policy)
			})
			require.NoError(t, err)
			require.Equal(t, 1, policy.calls)
			_, _, err = b.Commit()
			require.NoError(t, err)
			holder, err := x.store.GetExistingAccount(caller)
			require.NoError(t, err)
			position, absent, err := x.storage.GetESDTNFTTokenOnDestination(holder.(vmcommon.UserAccountHandler), f2MetadataKey, 1)
			require.NoError(t, err)
			require.True(t, absent)
			require.Zero(t, position.Value.Sign())
			system, err := x.storage.GetMetaDataFromSystemAccount(f2MetadataKey, 1)
			require.NoError(t, err)
			require.Equal(t, f2MetadataResult(c, caller), system.TokenMetaData)
		})
	}
}

func TestF2SP240OrdinaryNFTCreateDifferential(t *testing.T) {
	for _, family := range []core.ESDTType{core.NonFungibleV2, core.SemiFungible, core.MetaFungible, core.DynamicNFT, core.DynamicSFT, core.DynamicMeta} {
		t.Run(family.String(), func(t *testing.T) {
			var outputs []*vmcommon.VMOutput
			var roots [][]byte
			for _, admission := range []bool{false, true} {
				f := qualTransitionMulti(t, 1, native.DynamicEsdtFlag, native.FixCorrectSmallIntAndGasLimitsFlag)
				caller := bytes.Clone(qualContainmentAddress)
				f2MetadataSetType(t, f.store, family)
				if family == core.NonFungibleV2 || family == core.DynamicNFT {
					f2MetadataRole(t, f.store, caller, core.ESDTRoleNFTCreate)
				} else {
					f2MetadataRole(t, f.store, caller, core.ESDTRoleNFTCreate, core.ESDTRoleNFTAddQuantity)
				}
				_, err := f.store.Commit()
				require.NoError(t, err)
				creator, err := native.NewBuiltInFunctionsCreator(f2MetadataArgs(f.store, f.coordinator))
				require.NoError(t, err)
				require.NoError(t, creator.CreateBuiltInFunctionContainer())
				fn, err := creator.BuiltInFunctionContainer().Get(core.BuiltInFunctionESDTNFTCreate)
				require.NoError(t, err)
				require.NoError(t, f.hook.GetBuiltinFunctionsContainer().Add(core.BuiltInFunctionESDTNFTCreate, fn))
				quantity := byte(9)
				if family == core.NonFungibleV2 || family == core.DynamicNFT {
					quantity = 1
				}
				input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: caller, CallValue: new(big.Int), GasProvided: 100000,
					Arguments: [][]byte{f2MetadataToken, {quantity}, []byte("name"), {10}, []byte("hash"), []byte("attrs"), []byte("uri")}},
					RecipientAddr: caller, Function: core.BuiltInFunctionESDTNFTCreate}
				if admission {
					gate := NewBuiltInAdmission(&qualSP225Classifier{regulated: map[string]bool{}})
					require.NoError(t, gate.AdmitBuiltIn(fn, input))
				}
				out, err := f.hook.ProcessBuiltInFunction(input)
				require.NoError(t, err)
				require.Equal(t, vmcommon.Ok, out.ReturnCode)
				outputs = append(outputs, out)
				root, err := f.store.Commit()
				require.NoError(t, err)
				roots = append(roots, root)
			}
			require.Equal(t, outputs[0], outputs[1])
			require.Equal(t, roots[0], roots[1])
		})
	}
}

func TestF2SP240RawMetadataDenial(t *testing.T) {
	f := qualTransitionMulti(t, 1, native.DynamicEsdtFlag)
	creator, err := native.NewBuiltInFunctionsCreator(f2MetadataArgs(f.store, f.coordinator))
	require.NoError(t, err)
	require.NoError(t, creator.CreateBuiltInFunctionContainer())
	f2MetadataSetType(t, f.store, core.DynamicNFT)
	root, err := f.store.Commit()
	require.NoError(t, err)
	gate := NewBuiltInAdmission(&qualSP225Classifier{regulated: map[string]bool{string(f2MetadataToken): true}})
	for _, c := range f2MetadataCases {
		t.Run(c.function, func(t *testing.T) {
			fn, err := creator.BuiltInFunctionContainer().Get(c.function)
			require.NoError(t, err)
			require.ErrorIs(t, gate.AdmitBuiltIn(fn, f2MetadataInput(c, qualContainmentAddress)), ErrRegulatedTokenOperation)
			after, err := f.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			require.Zero(t, f.store.JournalLen())
		})
	}
}

func TestF2SP240NativePositionFamilyCheck(t *testing.T) {
	f, addr := f2MetadataDistribution(t, core.DynamicSFT)
	user, err := f[2].store.GetExistingAccount(addr[2])
	require.NoError(t, err)
	_, err = metadataPosition(f[2].storage, user.(vmcommon.UserAccountHandler), f2MetadataKey, 1, uint32(core.DynamicMeta), f[2].marshal)
	require.ErrorIs(t, err, errMetadataMutation)
}
