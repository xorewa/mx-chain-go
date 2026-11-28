package systemSmartContracts

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/vm"
)

// SP2-36, Part A E.13 (F02/F03) on the metachain: the protected creator
// replacement and the protected terminal stop of the ESDT system contract,
// over the real contract and its execution context. The verified context is
// the fixture of the SP2-34 tests: its production form is the registration
// ingress's (SP2-38).

var (
	qualSP236Creator   = bytes.Repeat([]byte{7}, 32)
	qualSP236Successor = bytes.Repeat([]byte{8}, 32)
	qualSP236Families  = []string{core.NonFungibleESDTv2, core.SemiFungibleESDT, core.MetaESDT, core.DynamicNFTESDT,
		core.DynamicSFTESDT, core.DynamicMetaESDT}
	qualSP236Create = []byte(core.ESDTRoleNFTCreate)
)

// qualSP236Contract holds one regulated token of the family whose creator
// holds the create role and the roles named, with the stop guard active or
// not.
func qualSP236Contract(t *testing.T, family string, stopGuard bool, others ...string) (*esdt, *vmContext) {
	t.Helper()
	e, context := qualSP234Contract(t, &publicClassifier{regulated: true}, family)
	flags := []core.EnableEpochFlag{common.ESDTFlag, common.MetaESDTSetFlag, common.ESDTTransferRoleFlag, common.DynamicESDTFlag,
		common.ESDTNFTCreateOnMultiShardFlag}
	if stopGuard {
		flags = append(flags, common.NFTStopCreateFlag)
	}
	e.enableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(flags...)
	token := qualSP234Record(t, e)
	roles := [][]byte{qualSP236Create}
	for _, role := range others {
		roles = append(roles, []byte(role))
	}
	token.SpecialRoles = []*ESDTRoles{{Address: bytes.Clone(qualSP236Creator), Roles: roles}}
	require.NoError(t, e.saveToken(qualSP234Token, token))
	return e, context
}

func qualSP236Roles(t *testing.T, e *esdt) map[string][]string {
	t.Helper()
	held := map[string][]string{}
	for _, role := range qualSP234Record(t, e).SpecialRoles {
		for _, name := range role.Roles {
			held[string(role.Address)] = append(held[string(role.Address)], string(name))
		}
	}
	return held
}

// The record after a protected transfer equals the record the native public
// endpoint writes for an ordinary token with the same properties: the
// protected path adds no state form of its own.
func TestQualSP236ProtectedCreatorTransfer(t *testing.T) {
	for _, family := range qualSP236Families {
		e, context := qualSP236Contract(t, family, true, core.ESDTRoleNFTBurn)
		admin := &qualSP234Admin{manager: qualSP234Manager}
		admin.onCarry = func() {
			// The record is saved before the context carries the shard effect.
			require.Equal(t, []string{core.ESDTRoleNFTCreate}, qualSP236Roles(t, e)[string(qualSP236Successor)], family)
		}
		require.NoError(t, e.drwaManagerTransferNFTCreateRole(admin, qualSP234Token, qualSP236Creator, qualSP236Successor), family)
		require.Equal(t, map[string][]string{string(qualSP236Creator): {core.ESDTRoleNFTBurn}, string(qualSP236Successor): {core.ESDTRoleNFTCreate}},
			qualSP236Roles(t, e), family)
		token := qualSP234Record(t, e)
		require.Equal(t, qualSP234Manager, token.OwnerAddress, "the manager does not change")
		require.True(t, token.CanTransferNFTCreateRole)
		require.False(t, token.NFTCreateStopped)
		require.Equal(t, 1, admin.verified)
		require.Equal(t, 1, admin.carried)
		require.Equal(t, "transferNFTCreateRole", admin.operation)
		require.Equal(t, [][]byte{qualSP234Token, qualSP236Creator, qualSP236Successor}, admin.arguments)
		require.Empty(t, context.outputAccounts, "the native message is not sent for a regulated token")
		require.Empty(t, context.logs)

		// The same properties and roles under an ordinary manager, through the
		// native public endpoint.
		native, nativeContext := qualSP236Contract(t, family, true, core.ESDTRoleNFTBurn)
		code := native.transferNFTCreateRole(&vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: qualSP234Manager,
			CallValue: big.NewInt(0), Arguments: [][]byte{qualSP234Token, qualSP236Creator, qualSP236Successor}}})
		require.Equal(t, vmcommon.Ok, code, nativeContext.returnMessage)
		require.Equal(t, qualSP234Record(t, native), token, family)
		require.NotEmpty(t, nativeContext.outputAccounts, "the native endpoint sends its message; the protected path carries it")

		// A second replacement moves the role on: the first creator, a
		// previously used address, can receive it back.
		admin.onCarry = nil
		require.NoError(t, e.drwaManagerTransferNFTCreateRole(admin, qualSP234Token, qualSP236Successor, qualSP236Creator), family)
		require.Equal(t, map[string][]string{string(qualSP236Creator): {core.ESDTRoleNFTBurn, core.ESDTRoleNFTCreate}}, func() map[string][]string {
			held := qualSP236Roles(t, e)
			delete(held, string(qualSP236Successor))
			return held
		}(), family)
		require.Empty(t, qualSP236Roles(t, e)[string(qualSP236Successor)])
	}
}

type qualSP236Case struct {
	name       string
	classifier vm.DRWATokenClassifier
	admin      drwaManagerContext
	token      []byte
	current    []byte
	successor  []byte
	prepare    func(e *esdt, context *vmContext)
}

func qualSP236Mutate(e *esdt, change func(token *ESDTDataV2)) {
	token, _ := e.getExistingToken(qualSP234Token)
	change(token)
	_ = e.saveToken(qualSP234Token, token)
}

// qualSP236Unchanged runs one refused operation and proves that the record,
// the outputs, the logs and the message are as they were.
func qualSP236Unchanged(t *testing.T, e *esdt, context *vmContext, name string, run func() error) {
	t.Helper()
	before := bytes.Clone(context.storageUpdate[string(core.ESDTSCAddress)][string(qualSP234Token)])
	message := context.returnMessage
	require.ErrorIs(t, run(), errDRWAManager, name)
	require.Equal(t, before, context.storageUpdate[string(core.ESDTSCAddress)][string(qualSP234Token)], name)
	require.Equal(t, message, context.returnMessage, name)
	require.Empty(t, context.outputAccounts, name)
	require.Empty(t, context.logs, name)
}

func TestQualSP236ProtectedCreatorTransferRefusals(t *testing.T) {
	fault := errors.New("selected fault")
	regulated := func() vm.DRWATokenClassifier { return &publicClassifier{regulated: true} }
	reserved := func() *qualSP234Admin { return &qualSP234Admin{manager: qualSP234Manager} }
	var typedNil *qualSP234Admin
	third := bytes.Repeat([]byte{9}, 32)
	cases := []qualSP236Case{
		{name: "no verified context", classifier: regulated(), admin: nil},
		{name: "typed-nil context", classifier: regulated(), admin: typedNil},
		{name: "context refuses the mutation", classifier: regulated(), admin: &qualSP234Admin{manager: qualSP234Manager, verifyErr: fault}},
		{name: "token managed by another address than the reserved manager", classifier: regulated(), admin: &qualSP234Admin{manager: third}},
		{name: "the shard effect cannot be carried", classifier: regulated(), admin: &qualSP234Admin{manager: qualSP234Manager, carryErr: fault}},
		{name: "node without the DRWA classifier", classifier: nil, admin: reserved()},
		{name: "ordinary token", classifier: &publicClassifier{regulated: false}, admin: reserved()},
		{name: "classification unavailable", classifier: &publicClassifier{classifyErr: fault}, admin: reserved()},
		{name: "unknown token", classifier: regulated(), admin: reserved(), token: []byte("OTHER-0a1b2c")},
		{name: "not a token identifier", classifier: regulated(), admin: reserved(), token: []byte("x")},
		{name: "invalid current creator", classifier: regulated(), admin: reserved(), current: []byte("short")},
		{name: "invalid successor", classifier: regulated(), admin: reserved(), successor: []byte("short")},
		{name: "successor is the current creator", classifier: regulated(), admin: reserved(), successor: qualSP236Creator},
		{name: "the named creator does not hold the role", classifier: regulated(), admin: reserved(), current: third},
		{name: "the successor already holds the role", classifier: regulated(), admin: reserved(), prepare: func(e *esdt, _ *vmContext) {
			qualSP236Mutate(e, func(token *ESDTDataV2) {
				token.SpecialRoles = append(token.SpecialRoles, &ESDTRoles{Address: qualSP236Successor, Roles: [][]byte{qualSP236Create}})
			})
		}},
		{name: "no address holds the role", classifier: regulated(), admin: reserved(), prepare: func(e *esdt, _ *vmContext) {
			qualSP236Mutate(e, func(token *ESDTDataV2) { token.SpecialRoles = nil })
		}},
		{name: "a token of the profile without creator transfer", classifier: regulated(), admin: reserved(), prepare: func(e *esdt, _ *vmContext) {
			qualSP236Mutate(e, func(token *ESDTDataV2) { token.CanTransferNFTCreateRole = false })
		}},
		{name: "a multi-shard creation token", classifier: regulated(), admin: reserved(), prepare: func(e *esdt, _ *vmContext) {
			qualSP236Mutate(e, func(token *ESDTDataV2) { token.CanCreateMultiShard = true })
		}},
		{name: "creation was stopped", classifier: regulated(), admin: reserved(), prepare: func(e *esdt, _ *vmContext) {
			qualSP236Mutate(e, func(token *ESDTDataV2) { token.NFTCreateStopped = true })
		}},
		{name: "a fungible token", classifier: regulated(), admin: reserved(), prepare: func(e *esdt, _ *vmContext) {
			qualSP236Mutate(e, func(token *ESDTDataV2) { token.TokenType = []byte(core.FungibleESDT) })
		}},
		{name: "record without a manager", classifier: regulated(), admin: &qualSP234Admin{}, prepare: func(e *esdt, _ *vmContext) {
			qualSP236Mutate(e, func(token *ESDTDataV2) { token.OwnerAddress = nil })
		}},
		{name: "another contract's context", classifier: regulated(), admin: reserved(), prepare: func(_ *esdt, context *vmContext) {
			context.SetSCAddress(vm.ValidatorSCAddress)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, context := qualSP236Contract(t, core.SemiFungibleESDT, true)
			if c.classifier == nil {
				context.drwaClassifier, context.drwaClassifierConfigured = nil, false
			} else {
				context.drwaClassifier = c.classifier
			}
			if c.prepare != nil {
				c.prepare(e, context)
			}
			token, current, successor := qualSP234Token, qualSP236Creator, qualSP236Successor
			if c.token != nil {
				token = c.token
			}
			if c.current != nil {
				current = c.current
			}
			if c.successor != nil {
				successor = c.successor
			}
			qualSP236Unchanged(t, e, context, c.name, func() error {
				return e.drwaManagerTransferNFTCreateRole(c.admin, token, current, successor)
			})
		})
	}
}

// Two governed replacements compete: the first takes the role; the second,
// built against the same predecessor, finds another holder and is refused.
func TestQualSP236CompetingCreatorTransfers(t *testing.T) {
	e, context := qualSP236Contract(t, core.MetaESDT, true)
	other := bytes.Repeat([]byte{9}, 32)
	admin := &qualSP234Admin{manager: qualSP234Manager}
	require.NoError(t, e.drwaManagerTransferNFTCreateRole(admin, qualSP234Token, qualSP236Creator, qualSP236Successor))
	qualSP236Unchanged(t, e, context, "second action on the old predecessor", func() error {
		return e.drwaManagerTransferNFTCreateRole(admin, qualSP234Token, qualSP236Creator, other)
	})
	require.Equal(t, map[string][]string{string(qualSP236Successor): {core.ESDTRoleNFTCreate}}, qualSP236Roles(t, e))
	require.Equal(t, 1, admin.carried, "the refused action carried nothing")
}

// F02: the protected terminal stop removes the create role from every holder
// and marks the record; afterwards neither the protected grant nor the
// protected transfer restores a creator.
func TestQualSP236ProtectedTerminalStop(t *testing.T) {
	for _, family := range qualSP236Families {
		e, context := qualSP236Contract(t, family, true, core.ESDTRoleNFTBurn)
		admin := &qualSP234Admin{manager: qualSP234Manager}
		admin.onCarry = func() { require.True(t, qualSP234Record(t, e).NFTCreateStopped, family) }
		require.NoError(t, e.drwaManagerStopNFTCreate(admin, qualSP234Token), family)
		token := qualSP234Record(t, e)
		require.True(t, token.NFTCreateStopped)
		require.Equal(t, map[string][]string{string(qualSP236Creator): {core.ESDTRoleNFTBurn}}, qualSP236Roles(t, e), family)
		require.Equal(t, "stopNFTCreate", admin.operation)
		require.Equal(t, [][]byte{qualSP234Token, qualSP236Creator}, admin.arguments, "the context carries one leg for each former holder")
		require.Equal(t, 1, admin.carried)
		require.Empty(t, context.outputAccounts, "the native role messages are not sent for a regulated token")
		require.Empty(t, context.logs)

		// The native endpoint writes the same record for an ordinary manager.
		native, nativeContext := qualSP236Contract(t, family, true, core.ESDTRoleNFTBurn)
		code := native.stopNFTCreateForever(&vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: qualSP234Manager,
			CallValue: big.NewInt(0), Arguments: [][]byte{qualSP234Token}}})
		require.Equal(t, vmcommon.Ok, code, nativeContext.returnMessage)
		require.Equal(t, qualSP234Record(t, native), token, family)

		// Permanent: no protected operation restores a creator.
		for name, run := range map[string]func() error{
			"a second stop": func() error { return e.drwaManagerStopNFTCreate(admin, qualSP234Token) },
			"a grant to the old": func() error {
				return e.drwaManagerSetSpecialRole(admin, qualSP234Token, qualSP236Creator, [][]byte{qualSP236Create})
			},
			"a grant to another": func() error {
				return e.drwaManagerSetSpecialRole(admin, qualSP234Token, qualSP236Successor, [][]byte{qualSP236Create})
			},
			"a transfer": func() error {
				return e.drwaManagerTransferNFTCreateRole(admin, qualSP234Token, qualSP236Creator, qualSP236Successor)
			},
			"a transfer from any": func() error {
				return e.drwaManagerTransferNFTCreateRole(admin, qualSP234Token, qualSP236Successor, qualSP236Creator)
			},
		} {
			qualSP236Unchanged(t, e, context, family+": "+name, run)
		}
		require.Equal(t, 1, admin.carried, family)
	}
}

func TestQualSP236ProtectedTerminalStopRefusals(t *testing.T) {
	fault := errors.New("selected fault")
	admin := func() *qualSP234Admin { return &qualSP234Admin{manager: qualSP234Manager} }
	var typedNil *qualSP234Admin
	for name, c := range map[string]struct {
		admin   drwaManagerContext
		guard   bool
		token   []byte
		prepare func(e *esdt, context *vmContext)
	}{
		"no verified context":          {admin: nil, guard: true},
		"typed-nil context":            {admin: typedNil, guard: true},
		"context refuses the mutation": {admin: &qualSP234Admin{manager: qualSP234Manager, verifyErr: fault}, guard: true},
		"another manager":              {admin: &qualSP234Admin{manager: qualSP236Successor}, guard: true},
		"the legs cannot be carried":   {admin: &qualSP234Admin{manager: qualSP234Manager, carryErr: fault}, guard: true},
		// Without the native re-grant guard a later grant would restore the
		// privilege: the stop would not be terminal, and is not admitted.
		"the re-grant guard is not active": {admin: admin(), guard: false},
		"unknown token":                    {admin: admin(), guard: true, token: []byte("OTHER-0a1b2c")},
		"ordinary token": {admin: admin(), guard: true, prepare: func(_ *esdt, context *vmContext) {
			context.drwaClassifier = &publicClassifier{regulated: false}
		}},
		"no address holds the role": {admin: admin(), guard: true, prepare: func(e *esdt, _ *vmContext) {
			qualSP236Mutate(e, func(token *ESDTDataV2) { token.SpecialRoles = nil })
		}},
		"a fungible token": {admin: admin(), guard: true, prepare: func(e *esdt, _ *vmContext) {
			qualSP236Mutate(e, func(token *ESDTDataV2) { token.TokenType = []byte(core.FungibleESDT) })
		}},
		// A record that is marked stopped and still names a holder: the mark
		// alone refuses, not the absence of a holder.
		"already stopped, with a holder in the record": {admin: admin(), guard: true, prepare: func(e *esdt, _ *vmContext) {
			qualSP236Mutate(e, func(token *ESDTDataV2) { token.NFTCreateStopped = true })
		}},
	} {
		e, context := qualSP236Contract(t, core.NonFungibleESDTv2, c.guard)
		if c.prepare != nil {
			c.prepare(e, context)
		}
		token := qualSP234Token
		if c.token != nil {
			token = c.token
		}
		qualSP236Unchanged(t, e, context, name, func() error { return e.drwaManagerStopNFTCreate(c.admin, token) })
	}
}

// The guard this row relies on, in the native code itself: with
// NFTStopCreateFlag active the internal role mutation refuses the create role
// for a stopped token; without it the same call would grant it.
func TestQualSP236NativeRegrantGuardFollowsTheFlag(t *testing.T) {
	for _, guard := range []bool{true, false} {
		e, context := qualSP236Contract(t, core.SemiFungibleESDT, guard)
		qualSP236Mutate(e, func(token *ESDTDataV2) { token.SpecialRoles, token.NFTCreateStopped = nil, true })
		err := e.drwaManagerSetSpecialRole(&qualSP234Admin{manager: qualSP234Manager}, qualSP234Token, qualSP236Successor, [][]byte{qualSP236Create})
		if guard {
			require.ErrorIs(t, err, errDRWAManager)
			require.Empty(t, qualSP236Roles(t, e))
		} else {
			require.NoError(t, err, context.returnMessage)
			require.Equal(t, map[string][]string{string(qualSP236Successor): {core.ESDTRoleNFTCreate}}, qualSP236Roles(t, e),
				"this is why the protected stop requires the guard")
		}
	}
}
