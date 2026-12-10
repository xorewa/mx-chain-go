package processing

import (
	"bytes"
	"encoding/binary"
	"math/big"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/drwaBuilders"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
)

// E.20.5, obligation O1, on the INSTALLED route (SP2-38; Part A E.20.3 and
// E.20.5; owner decision 98 (a) context): for every supported creation
// family, ONE run from the product's registration transaction on a
// factory-built metachain (the cleanup and dynamic flags on, as the lease
// world's node has them) to the three factory-built shards' application of
// the readiness legs. The legs are the metachain system VM's OUTPUT of the
// member's redrive and of the readiness driver, applied through each shard's
// own hook by Lane H's path - not the registration transaction's forwarded
// results, which this factory lease world does not forward (its built-in
// container is empty; DEFECTS 66, measured by Lane H):
//   - the metachain's token record, as the native contract created it, has
//     no burn-for-all role;
//   - every shard holds the token's global item with burn-for-all FALSE and
//     the family's own type byte;
//   - the readiness owner's Verify - with the node's production role reader -
//     refuses before the last shard's legs and passes after them.
//
// The path is Lane H's (qualSP238HPathByTransaction, its file untouched);
// the registrar below is this lane's, built from qualSP238RegisteringOn.

// qualSP238EBurnTypeByte is the type byte the native global item holds for
// each family (vm-common builtInFunctions' ESDTTypeForGlobalSettingsHandler;
// the product's table burnReadinessTypeByte is pinned to the native built-in
// by its own test).
var qualSP238EBurnTypeByte = map[string]byte{
	core.FungibleESDT: 1, core.NonFungibleESDTv2: 3, core.MetaESDT: 4, core.SemiFungibleESDT: 5,
	core.DynamicNFTESDT: 6, core.DynamicSFTESDT: 7, core.DynamicMetaESDT: 8,
}

// qualSP238ERegisterByTransaction registers a token of the family by the
// product's registration TRANSACTION on the path's factory-built metachain.
// PLANTED, beside what qualSP238RegisteringOn plants (the scope's two heads,
// the issuer's decision and standing, one item in the contract's account):
// the issuer's OPEN bootstrap intent, standing in for the intent's
// transaction - the path's node is built without an intent price, so no
// intent transaction can run on it - and counted in the retained budget as
// the intent's retention counts it (owner decision 128). Everything the
// registration writes, it writes itself.
func qualSP238ERegisterByTransaction(family string) qualSP238HRegisteringByTransaction {
	return func(t *testing.T, lease *qualSP238HLease, _ []*qualSP222Shard, domain []byte) *qualSP238HRegistered {
		t.Helper()
		r := &qualSP238Registering{t: t, w: lease}
		qualSP238RegisteringOn(t, r, domain, family, true)

		account, err := lease.node.user.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, err)
		system := account.(state.UserAccountHandler)
		intentKey := []byte(core.ProtectedKeyPrefix + "DRWA@registration@intent@" + string(r.intentID))
		intentRecord := drwaBuilders.Frame(r.body, []byte("OPEN"), nil)
		require.NoError(t, system.SaveKeyValue(intentKey, intentRecord))
		budgetKey := []byte(core.ProtectedKeyPrefix + "DRWA@scopedAdmission@budget")
		budget, _, err := system.RetrieveValue(budgetKey)
		require.NoError(t, err)
		require.Len(t, budget, 32)
		budget = append([]byte{}, budget...)
		binary.BigEndian.PutUint64(budget, binary.BigEndian.Uint64(budget)+1)
		binary.BigEndian.PutUint64(budget[8:], binary.BigEndian.Uint64(budget[8:])+uint64(len(intentKey)+len(intentRecord)))
		require.NoError(t, system.SaveKeyValue(budgetKey, budget))
		require.NoError(t, lease.node.user.SaveAccount(system))

		// The block's time, inside the certificates' window, evaluated on the
		// node's hook as the block processor evaluates its header.
		header := &block.MetaBlockV3{Nonce: 50, Round: 500, Epoch: 12, TimestampMs: qualSP238BlockTime, ChainID: []byte("unit-chain")}
		_, end, err := qualSP224Evaluate(t, lease.node.hook, header)
		require.NoError(t, err)
		last, err, seen := r.send(1000, r.registrationCall())
		end()
		require.NoError(t, err)
		require.Equal(t, 0, last)
		token := ""
		for _, line := range seen {
			require.False(t, strings.HasPrefix(line, "signalError|"), "%s: the registration is accepted: %q", family, line)
			if strings.HasPrefix(line, "upgradeProperties|") {
				token = strings.Split(line, "|")[1]
			}
		}
		require.NotEmpty(t, token, "%s: the native creator created the token: %q", family, seen)

		// At the first native registration boundary (before readiness legs), the
		// reserved owner is already installed and no operational role is granted.
		rootsBefore, rootErr := lease.node.user.RootHash()
		require.NoError(t, rootErr)
		rootsBefore = bytes.Clone(rootsBefore)
		journalBefore := lease.node.user.JournalLen()
		native, nativeErr := systemSmartContracts.NewDRWABurnRoleReader(lease.node.user, &marshal.GogoProtoMarshalizer{})
		require.NoError(t, nativeErr)
		admin, adminErr := native.TokenAdminRecord([]byte(token))
		require.NoError(t, adminErr)
		require.Equal(t, drwa.ReservedManagerAddress(), admin.Owner)
		require.Equal(t, []byte(family), admin.TokenType)
		require.Empty(t, admin.Roles)
		require.ErrorIs(t, lease.owners.DRWABurnForAllReadiness().VerifyRegistrationMaterialization([]byte(token), []byte(family)), drwa.ErrBurnForAllNotReady)
		rootsAfter, rootErr := lease.node.user.RootHash()
		require.NoError(t, rootErr)
		require.Equal(t, rootsBefore, rootsAfter)
		require.Equal(t, journalBefore, lease.node.user.JournalLen())

		// Before replication or readiness redrive, read the native registration
		// outputs in the same candidate. The fixture supplies only a synthetic
		// intent; these records are produced by the native registration.
		regulated, classifyErr := lease.node.owner.ClassifyToken([]byte(token))
		require.NoError(t, classifyErr)
		require.True(t, regulated)
		require.Equal(t, []byte{1}, r.value("DRWA@registry@member@"+token))
		require.Equal(t, drwaBuilders.Frame(r.body, []byte("CONSUMED"), []byte(token)), r.value("DRWA@registration@intent@"+string(r.intentID)))
		require.Equal(t, drwaBuilders.Frame([]byte(token), r.intentID, []byte("BootstrapDeny")), r.value("DRWA@registration@activation@"+token))
		require.Equal(t, drwaBuilders.Frame([]byte(token), r.intentID, r.digest, r.body, drwa.ReservedManagerAddress()),
			r.value("DRWA@registration@token@"+token))
		readbackRoot, rootErr := lease.node.user.RootHash()
		require.NoError(t, rootErr)
		require.Equal(t, rootsBefore, readbackRoot)
		require.Equal(t, journalBefore, lease.node.user.JournalLen())

		// What the path reads of the registration, from the node's state.
		marshaller := &marshal.GogoProtoMarshalizer{}
		lineage := drwaBuilders.Frame(domain, []byte(token), r.intentID, r.digest, []byte("CONSUMED"))
		phaseKey := append([]byte(core.ProtectedKeyPrefix+"DRWA@convergence@"),
			drwaBuilders.Frame([]byte("BOOTSTRAP_READINESS"), r.intentID, []byte("TYPE_PROFILE_READINESS"), lineage)...)
		account, err = lease.node.user.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, err)
		phase, _, err := account.(state.UserAccountHandler).RetrieveValue(phaseKey)
		require.NoError(t, err)
		require.NotEmpty(t, phase, "%s: the registration created its readiness phase", family)
		fields := &batch.Batch{}
		require.NoError(t, marshaller.Unmarshal(fields, phase))
		require.NotEmpty(t, fields.Data)
		return &qualSP238HRegistered{intentID: r.intentID, digest: r.digest, body: r.body, binding: fields.Data[0], phaseKey: phaseKey,
			token: []byte(token), setBody: r.sets[1].Body, setHash: r.sets[1].BodyHash, keys: r.sets[1].Keys}
	}
}

func TestQualSP238EveryFamilyRegisteredByTransactionHasNoBurnForAllAnywhere(t *testing.T) {
	families := []string{core.FungibleESDT, core.NonFungibleESDTv2, core.SemiFungibleESDT, core.MetaESDT,
		core.DynamicNFTESDT, core.DynamicSFTESDT, core.DynamicMetaESDT}
	for _, family := range families {
		t.Run(family, func(t *testing.T) {
			reached := qualSP238HPathByTransaction(t, qualSP238ERegisterByTransaction(family), family)
			token := reached.token
			meta := reached.lease.node

			// The metachain: the record the native contract created, with no
			// burn-for-all role.
			contract, err := meta.user.LoadAccount(core.ESDTSCAddress)
			require.NoError(t, err)
			raw, _, err := contract.(state.UserAccountHandler).RetrieveValue([]byte(token))
			require.NoError(t, err)
			record := &systemSmartContracts.ESDTDataV2{}
			require.NoError(t, (&marshal.GogoProtoMarshalizer{}).Unmarshal(record, raw))
			require.Equal(t, []byte(family), record.TokenType, "the contract created a token of the family")
			require.Equal(t, drwa.ReservedManagerAddress(), record.OwnerAddress)
			require.False(t, record.CanChangeOwner)
			require.NotNil(t, record.MintedValue)
			require.NotNil(t, record.BurntValue)
			require.Equal(t, big.NewInt(0), record.MintedValue, "no native units issued")
			require.Equal(t, big.NewInt(0), record.BurntValue, "no native units burned")
			for _, roles := range record.SpecialRoles {
				for _, role := range roles.Roles {
					require.NotEqual(t, []byte(vmcommon.ESDTRoleBurnForAll), role, "no burn-for-all role on the metachain")
				}
			}

			// Every shard: the global item, burn-for-all false, the family's type.
			itemKey := append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), token...)
			for shard, s := range reached.shards {
				account, loadErr := s.store.LoadAccount(core.SystemAccountAddress)
				require.NoError(t, loadErr)
				item, _, readErr := account.(state.UserAccountHandler).RetrieveValue(itemKey)
				require.NoError(t, readErr)
				require.Len(t, item, 2, "shard %d", shard)
				require.Zero(t, item[0]&4, "shard %d: burn-for-all false", shard)
				require.Equal(t, qualSP238EBurnTypeByte[family], item[1], "shard %d: the family's type byte", shard)
			}

			// The readiness: Verify, with the node's production role reader,
			// passes once every shard's legs are credited.
			require.NoError(t, reached.lease.owners.DRWABurnForAllReadiness().Verify([]byte(token)), "ready after the last shard's legs")
			readiness := reached.lease.owners.DRWABurnForAllReadiness()
			root, err := meta.user.RootHash()
			require.NoError(t, err)
			root = bytes.Clone(root)
			journal := meta.user.JournalLen()
			require.NoError(t, readiness.VerifyRegistrationMaterialization([]byte(token), []byte(family)))
			assertUnchanged := func() {
				t.Helper()
				after, err := meta.user.RootHash()
				require.NoError(t, err)
				require.Equal(t, root, after)
				require.Equal(t, journal, meta.user.JournalLen())
			}
			assertUnchanged()
			for _, wrong := range families {
				if wrong != family {
					require.ErrorIs(t, readiness.VerifyRegistrationMaterialization([]byte(token), []byte(wrong)), drwa.ErrInvalidTypeMaterialization)
					assertUnchanged()
					require.NoError(t, readiness.VerifyRegistrationMaterialization([]byte(token), []byte(family)))
					assertUnchanged()
				}
			}
			after, err := meta.user.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			require.Equal(t, journal, meta.user.JournalLen())
		})
	}
}
