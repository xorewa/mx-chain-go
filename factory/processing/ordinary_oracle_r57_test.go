package processing

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	crypto "github.com/multiversx/mx-chain-crypto-go"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts/defaults"
	wasmConfig "github.com/multiversx/mx-chain-vm-go/config"
	"github.com/stretchr/testify/require"
)

// Fixed seed derivation is restricted to the existing in-memory qualification
// fixture. No real enrollment, release, authority or persisted secret.
type r57OracleKeyGenerator struct {
	crypto.KeyGenerator
	t       *testing.T
	counter int
}

func (g *r57OracleKeyGenerator) GeneratePair() (crypto.PrivateKey, crypto.PublicKey) {
	g.counter++
	seed := sha256.Sum256([]byte(fmt.Sprintf("R57 ordinary oracle test-only identity %d", g.counter)))
	key, err := g.KeyGenerator.PrivateKeyFromByteArray(seed[:])
	require.NoError(g.t, err)
	return key, key.GeneratePublic()
}

type r57MetaDigest struct {
	Bytes  int
	SHA256 string
}

func r57MetaBytes(raw []byte) r57MetaDigest {
	h := sha256.Sum256(raw)
	return r57MetaDigest{len(raw), hex.EncodeToString(h[:])}
}

type r57MetaOracleRecord struct {
	Case                                                  string
	Header, Body, Result, BeforeRoot, AfterRoot, PeerRoot r57MetaDigest
	Input, Outputs                                        []r57MetaDigest
	Logs                                                  []r57MetaDigest
	Fees, Refunds                                         []string
	OrdinaryHash                                          string
	OrdinaryOutput                                        []r57MetaDigest
	OrdinaryFee                                           string
	OrdinaryRefundGas                                     uint64
	OrdinaryFeeBytes                                      r57MetaDigest
}

func r57MetaOracleChain(t *testing.T) *qualF6Chain {
	t.Helper()
	// The already reviewed factory-wired SP2-38 test world with its actual
	// finality-import owner, no new stage ingress; only its deterministic
	// inputs and independent receipt recording differ from the base fixture.
	w := qualSP238HLeaseNew(t, qualSP225GenesisStoreBudget(t, 100, 1<<20, 50), func(pcf *processComponentsFactory) {
		inputs := pcf.drwaRegistrationIngressInputs
		inputs.maxValidity = 596000
		inputs.intentGas, inputs.installGas, inputs.withdrawGas, inputs.cancelGas = 104173600, 194936000, 161289600, 98992000
		inputs.enrolGas, inputs.admitGas = 255404800, 159765600
	})
	w.keyGen = &r57OracleKeyGenerator{KeyGenerator: w.keyGen, t: t}
	r := &qualSP238Registering{t: t, w: w}
	identity := qualA77Identity(t)
	unit, err := w.node.pcf.drwaIdentityOwner.open(filepath.Join(t.TempDir(), "oracle-chain"), qualA77IdentityParameters(), identity, qualA77IdentityFresh(identity))
	require.NoError(t, err)
	t.Cleanup(func() { _ = unit.Close() })
	qualSP238RegisteringOn(t, r, identity.Domain(), core.FungibleESDT, true)
	gas := wasmConfig.MakeGasMapForTests()
	defaults.FillGasMapInternal(gas, 1)
	gas["MetaChainSystemSCsCost"]["ESDTIssue"] = qualF6LiveESDTGas
	gas["MetaChainSystemSCsCost"]["ESDTOperations"] = qualF6LiveESDTGas
	factory := w.node.factory.(interface {
		SystemSmartContractContainerFactory() vm.SystemSCContainerFactory
	}).SystemSmartContractContainerFactory()
	factory.(core.GasScheduleSubscribeHandler).GasScheduleChange(gas)
	c := &qualF6Chain{t: t, r: r, w: w}
	c.root, err = w.node.user.Commit()
	require.NoError(t, err)
	c.peerRoot, err = w.node.peer.Commit()
	require.NoError(t, err)
	start := &block.MetaBlockV3{Nonce: 49, Round: 499, Epoch: 12, TimestampMs: qualSP238BlockTime - 1000, ChainID: []byte("inert-chain")}
	require.NoError(t, w.node.hook.SetEpochStartHeader(start))
	c.last, c.nonce, c.round = start, 49, 499
	c.hash = c.hashOf(start)
	c.blocks = c.newMetaProcessor()
	return c
}

func TestR57OrdinaryFactoryFinalityOracle(t *testing.T) {
	var records []r57MetaOracleRecord
	for _, mixed := range []bool{false, true} {
		name := "factory-ordinary-only"
		if mixed {
			name = "factory-mixed-ordinary-and-existing-intent"
		}
		t.Run(name, func(t *testing.T) {
			c := r57MetaOracleChain(t)
			w := c.w
			digest := func(v interface{}) r57MetaDigest {
				raw, err := w.source.ProtoMarshalizer.Marshal(v)
				require.NoError(t, err)
				return r57MetaBytes(raw)
			}
			key, sender := qualSP238Key(t, w)
			call := "issue@" + hex.EncodeToString([]byte("Ordinary")) + "@" + hex.EncodeToString([]byte("ORDN")) + "@03e8@02"
			tx, hash, receipt := c.original(key, sender, 0, big.NewInt(1000), 1+qualF6LiveESDTGas, call)
			obs := r57MetaOracleRecord{Case: name, BeforeRoot: r57MetaBytes(c.root), OrdinaryHash: hex.EncodeToString(hash), Input: []r57MetaDigest{digest(tx)}}
			mbs := []*block.MiniBlock{c.pool(sender, tx, hash, receipt)}
			if mixed {
				// Existing, already qualified test-only intent; not a new
				// deferred continuation, and no real authority input is added.
				r := c.r
				intent, ih, ir := c.original(r.key, r.issuer, r.nonce, big.NewInt(0), 1+104173600, r.intentCall())
				mbs = append(mbs, c.pool(r.issuer, intent, ih, ir))
				obs.Input = append(obs.Input, digest(intent))
			}
			header, hh := c.next()
			body := &block.Body{MiniBlocks: mbs}
			obs.Header, obs.Body = digest(header), digest(body)
			result, err := c.blocks.ProcessBlockProposal(header, hh, body)
			require.NoError(t, err)
			obs.Result = digest(result)
			for _, scr := range w.results {
				d := digest(scr)
				obs.Outputs = append(obs.Outputs, d)
				// The exact ordinary source hash, never a substring of data,
				// selects only outputs tied to that source.
				if linked, ok := scr.(interface{ GetOriginalTxHash() []byte }); ok && bytes.Equal(linked.GetOriginalTxHash(), hash) {
					obs.OrdinaryOutput = append(obs.OrdinaryOutput, d)
				}
			}
			require.NotEmpty(t, obs.OrdinaryOutput)
			for _, l := range w.logs {
				obs.Logs = append(obs.Logs, r57MetaBytes([]byte(l)))
			}
			for h, f := range w.fees {
				obs.Fees = append(obs.Fees, fmt.Sprintf("%x:%s", []byte(h), f))
			}
			for h, g := range w.refundGas {
				obs.Refunds = append(obs.Refunds, fmt.Sprintf("%x:%d", []byte(h), g))
			}
			sort.Strings(obs.Fees)
			sort.Strings(obs.Refunds)
			if fee := w.fees[string(hash)]; fee != nil {
				obs.OrdinaryFee = fee.String()
				obs.OrdinaryFeeBytes = r57MetaBytes(fee.Bytes())
			}
			require.NotEmpty(t, obs.OrdinaryFee)
			obs.OrdinaryRefundGas = w.refundGas[string(hash)]
			require.NoError(t, c.blocks.CommitBlockProposalState(header, hh))
			require.NoError(t, c.executionError())
			root, err := w.node.user.RootHash()
			require.NoError(t, err)
			obs.AfterRoot = r57MetaBytes(root)
			peer, err := w.node.peer.RootHash()
			require.NoError(t, err)
			obs.PeerRoot = r57MetaBytes(peer)
			records = append(records, obs)
		})
	}
	require.Len(t, records, 2)
	require.Equal(t, records[0].OrdinaryHash, records[1].OrdinaryHash)
	require.Equal(t, records[0].OrdinaryOutput, records[1].OrdinaryOutput)
	require.Equal(t, records[0].OrdinaryFee, records[1].OrdinaryFee)
	require.Equal(t, records[0].OrdinaryFeeBytes, records[1].OrdinaryFeeBytes)
	require.Equal(t, records[0].OrdinaryRefundGas, records[1].OrdinaryRefundGas)
	raw, err := json.MarshalIndent(records, "", "  ")
	require.NoError(t, err)
	raw = append(raw, '\n')
	if path := os.Getenv("R57_ORACLE_FACTORY_OUTPUT"); path != "" {
		require.NoError(t, os.WriteFile(path, raw, 0600))
	}
	t.Log(string(raw))
}
