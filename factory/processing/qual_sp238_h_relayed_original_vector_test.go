package processing

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// MEASUREMENT for the coordinator (SP2-23 mutant M25r, the relayed-original
// guard of the registration candidate): the outcome vector of the relayed-
// original family on a metachain node built by the product's factory. For
// each original - not relayed (the control); relayed v3 with a valid relayer
// signature; relayed v3 with a relayer signature that does not verify; a
// relayer address without a relayer signature; a relayer signature without
// a relayer address - pooled without a receipt (the lease authenticates the
// original itself at execution), the vector records: the index the
// miniblock reached, the processing error, the outcome lines (the logs and
// results the node hands on), the DRWA execution error, whether the node's
// state root is unchanged by the miniblock, and the balances and nonces of the sender and
// the relayer, both funded before (the fee and gas charged). The digest of the whole vector is
// logged; the same test run on the code and on the mutant compares them.
// It pins nothing.
func TestQualSP238MEASUREMENTRelayedOriginalVectorOnAFactoryBuiltMetachain(t *testing.T) {
	type variant struct {
		name   string
		change func(tx *transaction.Transaction, relayer []byte, sign func(*transaction.Transaction) []byte)
	}
	variants := []variant{
		{"not relayed", nil},
		{"relayed v3, valid relayer signature", func(tx *transaction.Transaction, relayer []byte, sign func(*transaction.Transaction) []byte) {
			tx.RelayerAddr = relayer
			tx.RelayerSignature = sign(tx)
		}},
		{"relayed v3, relayer signature that does not verify", func(tx *transaction.Transaction, relayer []byte, sign func(*transaction.Transaction) []byte) {
			tx.RelayerAddr = relayer
			tx.RelayerSignature = bytes.Repeat([]byte{7}, 64)
		}},
		{"relayer address, no relayer signature", func(tx *transaction.Transaction, relayer []byte, _ func(*transaction.Transaction) []byte) {
			tx.RelayerAddr = relayer
		}},
		{"relayer signature, no relayer address", func(tx *transaction.Transaction, _ []byte, _ func(*transaction.Transaction) []byte) {
			tx.RelayerSignature = bytes.Repeat([]byte{7}, 64)
		}},
	}
	whole := sha256.New()
	for _, v := range variants {
		w := qualSP238HLeaseNew(t, qualSP225GenesisStoreBudget(t, 100, 1<<20, 50))
		header := &block.MetaBlockV3{Nonce: 50, Round: 500, Epoch: 12, TimestampMs: 1234567, ChainID: []byte("inert-chain")}
		raw, err := w.source.ProtoMarshalizer.Marshal(header)
		require.NoError(t, err)
		require.NoError(t, w.owners.BeginBlock(header, w.source.Hasher.Compute(string(raw))))
		_, _, err = qualSP224Evaluate(t, w.node.hook, header)
		require.NoError(t, err)
		s := w.source
		key, pub := w.keyGen.GeneratePair()
		sender, err := pub.ToByteArray()
		require.NoError(t, err)
		relayerKey, relayerPub := w.keyGen.GeneratePair()
		relayer, err := relayerPub.ToByteArray()
		require.NoError(t, err)
		shard := w.shards.ComputeId(sender)
		// SET: the sender and the relayer funded on the node's store, so that
		// a fee charged to either is visible in the vector.
		for _, address := range [][]byte{sender, relayer} {
			a, loadErr := w.node.user.LoadAccount(address)
			require.NoError(t, loadErr)
			require.NoError(t, a.(state.UserAccountHandler).AddToBalance(big.NewInt(1_000_000_000_000_000)))
			require.NoError(t, w.node.user.SaveAccount(a))
		}
		before, err := w.node.user.Commit()
		require.NoError(t, err)
		call := vm.DRWAActivationFunction + "@" + hex.EncodeToString([]byte("FRESH-abcdef")) + "@01@02"
		tx := &transaction.Transaction{Nonce: 0, SndAddr: sender, RcvAddr: bytes.Clone(core.ESDTSCAddress), Value: big.NewInt(0),
			GasPrice: 1, GasLimit: 60_000_000, Data: []byte(call), ChainID: []byte(s.ChainID), Version: 1}
		sign := func(x *transaction.Transaction) []byte {
			message, signErr := x.GetDataForSigning(s.Converter, s.SignMarshalizer, s.TxSignHasher)
			require.NoError(t, signErr)
			signature, signErr := s.Signer.Sign(relayerKey, message)
			require.NoError(t, signErr)
			return signature
		}
		if v.change != nil {
			// The relayer's fields are set before the sender signs: the
			// sender's signature covers the relayer address.
			if v.name == "relayed v3, valid relayer signature" {
				tx.RelayerAddr = relayer
			} else {
				v.change(tx, relayer, sign)
			}
		}
		message, err := tx.GetDataForSigning(s.Converter, s.SignMarshalizer, s.TxSignHasher)
		require.NoError(t, err)
		tx.Signature, err = s.Signer.Sign(key, message)
		require.NoError(t, err)
		if v.name == "relayed v3, valid relayer signature" {
			v.change(tx, relayer, sign)
		}
		encoded, err := s.ProtoMarshalizer.Marshal(tx)
		require.NoError(t, err)
		hash := s.Hasher.Compute(string(encoded))
		w.pool.AddData(hash, tx, len(encoded), process.ShardCacherIdentifier(shard, core.MetachainShardId))
		last, processErr := w.process(&block.MiniBlock{SenderShardID: shard, ReceiverShardID: core.MetachainShardId, Type: block.TxBlock, TxHashes: [][]byte{hash}})
		seen := w.outcome()
		executionErr := w.node.system.(interface{ DRWAExecutionError() error }).DRWAExecutionError()
		root, err := w.node.user.RootHash()
		require.NoError(t, err)
		account := func(address []byte) string {
			a, loadErr := w.node.user.GetExistingAccount(address)
			if loadErr != nil {
				return "absent"
			}
			u := a.(state.UserAccountHandler)
			return fmt.Sprintf("balance %s nonce %d", u.GetBalance(), u.GetNonce())
		}
		unchanged := bytes.Equal(root, before)
		line := fmt.Sprintf("%s | last %d | processErr %v | outcome %q | executionErr %v | state unchanged %v | sender %s | relayer %s",
			v.name, last, processErr, seen, executionErr, unchanged, account(sender), account(relayer))
		t.Logf("M25R_VECTOR %s", line)
		// The keys differ per run; the vector's digest is over what does not
		// depend on them: the outcome, the errors, the root and the accounts.
		// The signalled error carries the transaction's hash between its
		// first and last field: dropped from the digest.
		normalized := make([]string, len(seen))
		for i, entry := range seen {
			first, last := strings.Index(entry, "|"), strings.LastIndex(entry, "|")
			normalized[i] = entry
			if first >= 0 && last > first {
				normalized[i] = entry[:first] + "|<tx>" + entry[last:]
			}
		}
		_, _ = whole.Write([]byte(fmt.Sprintf("%s|%d|%v|%q|%v|%v|%s|%s\n", v.name, last, processErr, normalized, executionErr,
			unchanged, account(sender), account(relayer))))
	}
	t.Logf("M25R_VECTOR_DIGEST %x", whole.Sum(nil))
}
