package processing

import (
	"bytes"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/drwa/d16qualification"
	"github.com/multiversx/mx-chain-go/testscommon"
	logger "github.com/multiversx/mx-chain-logger-go"
	"github.com/stretchr/testify/require"
)

// The ACK writer and D16 reader compete for the retention owner's lock while
// the original transport attaches. A reader may see either complete snapshot,
// never a partial ACK; the attached transport keeps original/post order.
func TestQualSP210ACKRetentionObservationTransportConcurrentOrder(t *testing.T) {
	hash := blake2b.NewBlake2b()
	mar := &marshal.GogoProtoMarshalizer{}
	service := dataRetriever.NewChainStorer()
	owner, err := openDRWAFinalityEvidenceRetention(service, t.TempDir(), qualEvidenceDBConfig(), hash.Size(), qualEvidenceLimits(), true)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, service.CloseAll()) })
	managed := &managedProcessComponents{processComponents: &processComponents{
		drwaQualificationRetention: owner,
		shardCoordinator:           &testscommon.ShardsCoordinatorMock{CurrentShard: 0, NoShards: 3},
	}}
	binding := d16qualification.Binding{Role: "observer0"}
	transport := d16qualification.NewTransport(d16qualification.OriginalStore(binding, time.Unix(1, 0), 0))
	var receiptMu sync.Mutex
	var receipts []string
	transport.SetReceiptSink(func(line string) error {
		receiptMu.Lock()
		defer receiptMu.Unlock()
		receipts = append(receipts, line)
		return nil
	})
	var logOutput bytes.Buffer
	subject := logger.NewLogOutputSubject()
	require.NoError(t, subject.AddObserver(&logOutput, &logger.PlainFormatter{}))
	log := logger.NewLogger("d16-concurrent", logger.LogInfo, subject)

	header := &block.HeaderV3{ShardID: 0, Epoch: 0, Nonce: 33, Round: 43, LastExecutionResult: &block.ExecutionResultInfo{}}
	raw, err := mar.Marshal(header)
	require.NoError(t, err)
	record := drwa.RegistrationAckRecordSnapshot{Unit: dataRetriever.BlockHeaderUnit, Shard: 0, Epoch: 0,
		Hash: hash.Compute(string(raw)), Record: raw}
	ref := drwa.RegistrationAckReferenceSnapshot{Consumer: hash.Compute("consumer"), Token: []byte("fixture-token"),
		Effect: hash.Compute("effect"), Outcome: hash.Compute("outcome")}

	owner.mut.Lock()
	start := make(chan struct{})
	writer := make(chan error, 1)
	reader := make(chan *d16qualification.RetainedACKEvidence, 1)
	go func() {
		<-start
		writer <- owner.retainRegistrationAck(ref, []drwa.RegistrationAckRecordSnapshot{record})
	}()
	go func() { <-start; reader <- managed.D16RetainedACKEvidence() }()
	close(start)
	// Attach while both owner operations await the retention lock. The output
	// route must not hold that lock or replace the original observation.
	require.NoError(t, transport.Attach(log))
	owner.mut.Unlock()
	select {
	case err = <-writer:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("ACK writer blocked after observation/transport attachment")
	}
	var observed *d16qualification.RetainedACKEvidence
	select {
	case observed = <-reader:
		require.NotNil(t, observed)
	case <-time.After(5 * time.Second):
		t.Fatal("D16 ACK observation blocked after writer/transport attachment")
	}
	require.Contains(t, []uint64{0, 1}, *observed.Scope.Count.Count)
	final := managed.D16RetainedACKEvidence()
	require.NotNil(t, final)
	require.Equal(t, uint64(1), *final.Scope.Count.Count)
	post := d16qualification.PostStartup(binding, time.Unix(2, 0), d16qualification.ChainTuple{}, d16qualification.ChainTuple{})
	post.ClassScopes = append(post.ClassScopes, observed.Scope)
	transport.Observe(post)
	receiptMu.Lock()
	defer receiptMu.Unlock()
	require.Len(t, receipts, 2)
	require.True(t, strings.Contains(receipts[0], "pre_genesis_original_store"))
	require.True(t, strings.Contains(receipts[1], "post_startup"))
	require.NotEqual(t, receipts[0], receipts[1])
}
