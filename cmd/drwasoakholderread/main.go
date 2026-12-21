//go:build drwa_soak_qualification

// Command drwasoakholderread is the entry 329 soak's qualified current-final
// read of one holder decision or profile head (S-1/C-5), off-node. It fetches
// the protected system-account values through the node's existing final-state
// key read, GET /address/:address/key/:key?onFinalBlock=true
// (api/groups/addressGroup.go getKeyPath), all at one final block, and runs
// drwa.VerifyFetchedQualifiedHolderFinalHead over them. Read-only; it sends
// nothing but those GET requests. Qualification build only:
//
//	go run -tags drwa_soak_qualification ./cmd/drwasoakholderread \
//	  -api http://127.0.0.1:<port> -address <system account bech32> -shard <n> -key <hex logical key>
package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process/drwa"
)

type blockInfo struct {
	Nonce    uint64 `json:"nonce"`
	Hash     string `json:"hash"`
	RootHash string `json:"rootHash"`
}

type keyResponse struct {
	Data struct {
		Value     string    `json:"value"`
		BlockInfo blockInfo `json:"blockInfo"`
	} `json:"data"`
	Error string `json:"error"`
	Code  string `json:"code"`
}

var errBlockChanged = errors.New("the final block changed between reads")

// finalStateFetcher reads protected keys of one address at one final block.
type finalStateFetcher struct {
	api, address string
	client       *http.Client
	block        *blockInfo
}

func (f *finalStateFetcher) fetch(key []byte) ([]byte, error) {
	endpoint := fmt.Sprintf("%s/address/%s/key/%s?onFinalBlock=true", f.api, url.PathEscape(f.address), hex.EncodeToString(key))
	response, err := f.client.Get(endpoint)
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	var decoded keyResponse
	if err = json.Unmarshal(raw, &decoded); err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK || decoded.Code != "successful" {
		return nil, fmt.Errorf("final-state key read refused: %d %s %s", response.StatusCode, decoded.Code, decoded.Error)
	}
	if f.block == nil {
		block := decoded.Data.BlockInfo
		f.block = &block
	} else if *f.block != decoded.Data.BlockInfo {
		return nil, errBlockChanged
	}
	return hex.DecodeString(decoded.Data.Value)
}

// read runs the qualified read at one final block; it retries once from the
// start when the final block moves between the reads.
func read(api, address string, shard uint32, logicalKey []byte, maxRecordBytes int, client *http.Client) (drwa.HolderQualifiedFinalHead, blockInfo, error) {
	for attempt := 0; ; attempt++ {
		f := &finalStateFetcher{api: api, address: address, client: client}
		head, err := drwa.VerifyFetchedQualifiedHolderFinalHead(f.fetch, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(),
			maxRecordBytes, shard, logicalKey)
		if errors.Is(err, errBlockChanged) && attempt == 0 {
			continue
		}
		var block blockInfo
		if f.block != nil {
			block = *f.block
		}
		return head, block, err
	}
}

func main() {
	api := flag.String("api", "", "node API base URL")
	address := flag.String("address", "", "system account address (bech32)")
	shard := flag.Uint("shard", 0, "shard of the holder decision")
	key := flag.String("key", "", "hex logical key of the holder decision or profile head")
	maxRecordBytes := flag.Int("max-record-bytes", 4096, "the node's DRWA record bound (startup record)")
	flag.Parse()
	logical, err := hex.DecodeString(*key)
	if err != nil || *api == "" || *address == "" {
		fmt.Fprintln(os.Stderr, "usage: -api URL -address BECH32 -shard N -key HEX")
		os.Exit(2)
	}
	head, block, err := read(*api, *address, uint32(*shard), logical, *maxRecordBytes, &http.Client{Timeout: 30 * time.Second})
	out := map[string]any{"finalBlock": block}
	if err != nil {
		out["error"] = err.Error()
	} else {
		out["profile"], out["version"] = head.Profile, head.Version
		out["commitment"], out["origin"] = hex.EncodeToString(head.Commitment), hex.EncodeToString(head.Origin)
	}
	_ = json.NewEncoder(os.Stdout).Encode(out)
	if err != nil {
		os.Exit(1)
	}
}
