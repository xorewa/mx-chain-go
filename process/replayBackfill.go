package process

import (
	"bytes"
	"fmt"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/common"
)

// ReplayHeader is an entry in the native execution backfill plan.
type ReplayHeader struct {
	Header data.HeaderHandler
	Hash   []byte
}

// CollectReplayHeaders walks the canonical committed chain from the current
// header to the last executed nonce, excluding that nonce. It returns the
// plan in descending nonce order. The last entry is the first to execute.
func CollectReplayHeaders(
	current data.HeaderHandler,
	currentHash []byte,
	lastExecNonce uint64,
	lastExecHash []byte,
	getPrevious func(data.HeaderHandler) (data.HeaderHandler, error),
) ([]ReplayHeader, error) {
	if current.GetNonce() <= lastExecNonce {
		return nil, nil
	}

	headers := make([]ReplayHeader, 0, current.GetNonce()-lastExecNonce)
	walker, walkerHash := current, currentHash
	for walker.GetNonce() > lastExecNonce {
		headers = append(headers, ReplayHeader{Header: walker, Hash: walkerHash})
		if walker.GetNonce() == lastExecNonce+1 {
			if len(lastExecHash) > 0 && !bytes.Equal(walker.GetPrevHash(), lastExecHash) {
				return nil, fmt.Errorf("%w: backfill chain at nonce %d has prevHash mismatch with last execution result hash",
					ErrBlockHashDoesNotMatch, walker.GetNonce())
			}
			break
		}

		previous, err := getPrevious(walker)
		if err != nil {
			return nil, err
		}
		expectedNonce := walker.GetNonce() - 1
		if previous.GetNonce() != expectedNonce {
			return nil, fmt.Errorf("%w: backfill walk at nonce %d resolved prevHash to nonce %d, expected %d",
				ErrWrongNonceInBlock, walker.GetNonce(), previous.GetNonce(), expectedNonce)
		}
		walker, walkerHash = previous, walker.GetPrevHash()
	}
	return headers, nil
}

// FirstReplayValidatorEpoch is the predecessor epoch needed by the first
// committed block in the fresh native replay plan. Pending local execution can
// only move replay forward. When there is no backfill, the anchor still needs
// its predecessor for startup readiness.
func FirstReplayValidatorEpoch(
	anchor data.HeaderHandler,
	getPrevious func(data.HeaderHandler) (data.HeaderHandler, error),
) (uint32, error) {
	epoch := anchor.GetEpoch()
	if anchor.IsHeaderV3() {
		execution, err := common.GetLastBaseExecutionResultHandler(anchor)
		if err != nil {
			return 0, err
		}
		headers, err := CollectReplayHeaders(anchor, nil, execution.GetHeaderNonce(), execution.GetHeaderHash(), getPrevious)
		if err != nil {
			return 0, err
		}
		if len(headers) > 0 {
			epoch = headers[len(headers)-1].Header.GetEpoch()
		}
	}
	if epoch == 0 {
		return 0, nil
	}
	return epoch - 1, nil
}
