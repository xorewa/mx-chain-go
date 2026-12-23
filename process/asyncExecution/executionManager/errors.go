package executionManager

import "errors"

// ErrNilHeadersExecutor signals that a nil headers executor has been provided
var ErrNilHeadersExecutor = errors.New("nil headers executor")

// ErrNilBlocksCache signals that a nil blocks cache has been provided
var ErrNilBlocksCache = errors.New("nil blocks cache")

// ErrNilExecutionResultsTracker signals that a nil execution results tracker has been provided
var ErrNilExecutionResultsTracker = errors.New("nil execution results tracker")

// ErrNilBlockchain signals that a nil blockchain has been provided
var ErrNilBlockchain = errors.New("nil blockchain")

// ErrNilHeadersPool signals that a nil headers pool has been provided
var ErrNilHeadersPool = errors.New("nil headers pool")

// ErrPairForksTheCommittedChain signals a header at or below the chain head that is not the committed one at its nonce
var ErrPairForksTheCommittedChain = errors.New("pair forks the committed chain")
