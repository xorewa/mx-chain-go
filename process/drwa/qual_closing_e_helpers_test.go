package drwa

import (
	"math/big"

	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
)

const asyncCall = vmData.AsynchronousCall

func big0() *big.Int { return big.NewInt(0) }
