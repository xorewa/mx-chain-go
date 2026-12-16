//go:build drwa_op02_qualification

package main

import (
	"flag"
	"fmt"
	"os"
	"strconv"

	"github.com/multiversx/mx-chain-go/factory/processing"
)

// This command runs only after the selected node stops and an independently
// copied database and exact input packet are sealed. It opens no listener and
// has no transaction or signing route.
func main() {
	input := flag.String("input", "", "sealed OP02 input JSON")
	digest := flag.String("sha256", "", "SHA-256 of the exact input JSON")
	length := flag.String("bytes", "", "exact byte length of the sealed input JSON")
	flag.Parse()
	inputBytes, parseErr := strconv.ParseInt(*length, 10, 64)
	if *input == "" || *digest == "" || parseErr != nil || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "OP02 REFUSED: input, SHA-256 and exact byte count required")
		os.Exit(2)
	}
	output, err := processing.RunOP02ColdQualification(*input, *digest, inputBytes)
	if err != nil {
		fmt.Fprintln(os.Stderr, "OP02 REFUSED: native cold read unavailable")
		os.Exit(1)
	}
	_, _ = os.Stdout.Write(append(output, '\n'))
}
