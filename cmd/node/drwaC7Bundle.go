package main

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/multiversx/mx-chain-go/config"
	processing "github.com/multiversx/mx-chain-go/factory/processing"
)

// readC7BundleSources consumes one exact pinned file before the runner or
// processor opens. The bundle is only a transport; until a competent native
// verifier is appointed the selected factory refuses it with ErrC7BundleTrust.
func readC7BundleSources(anchor string, startup *config.DRWAInitialProgrammeStartup) (processing.DRWAC7NativeSources, error) {
	if anchor == "" {
		return nil, nil
	}
	if startup == nil || startup.Limits.AggregateBytes <= 0 {
		return nil, fmt.Errorf("%w: authenticated startup and bundle size bound unavailable", processing.ErrC7Bundle)
	}
	hash, remainder, found := strings.Cut(anchor, ":")
	size, path, restFound := strings.Cut(remainder, ":")
	limit, err := strconv.ParseInt(size, 10, 64)
	if !found || !restFound || err != nil || limit <= 0 || strconv.FormatInt(limit, 10) != size ||
		uint64(limit) > uint64(startup.Limits.AggregateBytes) {
		return nil, fmt.Errorf("%w: invalid pin or bundle size", processing.ErrC7Bundle)
	}
	raw, pin, err := readDRWAStartupMember(drwaStartupMember{Path: path, SHA256: hash, Bytes: limit})
	if err != nil {
		return nil, fmt.Errorf("%w: missing or mismatched pinned file", processing.ErrC7Bundle)
	}
	return processing.NewPinnedC7BundleSources(raw, pin, processing.NewExpiredSyntheticC7AppointmentVerifier())
}
