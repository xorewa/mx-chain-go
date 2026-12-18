package processing

import (
	"errors"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data/endProcess"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/syndtr/goleveldb/leveldb"
)

// Owner entry 326: a genuine fault confined to native DRWA history marks the
// node degraded, persists the revocation and fails closed on affected DRWA
// operations, while ordinary block processing continues. The node stops if
// the revocation cannot be made durable or the fault prevents safe block
// validation or execution.

// metricDRWANativeHistoryStatus is published through the node's existing
// status metrics (AppStatusHandler, served by /node/status): "ok" while the
// native history is continuous, "degraded" after a recorded fault. Coarse
// status only; the cause is in the node log (Operations Runbook OP-04).
const metricDRWANativeHistoryStatus = "erd_drwa_native_history_status"

const (
	nativeHistoryStatusOK       = "ok"
	nativeHistoryStatusDegraded = "degraded"
)

// nativeHistoryFaultConfined reports whether a refused capture is confined to
// native DRWA history: the DRWA history store is closed or full, or a DRWA
// history store step (retain history, retain journal, prune history) failed
// on the store itself. Ordinary validation and execution never read these
// stores. Every other refusal concerns data used to validate or execute
// blocks: a native header, proof or execution result that is unavailable or
// inconsistent with its header or with an earlier retained copy
// (errNativeWindowConflict, drwa.ErrFinalityImport), or an unreadable DRWA
// registry. Its independence is not established, so the node stops.
func nativeHistoryFaultConfined(err error) bool {
	if errors.Is(err, errNativeWindowCapacity) || errors.Is(err, leveldb.ErrClosed) {
		return true
	}
	if errors.Is(err, errNativeWindowConflict) || errors.Is(err, drwa.ErrFinalityImport) {
		return false
	}
	for {
		var step *nativeWindowStepError
		if !errors.As(err, &step) {
			return false
		}
		if step.store {
			return true
		}
		err = step.err
	}
}

// setNativeHistoryStatus publishes the coarse native-history status.
func (e *drwaFinalityEvidence) setNativeHistoryStatus(value string) {
	if !check.IfNil(e.statusHandler) {
		e.statusHandler.SetStringValue(metricDRWANativeHistoryStatus, value)
	}
}

// requestNativeHistoryStop logs the cause and asks the node to stop through
// its existing internal stop channel (reason common.DRWAExecutionFailure,
// handled by node.waitForSignal as a stop, not a soft restart). Once per
// node lifetime. The caller holds windowMu.
func (e *drwaFinalityEvidence) requestNativeHistoryStop(cause string, err error) {
	if e.stopRequested {
		return
	}
	e.stopRequested = true
	errText := "<nil>"
	if err != nil {
		errText = err.Error()
	}
	log.Error("DRWA native history fault: stopping the node", "cause", cause, "error", errText)
	if e.stopNode != nil {
		e.stopNode(cause + ": " + errText)
	}
}

// parkUntilStop holds a save whose capture could not be durably revoked, so
// its native write never follows. The node is stopping; the process ends.
func parkUntilStop() {
	select {}
}

// drwaNativeHistoryStopper sends a stop request through the node's existing
// internal stop channel, without blocking a full channel.
func (pcf *processComponentsFactory) drwaNativeHistoryStopper() func(string) {
	if check.IfNil(pcf.coreData) {
		return nil
	}
	stop := pcf.coreData.ChanStopNodeProcess()
	if stop == nil {
		return nil
	}
	return func(description string) {
		select {
		case stop <- endProcess.ArgEndProcess{Reason: common.DRWAExecutionFailure, Description: description}:
		default:
		}
	}
}
