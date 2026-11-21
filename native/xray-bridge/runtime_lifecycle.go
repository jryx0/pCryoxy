package bridge

import (
	"errors"
	"fmt"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type RuntimeStartStage uint32

const (
	RuntimeStartStageUnknown RuntimeStartStage = iota
	RuntimeStartStageProfile
	RuntimeStartStageGeo
	RuntimeStartStageCoreCreate
	RuntimeStartStageCoreStart
	RuntimeStartStageInitialPublish
	RuntimeStartStageServiceRegister
	RuntimeStartStageInternal
)

type RuntimeStartError struct {
	Stage RuntimeStartStage
	err   error
}

func (e *RuntimeStartError) Error() string {
	if e == nil || e.err == nil {
		return "runtime startup failed"
	}
	return e.err.Error()
}

func (e *RuntimeStartError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.err
}

func (e *RuntimeStartError) GRPCStatus() *status.Status {
	if e == nil || e.err == nil {
		return status.New(codes.Internal, "runtime startup failed")
	}
	return status.Convert(e.err)
}

func RuntimeStartFailureStage(err error) RuntimeStartStage {
	var startErr *RuntimeStartError
	if errors.As(err, &startErr) {
		return startErr.Stage
	}
	return RuntimeStartStageUnknown
}

func newRuntimeStartError(stage RuntimeStartStage, err error) error {
	if err == nil {
		return nil
	}
	return &RuntimeStartError{Stage: stage, err: err}
}

func joinCleanupError(errs ...error) error {
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("runtime cleanup failed: %w", err)
	}
	return nil
}

func callCleanup(name string, closeFn func() error) (err error) {
	defer func() {
		if recover() != nil {
			err = fmt.Errorf("%s cleanup panicked", name)
		}
	}()
	if closeFn == nil {
		return nil
	}
	return closeFn()
}
