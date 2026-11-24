package bridge

import (
	"context"
	"crypto/sha256"
	"errors"

	"github.com/xtls/xray-core/app/router"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const operationLimit = 256
const rollbackLimit = 64

type operation struct {
	method  string
	digest  [32]byte
	state   OperationState
	receipt *CommitReceipt
	err     error
}

type rollbackPoint struct {
	routes        *router.RetainedRoutes
	withOutbounds bool
}

func (s *Runtime) QueryOperation(ctx context.Context, req *QueryOperationRequest) (*QueryOperationResponse, error) {
	if err := s.check(ctx); err != nil {
		return nil, err
	}
	if !validID(req.GetOperationId()) {
		return nil, status.Error(codes.InvalidArgument, "invalid operation_id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if op := s.operations[req.GetOperationId()]; op != nil {
		return &QueryOperationResponse{State: op.state, Receipt: proto.CloneOf(op.receipt)}, nil
	}
	if s.evicted {
		return &QueryOperationResponse{State: OperationState_UNKNOWN}, nil
	}
	return &QueryOperationResponse{State: OperationState_NOT_SEEN}, nil
}

func validID(id string) bool { return len(id) > 0 && len(id) <= 128 }

func (s *Runtime) execute(ctx context.Context, h *OpHeader, method string, req proto.Message, run func() (*CommitReceipt, error)) (*CommitReceipt, error) {
	return s.executeAt(ctx, h, method, req, false, func(_, _ uint64, _ string) (*CommitReceipt, error) { return run() })
}

func (s *Runtime) executeAt(ctx context.Context, h *OpHeader, method string, req proto.Message, current bool, run func(uint64, uint64, string) (*CommitReceipt, error)) (*CommitReceipt, error) {
	if err := s.check(ctx); err != nil {
		return nil, err
	}
	id := h.GetOperationId()
	if !validID(id) || h.GetInstanceId() == "" {
		return nil, status.Error(codes.InvalidArgument, "invalid operation header")
	}
	if h.GetInstanceId() != s.instance {
		return nil, status.Error(codes.Aborted, "instance conflict; resync")
	}
	raw, err := (proto.MarshalOptions{Deterministic: true}).Marshal(req)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid request")
	}
	digest := sha256.Sum256(raw)
	s.mu.Lock()
	if op := s.operations[id]; op != nil {
		defer s.mu.Unlock()
		if op.method != method || op.digest != digest {
			return nil, status.Error(codes.AlreadyExists, "operation_id reused with a different request")
		}
		if op.state == OperationState_RUNNING {
			return nil, status.Error(codes.Unavailable, "operation running; query operation_id")
		}
		return proto.CloneOf(op.receipt), op.err
	}
	if len(s.operations) == operationLimit {
		if len(s.history) == 0 {
			s.mu.Unlock()
			return nil, status.Error(codes.ResourceExhausted, "operation table full")
		}
		delete(s.operations, s.history[0])
		s.history = s.history[1:]
		s.evicted = true
	}
	op := &operation{method: method, digest: digest, state: OperationState_RUNNING}
	s.operations[id] = op
	s.mu.Unlock()

	s.writes.Lock()
	var receipt *CommitReceipt
	if err = ctx.Err(); err != nil {
		err = status.FromContextError(err).Err()
	} else if err = s.check(ctx); err == nil {
		switch epoch, revision, geo, live := s.router.RouteGeoState(); {
		case !live:
			err = status.Error(codes.Unavailable, "router closed")
		case !current && epoch != h.GetExpectedEpoch():
			err = status.Error(codes.Aborted, "epoch conflict; resync")
		default:
			receipt, err = run(epoch, revision, geo)
		}
	}
	s.mu.Lock()
	op.receipt = receipt
	op.err = err
	switch {
	case err != nil:
		op.state = OperationState_FAILED
	case op.receipt.GetEffect() == ApplyEffect_ROLLED_BACK:
		op.state = OperationState_OPERATION_ROLLED_BACK
	default:
		op.state = OperationState_OPERATION_APPLIED
	}
	s.history = append(s.history, id)
	result := proto.CloneOf(op.receipt)
	s.mu.Unlock()
	s.writes.Unlock()
	return result, err
}

func routeError(err error) error {
	if _, ok := status.FromError(err); ok {
		return err
	}
	if errors.Is(err, router.ErrRouteConflict) {
		return status.Error(codes.Aborted, "epoch conflict; resync")
	}
	if errors.Is(err, router.ErrOutboundSetLimit) {
		return status.Error(codes.ResourceExhausted, "outbound handler set limit reached")
	}
	return status.Error(codes.InvalidArgument, "route candidate rejected; not committed")
}
