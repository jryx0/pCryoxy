package bridge

import (
	"context"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type panicServiceRegistrar struct {
	calls int
}

func (r *panicServiceRegistrar) RegisterService(*grpc.ServiceDesc, any) {
	r.calls++
	panic("registration failure")
}

func TestCheckedServiceRegistrarContainsPanicAndStopsFurtherRegistration(t *testing.T) {
	delegate := &panicServiceRegistrar{}
	registrar := &checkedServiceRegistrar{delegate: delegate}
	registrar.RegisterService(&grpc.ServiceDesc{}, nil)
	registrar.RegisterService(&grpc.ServiceDesc{}, nil)
	if !registrar.Failed() {
		t.Fatal("registration panic was not recorded")
	}
	if delegate.calls != 1 {
		t.Fatalf("delegate called %d times after first failure", delegate.calls)
	}
}

func TestRuntimeCheckReportsUnavailableBeforeAuthorizationWhenNotReady(t *testing.T) {
	authorized := false
	runtime := &Runtime{
		authorize: func(context.Context) bool {
			authorized = true
			return true
		},
		available: func() bool { return false },
	}
	err := runtime.check(context.Background())
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("check error = %v, want Unavailable", err)
	}
	if authorized {
		t.Fatal("authorization callback ran before runtime readiness check")
	}
}
