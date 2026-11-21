package bridge

import (
	"sync"

	"google.golang.org/grpc"
)

type checkedServiceRegistrar struct {
	delegate grpc.ServiceRegistrar
	mu       sync.Mutex
	failed   bool
}

func (r *checkedServiceRegistrar) RegisterService(desc *grpc.ServiceDesc, impl any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failed {
		return
	}
	defer func() {
		if recover() != nil {
			r.failed = true
		}
	}()
	r.delegate.RegisterService(desc, impl)
}

func (r *checkedServiceRegistrar) Failed() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.failed
}
