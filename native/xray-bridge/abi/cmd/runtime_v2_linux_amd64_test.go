//go:build linux && amd64

package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net"
	"os"
	"path/filepath"
	"testing"

	bridge "gitee.com/ParvaUltra/pCryoxy/native/xray-bridge"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

const (
	runtimeABITestOK            int32  = 0
	runtimeABITestInvalidHandle int32  = 10
	runtimeABITestAlreadyClosed int32  = 11
	runtimeABITestPhaseReady    uint32 = 2
	runtimeABITestPhaseClosed   uint32 = 5
)

func TestRuntimeTicketMatchesCanonicalSingleValue(t *testing.T) {
	token := base64.RawURLEncoding.EncodeToString(make([]byte, ticketBytes))
	expected := sha256.Sum256([]byte(token))
	if !runtimeTicketMatches([]string{token}, expected) {
		t.Fatal("canonical ticket rejected")
	}
	for name, values := range map[string][]string{
		"missing":     nil,
		"duplicate":   {token, token},
		"padded":      {token + "="},
		"malformed":   {"not-a-ticket"},
		"wrong-token": {base64.RawURLEncoding.EncodeToString(make([]byte, ticketBytes-1))},
	} {
		t.Run(name, func(t *testing.T) {
			if runtimeTicketMatches(values, expected) {
				t.Fatal("invalid ticket accepted")
			}
		})
	}
	wrong := sha256.Sum256([]byte("different verifier"))
	if runtimeTicketMatches([]string{token}, wrong) {
		t.Fatal("wrong verifier accepted")
	}
}

func TestRuntimeHandleRejectsUnissuedAndTamperedValues(t *testing.T) {
	manager := runtimeABIManager{keyReady: true, lastIssued: 1}
	for i := range manager.key {
		manager.key[i] = byte(i + 1)
	}
	issued := runtimeABIHandle{sequence: 1, authenticator: manager.sign(1)}
	future := runtimeABIHandle{sequence: 2, authenticator: manager.sign(2)}
	if manager.wasIssued(issued) != true {
		t.Fatal("issued handle not recognized")
	}
	if manager.wasIssued(future) {
		t.Fatal("unissued future sequence accepted")
	}
	issued.authenticator[0] ^= 0x80
	if manager.wasIssued(issued) {
		t.Fatal("tampered handle accepted")
	}
}

func TestRuntimeStatusCloseConcurrent(t *testing.T) {
	for iteration := 0; iteration < 64; iteration++ {
		manager := &runtimeABIManager{keyReady: true, lastIssued: 1}
		for i := range manager.key {
			manager.key[i] = byte(i + 1)
		}
		entry := newRuntimeABIEntry(nil)
		handle := runtimeABIHandle{sequence: 1, authenticator: manager.sign(1)}
		entry.handle = handle
		entry.phase = runtimeABITestPhaseReady
		entry.ready = true
		entry.epoch = 1
		entry.revision = 1
		entry.instanceID = "instance"
		entry.geoVersion = "geo"
		manager.current = entry
		close(entry.serveDone)

		start := make(chan struct{})
		statusResult := make(chan struct {
			status runtimeABIStatus
			code   int32
		}, 1)
		closeResult := make(chan int32, 2)
		go func() {
			<-start
			result, code := manager.status(handle)
			statusResult <- struct {
				status runtimeABIStatus
				code   int32
			}{result, code}
		}()
		for i := 0; i < cap(closeResult); i++ {
			go func() {
				<-start
				closeResult <- manager.close(handle)
			}()
		}
		close(start)

		gotStatus := <-statusResult
		if gotStatus.code != runtimeABITestOK && gotStatus.code != runtimeABITestInvalidHandle {
			t.Fatalf("iteration %d status code = %d", iteration, gotStatus.code)
		}
		if gotStatus.code == runtimeABITestOK && gotStatus.status.phase == runtimeABITestPhaseClosed {
			t.Fatalf("iteration %d returned CLOSED for a valid status query", iteration)
		}
		closeCodes := map[int32]int{}
		for i := 0; i < cap(closeResult); i++ {
			closeCodes[<-closeResult]++
		}
		if closeCodes[runtimeABITestOK] != 1 || closeCodes[runtimeABITestAlreadyClosed] != 1 {
			t.Fatalf("iteration %d concurrent close codes = %v", iteration, closeCodes)
		}
		if _, code := manager.status(handle); code != runtimeABITestInvalidHandle {
			t.Fatalf("iteration %d status after close = %d", iteration, code)
		}
		if code := manager.close(handle); code != runtimeABITestAlreadyClosed {
			t.Fatalf("iteration %d repeated close = %d", iteration, code)
		}
	}
}

func TestRuntimeCreateProfileFailureDoesNotIssueHandle(t *testing.T) {
	manager := runtimeABIManager{}
	geo := bridge.GeoRoot{
		ID:        "test",
		Directory: filepath.Join(os.TempDir(), "pc04-runtime-v2-missing-geo"),
		SHA256: map[string][32]byte{
			"geoip.dat":   {},
			"geosite.dat": {},
		},
	}
	_, result := manager.create([]byte{0x22, 0x00}, geo, filepath.Join(os.TempDir(), "unused.sock"), uint32(os.Getuid()), [ticketBytes]byte{})
	if result != 3 {
		t.Fatalf("profile failure code = %d, want PROFILE_REJECTED", result)
	}
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.lastIssued != 0 || manager.current != nil || manager.creating {
		t.Fatalf("failed create changed handle state: issued=%d current=%v creating=%v", manager.lastIssued, manager.current, manager.creating)
	}
}

type runtimeAuthProbe interface {
	Check(context.Context, *emptypb.Empty) (*emptypb.Empty, error)
}

type runtimeAuthProbeServer struct {
	authorize func(context.Context) bool
}

func (s *runtimeAuthProbeServer) Check(ctx context.Context, _ *emptypb.Empty) (*emptypb.Empty, error) {
	if !s.authorize(ctx) {
		return nil, status.Error(codes.PermissionDenied, "management authorization required")
	}
	return &emptypb.Empty{}, nil
}

var runtimeAuthProbeService = grpc.ServiceDesc{
	ServiceName: "pc04.runtime.v2.AuthProbe",
	HandlerType: (*runtimeAuthProbe)(nil),
	Methods: []grpc.MethodDesc{{
		MethodName: "Check",
		Handler: func(server any, ctx context.Context, decode func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
			request := new(emptypb.Empty)
			if err := decode(request); err != nil {
				return nil, err
			}
			handler := func(ctx context.Context, request any) (any, error) {
				return server.(runtimeAuthProbe).Check(ctx, request.(*emptypb.Empty))
			}
			if interceptor == nil {
				return handler(ctx, request)
			}
			return interceptor(ctx, request, &grpc.UnaryServerInfo{
				Server:     server,
				FullMethod: "/pc04.runtime.v2.AuthProbe/Check",
			}, handler)
		},
	}},
}

func TestRuntimeAuthorizerEnforcesUnixUIDAndTicketWithUniformDenials(t *testing.T) {
	token := base64.RawURLEncoding.EncodeToString(make([]byte, ticketBytes))
	digest := sha256.Sum256([]byte(token))
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "auth.sock")
	listener, err := bridge.ListenPrivateUnix(socket)
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer(grpc.Creds(bridge.NewUnixPeerCredentials()))
	server.RegisterService(&runtimeAuthProbeService, &runtimeAuthProbeServer{
		authorize: runtimeAuthorizer(uint32(os.Getuid()), digest),
	})
	serveDone := make(chan error, 1)
	go func() { serveDone <- server.Serve(listener) }()
	defer func() {
		server.Stop()
		if err := listener.Close(); err != nil {
			t.Errorf("close private socket: %v", err)
		}
		<-serveDone
	}()

	connection, err := grpc.NewClient("passthrough:///auth",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}))
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()

	call := func(values ...string) error {
		ctx := context.Background()
		if len(values) != 0 {
			md := metadata.MD{}
			for _, value := range values {
				md.Append("authorization", value)
			}
			ctx = metadata.NewOutgoingContext(ctx, md)
		}
		return connection.Invoke(ctx, "/pc04.runtime.v2.AuthProbe/Check", &emptypb.Empty{}, &emptypb.Empty{})
	}
	if err := call(token); err != nil {
		t.Fatalf("valid UID and ticket rejected: %v", err)
	}
	denials := map[string]error{
		"missing":      call(),
		"duplicate":    call(token, token),
		"malformed":    call(token + "="),
		"wrong ticket": call(base64.RawURLEncoding.EncodeToString(make([]byte, ticketBytes-1))),
	}
	for name, err := range denials {
		t.Run(name, func(t *testing.T) {
			if status.Code(err) != codes.PermissionDenied || status.Convert(err).Message() != "management authorization required" {
				t.Fatalf("denial differs: %v", err)
			}
		})
	}

	wrongUIDServer := grpc.NewServer(grpc.Creds(bridge.NewUnixPeerCredentials()))
	wrongUIDServer.RegisterService(&runtimeAuthProbeService, &runtimeAuthProbeServer{
		authorize: runtimeAuthorizer(uint32(os.Getuid())+1, digest),
	})
	wrongSocket := filepath.Join(dir, "wrong-uid.sock")
	wrongListener, err := bridge.ListenPrivateUnix(wrongSocket)
	if err != nil {
		t.Fatal(err)
	}
	wrongDone := make(chan error, 1)
	go func() { wrongDone <- wrongUIDServer.Serve(wrongListener) }()
	wrongConnection, err := grpc.NewClient("passthrough:///wrong-uid",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", wrongSocket)
		}))
	if err != nil {
		t.Fatal(err)
	}
	ctx := metadata.NewOutgoingContext(context.Background(), metadata.Pairs("authorization", token))
	err = wrongConnection.Invoke(ctx, "/pc04.runtime.v2.AuthProbe/Check", &emptypb.Empty{}, &emptypb.Empty{})
	wrongConnection.Close()
	wrongUIDServer.Stop()
	if closeErr := wrongListener.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	<-wrongDone
	if status.Code(err) != codes.PermissionDenied || status.Convert(err).Message() != "management authorization required" {
		t.Fatalf("wrong UID denial differs: %v", err)
	}
}
