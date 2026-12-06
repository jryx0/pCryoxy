package bridge_test

import (
	"context"
	"os"
	"testing"
	"time"

	bridge "gitee.com/ParvaUltra/pCryoxy/native/xray-bridge"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestPC18bRustAbiClient(t *testing.T) {
	socketPath := os.Getenv("PC18B_CONTROL_SOCKET")
	if socketPath == "" {
		t.Skip("PC18B_CONTROL_SOCKET not set")
	}
	ticket := os.Getenv("PC18B_TICKET")
	conn, err := grpc.NewClient(
		"unix://"+socketPath,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("dial control socket: %v", err)
	}
	defer conn.Close()

	client := bridge.NewControlClient(conn)

	if os.Getenv("PC18B_EXPECT_DENIED") == "1" {
		ctx, cancel := context.WithTimeout(
			metadata.NewOutgoingContext(context.Background(), metadata.Pairs("authorization", ticket)),
			5*time.Second,
		)
		defer cancel()
		_, err := client.QueryState(ctx, &bridge.QueryStateRequest{})
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("expected PermissionDenied, got %v", err)
		}
		return
	}

	// 1. Missing ticket -> PermissionDenied
	{
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err := client.QueryState(ctx, &bridge.QueryStateRequest{})
		cancel()
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("missing ticket: expected PermissionDenied, got %v", err)
		}
	}

	// 2. Duplicate authorization header -> PermissionDenied
	{
		ctx, cancel := context.WithTimeout(
			metadata.NewOutgoingContext(
				context.Background(),
				metadata.Pairs("authorization", ticket, "authorization", ticket),
			),
			5*time.Second,
		)
		_, err := client.QueryState(ctx, &bridge.QueryStateRequest{})
		cancel()
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("duplicate ticket: expected PermissionDenied, got %v", err)
		}
	}

	// 3. Wrong/malformed ticket -> PermissionDenied
	{
		ctx, cancel := context.WithTimeout(
			metadata.NewOutgoingContext(context.Background(), metadata.Pairs("authorization", "wrong-ticket")),
			5*time.Second,
		)
		_, err := client.QueryState(ctx, &bridge.QueryStateRequest{})
		cancel()
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("wrong ticket: expected PermissionDenied, got %v", err)
		}
	}

	// 4. Valid ticket -> QueryState succeeds
	{
		ctx, cancel := context.WithTimeout(
			metadata.NewOutgoingContext(context.Background(), metadata.Pairs("authorization", ticket)),
			5*time.Second,
		)
		defer cancel()
		state, err := client.QueryState(ctx, &bridge.QueryStateRequest{})
		if err != nil {
			t.Fatalf("valid ticket QueryState failed: %v", err)
		}
		if state.GetInstanceId() == "" {
			t.Fatalf("expected non-empty instance_id, got %+v", state)
		}
	}
}
