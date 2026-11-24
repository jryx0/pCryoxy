package bridge_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	bridge "gitee.com/ParvaUltra/pCryoxy/native/xray-bridge"
	"github.com/xtls/xray-core/app/dispatcher"
	appdns "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/app/proxyman"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/router"
	command "github.com/xtls/xray-core/app/router/command"
	"github.com/xtls/xray-core/common/geodata"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/blackhole"
	"github.com/xtls/xray-core/proxy/freedom"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func TestPC04VerifiedScopedGeo(t *testing.T) {
	const siteFile = geodata.DefaultGeoSiteDat
	const ipFile = geodata.DefaultGeoIPDat
	dir := t.TempDir()
	inventory := make(map[string][32]byte)
	for name, message := range map[string]proto.Message{
		siteFile: &geodata.GeoSiteList{Entry: []*geodata.GeoSite{{Code: "TEST", Domain: []*geodata.Domain{{Type: geodata.Domain_Full, Value: "candidate.invalid"}}}}},
		ipFile:   &geodata.GeoIPList{Entry: []*geodata.GeoIP{{Code: "TEST", Cidr: []*geodata.CIDR{{Ip: []byte{192, 0, 2, 1}, Prefix: 32}}}}},
	} {
		data, err := proto.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		inventory[name] = sha256.Sum256(data)
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	r := new(router.Router)
	ctx := context.Background()
	if err := r.Init(ctx, &router.Config{}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	reg := bridge.NewRegisteredGeo(r)
	defer func() {
		if err := reg.Close(); err != nil {
			t.Errorf("close Geo registry: %v", err)
		}
	}()
	epoch, rev, _, _ := r.RouteGeoState()
	if err := reg.Register(ctx, "bad", dir, map[string][32]byte{siteFile: inventory[siteFile], ipFile: {}}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("digest mismatch: %v", err)
	}
	if _, err := reg.PublishScoped("bad", epoch, rev); status.Code(err) != codes.NotFound {
		t.Fatalf("unregistered handle: %v", err)
	}
	if err := reg.Register(ctx, "good", dir, inventory); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.PublishScoped("good", epoch, rev+1); status.Code(err) != codes.Aborted {
		t.Fatalf("stale revision: %v", err)
	}
	if got, _, _, _ := r.RouteGeoState(); got != epoch {
		t.Fatal("failed preparation published")
	}
	old, err := reg.PublishScoped("good", epoch, rev)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	if got, rrev, version, _ := r.RouteGeoState(); got != epoch+1 || rrev != rev || version != "good" {
		t.Fatalf("published state %d %d %s", got, rrev, version)
	}
	cfg := &router.Config{Rule: []*router.RoutingRule{{
		RuleTag: "both", TargetTag: &router.RoutingRule_Tag{Tag: "out"},
		Domain: []*geodata.DomainRule{{Value: &geodata.DomainRule_Geosite{Geosite: &geodata.GeoSiteRule{File: siteFile, Code: "TEST"}}}},
		Ip:     []*geodata.IPRule{{Value: &geodata.IPRule_Geoip{Geoip: &geodata.GeoIPRule{File: ipFile, Code: "TEST"}}}},
	}}}
	if err := r.ReplaceRoutes(epoch+1, cfg, nil); err != nil {
		t.Fatal(err)
	}
	if got, _, version, _ := r.RouteGeoState(); got != epoch+2 || version != "good" || len(r.ListRule()) != 1 {
		t.Fatalf("replacement lost frozen Geo: %d %s", got, version)
	}
	if err := reg.Close(); err != nil {
		t.Fatal(err)
	}
	issued, err := r.RollbackRoutes(epoch+2, old)
	if err != nil {
		t.Fatal(err)
	}
	defer issued.Close()
	if got, rrev, version, _ := r.RouteGeoState(); got != epoch+3 || rrev != rev || version != "" {
		t.Fatalf("rollback state %d %d %s", got, rrev, version)
	}
}

func TestPC04GeoCandidateUnregister(t *testing.T) {
	ctx := context.Background()
	reg := bridge.NewRegisteredGeo(nil)
	defer func() {
		if err := reg.Close(); err != nil {
			t.Errorf("close Geo registry: %v", err)
		}
	}()
	first, second, replacement := profileRoot(t, "candidate-a"), profileRoot(t, "candidate-b"), profileRoot(t, "candidate-c")
	for _, root := range []bridge.GeoRoot{first, second} {
		if err := reg.Register(ctx, root.ID, root.Directory, root.SHA256); err != nil {
			t.Fatal(err)
		}
	}
	if err := reg.Unregister(ctx, first.ID); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(ctx, replacement.ID, replacement.Directory, replacement.SHA256); err != nil {
		t.Fatalf("unregister did not free a candidate slot: %v", err)
	}
	if err := reg.Register(ctx, first.ID, first.Directory, first.SHA256); status.Code(err) != codes.AlreadyExists {
		t.Fatalf("unregistered handle was reusable: %v", err)
	}
	if err := reg.Unregister(ctx, "missing"); status.Code(err) != codes.NotFound {
		t.Fatalf("unknown candidate unregister: %v", err)
	}
}

func profileRoot(t *testing.T, id string) bridge.GeoRoot {
	t.Helper()
	result := bridge.GeoRoot{ID: id, Directory: t.TempDir(), SHA256: map[string][32]byte{}}
	for name, msg := range map[string]proto.Message{
		"geosite.dat": &geodata.GeoSiteList{Entry: []*geodata.GeoSite{{Code: "TEST", Domain: []*geodata.Domain{{Type: geodata.Domain_Full, Value: id + ".invalid"}}}}},
		"geoip.dat":   &geodata.GeoIPList{Entry: []*geodata.GeoIP{{Code: "TEST", Cidr: []*geodata.CIDR{{Ip: []byte{192, 0, 2, 1}, Prefix: 32}}}}},
	} {
		raw, err := proto.Marshal(msg)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(result.Directory, name), raw, 0600); err != nil {
			t.Fatal(err)
		}
		result.SHA256[name] = sha256.Sum256(raw)
	}
	return result
}

func TestPC04ProfileGeoRPC(t *testing.T) {
	old, next := profileRoot(t, "before"), profileRoot(t, "after")
	cfg := &core.Config{App: []*serial.TypedMessage{serial.ToTypedMessage(&proxyman.OutboundConfig{}), serial.ToTypedMessage(&dispatcher.Config{}), serial.ToTypedMessage(&appdns.Config{}), serial.ToTypedMessage(&router.Config{})}, Outbound: []*core.OutboundHandlerConfig{{Tag: "sys/reject", ProxySettings: serial.ToTypedMessage(&blackhole.Config{})}}}
	s := grpc.NewServer()
	defer s.Stop()
	for _, name := range []string{"sniffing", "proxy/dns", "freedom", "finalmask", "cron", "routing bootstrap", "DNS bootstrap", "unknown", "unknown core field", "extension",
		"https://127.0.0.1", "h2c://127.0.0.1", "https+local://127.0.0.1", "h2c+local://127.0.0.1",
		"quic+local://127.0.0.1", "tcp://127.0.0.1", "tcp+local://127.0.0.1", "fakedns", "raw TCP", "hostname UDP"} {
		t.Run(name, func(t *testing.T) {
			rejected := proto.CloneOf(cfg)
			switch name {
			case "sniffing", "finalmask":
				rejected.Inbound = []*core.InboundHandlerConfig{{Tag: name}}
			case "proxy/dns", "freedom":
				rejected.Outbound = append(rejected.Outbound, &core.OutboundHandlerConfig{Tag: name})
			case "cron":
				rejected.App = append(rejected.App, &serial.TypedMessage{Type: "xray.app.geodata.Config",
					Value: protowire.AppendString(protowire.AppendTag(nil, 1, protowire.BytesType), "@every 1m")})
			case "routing bootstrap":
				rejected.App[3] = serial.ToTypedMessage(&router.Config{Script: "should-not-open.lua"})
			case "DNS bootstrap":
				rejected.App[2] = serial.ToTypedMessage(&appdns.Config{Script: "should-not-open.lua"})
			case "unknown":
				feature := &appdns.Config{}
				feature.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 100, protowire.VarintType), 1))
				rejected.App[2] = serial.ToTypedMessage(feature)
			case "unknown core field":
				rejected.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 100, protowire.VarintType), 1))
			case "extension":
				rejected.Extension = []*serial.TypedMessage{{Type: "unregistered.Config"}}
			default:
				addr := &xnet.Endpoint{Network: xnet.Network_UDP, Address: &xnet.IPOrDomain{Address: &xnet.IPOrDomain_Domain{Domain: name}}}
				if name == "raw TCP" {
					addr.Network = xnet.Network_TCP
					addr.Address = &xnet.IPOrDomain{Address: &xnet.IPOrDomain_Ip{Ip: []byte{127, 0, 0, 1}}}
				}
				rejected.App[2] = serial.ToTypedMessage(&appdns.Config{NameServer: []*appdns.NameServer{{Address: addr}}})
			}
			prepareErr := bridge.ValidateRestrictedProfile(rejected, old)
			if prepareErr == nil || len(s.GetServiceInfo()) != 0 {
				t.Fatalf("pure prepare accepted rejected configuration or registered services: %v", prepareErr)
			}
			_, _, err := bridge.RegisterRuntime(s, rejected, old, func(context.Context) bool { return true })
			if status.Code(err) != status.Code(prepareErr) || err.Error() != prepareErr.Error() || len(s.GetServiceInfo()) != 0 {
				t.Fatalf("runtime prepare result differs or registered services: prepare=%v runtime=%v", prepareErr, err)
			}
		})
	}
	cfg.App[2] = serial.ToTypedMessage(&appdns.Config{NameServer: []*appdns.NameServer{{
		Address: &xnet.Endpoint{Address: &xnet.IPOrDomain{Address: &xnet.IPOrDomain_Domain{Domain: "localhost"}}},
	}}})
	if err := bridge.ValidateRestrictedProfile(cfg, old); err != nil {
		t.Fatalf("valid profile rejected by pure prepare: %v", err)
	}
	rt, stop, err := bridge.RegisterRuntime(s, cfg, old, func(context.Context) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	path := "@pc04-" + rand.Text()
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go s.Serve(l)
	conn, err := grpc.NewClient("passthrough:///geo", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		}))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := bridge.NewControlClient(conn)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	state, err := client.QueryState(ctx, &bridge.QueryStateRequest{})
	if err != nil || state.GetGeoVersion() != "before" || !slices.Contains(state.GetCapabilities(), "reload_geo") {
		t.Fatalf("startup snapshot: %v, %v", state, err)
	}
	op := func(id string, epoch uint64) *bridge.OpHeader {
		return &bridge.OpHeader{InstanceId: state.InstanceId, OperationId: id, ExpectedEpoch: epoch}
	}
	bad := next
	bad.SHA256 = map[string][32]byte{"geosite.dat": next.SHA256["geosite.dat"], "geoip.dat": {}}
	if err := rt.RegisterGeoRoot(ctx, bad); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("bad digest registration: %v", err)
	}
	for _, failure := range []struct {
		id       string
		revision uint64
		code     codes.Code
	}{{"unregistered", state.Revision, codes.NotFound}, {"stale", state.Revision + 1, codes.Aborted}} {
		if failure.id == "stale" {
			if err := rt.RegisterGeoRoot(ctx, next); err != nil {
				t.Fatal(err)
			}
		}
		applied, err := client.ReloadGeo(ctx, &bridge.ReloadGeoRequest{Header: op(failure.id, state.Epoch), AssetVersionId: next.ID, SnapshotRevision: failure.revision})
		if status.Code(err) != failure.code || applied != nil {
			t.Fatalf("%s: %v %v", failure.id, applied, err)
		}
		ticket, err := client.QueryOperation(ctx, &bridge.QueryOperationRequest{OperationId: failure.id})
		if err != nil || ticket.GetState() != bridge.OperationState_FAILED || ticket.GetReceipt() != nil {
			t.Fatalf("failure ticket: %v %v", ticket, err)
		}
		unchanged, err := client.QueryState(ctx, &bridge.QueryStateRequest{})
		if err != nil || unchanged.GetEpoch() != state.Epoch || unchanged.GetRevision() != state.Revision || unchanged.GetGeoVersion() != state.GeoVersion {
			t.Fatalf("failed operation published: %v %v", unchanged, err)
		}
	}
	for _, asset := range []bridge.GeoRoot{old, next} {
		if err := os.RemoveAll(asset.Directory); err != nil {
			t.Fatal(err)
		}
	}
	request := &bridge.ReloadGeoRequest{Header: op("publish", state.Epoch), AssetVersionId: next.ID, SnapshotRevision: state.Revision}
	receipt, err := client.ReloadGeo(ctx, request)
	if err != nil || receipt.GetGeoVersion() != "after" || receipt.GetEpoch() != state.Epoch+1 {
		t.Fatalf("publish: %v %v", receipt, err)
	}
	replayed, err := client.ReloadGeo(ctx, request)
	if err != nil || !proto.Equal(replayed, receipt) {
		t.Fatalf("operation retry: %v, %v", replayed, err)
	}
	_, err = client.ReloadGeo(ctx, &bridge.ReloadGeoRequest{Header: op("old", state.Epoch), AssetVersionId: old.ID, SnapshotRevision: state.Revision})
	if status.Code(err) != codes.Aborted {
		t.Fatalf("old epoch on retained asset: %v", err)
	}
	_, err = client.ReloadGeo(ctx, &bridge.ReloadGeoRequest{Header: request.Header, AssetVersionId: old.ID, SnapshotRevision: state.Revision})
	if status.Code(err) != codes.AlreadyExists {
		t.Fatalf("operation id reused for a different handle: %v", err)
	}
	last := receipt
	for _, id := range []string{"third", "fourth"} {
		asset := profileRoot(t, id)
		if err := rt.RegisterGeoRoot(ctx, asset); err != nil {
			t.Fatal(err)
		}
		next, err := client.ReloadGeo(ctx, &bridge.ReloadGeoRequest{Header: op(id, last.Epoch), AssetVersionId: id, SnapshotRevision: last.Revision})
		if err != nil || next.GetGeoVersion() != id || next.GetEpoch() != last.Epoch+1 {
			t.Fatalf("switch %s: %v %v", id, next, err)
		}
		if _, err := client.ReleaseRollbackPoint(ctx, &bridge.ReleaseRollbackPointRequest{RetainedVersionId: next.RetainedVersionId}); err != nil {
			t.Fatal(err)
		}
		last = next
	}
	prev, err := client.Rollback(ctx, &bridge.RollbackRequest{Header: op("restore", last.Epoch), RetainedVersionId: receipt.RetainedVersionId})
	if err != nil || prev.GetGeoVersion() != "before" || prev.GetEpoch() != last.Epoch+1 || prev.GetRevision() != state.Revision {
		t.Fatalf("rollback: %v %v", prev, err)
	}
}

func TestPC04ControlUnix(t *testing.T) {
	cfg := func(tag string) *router.Config {
		return &router.Config{Rule: []*router.RoutingRule{{RuleTag: tag, Networks: []xnet.Network{xnet.Network_TCP}, TargetTag: &router.RoutingRule_Tag{Tag: "sys/reject"}}},
			BalancingRule: []*router.BalancingRule{{Tag: "pool", Strategy: "roundrobin", OutboundSelector: []string{"sys/direct"}}}}
	}
	config := &core.Config{App: []*serial.TypedMessage{serial.ToTypedMessage(&proxyman.OutboundConfig{}), serial.ToTypedMessage(&dispatcher.Config{}), serial.ToTypedMessage(cfg("before")), serial.ToTypedMessage(&appdns.Config{})}, Outbound: []*core.OutboundHandlerConfig{
		{Tag: "sys/reject", ProxySettings: serial.ToTypedMessage(&blackhole.Config{})},
		{Tag: "sys/direct", ProxySettings: serial.ToTypedMessage(&freedom.Config{})},
	}}
	// Linux socket path is limited to 108 bytes; run from the Linux test cwd.
	path := "@pc04-" + rand.Text()
	var dir string
	if socketRoot := os.Getenv("PC04_TEST_SOCKET_ROOT"); socketRoot != "" {
		var err error
		dir, err = os.MkdirTemp(socketRoot, ".ipc-")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(dir)
		path = filepath.Join(dir, "control")
	} else {
		t.Fatal("PC04_TEST_SOCKET_ROOT must point to a Linux filesystem for the filesystem-socket security test")
	}
	l, err := bridge.ListenPrivateUnix(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if os.Getenv("PC04_TEST_UNAUTHORIZED_UID") != "65534" {
		t.Fatal("PC04_TEST_UNAUTHORIZED_UID must select the existing nobody account")
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	source, err := os.Open(binary)
	if err != nil {
		t.Fatal(err)
	}
	peerBinary, err := os.CreateTemp("/tmp", ".pc04-peer-test-")
	if err != nil {
		_ = source.Close()
		t.Fatal(err)
	}
	defer os.Remove(peerBinary.Name())
	if _, err := io.Copy(peerBinary, source); err != nil {
		_ = source.Close()
		_ = peerBinary.Close()
		t.Fatal(err)
	}
	if err := source.Close(); err != nil {
		t.Fatal(err)
	}
	if err := peerBinary.Chmod(0555); err != nil {
		_ = peerBinary.Close()
		t.Fatal(err)
	}
	if err := peerBinary.Close(); err != nil {
		t.Fatal(err)
	}
	args := []string{"env", "PC04_UNAUTHORIZED_SOCKET_PATH=" + path, peerBinary.Name(), "-test.run=^TestPC04FilesystemSocketPeerRejected$"}
	var cmd *exec.Cmd
	if os.Geteuid() == 0 {
		cmd = exec.Command("setpriv", append([]string{"--reuid=65534", "--regid=65534", "--clear-groups"}, args...)...)
	} else {
		if err := exec.Command("sudo", "-n", "-u", "nobody", "true").Run(); err != nil {
			t.Logf("blocked: cross-UID socket check requires passwordless sudo or root; continuing same-UID IPC checks: %v", err)
		} else {
			cmd = exec.Command("sudo", append([]string{"-n", "-u", "nobody"}, args...)...)
		}
	}
	if cmd != nil {
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("different-UID socket access: %v: %s", err, output)
		}
	}
	for p, want := range map[string]os.FileMode{dir: 0700, path: 0600} {
		info, err := os.Stat(p)
		if err != nil || info.Mode().Perm() != want {
			t.Fatalf("IPC permissions for %s: %v %v", p, info, err)
		}
	}
	dropResponse := atomic.Bool{}
	s := grpc.NewServer(grpc.Creds(bridge.NewUnixPeerCredentials()), grpc.UnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		response, err := handler(ctx, req)
		if request, ok := req.(*bridge.ReplaceRoutesRequest); ok && request.GetHeader().GetOperationId() == "response-lost" && err == nil && !dropResponse.Swap(true) {
			return nil, status.Error(codes.Unavailable, "test response suppressed after commit")
		}
		return response, err
	}))
	ticket := rand.Text()
	expectedUID := atomic.Uint32{}
	expectedUID.Store(uint32(os.Getuid()) ^ 1)
	observedUID := make(chan uint32, 4)
	_, closeRuntime, err := bridge.RegisterRuntime(s, config, profileRoot(t, "initial"), func(ctx context.Context) bool {
		uid, ok := bridge.UnixPeerUID(ctx)
		if !ok {
			return false
		}
		select {
		case observedUID <- uid:
		default:
		}
		return uid == expectedUID.Load() && slices.Contains(metadata.ValueFromIncomingContext(ctx, "authorization"), ticket)
	})
	if err != nil {
		t.Fatal(err)
	}
	defer closeRuntime()
	go s.Serve(l)
	defer s.Stop()
	c, err := grpc.NewClient("passthrough:///control", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		}))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	client := bridge.NewControlClient(c)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	assertCode := func(err error, code codes.Code) {
		t.Helper()
		if status.Code(err) != code {
			t.Fatalf("got %v, want %s", err, code)
		}
	}
	ctx = metadata.AppendToOutgoingContext(ctx, "authorization", ticket)
	_, err = client.QueryState(ctx, &bridge.QueryStateRequest{})
	assertCode(err, codes.PermissionDenied)
	expectedUID.Store(uint32(os.Getuid()))
	ctx = metadata.NewOutgoingContext(context.Background(), metadata.MD{})
	ctx, cancel = context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err = client.QueryState(ctx, &bridge.QueryStateRequest{})
	assertCode(err, codes.PermissionDenied)
	ctx = metadata.NewOutgoingContext(context.Background(), metadata.Pairs("authorization", "wrong-ticket"))
	ctx, cancel = context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err = client.QueryState(ctx, &bridge.QueryStateRequest{})
	assertCode(err, codes.PermissionDenied)
	ctx = metadata.NewOutgoingContext(context.Background(), metadata.Pairs("authorization", ticket))
	ctx, cancel = context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	state, err := client.QueryState(ctx, &bridge.QueryStateRequest{})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case uid := <-observedUID:
		if uid != uint32(os.Getuid()) {
			t.Fatalf("server observed peer UID %d, want %d", uid, os.Getuid())
		}
	default:
		t.Fatal("server did not authenticate the Unix peer UID")
	}
	official := command.NewRoutingServiceClient(c)
	requireRule := func(want string) {
		t.Helper()
		out, err := official.ListRule(ctx, &command.ListRuleRequest{})
		if err != nil || (want == "" && len(out.GetRules()) != 0) || (want != "" && (len(out.GetRules()) != 1 || out.GetRules()[0].GetRuleTag() != want)) {
			t.Fatalf("list: %v %v; want %q", out, err, want)
		}
	}
	op := func(id string, epoch uint64) *bridge.OpHeader {
		return &bridge.OpHeader{InstanceId: state.InstanceId, OperationId: id, ExpectedEpoch: epoch}
	}
	query := func(id string, want bridge.OperationState) *bridge.CommitReceipt {
		t.Helper()
		out, err := client.QueryOperation(ctx, &bridge.QueryOperationRequest{OperationId: id})
		if err != nil || out.GetState() != want {
			t.Fatalf("ticket %s = %v, %v", id, out, err)
		}
		return out.GetReceipt()
	}
	query("replace", bridge.OperationState_NOT_SEEN)
	req := &bridge.ReplaceRoutesRequest{Header: op("replace", state.Epoch), RouterConfig: serial.ToTypedMessage(cfg("after"))}
	applied, err := client.ReplaceRoutes(ctx, req)
	if err != nil || applied.GetEpoch() != state.Epoch+1 {
		t.Fatalf("replace: %v, %v", applied, err)
	}
	requireRule("after")
	retry, err := client.ReplaceRoutes(ctx, req)
	if err != nil || !proto.Equal(retry, applied) || !proto.Equal(query("replace", bridge.OperationState_OPERATION_APPLIED), applied) {
		t.Fatalf("replay: %v, %v", retry, err)
	}
	lostRequest := &bridge.ReplaceRoutesRequest{Header: op("response-lost", applied.GetEpoch()), RouterConfig: serial.ToTypedMessage(cfg("after-lost-response"))}
	_, err = client.ReplaceRoutes(ctx, lostRequest)
	assertCode(err, codes.Unavailable)
	lostReceipt := query("response-lost", bridge.OperationState_OPERATION_APPLIED)
	if lostReceipt == nil {
		t.Fatal("committed operation missing after response loss")
	}
	retryLost, err := client.ReplaceRoutes(ctx, lostRequest)
	if err != nil || !proto.Equal(retryLost, lostReceipt) {
		t.Fatalf("response-loss retry: %v, %v", retryLost, err)
	}
	collision := proto.CloneOf(req)
	collision.RouterConfig = serial.ToTypedMessage(cfg("collision"))
	_, err = client.ReplaceRoutes(ctx, collision)
	assertCode(err, codes.AlreadyExists)
	_, err = client.ReplaceRoutes(ctx, &bridge.ReplaceRoutesRequest{Header: op("stale", state.Epoch), RouterConfig: serial.ToTypedMessage(cfg("bad"))})
	assertCode(err, codes.Aborted)
	query("stale", bridge.OperationState_FAILED)
	_, err = client.ReplaceRoutes(ctx, &bridge.ReplaceRoutesRequest{Header: op("bad", lostReceipt.Epoch)})
	assertCode(err, codes.InvalidArgument)
	query("bad", bridge.OperationState_FAILED)
	blocked := cfg("must-not-publish")
	blocked.Script = "must-not-open.lua"
	_, err = client.ReplaceRoutes(ctx, &bridge.ReplaceRoutesRequest{Header: op("blocked-control", lostReceipt.Epoch), RouterConfig: serial.ToTypedMessage(blocked)})
	assertCode(err, codes.InvalidArgument)
	rejectedMD := metadata.AppendToOutgoingContext(ctx, "instance-id", state.InstanceId, "operation-id", "blocked-official")
	blockedAdd := &command.AddRuleRequest{Config: serial.ToTypedMessage(blocked)}
	_, err = official.AddRule(rejectedMD, blockedAdd)
	assertCode(err, codes.InvalidArgument)
	err = c.Invoke(rejectedMD, "/v2ray.core.app.router.command.RoutingService/AddRule", blockedAdd, new(command.AddRuleResponse))
	assertCode(err, codes.InvalidArgument)
	for _, opID := range []string{"blocked-control", "blocked-official"} {
		if query(opID, bridge.OperationState_FAILED) != nil {
			t.Fatal("rejected profile produced a receipt")
		}
	}
	evictionMD := metadata.AppendToOutgoingContext(ctx, "instance-id", state.InstanceId)
	for i := 0; i < 300; i++ {
		operationCtx := metadata.AppendToOutgoingContext(evictionMD, "operation-id", fmt.Sprintf("evict-%03d", i))
		if _, err := official.RemoveRule(operationCtx, &command.RemoveRuleRequest{RuleTag: "never-present"}); err != nil {
			t.Fatalf("operation eviction filler %d: %v", i, err)
		}
	}
	if receipt := query("replace", bridge.OperationState_UNKNOWN); receipt != nil {
		t.Fatal("evicted operation unexpectedly retained a receipt")
	}
	_, err = client.ReplaceRoutes(ctx, req)
	assertCode(err, codes.Aborted)
	query("replace", bridge.OperationState_FAILED)
	unchanged, err := client.QueryState(ctx, &bridge.QueryStateRequest{})
	if err != nil || unchanged.GetEpoch() != lostReceipt.Epoch || unchanged.GetRevision() != lostReceipt.Revision || unchanged.GetGeoVersion() != lostReceipt.GeoVersion {
		t.Fatalf("rejected profile changed active state: %v %v", unchanged, err)
	}
	requireRule("after-lost-response")
	_, err = client.ReloadGeo(ctx, &bridge.ReloadGeoRequest{Header: op("geo", lostReceipt.Epoch), AssetVersionId: "unavailable", SnapshotRevision: lostReceipt.Revision})
	assertCode(err, codes.NotFound)
	query("geo", bridge.OperationState_FAILED)
	_, err = client.QueryState(ctx, &bridge.QueryStateRequest{InstanceId: proto.String("obsolete")})
	assertCode(err, codes.Aborted)
	resync, err := client.QueryState(ctx, &bridge.QueryStateRequest{})
	if err != nil || resync.GetEpoch() != lostReceipt.Epoch || resync.GetInstanceId() != state.InstanceId {
		t.Fatalf("resync: %v, %v", resync, err)
	}
	rolled, err := client.Rollback(ctx, &bridge.RollbackRequest{Header: op("rollback", resync.Epoch), RetainedVersionId: applied.RetainedVersionId})
	if err != nil || rolled.GetEpoch() != resync.Epoch+1 || rolled.GetRevision() != state.Revision {
		t.Fatalf("rollback: %v, %v", rolled, err)
	}
	requireRule("before")
	query("rollback", bridge.OperationState_OPERATION_ROLLED_BACK)
	_, err = client.ReleaseRollbackPoint(ctx, &bridge.ReleaseRollbackPointRequest{RetainedVersionId: applied.RetainedVersionId})
	assertCode(err, codes.OK)
	_, err = client.Rollback(ctx, &bridge.RollbackRequest{Header: op("released", rolled.Epoch), RetainedVersionId: applied.RetainedVersionId})
	assertCode(err, codes.NotFound)

	legacy := "/v2ray.core.app.router.command.RoutingService/"
	md := func(id string) context.Context {
		return metadata.AppendToOutgoingContext(ctx, "instance-id", state.InstanceId, "operation-id", id)
	}
	add := &command.AddRuleRequest{Config: serial.ToTypedMessage(cfg("official"))}
	_, err = official.AddRule(ctx, add)
	assertCode(err, codes.InvalidArgument)
	_, err = official.AddRule(md("official"), add)
	assertCode(err, codes.OK)
	err = c.Invoke(md("official"), legacy+"AddRule", add, new(command.AddRuleResponse))
	assertCode(err, codes.OK)
	officialReceipt := query("official", bridge.OperationState_OPERATION_APPLIED)
	if officialReceipt.GetEpoch() != rolled.GetEpoch()+1 {
		t.Fatalf("official and compatible AddRule did not share one publication: %v", officialReceipt)
	}
	requireRule("official")
	_, err = official.OverrideBalancerTarget(md("missing-group"), &command.OverrideBalancerTargetRequest{BalancerTag: "missing"})
	assertCode(err, codes.InvalidArgument)
	query("missing-group", bridge.OperationState_FAILED)
	_, err = official.OverrideBalancerTarget(md("override"), &command.OverrideBalancerTargetRequest{BalancerTag: "pool", Target: "sys/direct"})
	assertCode(err, codes.OK)
	override := query("override", bridge.OperationState_OPERATION_APPLIED)
	if override.GetEpoch() != officialReceipt.GetEpoch()+1 || override.GetRevision() != officialReceipt.GetRevision() {
		t.Fatalf("official override did not update only the epoch: %v", override)
	}
	err = c.Invoke(md("remove"), legacy+"RemoveRule", &command.RemoveRuleRequest{RuleTag: "official"}, new(command.RemoveRuleResponse))
	assertCode(err, codes.OK)
	if query("remove", bridge.OperationState_OPERATION_APPLIED).GetEpoch() != override.GetEpoch()+1 {
		t.Fatal("compatible RemoveRule did not use same epoch path")
	}
	requireRule("")
}

func TestPC04FilesystemSocketPeerRejected(t *testing.T) {
	path := os.Getenv("PC04_UNAUTHORIZED_SOCKET_PATH")
	if path == "" {
		return
	}
	conn, err := net.DialTimeout("unix", path, time.Second)
	if err == nil {
		_ = conn.Close()
		t.Fatal("different UID connected to private Unix socket")
	}
	if !errors.Is(err, syscall.EACCES) && !os.IsPermission(err) {
		t.Fatalf("different UID failed for unexpected reason: %v", err)
	}
}
