package bridge

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
)

type unixPeerCredentials struct{}

type unixPeerAuthInfo struct {
	uid uint32
}

func (unixPeerAuthInfo) AuthType() string { return "unix-peer-credentials" }

func NewUnixPeerCredentials() credentials.TransportCredentials {
	return unixPeerCredentials{}
}

func (unixPeerCredentials) ClientHandshake(context.Context, string, net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return nil, nil, errors.New("Unix peer credentials are server-only")
}

func (unixPeerCredentials) ServerHandshake(conn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return nil, nil, errors.New("Unix peer credentials require a Unix connection")
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return nil, nil, err
	}
	var cred *unix.Ucred
	var controlErr error
	if err := raw.Control(func(fd uintptr) {
		cred, controlErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return nil, nil, err
	}
	if controlErr != nil {
		return nil, nil, controlErr
	}
	if cred == nil {
		return nil, nil, errors.New("Unix peer credentials unavailable")
	}
	return conn, unixPeerAuthInfo{uid: cred.Uid}, nil
}

func (unixPeerCredentials) Info() credentials.ProtocolInfo {
	return credentials.ProtocolInfo{SecurityProtocol: "unix-peer-credentials", SecurityVersion: "1"}
}

func (c unixPeerCredentials) Clone() credentials.TransportCredentials { return c }

func (unixPeerCredentials) OverrideServerName(string) error {
	return errors.New("Unix peer credentials do not use server names")
}

func UnixPeerUID(ctx context.Context) (uint32, bool) {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return 0, false
	}
	auth, ok := p.AuthInfo.(unixPeerAuthInfo)
	if !ok {
		return 0, false
	}
	return auth.uid, true
}

func ListenPrivateUnix(path string) (net.Listener, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("absolute clean Unix socket path required")
	}
	info, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Getuid()) || !info.IsDir() || info.Mode().Perm() != 0700 {
		return nil, errors.New("Unix socket directory must be owned by the service UID with mode 0700")
	}
	if _, err := os.Lstat(path); err == nil {
		return nil, errors.New("refusing to replace an existing Unix socket path")
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (net.Listener, error) {
		_ = listener.Close()
		return nil, err
	}
	if err := os.Chmod(path, 0600); err != nil {
		return fail(err)
	}
	info, err = os.Lstat(path)
	if err != nil {
		return fail(err)
	}
	stat, ok = info.Sys().(*syscall.Stat_t)
	if !ok || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0600 || stat.Uid != uint32(os.Getuid()) {
		return fail(fmt.Errorf("Unix socket must be owned by the service UID with mode 0600"))
	}
	return listener, nil
}
