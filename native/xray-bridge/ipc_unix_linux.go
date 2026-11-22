package bridge

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

func ValidatePrivateUnixPath(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(path) == 0 || len(path) > 4096 || strings.ContainsRune(path, '\x00') {
		return errors.New("absolute clean Unix socket path required")
	}
	return nil
}

func ListenPrivateUnix(path string) (net.Listener, error) {
	if err := ValidatePrivateUnixPath(path); err != nil {
		return nil, err
	}
	dir := filepath.Dir(path)
	resolvedDir, err := filepath.EvalSymlinks(dir)
	if err != nil || resolvedDir != dir {
		return nil, errors.New("Unix socket directory path must not contain symlinks")
	}
	info, err := os.Lstat(dir)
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
	unixListener, ok := listener.(*net.UnixListener)
	if !ok {
		_ = listener.Close()
		return nil, errors.New("Unix socket listener type mismatch")
	}
	fd, err := unix.Open(path, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if closeErr := listener.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			return nil, errors.Join(err, closeErr)
		}
		return nil, err
	}
	socketRef := os.NewFile(uintptr(fd), path)
	if socketRef == nil {
		return nil, errors.Join(errors.New("failed to retain Unix socket path identity"), unix.Close(fd), listener.Close())
	}
	created, err := socketRef.Stat()
	if err != nil {
		return nil, errors.Join(err, socketRef.Close(), listener.Close())
	}
	stat, ok = created.Sys().(*syscall.Stat_t)
	if !ok || created.Mode()&os.ModeSocket == 0 || stat.Uid != uint32(os.Getuid()) {
		return nil, errors.Join(errors.New("Unix socket must be owned by the service UID"), socketRef.Close(), listener.Close())
	}
	unixListener.SetUnlinkOnClose(false)
	private := &privateUnixListener{Listener: listener, path: path, created: created, socketRef: socketRef}
	fail := func(err error) (net.Listener, error) {
		if cleanupErr := private.Close(); cleanupErr != nil {
			return nil, errors.Join(err, fmt.Errorf("close partially initialized Unix listener: %w", cleanupErr))
		}
		return nil, err
	}
	pathInfo, err := os.Lstat(path)
	if err != nil {
		return fail(err)
	}
	stat, ok = pathInfo.Sys().(*syscall.Stat_t)
	if !ok || !os.SameFile(private.created, pathInfo) || pathInfo.Mode()&os.ModeSocket == 0 || stat.Uid != uint32(os.Getuid()) {
		return fail(errors.New("Unix socket must be owned by the service UID"))
	}
	if err := os.Chmod(path, 0600); err != nil {
		return fail(err)
	}
	info, err = os.Lstat(path)
	if err != nil {
		return fail(err)
	}
	stat, ok = info.Sys().(*syscall.Stat_t)
	if !ok || !os.SameFile(private.created, info) || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0600 || stat.Uid != uint32(os.Getuid()) {
		return fail(fmt.Errorf("Unix socket must be owned by the service UID with mode 0600"))
	}
	return private, nil
}

type privateUnixListener struct {
	net.Listener
	path      string
	created   os.FileInfo
	socketRef *os.File
	closeOnce sync.Once
	closeErr  error
}

func (l *privateUnixListener) Close() error {
	l.closeOnce.Do(func() {
		var errs []error
		if err := l.Listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
		info, err := os.Lstat(l.path)
		switch {
		case errors.Is(err, os.ErrNotExist):
		case err != nil:
			errs = append(errs, err)
		case l.created != nil && info.Mode()&os.ModeSocket != 0 && os.SameFile(l.created, info):
			if err := os.Remove(l.path); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
			}
		default:
			errs = append(errs, errors.New("refusing to unlink replaced Unix socket path"))
		}
		if l.socketRef != nil {
			if err := l.socketRef.Close(); err != nil {
				errs = append(errs, err)
			}
		}
		l.closeErr = errors.Join(errs...)
	})
	return l.closeErr
}
