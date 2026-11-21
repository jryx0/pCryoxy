package bridge

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestListenPrivateUnixCloseUnlinksOnlyOwnedSocket(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "control.sock")
	listener, err := ListenPrivateUnix(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode().Perm() != 0600 || info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("socket stat: info=%v err=%v", info, err)
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("owned socket remains after close: %v", err)
	}
}

func TestListenPrivateUnixRefusesSymlinkParentAndPreservesReplacedPath(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "private")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "alias")
	if err := os.Symlink(dir, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := ListenPrivateUnix(filepath.Join(link, "control.sock")); err == nil {
		t.Fatal("symlink parent accepted")
	}

	path := filepath.Join(dir, "replace.sock")
	listener, err := ListenPrivateUnix(path)
	if err != nil {
		t.Fatal(err)
	}
	private, ok := listener.(*privateUnixListener)
	if !ok {
		t.Fatalf("listener type %T", listener)
	}
	if err := private.Listener.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := private.Close(); err == nil {
		t.Fatal("replaced path was silently accepted")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "replacement" {
		t.Fatalf("replacement was removed or changed: data=%q err=%v", data, err)
	}
}
