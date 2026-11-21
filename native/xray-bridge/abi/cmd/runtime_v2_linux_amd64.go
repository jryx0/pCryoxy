//go:build linux && amd64

package main

/*
#cgo CFLAGS: -I${SRCDIR}/../include
#include "pc04_runtime_v2.h"
*/
import "C"

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"
	"unsafe"

	bridge "gitee.com/ParvaUltra/pCryoxy/native/xray-bridge"
	"github.com/xtls/xray-core/core"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const (
	runtimeABIVersion  = uint32(C.PC04_RUNTIME_ABI_VERSION)
	maxConfigBytes     = uint32(C.PC04_RUNTIME_MAX_CONFIG_BYTES)
	maxRootFieldBytes  = uint32(C.PC04_RUNTIME_MAX_ROOT_FIELD_BYTES)
	maxAssets          = uint32(C.PC04_RUNTIME_MAX_ASSETS)
	minAssets          = uint32(C.PC04_RUNTIME_MIN_ASSETS)
	maxAssetPathBytes  = uint32(C.PC04_RUNTIME_MAX_ASSET_PATH_BYTES)
	maxSocketPathBytes = uint32(C.PC04_RUNTIME_MAX_SOCKET_PATH_BYTES)
	statusBufferSize   = uint32(C.PC04_RUNTIME_STATUS_SIZE)
	handleAuthBytes    = 16
	ticketBytes        = 32
	ticketEncodedBytes = 43
)

type runtimeABIHandle struct {
	sequence      uint64
	authenticator [handleAuthBytes]byte
}

type runtimeABIStatus struct {
	phase      uint32
	safeError  uint32
	ready      bool
	epoch      uint64
	revision   uint64
	instanceID string
	geoVersion string
}

type runtimeABIEntry struct {
	mu            sync.Mutex
	phase         uint32
	safeError     uint32
	ready         bool
	epoch         uint64
	revision      uint64
	instanceID    string
	geoVersion    string
	handle        runtimeABIHandle
	server        *grpc.Server
	listener      net.Listener
	runtime       *bridge.Runtime
	stop          func() error
	acceptEntered chan struct{}
	serveDone     chan struct{}
	cleanupDone   chan struct{}
	closeDone     chan struct{}
	cleanupOnce   sync.Once
	serveStarted  bool
	serveReturned atomic.Bool
	cleanupErr    error
	closeStarted  bool
}

type runtimeABIManager struct {
	mu         sync.Mutex
	key        [32]byte
	keyReady   bool
	creating   bool
	lastIssued uint64
	current    *runtimeABIEntry
}

var runtimeABI = runtimeABIManager{}

func newRuntimeABIEntry(server *grpc.Server) *runtimeABIEntry {
	return &runtimeABIEntry{
		phase:         uint32(C.PC04_RUNTIME_PHASE_STARTING),
		server:        server,
		acceptEntered: make(chan struct{}),
		serveDone:     make(chan struct{}),
		cleanupDone:   make(chan struct{}),
		closeDone:     make(chan struct{}),
	}
}

func (e *runtimeABIEntry) isReady() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.phase == uint32(C.PC04_RUNTIME_PHASE_READY) && e.ready
}

func (e *runtimeABIEntry) serve(listener net.Listener) {
	e.mu.Lock()
	e.listener = listener
	e.serveStarted = true
	server := e.server
	e.mu.Unlock()

	observed := &observedListener{Listener: listener, entered: e.acceptEntered}
	go func() {
		func() {
			defer func() {
				if recover() != nil {
					e.serveReturned.Store(true)
				}
			}()
			_ = server.Serve(observed)
			e.serveReturned.Store(true)
		}()

		e.mu.Lock()
		intentional := e.closeStarted || e.phase == uint32(C.PC04_RUNTIME_PHASE_CLOSING)
		if !intentional {
			e.phase = uint32(C.PC04_RUNTIME_PHASE_CLOSING)
			e.ready = false
			e.safeError = uint32(C.PC04_RUNTIME_SAFE_ERROR_TRANSPORT)
		}
		e.mu.Unlock()

		if !intentional {
			if err := e.cleanupResources(); err != nil {
				e.mu.Lock()
				e.safeError = uint32(C.PC04_RUNTIME_SAFE_ERROR_INTERNAL)
				e.mu.Unlock()
			}
			e.mu.Lock()
			if !e.closeStarted && e.phase != uint32(C.PC04_RUNTIME_PHASE_CLOSED) {
				e.phase = uint32(C.PC04_RUNTIME_PHASE_FAILED)
				e.ready = false
			}
			e.mu.Unlock()
		}
		close(e.serveDone)
	}()
}

type observedListener struct {
	net.Listener
	entered chan struct{}
	once    sync.Once
}

func (l *observedListener) Accept() (net.Conn, error) {
	l.once.Do(func() { close(l.entered) })
	return l.Listener.Accept()
}

func (e *runtimeABIEntry) cleanupResources() error {
	e.cleanupOnce.Do(func() {
		e.mu.Lock()
		server, listener, stop := e.server, e.listener, e.stop
		e.mu.Unlock()

		var errs []error
		if server != nil {
			if err := safeCleanup(func() error {
				server.Stop()
				return nil
			}); err != nil {
				errs = append(errs, err)
			}
		}
		if listener != nil {
			if err := safeCleanup(listener.Close); err != nil {
				errs = append(errs, err)
			}
		}
		if stop != nil {
			if err := safeCleanup(stop); err != nil {
				errs = append(errs, err)
			}
		}

		e.mu.Lock()
		e.server = nil
		e.listener = nil
		e.runtime = nil
		e.stop = nil
		e.cleanupErr = errors.Join(errs...)
		e.mu.Unlock()
		close(e.cleanupDone)
	})
	<-e.cleanupDone
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cleanupErr
}

func safeCleanup(closeFn func() error) (err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("runtime cleanup panicked")
		}
	}()
	if closeFn == nil {
		return nil
	}
	return closeFn()
}

func (m *runtimeABIManager) reserve() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.creating || m.current != nil {
		return false
	}
	m.creating = true
	return true
}

func (m *runtimeABIManager) cancelCreate() {
	m.mu.Lock()
	m.creating = false
	m.mu.Unlock()
}

func (m *runtimeABIManager) publish(e *runtimeABIEntry) (runtimeABIHandle, int32) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.creating || m.current != nil {
		return runtimeABIHandle{}, int32(C.PC04_RUNTIME_BUSY)
	}
	if m.lastIssued == ^uint64(0) {
		return runtimeABIHandle{}, int32(C.PC04_RUNTIME_INTERNAL_ERROR)
	}
	if !m.keyReady {
		if _, err := rand.Read(m.key[:]); err != nil {
			return runtimeABIHandle{}, int32(C.PC04_RUNTIME_INTERNAL_ERROR)
		}
		m.keyReady = true
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.phase != uint32(C.PC04_RUNTIME_PHASE_STARTING) || e.runtime == nil || e.serveReturned.Load() {
		return runtimeABIHandle{}, int32(C.PC04_RUNTIME_TRANSPORT_FAILED)
	}
	state, err := e.runtime.StateForABI()
	if err != nil || !validStatusString(state.InstanceID) || !validStatusString(state.GeoVersion) {
		return runtimeABIHandle{}, int32(C.PC04_RUNTIME_INTERNAL_ERROR)
	}

	sequence := m.lastIssued + 1
	handle := runtimeABIHandle{sequence: sequence, authenticator: m.sign(sequence)}
	e.handle = handle
	e.instanceID = state.InstanceID
	e.epoch = state.Epoch
	e.revision = state.Revision
	e.geoVersion = state.GeoVersion
	e.safeError = uint32(C.PC04_RUNTIME_SAFE_ERROR_NONE)
	e.ready = true
	e.phase = uint32(C.PC04_RUNTIME_PHASE_READY)
	m.lastIssued = sequence
	m.current = e
	m.creating = false
	return handle, int32(C.PC04_RUNTIME_OK)
}

func validStatusString(value string) bool {
	return len(value) > 0 && len(value) <= 128 && utf8.ValidString(value) && !strings.ContainsRune(value, '\x00')
}

func runtimeTicketMatches(values []string, expected [ticketBytes]byte) bool {
	if len(values) != 1 || len(values[0]) != ticketEncodedBytes {
		return false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(values[0])
	if err != nil || len(decoded) != ticketBytes || base64.RawURLEncoding.EncodeToString(decoded) != values[0] {
		return false
	}
	digest := sha256.Sum256([]byte(values[0]))
	return subtle.ConstantTimeCompare(digest[:], expected[:]) == 1
}

func runtimeAuthorizer(allowedUID uint32, ticketDigest [ticketBytes]byte) func(context.Context) bool {
	return func(ctx context.Context) bool {
		uid, ok := bridge.UnixPeerUID(ctx)
		if !ok || uid != allowedUID {
			return false
		}
		return runtimeTicketMatches(metadata.ValueFromIncomingContext(ctx, "authorization"), ticketDigest)
	}
}

func (m *runtimeABIManager) sign(sequence uint64) [handleAuthBytes]byte {
	mac := hmac.New(sha256.New, m.key[:])
	_, _ = mac.Write([]byte("pCryoxy-PC04-runtime-handle-v2\x00"))
	var encoded [8]byte
	binary.BigEndian.PutUint64(encoded[:], sequence)
	_, _ = mac.Write(encoded[:])
	sum := mac.Sum(nil)
	var authenticator [handleAuthBytes]byte
	copy(authenticator[:], sum[:handleAuthBytes])
	return authenticator
}

func (m *runtimeABIManager) validate(handle runtimeABIHandle) (*runtimeABIEntry, int32) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.validateLocked(handle)
}

func (m *runtimeABIManager) validateLocked(handle runtimeABIHandle) (*runtimeABIEntry, int32) {
	if handle.sequence == 0 || !m.keyReady {
		return nil, int32(C.PC04_RUNTIME_INVALID_HANDLE)
	}
	expected := m.sign(handle.sequence)
	if subtle.ConstantTimeCompare(handle.authenticator[:], expected[:]) != 1 || handle.sequence > m.lastIssued {
		return nil, int32(C.PC04_RUNTIME_INVALID_HANDLE)
	}
	entry := m.current
	if entry == nil || entry.handle.sequence != handle.sequence {
		return nil, int32(C.PC04_RUNTIME_INVALID_HANDLE)
	}
	return entry, int32(C.PC04_RUNTIME_OK)
}

func (m *runtimeABIManager) close(handle runtimeABIHandle) int32 {
	entry, result := m.validate(handle)
	if result != int32(C.PC04_RUNTIME_OK) {
		if result == int32(C.PC04_RUNTIME_INVALID_HANDLE) && m.wasIssued(handle) {
			return int32(C.PC04_RUNTIME_ALREADY_CLOSED)
		}
		return result
	}

	entry.mu.Lock()
	if entry.closeStarted {
		done := entry.closeDone
		entry.mu.Unlock()
		<-done
		return int32(C.PC04_RUNTIME_ALREADY_CLOSED)
	}
	entry.closeStarted = true
	entry.ready = false
	entry.phase = uint32(C.PC04_RUNTIME_PHASE_CLOSING)
	entry.mu.Unlock()

	cleanupErr := entry.cleanupResources()
	<-entry.serveDone

	entry.mu.Lock()
	entry.phase = uint32(C.PC04_RUNTIME_PHASE_CLOSED)
	entry.ready = false
	if cleanupErr != nil {
		entry.safeError = uint32(C.PC04_RUNTIME_SAFE_ERROR_INTERNAL)
	}
	close(entry.closeDone)
	entry.mu.Unlock()

	m.mu.Lock()
	if m.current == entry {
		m.current = nil
	}
	m.mu.Unlock()
	if cleanupErr != nil {
		return int32(C.PC04_RUNTIME_INTERNAL_ERROR)
	}
	return int32(C.PC04_RUNTIME_OK)
}

func (m *runtimeABIManager) wasIssued(handle runtimeABIHandle) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if handle.sequence == 0 || !m.keyReady {
		return false
	}
	expected := m.sign(handle.sequence)
	return subtle.ConstantTimeCompare(handle.authenticator[:], expected[:]) == 1 && handle.sequence <= m.lastIssued
}

func (m *runtimeABIManager) status(handle runtimeABIHandle) (runtimeABIStatus, int32) {
	m.mu.Lock()
	entry, result := m.validateLocked(handle)
	if result != int32(C.PC04_RUNTIME_OK) {
		m.mu.Unlock()
		return runtimeABIStatus{}, result
	}
	entry.mu.Lock()
	m.mu.Unlock()
	if entry.phase == uint32(C.PC04_RUNTIME_PHASE_CLOSED) {
		entry.mu.Unlock()
		return runtimeABIStatus{}, int32(C.PC04_RUNTIME_INVALID_HANDLE)
	}
	phase, runtime := entry.phase, entry.runtime
	snapshot := runtimeABIStatus{
		phase:      phase,
		safeError:  entry.safeError,
		ready:      entry.ready,
		epoch:      entry.epoch,
		revision:   entry.revision,
		instanceID: entry.instanceID,
		geoVersion: entry.geoVersion,
	}
	entry.mu.Unlock()

	if phase == uint32(C.PC04_RUNTIME_PHASE_READY) && runtime != nil {
		state, err := runtime.StateForABI()
		if err != nil {
			entry.mu.Lock()
			stillReady := entry.phase == uint32(C.PC04_RUNTIME_PHASE_READY)
			entry.mu.Unlock()
			if !stillReady {
				return snapshot, int32(C.PC04_RUNTIME_OK)
			}
			return runtimeABIStatus{}, int32(C.PC04_RUNTIME_INTERNAL_ERROR)
		}
		if !validStatusString(state.InstanceID) || !validStatusString(state.GeoVersion) {
			return runtimeABIStatus{}, int32(C.PC04_RUNTIME_INTERNAL_ERROR)
		}
		snapshot.epoch = state.Epoch
		snapshot.revision = state.Revision
		snapshot.instanceID = state.InstanceID
		snapshot.geoVersion = state.GeoVersion
		entry.mu.Lock()
		if entry.phase == uint32(C.PC04_RUNTIME_PHASE_READY) {
			entry.epoch = state.Epoch
			entry.revision = state.Revision
			entry.instanceID = state.InstanceID
			entry.geoVersion = state.GeoVersion
		}
		entry.mu.Unlock()
	}
	return snapshot, int32(C.PC04_RUNTIME_OK)
}

func (m *runtimeABIManager) create(configBytes []byte, geo bridge.GeoRoot, socketPath string, allowedUID uint32, ticketDigest [ticketBytes]byte) (handle runtimeABIHandle, result int32) {
	if !m.reserve() {
		return runtimeABIHandle{}, int32(C.PC04_RUNTIME_BUSY)
	}
	published := false
	var entry *runtimeABIEntry
	defer func() {
		if recover() != nil {
			result = int32(C.PC04_RUNTIME_INTERNAL_ERROR)
		}
		if !published {
			if entry != nil {
				if err := entry.cleanupResources(); err != nil {
					result = int32(C.PC04_RUNTIME_INTERNAL_ERROR)
				}
				entry.mu.Lock()
				serveStarted := entry.serveStarted
				entry.mu.Unlock()
				if serveStarted {
					<-entry.serveDone
				}
			}
			m.cancelCreate()
		}
	}()

	config := new(core.Config)
	if err := proto.Unmarshal(configBytes, config); err != nil {
		return runtimeABIHandle{}, int32(C.PC04_RUNTIME_INVALID_ARGUMENT)
	}
	if err := bridge.ValidateRestrictedProfile(config, geo); err != nil {
		switch status.Code(err) {
		case codes.InvalidArgument:
			return runtimeABIHandle{}, int32(C.PC04_RUNTIME_INVALID_ARGUMENT)
		case codes.FailedPrecondition:
			return runtimeABIHandle{}, int32(C.PC04_RUNTIME_PROFILE_REJECTED)
		default:
			return runtimeABIHandle{}, int32(C.PC04_RUNTIME_INTERNAL_ERROR)
		}
	}

	server := grpc.NewServer(grpc.Creds(bridge.NewUnixPeerCredentials()))
	entry = newRuntimeABIEntry(server)
	authorize := runtimeAuthorizer(allowedUID, ticketDigest)
	runtime, stop, err := bridge.RegisterRuntime(server, config, geo, authorize, entry.isReady)
	if err != nil {
		result = runtimeStartCode(err)
		return runtimeABIHandle{}, result
	}
	entry.mu.Lock()
	entry.runtime = runtime
	entry.stop = stop
	entry.mu.Unlock()

	listener, err := bridge.ListenPrivateUnix(socketPath)
	if err != nil {
		return runtimeABIHandle{}, int32(C.PC04_RUNTIME_TRANSPORT_FAILED)
	}
	entry.serve(listener)

	select {
	case <-entry.acceptEntered:
	case <-entry.serveDone:
		return runtimeABIHandle{}, int32(C.PC04_RUNTIME_TRANSPORT_FAILED)
	}
	select {
	case <-entry.serveDone:
		return runtimeABIHandle{}, int32(C.PC04_RUNTIME_TRANSPORT_FAILED)
	default:
	}

	handle, result = m.publish(entry)
	if result != int32(C.PC04_RUNTIME_OK) {
		return runtimeABIHandle{}, result
	}
	published = true
	return handle, int32(C.PC04_RUNTIME_OK)
}

func runtimeStartCode(err error) int32 {
	switch bridge.RuntimeStartFailureStage(err) {
	case bridge.RuntimeStartStageProfile:
		if status.Code(err) == codes.InvalidArgument {
			return int32(C.PC04_RUNTIME_INVALID_ARGUMENT)
		}
		return int32(C.PC04_RUNTIME_PROFILE_REJECTED)
	case bridge.RuntimeStartStageGeo:
		return int32(C.PC04_RUNTIME_GEO_PREFLIGHT_FAILED)
	case bridge.RuntimeStartStageCoreCreate:
		return int32(C.PC04_RUNTIME_CORE_CREATE_FAILED)
	case bridge.RuntimeStartStageCoreStart:
		return int32(C.PC04_RUNTIME_CORE_START_FAILED)
	case bridge.RuntimeStartStageInitialPublish:
		return int32(C.PC04_RUNTIME_INITIAL_PUBLISH_FAILED)
	case bridge.RuntimeStartStageServiceRegister:
		return int32(C.PC04_RUNTIME_SERVICE_REGISTER_FAILED)
	default:
		return int32(C.PC04_RUNTIME_INTERNAL_ERROR)
	}
}

func readRuntimeBytes(data *C.uint8_t, length, max uint32, allowEmpty bool) ([]byte, bool) {
	if length == 0 {
		return []byte{}, allowEmpty && data == nil
	}
	if data == nil || length > max {
		return nil, false
	}
	return C.GoBytes(unsafe.Pointer(data), C.int(length)), true
}

func readRuntimeText(data *C.uint8_t, length, max uint32) (string, bool) {
	bytes, ok := readRuntimeBytes(data, length, max, false)
	if !ok || !utf8.Valid(bytes) || strings.ContainsRune(string(bytes), '\x00') {
		return "", false
	}
	return string(bytes), true
}

func readRuntimeGeoRoot(root *C.struct_pc04_geo_root_v2) (bridge.GeoRoot, bool) {
	if root == nil || root.struct_size != C.uint32_t(C.sizeof_struct_pc04_geo_root_v2) || root.reserved0 != 0 || root.reserved1 != 0 {
		return bridge.GeoRoot{}, false
	}
	id, ok := readRuntimeText(root.id.data, uint32(root.id.len), maxRootFieldBytes)
	if !ok || bridge.ValidateRuntimeABIGeoVersion(id) != nil {
		return bridge.GeoRoot{}, false
	}
	directory, ok := readRuntimeText(root.directory.data, uint32(root.directory.len), maxRootFieldBytes)
	if !ok {
		return bridge.GeoRoot{}, false
	}
	count := uint32(root.asset_count)
	if root.assets == nil || count < minAssets || count > maxAssets {
		return bridge.GeoRoot{}, false
	}
	assets := unsafe.Slice(root.assets, int(count))
	inventory := make(map[string][32]byte, len(assets))
	for _, asset := range assets {
		name, ok := readRuntimeText(asset.path.data, uint32(asset.path.len), maxAssetPathBytes)
		if !ok || path.IsAbs(name) || strings.Contains(name, "\\") || path.Clean(name) != name || name == "." {
			return bridge.GeoRoot{}, false
		}
		if _, exists := inventory[name]; exists {
			return bridge.GeoRoot{}, false
		}
		var digest [32]byte
		copy(digest[:], unsafe.Slice((*byte)(unsafe.Pointer(&asset.sha256[0])), len(digest)))
		inventory[name] = digest
	}
	return bridge.GeoRoot{ID: id, Directory: directory, SHA256: inventory}, true
}

func readRuntimeHandle(sequence C.uint64_t, authenticator *C.uint8_t) (runtimeABIHandle, int32) {
	if authenticator == nil {
		return runtimeABIHandle{}, int32(C.PC04_RUNTIME_INVALID_ARGUMENT)
	}
	if sequence == 0 {
		return runtimeABIHandle{}, int32(C.PC04_RUNTIME_INVALID_HANDLE)
	}
	var handle runtimeABIHandle
	handle.sequence = uint64(sequence)
	copy(handle.authenticator[:], C.GoBytes(unsafe.Pointer(authenticator), handleAuthBytes))
	return handle, int32(C.PC04_RUNTIME_OK)
}

func writeRuntimeHandle(out *C.struct_pc04_runtime_handle_v2, handle runtimeABIHandle) {
	out.sequence = C.uint64_t(handle.sequence)
	copy(unsafe.Slice((*byte)(unsafe.Pointer(&out.authenticator[0])), handleAuthBytes), handle.authenticator[:])
}

func writeRuntimeStatus(out unsafe.Pointer, snapshot runtimeABIStatus) bool {
	if !validStatusString(snapshot.instanceID) || !validStatusString(snapshot.geoVersion) {
		return false
	}
	buffer := unsafe.Slice((*byte)(out), int(statusBufferSize))
	clear(buffer)
	result := (*C.struct_pc04_runtime_status_v2)(out)
	result.struct_size = C.uint32_t(statusBufferSize)
	result.phase = C.uint32_t(snapshot.phase)
	result.safe_error = C.uint32_t(snapshot.safeError)
	if snapshot.ready {
		result.ready = 1
	}
	result.epoch = C.uint64_t(snapshot.epoch)
	result.revision = C.uint64_t(snapshot.revision)
	copy(unsafe.Slice((*byte)(unsafe.Pointer(&result.instance_id[0])), 129), snapshot.instanceID)
	copy(unsafe.Slice((*byte)(unsafe.Pointer(&result.geo_version[0])), 129), snapshot.geoVersion)
	return true
}

//export PC04Go_v2_runtime_create_start
func PC04Go_v2_runtime_create_start(configData *C.uint8_t, configLen C.uint32_t, initialGeo *C.struct_pc04_geo_root_v2, socketData *C.uint8_t, socketLen C.uint32_t, allowedUID C.uint32_t, ticketSHA256 *C.uint8_t, outHandle *C.struct_pc04_runtime_handle_v2) (result C.int32_t) {
	defer func() {
		if recover() != nil {
			result = C.int32_t(C.PC04_RUNTIME_INTERNAL_ERROR)
		}
	}()
	if outHandle == nil || ticketSHA256 == nil {
		return C.int32_t(C.PC04_RUNTIME_INVALID_ARGUMENT)
	}
	configBytes, ok := readRuntimeBytes(configData, uint32(configLen), maxConfigBytes, false)
	if !ok {
		return C.int32_t(C.PC04_RUNTIME_INVALID_ARGUMENT)
	}
	geo, ok := readRuntimeGeoRoot(initialGeo)
	if !ok {
		return C.int32_t(C.PC04_RUNTIME_INVALID_ARGUMENT)
	}
	socketPath, ok := readRuntimeText(socketData, uint32(socketLen), maxSocketPathBytes)
	if !ok || bridge.ValidatePrivateUnixPath(socketPath) != nil {
		return C.int32_t(C.PC04_RUNTIME_INVALID_ARGUMENT)
	}
	ticketSum := [ticketBytes]byte{}
	copy(ticketSum[:], C.GoBytes(unsafe.Pointer(ticketSHA256), ticketBytes))
	handle, code := runtimeABI.create(configBytes, geo, socketPath, uint32(allowedUID), ticketSum)
	if code == int32(C.PC04_RUNTIME_OK) {
		writeRuntimeHandle(outHandle, handle)
		return C.int32_t(C.PC04_RUNTIME_OK)
	}
	return C.int32_t(code)
}

//export PC04Go_v2_runtime_status
func PC04Go_v2_runtime_status(sequence C.uint64_t, authenticator *C.uint8_t, outStatus unsafe.Pointer) (result C.int32_t) {
	defer func() {
		if recover() != nil {
			result = C.int32_t(C.PC04_RUNTIME_INTERNAL_ERROR)
		}
	}()
	handle, code := readRuntimeHandle(sequence, authenticator)
	if code != int32(C.PC04_RUNTIME_OK) {
		return C.int32_t(code)
	}
	if outStatus == nil {
		return C.int32_t(C.PC04_RUNTIME_INVALID_ARGUMENT)
	}
	snapshot, code := runtimeABI.status(handle)
	if code != int32(C.PC04_RUNTIME_OK) {
		return C.int32_t(code)
	}
	if !writeRuntimeStatus(outStatus, snapshot) {
		return C.int32_t(C.PC04_RUNTIME_INTERNAL_ERROR)
	}
	return C.int32_t(C.PC04_RUNTIME_OK)
}

//export PC04Go_v2_runtime_close
func PC04Go_v2_runtime_close(sequence C.uint64_t, authenticator *C.uint8_t) (result C.int32_t) {
	defer func() {
		if recover() != nil {
			result = C.int32_t(C.PC04_RUNTIME_INTERNAL_ERROR)
		}
	}()
	handle, code := readRuntimeHandle(sequence, authenticator)
	if code != int32(C.PC04_RUNTIME_OK) {
		return C.int32_t(code)
	}
	return C.int32_t(runtimeABI.close(handle))
}
