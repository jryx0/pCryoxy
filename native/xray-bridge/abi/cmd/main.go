package main

/*
#cgo CFLAGS: -I${SRCDIR}/../include
#include "pc04_preflight_v1.h"
*/
import "C"

import (
	"unsafe"

	bridge "gitee.com/ParvaUltra/pCryoxy/native/xray-bridge"
	"github.com/xtls/xray-core/core"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func main() {}

//export PC04ABI_v1_version
func PC04ABI_v1_version() C.uint32_t {
	return C.uint32_t(C.PC04_PREFLIGHT_ABI_VERSION)
}

//export PC04ABI_v1_validate_restricted_profile
func PC04ABI_v1_validate_restricted_profile(
	expectedVersion C.uint32_t,
	configData *C.uint8_t,
	configLen C.size_t,
	initialGeo *C.struct_pc04_geo_root_v1,
) (result C.int32_t) {
	defer func() {
		if recover() != nil {
			result = C.int32_t(C.PC04_PREFLIGHT_INTERNAL_ERROR)
		}
	}()
	if expectedVersion != C.uint32_t(C.PC04_PREFLIGHT_ABI_VERSION) {
		return C.int32_t(C.PC04_PREFLIGHT_ABI_VERSION_MISMATCH)
	}
	if configData == nil || configLen == 0 || configLen > C.size_t(C.PC04_PREFLIGHT_MAX_CONFIG_BYTES) || initialGeo == nil {
		return C.int32_t(C.PC04_PREFLIGHT_INVALID_ARGUMENT)
	}

	configBytes := C.GoBytes(unsafe.Pointer(configData), C.int(configLen))
	config := new(core.Config)
	if err := proto.Unmarshal(configBytes, config); err != nil {
		return C.int32_t(C.PC04_PREFLIGHT_INVALID_ARGUMENT)
	}
	geo, ok := readGeoRoot(initialGeo)
	if !ok {
		return C.int32_t(C.PC04_PREFLIGHT_INVALID_ARGUMENT)
	}
	if err := bridge.ValidateRestrictedProfile(config, geo); err != nil {
		if status.Code(err) == codes.FailedPrecondition {
			return C.int32_t(C.PC04_PREFLIGHT_PROFILE_REJECTED)
		}
		if status.Code(err) == codes.InvalidArgument {
			return C.int32_t(C.PC04_PREFLIGHT_INVALID_ARGUMENT)
		}
		return C.int32_t(C.PC04_PREFLIGHT_INTERNAL_ERROR)
	}
	return C.int32_t(C.PC04_PREFLIGHT_OK)
}

func readGeoRoot(root *C.struct_pc04_geo_root_v1) (bridge.GeoRoot, bool) {
	id, ok := readBytes(root.id, C.size_t(C.PC04_PREFLIGHT_MAX_ROOT_FIELD_BYTES))
	if !ok {
		return bridge.GeoRoot{}, false
	}
	directory, ok := readBytes(root.directory, C.size_t(C.PC04_PREFLIGHT_MAX_ROOT_FIELD_BYTES))
	if !ok || root.asset_count < 2 || root.asset_count > C.size_t(C.PC04_PREFLIGHT_MAX_ASSETS) || root.assets == nil {
		return bridge.GeoRoot{}, false
	}
	assets := unsafe.Slice(root.assets, int(root.asset_count))
	inventory := make(map[string][32]byte, len(assets))
	for _, asset := range assets {
		name, ok := readBytes(asset.path, C.size_t(C.PC04_PREFLIGHT_MAX_ASSET_PATH_BYTES))
		if !ok {
			return bridge.GeoRoot{}, false
		}
		if _, exists := inventory[string(name)]; exists {
			return bridge.GeoRoot{}, false
		}
		var digest [32]byte
		copy(digest[:], unsafe.Slice((*byte)(unsafe.Pointer(&asset.sha256[0])), len(digest)))
		inventory[string(name)] = digest
	}
	return bridge.GeoRoot{ID: string(id), Directory: string(directory), SHA256: inventory}, true
}

func readBytes(input C.struct_pc04_bytes_v1, max C.size_t) ([]byte, bool) {
	if input.data == nil || input.len == 0 || input.len > max {
		return nil, false
	}
	return C.GoBytes(unsafe.Pointer(input.data), C.int(input.len)), true
}
