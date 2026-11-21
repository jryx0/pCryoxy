#ifndef PCRYOXY_PC04_RUNTIME_V2_H
#define PCRYOXY_PC04_RUNTIME_V2_H

#include <stddef.h>
#include <stdint.h>

#if !defined(__linux__) || !defined(__x86_64__)
#error "PC04 Runtime ABI v2 is supported only on Linux/amd64"
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define PC04_RUNTIME_ABI_VERSION 2u
#define PC04_RUNTIME_MAX_CONFIG_BYTES 16777216u
#define PC04_RUNTIME_MAX_ROOT_FIELD_BYTES 4096u
#define PC04_RUNTIME_MAX_ASSETS 4096u
#define PC04_RUNTIME_MIN_ASSETS 2u
#define PC04_RUNTIME_MAX_ASSET_PATH_BYTES 4096u
#define PC04_RUNTIME_MAX_SOCKET_PATH_BYTES 4096u
#define PC04_RUNTIME_TICKET_DIGEST_BYTES 32u
#define PC04_RUNTIME_HANDLE_AUTH_BYTES 16u
#define PC04_RUNTIME_STATUS_SIZE 296u

enum pc04_runtime_status_code_v2 {
    PC04_RUNTIME_OK = 0,
    PC04_RUNTIME_ABI_VERSION_MISMATCH = 1,
    PC04_RUNTIME_INVALID_ARGUMENT = 2,
    PC04_RUNTIME_PROFILE_REJECTED = 3,
    PC04_RUNTIME_GEO_PREFLIGHT_FAILED = 4,
    PC04_RUNTIME_CORE_CREATE_FAILED = 5,
    PC04_RUNTIME_CORE_START_FAILED = 6,
    PC04_RUNTIME_INITIAL_PUBLISH_FAILED = 7,
    PC04_RUNTIME_SERVICE_REGISTER_FAILED = 8,
    PC04_RUNTIME_TRANSPORT_FAILED = 9,
    PC04_RUNTIME_INVALID_HANDLE = 10,
    PC04_RUNTIME_ALREADY_CLOSED = 11,
    PC04_RUNTIME_BUSY = 12,
    PC04_RUNTIME_INTERNAL_ERROR = 13
};

enum pc04_runtime_phase_v2 {
    PC04_RUNTIME_PHASE_UNINITIALIZED = 0,
    PC04_RUNTIME_PHASE_STARTING = 1,
    PC04_RUNTIME_PHASE_READY = 2,
    PC04_RUNTIME_PHASE_FAILED = 3,
    PC04_RUNTIME_PHASE_CLOSING = 4,
    PC04_RUNTIME_PHASE_CLOSED = 5
};

enum pc04_runtime_safe_error_v2 {
    PC04_RUNTIME_SAFE_ERROR_NONE = 0,
    PC04_RUNTIME_SAFE_ERROR_TRANSPORT = 1,
    PC04_RUNTIME_SAFE_ERROR_INTERNAL = 2
};

struct pc04_bytes_v2 {
    const uint8_t *data;
    uint32_t len;
};

struct pc04_geo_asset_v2 {
    struct pc04_bytes_v2 path;
    uint8_t sha256[32];
};

struct pc04_geo_root_v2 {
    uint32_t struct_size;
    uint32_t reserved0;
    struct pc04_bytes_v2 id;
    struct pc04_bytes_v2 directory;
    const struct pc04_geo_asset_v2 *assets;
    uint32_t asset_count;
    uint32_t reserved1;
};

struct pc04_runtime_handle_v2 {
    uint64_t sequence;
    uint8_t authenticator[PC04_RUNTIME_HANDLE_AUTH_BYTES];
};

struct pc04_runtime_status_v2 {
    uint32_t struct_size;
    uint32_t phase;
    uint32_t safe_error;
    uint32_t ready;
    uint64_t epoch;
    uint64_t revision;
    char instance_id[129];
    char geo_version[129];
    uint8_t reserved[6];
};

uint32_t PC04ABI_v2_version(void);

int32_t PC04ABI_v2_runtime_create_start(
    uint32_t expected_abi_version,
    const uint8_t *config_proto,
    uint32_t config_proto_len,
    const struct pc04_geo_root_v2 *initial_geo,
    const uint8_t *socket_path,
    uint32_t socket_path_len,
    uint32_t allowed_client_uid,
    const uint8_t ticket_sha256[PC04_RUNTIME_TICKET_DIGEST_BYTES],
    struct pc04_runtime_handle_v2 *out_handle);

int32_t PC04ABI_v2_runtime_status(
    uint32_t expected_abi_version,
    struct pc04_runtime_handle_v2 handle,
    struct pc04_runtime_status_v2 *out_status);

int32_t PC04ABI_v2_runtime_close(
    uint32_t expected_abi_version,
    struct pc04_runtime_handle_v2 handle);

#ifdef __cplusplus
}
#endif

#if defined(__cplusplus)
#define PC04_STATIC_ASSERT(condition, message) static_assert(condition, message)
#define PC04_ALIGNOF(type) alignof(type)
#else
#define PC04_STATIC_ASSERT(condition, message) _Static_assert(condition, message)
#define PC04_ALIGNOF(type) _Alignof(type)
#endif

PC04_STATIC_ASSERT(sizeof(struct pc04_bytes_v2) == 16, "bytes ABI size");
PC04_STATIC_ASSERT(PC04_ALIGNOF(struct pc04_bytes_v2) == 8, "bytes ABI alignment");
PC04_STATIC_ASSERT(offsetof(struct pc04_bytes_v2, data) == 0, "bytes data offset");
PC04_STATIC_ASSERT(offsetof(struct pc04_bytes_v2, len) == 8, "bytes len offset");
PC04_STATIC_ASSERT(sizeof(struct pc04_geo_asset_v2) == 48, "Geo asset ABI size");
PC04_STATIC_ASSERT(offsetof(struct pc04_geo_asset_v2, sha256) == 16, "Geo asset digest offset");
PC04_STATIC_ASSERT(sizeof(struct pc04_geo_root_v2) == 56, "Geo root ABI size");
PC04_STATIC_ASSERT(offsetof(struct pc04_geo_root_v2, id) == 8, "Geo root id offset");
PC04_STATIC_ASSERT(offsetof(struct pc04_geo_root_v2, directory) == 24, "Geo root directory offset");
PC04_STATIC_ASSERT(offsetof(struct pc04_geo_root_v2, assets) == 40, "Geo root assets offset");
PC04_STATIC_ASSERT(offsetof(struct pc04_geo_root_v2, asset_count) == 48, "Geo root count offset");
PC04_STATIC_ASSERT(sizeof(struct pc04_runtime_handle_v2) == 24, "handle ABI size");
PC04_STATIC_ASSERT(PC04_ALIGNOF(struct pc04_runtime_handle_v2) == 8, "handle ABI alignment");
PC04_STATIC_ASSERT(offsetof(struct pc04_runtime_handle_v2, sequence) == 0, "handle sequence offset");
PC04_STATIC_ASSERT(offsetof(struct pc04_runtime_handle_v2, authenticator) == 8, "handle authenticator offset");
PC04_STATIC_ASSERT(sizeof(struct pc04_runtime_status_v2) == PC04_RUNTIME_STATUS_SIZE, "status ABI size");
PC04_STATIC_ASSERT(PC04_ALIGNOF(struct pc04_runtime_status_v2) == 8, "status ABI alignment");
PC04_STATIC_ASSERT(offsetof(struct pc04_runtime_status_v2, struct_size) == 0, "status struct_size offset");
PC04_STATIC_ASSERT(offsetof(struct pc04_runtime_status_v2, phase) == 4, "status phase offset");
PC04_STATIC_ASSERT(offsetof(struct pc04_runtime_status_v2, safe_error) == 8, "status safe_error offset");
PC04_STATIC_ASSERT(offsetof(struct pc04_runtime_status_v2, ready) == 12, "status ready offset");
PC04_STATIC_ASSERT(offsetof(struct pc04_runtime_status_v2, epoch) == 16, "status epoch offset");
PC04_STATIC_ASSERT(offsetof(struct pc04_runtime_status_v2, revision) == 24, "status revision offset");
PC04_STATIC_ASSERT(offsetof(struct pc04_runtime_status_v2, instance_id) == 32, "status instance_id offset");
PC04_STATIC_ASSERT(offsetof(struct pc04_runtime_status_v2, geo_version) == 161, "status geo_version offset");
PC04_STATIC_ASSERT(offsetof(struct pc04_runtime_status_v2, reserved) == 290, "status reserved offset");

#undef PC04_ALIGNOF
#undef PC04_STATIC_ASSERT

#endif
