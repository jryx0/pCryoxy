#include <string.h>

#include "pc04_runtime_v2.h"
#include "_cgo_export.h"

uint32_t PC04ABI_v2_version(void) {
    return PC04_RUNTIME_ABI_VERSION;
}

int32_t PC04ABI_v2_runtime_create_start(
    uint32_t expected_abi_version,
    const uint8_t *config_proto,
    uint32_t config_proto_len,
    const struct pc04_geo_root_v2 *initial_geo,
    const uint8_t *socket_path,
    uint32_t socket_path_len,
    uint32_t allowed_client_uid,
    const uint8_t ticket_sha256[PC04_RUNTIME_TICKET_DIGEST_BYTES],
    struct pc04_runtime_handle_v2 *out_handle) {
    if (expected_abi_version != PC04_RUNTIME_ABI_VERSION) {
        return PC04_RUNTIME_ABI_VERSION_MISMATCH;
    }
    if (out_handle == NULL) {
        return PC04_RUNTIME_INVALID_ARGUMENT;
    }
    memset(out_handle, 0, sizeof(*out_handle));
    return PC04Go_v2_runtime_create_start(
        (uint8_t *)config_proto,
        config_proto_len,
        (struct pc04_geo_root_v2 *)initial_geo,
        (uint8_t *)socket_path,
        socket_path_len,
        allowed_client_uid,
        (uint8_t *)ticket_sha256,
        out_handle);
}

int32_t PC04ABI_v2_runtime_status(
    uint32_t expected_abi_version,
    struct pc04_runtime_handle_v2 handle,
    struct pc04_runtime_status_v2 *out_status) {
    if (expected_abi_version != PC04_RUNTIME_ABI_VERSION) {
        return PC04_RUNTIME_ABI_VERSION_MISMATCH;
    }
    if (out_status == NULL || out_status->struct_size < PC04_RUNTIME_STATUS_SIZE) {
        return PC04_RUNTIME_INVALID_ARGUMENT;
    }
    return PC04Go_v2_runtime_status(
        handle.sequence,
        handle.authenticator,
        out_status);
}

int32_t PC04ABI_v2_runtime_close(
    uint32_t expected_abi_version,
    struct pc04_runtime_handle_v2 handle) {
    if (expected_abi_version != PC04_RUNTIME_ABI_VERSION) {
        return PC04_RUNTIME_ABI_VERSION_MISMATCH;
    }
    return PC04Go_v2_runtime_close(handle.sequence, handle.authenticator);
}
