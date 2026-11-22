#ifndef PCRYOXY_PC04_PREFLIGHT_V1_H
#define PCRYOXY_PC04_PREFLIGHT_V1_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PC04_PREFLIGHT_ABI_VERSION 1u
#define PC04_PREFLIGHT_MAX_CONFIG_BYTES 16777216u
#define PC04_PREFLIGHT_MAX_ROOT_FIELD_BYTES 4096u
#define PC04_PREFLIGHT_MAX_ASSETS 4096u
#define PC04_PREFLIGHT_MAX_ASSET_PATH_BYTES 4096u

enum pc04_preflight_status_v1 {
    PC04_PREFLIGHT_OK = 0,
    PC04_PREFLIGHT_ABI_VERSION_MISMATCH = 1,
    PC04_PREFLIGHT_INVALID_ARGUMENT = 2,
    PC04_PREFLIGHT_PROFILE_REJECTED = 3,
    PC04_PREFLIGHT_INTERNAL_ERROR = 4
};

struct pc04_bytes_v1 {
    const uint8_t *data;
    size_t len;
};

struct pc04_geo_asset_v1 {
    struct pc04_bytes_v1 path;
    uint8_t sha256[32];
};

struct pc04_geo_root_v1 {
    struct pc04_bytes_v1 id;
    struct pc04_bytes_v1 directory;
    const struct pc04_geo_asset_v1 *assets;
    size_t asset_count;
};

uint32_t PC04ABI_v1_version(void);
int32_t PC04ABI_v1_validate_restricted_profile(
    uint32_t expected_abi_version,
    uint8_t *config_proto,
    size_t config_proto_len,
    struct pc04_geo_root_v1 *initial_geo);

#ifdef __cplusplus
}
#endif

#endif
