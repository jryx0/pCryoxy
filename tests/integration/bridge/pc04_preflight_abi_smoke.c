#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "pc04_preflight_v1.h"

#define WORKERS 8
#define CALLS_PER_WORKER 128

static uint8_t config[512];
static size_t config_len;
static const uint8_t geo_id[] = "abi-test";
static const uint8_t geo_directory[] = "/pc04-preflight-abi-no-files";
static const uint8_t geoip_path[] = "geoip.dat";
static const uint8_t geosite_path[] = "geosite.dat";
static struct pc04_geo_asset_v1 assets[] = {
    {{geoip_path, sizeof(geoip_path) - 1}, {0}},
    {{geosite_path, sizeof(geosite_path) - 1}, {0}},
};
static struct pc04_geo_root_v1 initial_geo = {
    {geo_id, sizeof(geo_id) - 1},
    {geo_directory, sizeof(geo_directory) - 1},
    assets,
    sizeof(assets) / sizeof(assets[0]),
};

static size_t append_app(size_t offset, const char *type) {
    uint8_t nested[256];
    size_t type_len = strlen(type);
    size_t nested_len = type_len + 2;
    nested[0] = 0x0a;
    nested[1] = (uint8_t)type_len;
    memcpy(nested + 2, type, type_len);
    config[offset++] = 0x22;
    config[offset++] = (uint8_t)nested_len;
    memcpy(config + offset, nested, nested_len);
    return offset + nested_len;
}

static size_t append_default_reject(size_t offset) {
    static const char tag[] = "sys/reject";
    static const char type[] = "xray.proxy.blackhole.Config";
    const size_t tag_len = sizeof(tag) - 1;
    const size_t type_len = sizeof(type) - 1;
    config[offset++] = 0x12;
    config[offset++] = (uint8_t)(2 + tag_len + 2 + 2 + type_len);
    config[offset++] = 0x0a;
    config[offset++] = (uint8_t)tag_len;
    memcpy(config + offset, tag, tag_len);
    offset += tag_len;
    config[offset++] = 0x1a;
    config[offset++] = (uint8_t)(2 + type_len);
    config[offset++] = 0x0a;
    config[offset++] = (uint8_t)type_len;
    memcpy(config + offset, type, type_len);
    return offset + type_len;
}

static void *check_valid_profile(void *unused) {
    (void)unused;
    for (int i = 0; i < CALLS_PER_WORKER; i++) {
        int32_t result = PC04ABI_v1_validate_restricted_profile(
            PC04_PREFLIGHT_ABI_VERSION, config, config_len, &initial_geo);
        if (result != PC04_PREFLIGHT_OK) {
            return (void *)(uintptr_t)1;
        }
    }
    return NULL;
}

int main(void) {
    pthread_t workers[WORKERS];
    uint8_t valid_config[sizeof(config)];
    uint8_t invalid_proto[] = {0xff};
    size_t valid_config_len;
    config_len = append_app(config_len, "xray.app.router.Config");
    config_len = append_app(config_len, "xray.app.dns.Config");
    config_len = append_app(config_len, "xray.app.dispatcher.Config");
    config_len = append_app(config_len, "xray.app.proxyman.OutboundConfig");
    config_len = append_default_reject(config_len);
    if (PC04ABI_v1_version() != PC04_PREFLIGHT_ABI_VERSION) {
        return 1;
    }
    if (PC04ABI_v1_validate_restricted_profile(0, NULL, 0, NULL) !=
        PC04_PREFLIGHT_ABI_VERSION_MISMATCH) {
        return 2;
    }
    if (PC04ABI_v1_validate_restricted_profile(
            PC04_PREFLIGHT_ABI_VERSION, config, config_len, &initial_geo) != PC04_PREFLIGHT_OK) {
        return 3;
    }
    if (PC04ABI_v1_validate_restricted_profile(
            PC04_PREFLIGHT_ABI_VERSION, NULL, 0, &initial_geo) != PC04_PREFLIGHT_INVALID_ARGUMENT ||
        PC04ABI_v1_validate_restricted_profile(
            PC04_PREFLIGHT_ABI_VERSION, invalid_proto, sizeof(invalid_proto), &initial_geo) != PC04_PREFLIGHT_INVALID_ARGUMENT) {
        return 4;
    }
    valid_config_len = config_len;
    memcpy(valid_config, config, valid_config_len);
    config_len = 0;
    config_len = append_app(config_len, "xray.app.router.Config");
    if (PC04ABI_v1_validate_restricted_profile(
            PC04_PREFLIGHT_ABI_VERSION, config, config_len, &initial_geo) != PC04_PREFLIGHT_PROFILE_REJECTED) {
        return 5;
    }
    memcpy(config, valid_config, valid_config_len);
    config_len = valid_config_len;
    for (int i = 0; i < WORKERS; i++) {
        if (pthread_create(&workers[i], NULL, check_valid_profile, NULL) != 0) {
            return 6;
        }
    }
    for (int i = 0; i < WORKERS; i++) {
        void *result = NULL;
        if (pthread_join(workers[i], &result) != 0 || result != NULL) {
            return 7;
        }
    }
    puts("pc04 preflight ABI v1: version, pure validation, and 1024 concurrent calls passed");
    return 0;
}
