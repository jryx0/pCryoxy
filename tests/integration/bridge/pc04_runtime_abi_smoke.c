#define _GNU_SOURCE

#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "pc04_runtime_v2.h"

#define WORKERS 8

static struct pc04_runtime_handle_v2 active_handle;

struct status_thread_args {
    struct pc04_runtime_handle_v2 handle;
    atomic_int *ready_count;
    atomic_int *stop;
    int failed;
};

struct extended_status {
    struct pc04_runtime_status_v2 value;
    uint8_t tail[16];
};

static int read_file(const char *path, uint8_t **data, size_t *length, size_t max) {
    FILE *file = fopen(path, "rb");
    if (file == NULL || fseek(file, 0, SEEK_END) != 0) {
        if (file != NULL) fclose(file);
        return 0;
    }
    long size = ftell(file);
    if (size < 0 || (size_t)size > max || fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        return 0;
    }
    uint8_t *buffer = malloc((size_t)size == 0 ? 1 : (size_t)size);
    if (buffer == NULL || fread(buffer, 1, (size_t)size, file) != (size_t)size) {
        free(buffer);
        fclose(file);
        return 0;
    }
    fclose(file);
    *data = buffer;
    *length = (size_t)size;
    return 1;
}

static int has_zero_handle(const struct pc04_runtime_handle_v2 *handle) {
    static const struct pc04_runtime_handle_v2 zero = {0};
    return memcmp(handle, &zero, sizeof(zero)) == 0;
}

static int contains_bytes(const void *haystack, size_t haystack_len, const void *needle, size_t needle_len) {
    if (needle_len == 0 || haystack_len < needle_len) return 0;
    const uint8_t *bytes = haystack;
    for (size_t i = 0; i <= haystack_len - needle_len; i++) {
        if (memcmp(bytes + i, needle, needle_len) == 0) return 1;
    }
    return 0;
}

static void *query_status(void *opaque) {
    struct status_thread_args *args = opaque;
    struct pc04_runtime_status_v2 status = {.struct_size = sizeof(status)};
    int32_t result = PC04ABI_v2_runtime_status(PC04_RUNTIME_ABI_VERSION, args->handle, &status);
    if (result != PC04_RUNTIME_OK || status.phase != PC04_RUNTIME_PHASE_READY || status.ready != 1) {
        args->failed = 1;
        atomic_fetch_add(args->ready_count, 1);
        return NULL;
    }
    atomic_fetch_add(args->ready_count, 1);
    while (!atomic_load(args->stop)) {
        struct pc04_runtime_status_v2 status = {.struct_size = sizeof(status)};
        result = PC04ABI_v2_runtime_status(PC04_RUNTIME_ABI_VERSION, args->handle, &status);
        if (result == PC04_RUNTIME_INVALID_HANDLE) {
            return NULL;
        }
        if (result != PC04_RUNTIME_OK ||
            (status.phase != PC04_RUNTIME_PHASE_READY && status.phase != PC04_RUNTIME_PHASE_CLOSING) ||
            status.ready != (status.phase == PC04_RUNTIME_PHASE_READY)) {
            args->failed = 1;
            return NULL;
        }
        sched_yield();
    }
    return NULL;
}

int main(int argc, char **argv) {
    if (argc != 2 || PC04ABI_v2_version() != PC04_RUNTIME_ABI_VERSION) return 1;

    char path[4096];
    uint8_t *config = NULL, *rejected = NULL, *manifest = NULL;
    size_t config_len = 0, rejected_len = 0, manifest_len = 0;
    snprintf(path, sizeof(path), "%s/config.pb", argv[1]);
    if (!read_file(path, &config, &config_len, PC04_RUNTIME_MAX_CONFIG_BYTES)) return 2;
    snprintf(path, sizeof(path), "%s/rejected.pb", argv[1]);
    if (!read_file(path, &rejected, &rejected_len, PC04_RUNTIME_MAX_CONFIG_BYTES)) return 3;
    snprintf(path, sizeof(path), "%s/manifest.bin", argv[1]);
    if (!read_file(path, &manifest, &manifest_len, 96) || manifest_len != 96) return 4;

    uint8_t geoip_hash[32], geosite_hash[32], ticket_hash[32];
    memcpy(geoip_hash, manifest, 32);
    memcpy(geosite_hash, manifest + 32, 32);
    memcpy(ticket_hash, manifest + 64, 32);
    free(manifest);

    char geo_directory[4096];
    snprintf(geo_directory, sizeof(geo_directory), "%s/geo", argv[1]);
    static const uint8_t geo_id[] = "abi-runtime";
    static const uint8_t geoip_path[] = "geoip.dat";
    static const uint8_t geosite_path[] = "geosite.dat";
    struct pc04_geo_asset_v2 assets[] = {
        {{geoip_path, sizeof(geoip_path) - 1}, {0}},
        {{geosite_path, sizeof(geosite_path) - 1}, {0}},
    };
    memcpy(assets[0].sha256, geoip_hash, 32);
    memcpy(assets[1].sha256, geosite_hash, 32);
    struct pc04_geo_root_v2 geo = {
        .struct_size = sizeof(geo),
        .id = {geo_id, sizeof(geo_id) - 1},
        .directory = {(const uint8_t *)geo_directory, (uint32_t)strlen(geo_directory)},
        .assets = assets,
        .asset_count = sizeof(assets) / sizeof(assets[0]),
    };

    struct pc04_runtime_handle_v2 mismatch_handle;
    memset(&mismatch_handle, 0xA5, sizeof(mismatch_handle));
    struct pc04_runtime_handle_v2 mismatch_before = mismatch_handle;
    if (PC04ABI_v2_runtime_create_start(PC04_RUNTIME_ABI_VERSION + 1, NULL, 0, NULL, NULL, 0, 0, NULL, &mismatch_handle) != PC04_RUNTIME_ABI_VERSION_MISMATCH ||
        memcmp(&mismatch_handle, &mismatch_before, sizeof(mismatch_handle)) != 0) return 5;
    if (PC04ABI_v2_runtime_status(PC04_RUNTIME_ABI_VERSION + 1, (struct pc04_runtime_handle_v2){0}, (void *)1) != PC04_RUNTIME_ABI_VERSION_MISMATCH ||
        PC04ABI_v2_runtime_close(PC04_RUNTIME_ABI_VERSION + 1, (struct pc04_runtime_handle_v2){0}) != PC04_RUNTIME_ABI_VERSION_MISMATCH) return 6;
    if (PC04ABI_v2_runtime_create_start(PC04_RUNTIME_ABI_VERSION, NULL, 0, NULL, NULL, 0, 0, NULL, NULL) != PC04_RUNTIME_INVALID_ARGUMENT) return 7;

    char test_root[] = "/tmp/pc04-runtime-v2-XXXXXX";
    if (mkdtemp(test_root) == NULL || chmod(test_root, 0700) != 0) return 8;
    char socket_path[256], failed_socket_path[256], rejected_socket_path[256];
    snprintf(socket_path, sizeof(socket_path), "%s/control.sock", test_root);
    snprintf(failed_socket_path, sizeof(failed_socket_path), "%s/geo-fail.sock", test_root);
    snprintf(rejected_socket_path, sizeof(rejected_socket_path), "%s/profile-reject.sock", test_root);

    struct pc04_runtime_handle_v2 failed_handle;
    memset(&failed_handle, 0xA5, sizeof(failed_handle));
    if (PC04ABI_v2_runtime_create_start(PC04_RUNTIME_ABI_VERSION, NULL, 1, &geo,
            (const uint8_t *)rejected_socket_path, (uint32_t)strlen(rejected_socket_path), (uint32_t)getuid(), ticket_hash, &failed_handle) != PC04_RUNTIME_INVALID_ARGUMENT ||
        !has_zero_handle(&failed_handle)) return 9;
    memset(&failed_handle, 0xA5, sizeof(failed_handle));
    if (PC04ABI_v2_runtime_create_start(PC04_RUNTIME_ABI_VERSION, config, (uint32_t)config_len, &geo,
            (const uint8_t *)rejected_socket_path, PC04_RUNTIME_MAX_SOCKET_PATH_BYTES + 1, (uint32_t)getuid(), ticket_hash, &failed_handle) != PC04_RUNTIME_INVALID_ARGUMENT ||
        !has_zero_handle(&failed_handle)) return 10;
    memset(&failed_handle, 0xA5, sizeof(failed_handle));
    if (PC04ABI_v2_runtime_create_start(PC04_RUNTIME_ABI_VERSION, config, (uint32_t)config_len, NULL,
            (const uint8_t *)rejected_socket_path, (uint32_t)strlen(rejected_socket_path), (uint32_t)getuid(), ticket_hash, &failed_handle) != PC04_RUNTIME_INVALID_ARGUMENT ||
        !has_zero_handle(&failed_handle)) return 27;
    memset(&failed_handle, 0xA5, sizeof(failed_handle));
    if (PC04ABI_v2_runtime_create_start(PC04_RUNTIME_ABI_VERSION, config, (uint32_t)config_len, &geo,
            (const uint8_t *)rejected_socket_path, (uint32_t)strlen(rejected_socket_path), (uint32_t)getuid(), NULL, &failed_handle) != PC04_RUNTIME_INVALID_ARGUMENT ||
        !has_zero_handle(&failed_handle)) return 28;
    memset(&failed_handle, 0, sizeof(failed_handle));
    struct pc04_runtime_status_v2 zero_status = {.struct_size = sizeof(zero_status)};
    if (PC04ABI_v2_runtime_status(PC04_RUNTIME_ABI_VERSION, failed_handle, &zero_status) != PC04_RUNTIME_INVALID_HANDLE ||
        PC04ABI_v2_runtime_close(PC04_RUNTIME_ABI_VERSION, failed_handle) != PC04_RUNTIME_INVALID_HANDLE) return 11;
    if (PC04ABI_v2_runtime_status(PC04_RUNTIME_ABI_VERSION, failed_handle, NULL) != PC04_RUNTIME_INVALID_ARGUMENT) return 29;

    memset(&failed_handle, 0xA5, sizeof(failed_handle));
    if (PC04ABI_v2_runtime_create_start(PC04_RUNTIME_ABI_VERSION, rejected, (uint32_t)rejected_len, &geo,
            (const uint8_t *)rejected_socket_path, (uint32_t)strlen(rejected_socket_path), (uint32_t)getuid(), ticket_hash, &failed_handle) != PC04_RUNTIME_PROFILE_REJECTED ||
        !has_zero_handle(&failed_handle) || access(rejected_socket_path, F_OK) == 0) return 12;

    char missing_geo[4096];
    snprintf(missing_geo, sizeof(missing_geo), "%s/missing-geo", argv[1]);
    struct pc04_geo_root_v2 missing_root = geo;
    missing_root.directory.data = (const uint8_t *)missing_geo;
    missing_root.directory.len = (uint32_t)strlen(missing_geo);
    memset(&failed_handle, 0xA5, sizeof(failed_handle));
    if (PC04ABI_v2_runtime_create_start(PC04_RUNTIME_ABI_VERSION, config, (uint32_t)config_len, &missing_root,
            (const uint8_t *)failed_socket_path, (uint32_t)strlen(failed_socket_path), (uint32_t)getuid(), ticket_hash, &failed_handle) != PC04_RUNTIME_GEO_PREFLIGHT_FAILED ||
        !has_zero_handle(&failed_handle) || access(failed_socket_path, F_OK) == 0) return 13;

    int32_t result = PC04ABI_v2_runtime_create_start(
        PC04_RUNTIME_ABI_VERSION, config, (uint32_t)config_len, &geo,
        (const uint8_t *)socket_path, (uint32_t)strlen(socket_path),
        (uint32_t)getuid(), ticket_hash, &active_handle);
    if (result != PC04_RUNTIME_OK || active_handle.sequence == 0) return 14;

    struct pc04_runtime_handle_v2 busy_handle;
    memset(&busy_handle, 0xA5, sizeof(busy_handle));
    if (PC04ABI_v2_runtime_create_start(PC04_RUNTIME_ABI_VERSION, config, (uint32_t)config_len, &geo,
            (const uint8_t *)socket_path, (uint32_t)strlen(socket_path), (uint32_t)getuid(), ticket_hash, &busy_handle) != PC04_RUNTIME_BUSY ||
        !has_zero_handle(&busy_handle)) return 15;
    free(config);
    free(rejected);

    struct stat info;
    if (stat(test_root, &info) != 0 || !S_ISDIR(info.st_mode) || (info.st_mode & 0777) != 0700 || info.st_uid != getuid()) return 16;
    if (lstat(socket_path, &info) != 0 || !S_ISSOCK(info.st_mode) || (info.st_mode & 0777) != 0600 || info.st_uid != getuid()) return 17;

    struct pc04_runtime_status_v2 too_small;
    memset(&too_small, 0x5A, sizeof(too_small));
    too_small.struct_size = PC04_RUNTIME_STATUS_SIZE - 1;
    struct pc04_runtime_status_v2 too_small_before = too_small;
    if (PC04ABI_v2_runtime_status(PC04_RUNTIME_ABI_VERSION, active_handle, &too_small) != PC04_RUNTIME_INVALID_ARGUMENT ||
        memcmp(&too_small, &too_small_before, sizeof(too_small)) != 0) return 18;

    struct extended_status extended;
    memset(&extended, 0xA5, sizeof(extended));
    memset(extended.tail, 0xA5, sizeof(extended.tail));
    extended.value.struct_size = sizeof(extended);
    if (PC04ABI_v2_runtime_status(PC04_RUNTIME_ABI_VERSION, active_handle, &extended.value) != PC04_RUNTIME_OK ||
        extended.value.struct_size != PC04_RUNTIME_STATUS_SIZE ||
        extended.value.phase != PC04_RUNTIME_PHASE_READY || extended.value.safe_error != PC04_RUNTIME_SAFE_ERROR_NONE ||
        extended.value.ready != 1 || extended.value.instance_id[0] == '\0' ||
        extended.value.geo_version[0] == '\0' ||
        memchr(extended.value.instance_id, '\0', sizeof(extended.value.instance_id)) == NULL ||
        memchr(extended.value.geo_version, '\0', sizeof(extended.value.geo_version)) == NULL) return 19;
    if (contains_bytes(&extended.value, sizeof(extended.value), geo_directory, strlen(geo_directory)) ||
        contains_bytes(&extended.value, sizeof(extended.value), ticket_hash, sizeof(ticket_hash))) return 19;
    for (size_t i = 0; i < sizeof(extended.tail); i++) {
        if (extended.tail[i] != 0xA5) return 19;
    }
    for (size_t i = 0; i < sizeof(extended.value.reserved); i++) {
        if (extended.value.reserved[i] != 0) return 20;
    }

    struct pc04_runtime_handle_v2 forged = active_handle;
    forged.authenticator[0] ^= 0x80;
    struct pc04_runtime_status_v2 invalid_status = {.struct_size = sizeof(invalid_status)};
    if (PC04ABI_v2_runtime_status(PC04_RUNTIME_ABI_VERSION, forged, &invalid_status) != PC04_RUNTIME_INVALID_HANDLE ||
        PC04ABI_v2_runtime_close(PC04_RUNTIME_ABI_VERSION, forged) != PC04_RUNTIME_INVALID_HANDLE) return 21;

    pthread_t workers[WORKERS];
    struct status_thread_args args[WORKERS];
    atomic_int ready_count = 0;
    atomic_int stop = 0;
    for (int i = 0; i < WORKERS; i++) {
        args[i] = (struct status_thread_args){.handle = active_handle, .ready_count = &ready_count, .stop = &stop};
        if (pthread_create(&workers[i], NULL, query_status, &args[i]) != 0) return 22;
    }
    while (atomic_load(&ready_count) != WORKERS) sched_yield();
    int32_t close_result = PC04ABI_v2_runtime_close(PC04_RUNTIME_ABI_VERSION, active_handle);
    atomic_store(&stop, 1);
    for (int i = 0; i < WORKERS; i++) {
        if (pthread_join(workers[i], NULL) != 0 || args[i].failed) return 23;
    }

    if (close_result != PC04_RUNTIME_OK || access(socket_path, F_OK) == 0 || stat(test_root, &info) != 0 || !S_ISDIR(info.st_mode)) return 24;
    if (PC04ABI_v2_runtime_close(PC04_RUNTIME_ABI_VERSION, active_handle) != PC04_RUNTIME_ALREADY_CLOSED ||
        PC04ABI_v2_runtime_status(PC04_RUNTIME_ABI_VERSION, active_handle, &invalid_status) != PC04_RUNTIME_INVALID_HANDLE) return 25;

    if (rmdir(test_root) != 0) return 26;
    puts("pc04 runtime ABI v2: input bounds, failure cleanup, real create/status/close, and concurrent 8-thread status smoke passed");
    return 0;
}
