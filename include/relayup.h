/* Minimal C ABI for relayup-rs (check only).
 *
 * Build artifacts: librelayup_ffi.dylib / .so / .dll and librelayup_ffi.a.
 * All returned strings are heap-owned by the caller and must be released with
 * relayup_rs_free_string. Strings are UTF-8, NUL-terminated.
 *
 * relayup_rs_check_file_feed returns JSON:
 *   { "ok": true, "available": true, "version", "build", "update_id", ... }
 *   { "ok": true, "available": false, "reason": "..." }
 *   { "ok": false, "code": "...", "message": "...", "stage": "..." }
 *
 * public_keys_json is a JSON array of keyring specs, e.g. ["release=BASE64"].
 */
#ifndef RELAYUP_H
#define RELAYUP_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

char *relayup_rs_version(void);
void relayup_rs_free_string(char *pointer);

char *relayup_rs_check_file_feed(
    const char *feed,
    const char *product,
    const char *channel,
    const char *current_version,
    uint64_t current_build,
    const char *work_root,
    const char *public_keys_json);

#ifdef __cplusplus
}
#endif

#endif /* RELAYUP_H */
