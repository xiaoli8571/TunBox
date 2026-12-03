#include "napi/native_api.h"

#ifndef NM_FLAG_NONE
#define NM_FLAG_NONE 0
#endif

extern napi_value tunbox_rust_napi_init(napi_env env, napi_value exports);

static napi_module tunboxCoreModule = {
    .nm_version = 1,
    .nm_flags = NM_FLAG_NONE,
    .nm_filename = NULL,
    .nm_register_func = tunbox_rust_napi_init,
    .nm_modname = "tunbox_core_napi",
    .nm_priv = NULL,
    .reserved = {0},
};

__attribute__((constructor)) void RegisterTunBoxCoreModule(void)
{
    napi_module_register(&tunboxCoreModule);
}
