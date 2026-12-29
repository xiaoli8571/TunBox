cmake_minimum_required(VERSION 3.13)
project(tunbox_core_napi C CXX)

set(NATIVERENDER_ROOT_PATH ${CMAKE_CURRENT_SOURCE_DIR})
add_definitions(-DOHOS_PLATFORM)

# ── Rust Core Engine + N-API Static Library ─────────────────────────────────
set(RUST_CRATE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../rust")
set(RUST_MANIFEST "${RUST_CRATE_DIR}/Cargo.toml")

if(OHOS_ARCH STREQUAL "arm64-v8a")
    set(RUST_TARGET "aarch64-unknown-linux-ohos")
elseif(OHOS_ARCH STREQUAL "armeabi-v7a")
    set(RUST_TARGET "armv7-unknown-linux-ohos")
elseif(OHOS_ARCH STREQUAL "x86_64")
    set(RUST_TARGET "x86_64-unknown-linux-ohos")
else()
    message(FATAL_ERROR "Unsupported OHOS_ARCH for Rust build: ${OHOS_ARCH}")
endif()

find_program(CARGO_BIN cargo
    HINTS "$ENV{USERPROFILE}/.cargo/bin" "$ENV{HOME}/.cargo/bin"
    REQUIRED)
find_program(RUSTUP_BIN rustup
    HINTS "$ENV{USERPROFILE}/.cargo/bin" "$ENV{HOME}/.cargo/bin")
set(RESOLVED_RUSTC "")
if(RUSTUP_BIN)
    execute_process(
        COMMAND "${RUSTUP_BIN}" which rustc
        OUTPUT_VARIABLE RESOLVED_RUSTC
        OUTPUT_STRIP_TRAILING_WHITESPACE
        ERROR_QUIET
    )
endif()
if(RESOLVED_RUSTC STREQUAL "")
    find_program(RUSTC_BIN rustc
        HINTS "$ENV{USERPROFILE}/.cargo/bin" "$ENV{HOME}/.cargo/bin")
    if(RUSTC_BIN)
        set(RESOLVED_RUSTC "${RUSTC_BIN}")
    endif()
endif()

# Rust and Concord’s C dependencies use the same SDK compilers and sysroot as the HAP.
string(REPLACE "-" "_" RUST_ENV_TARGET "${RUST_TARGET}")
string(TOUPPER "${RUST_ENV_TARGET}" RUST_ENV_TARGET_UPPER)
get_filename_component(OHOS_LLVM_BIN "${CMAKE_C_COMPILER}" DIRECTORY)
get_filename_component(OHOS_LLVM_DIR "${OHOS_LLVM_BIN}" DIRECTORY)
get_filename_component(OHOS_NATIVE_ROOT "${OHOS_LLVM_DIR}" DIRECTORY)
get_filename_component(OHOS_CMAKE_BIN "${CMAKE_COMMAND}" DIRECTORY)
if(CMAKE_HOST_WIN32)
    set(RUST_PATH_SEPARATOR ";")
else()
    set(RUST_PATH_SEPARATOR ":")
endif()
# Shared cargo target dir at the project root (git-ignored). Cargo always
# builds --release here, so debug and release HAP builds reuse one cache, and
# neither `hvigor clean` (wipes entry/.cxx) nor a %TEMP% cleanup can force the
# 20-30 min cold rebuild. CARGO_TARGET_DIR still overrides it.
get_filename_component(TUNBOX_PROJECT_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../../.." ABSOLUTE)
if(DEFINED ENV{CARGO_TARGET_DIR} AND NOT "$ENV{CARGO_TARGET_DIR}" STREQUAL "")
    file(TO_CMAKE_PATH "$ENV{CARGO_TARGET_DIR}" RUST_TARGET_DIR)
else()
    set(RUST_TARGET_DIR "${TUNBOX_PROJECT_ROOT}/.cargo-target")
endif()
file(MAKE_DIRECTORY "${RUST_TARGET_DIR}/tmp")
set(RUST_STATICLIB "${RUST_TARGET_DIR}/${RUST_TARGET}/release/libtunbox_core_napi.a")

# libclang resolves its builtin headers (stddef.h, ...) from a resource
# directory derived from the invoking process, so select the SDK one.
set(OHOS_CLANG_RESOURCE_ARG "")
if(CMAKE_HOST_WIN32 OR CMAKE_HOST_APPLE)
    file(GLOB OHOS_CLANG_RESOURCE_CANDIDATES "${OHOS_LLVM_BIN}/../lib/clang/*")
    list(SORT OHOS_CLANG_RESOURCE_CANDIDATES)
    list(LENGTH OHOS_CLANG_RESOURCE_CANDIDATES OHOS_CLANG_RESOURCE_COUNT)
    if(OHOS_CLANG_RESOURCE_COUNT GREATER 0)
        math(EXPR OHOS_CLANG_RESOURCE_INDEX "${OHOS_CLANG_RESOURCE_COUNT} - 1")
        list(GET OHOS_CLANG_RESOURCE_CANDIDATES ${OHOS_CLANG_RESOURCE_INDEX} OHOS_CLANG_RESOURCE_DIR)
        set(OHOS_CLANG_RESOURCE_ARG "-resource-dir='${OHOS_CLANG_RESOURCE_DIR}'")
    endif()
endif()

if(CMAKE_HOST_WIN32)
    set(OHOS_LIBCLANG_PATH "${OHOS_LLVM_BIN}")
else()
    set(OHOS_LIBCLANG_PATH "${OHOS_LLVM_DIR}/lib")
endif()

add_custom_target(tunbox_rust_build ALL
    COMMAND "${CMAKE_COMMAND}" -E env
        "RUSTC=${RESOLVED_RUSTC}"
        "CARGO_TARGET_DIR=${RUST_TARGET_DIR}"
        "CARGO_TARGET_${RUST_ENV_TARGET_UPPER}_LINKER=${CMAKE_C_COMPILER}"
        # Keep any Rust-side linking on the same OHOS target as the HAP.
        "CARGO_TARGET_${RUST_ENV_TARGET_UPPER}_RUSTFLAGS=-Clink-arg=--target=${RUST_TARGET}"
        "CC_${RUST_ENV_TARGET}=${CMAKE_C_COMPILER}"
        "CXX_${RUST_ENV_TARGET}=${CMAKE_CXX_COMPILER}"
        "AR_${RUST_ENV_TARGET}=${CMAKE_AR}"
        "CMAKE=${CMAKE_COMMAND}"
        "CMAKE_GENERATOR=Ninja"
        "CC_SHELL_ESCAPED_FLAGS=1"
        "CFLAGS_${RUST_ENV_TARGET}=--target=${RUST_TARGET} --sysroot='${CMAKE_SYSROOT}' -DNDEBUG"
        "CXXFLAGS_${RUST_ENV_TARGET}=--target=${RUST_TARGET} --sysroot='${CMAKE_SYSROOT}' -DNDEBUG"
        # The nested cmake run only inherits environment variables, so the
        # HMS wrapper toolchain (which expects OHOS_SDK_NATIVE as a cache
        # variable) cannot resolve its include. Use the self-contained OHOS
        # toolchain the SDK compilers belong to.
        "CMAKE_TOOLCHAIN_FILE_${RUST_ENV_TARGET}=${OHOS_NATIVE_ROOT}/build/cmake/ohos.toolchain.cmake"
        "OHOS_ARCH=${OHOS_ARCH}"
        # clang creates temporary files for preprocessed assembly; the SDK
        # build must not inherit a POSIX-style TMPDIR from the shell.
        "TMP=${RUST_TARGET_DIR}/tmp"
        "TEMP=${RUST_TARGET_DIR}/tmp"
        "TMPDIR=${RUST_TARGET_DIR}/tmp"
        "OHOS_SDK_NATIVE=${OHOS_NATIVE_ROOT}"
        "BORING_BSSL_RUST_CPPLIB_${RUST_ENV_TARGET}=c++_static"
        "AWS_LC_SYS_NO_JITTER_ENTROPY=1"
        "LIBCLANG_PATH=${OHOS_LIBCLANG_PATH}"
        # bindgen drives libclang, whose resource dir is derived from the
        # invoking process rather than the SDK. Pass the OHOS target, sysroot
        # and clang builtin-header directory as shlex-quoted arguments.
        "BINDGEN_EXTRA_CLANG_ARGS_${RUST_ENV_TARGET}=--target=${RUST_TARGET} --sysroot='${CMAKE_SYSROOT}' ${OHOS_CLANG_RESOURCE_ARG}"
        "PATH=${OHOS_CMAKE_BIN}${RUST_PATH_SEPARATOR}$ENV{PATH}"
        "${CARGO_BIN}" build --locked --lib --release --target "${RUST_TARGET}" --manifest-path "${RUST_MANIFEST}"
    BYPRODUCTS "${RUST_STATICLIB}"
    WORKING_DIRECTORY "${RUST_CRATE_DIR}"
    COMMENT "Building TunBox Concord for ${RUST_TARGET}"
    VERBATIM
)

add_library(tunbox_core_rust STATIC IMPORTED GLOBAL)
set_target_properties(tunbox_core_rust PROPERTIES
    IMPORTED_LOCATION "${RUST_STATICLIB}")
add_dependencies(tunbox_core_rust tunbox_rust_build)

# ── Thin Pure-C N-API Module Registration Shim ──────────────────────────────
add_library(tunbox_core_napi SHARED napi_module_register.c)
add_dependencies(tunbox_core_napi tunbox_rust_build)

# Pure Rust N-API module: Concord + native profile/age/subscription helpers (no libgojni.so).
set_property(TARGET tunbox_core_napi PROPERTY LINKER_LANGUAGE CXX)

find_library(hilog-lib hilog_ndk.z)
find_library(libnapi-lib libace_napi.z.so)

target_link_options(tunbox_core_napi PRIVATE
    -Wl,--exclude-libs,ALL
    -Wl,--gc-sections
    -Wl,--no-as-needed)
target_link_libraries(tunbox_core_napi PUBLIC
    tunbox_core_rust
    ${hilog-lib}
    ${libnapi-lib}
    libnet_connection.so
    c++abi
    dl
    m)
