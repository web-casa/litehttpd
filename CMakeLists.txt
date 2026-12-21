cmake_minimum_required(VERSION 3.14)
project(litehttpd VERSION 3.4.0 LANGUAGES C CXX)

# C11 for module source, C++17 for tests
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Shared library output
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# ---------------------------------------------------------------------------
# Security hardening flags
#
# This module is loaded into a network-facing web server and parses
# semi-trusted .htaccess files plus fully untrusted request data, so it is
# built with standard exploit-mitigation flags. These are applied to all
# targets defined below (module, tool, tests). The RPM spec also passes the
# distro %optflags; these ensure hardening even in a plain cmake build.
# ---------------------------------------------------------------------------
include(CheckCCompilerFlag)
set(HARDENING_C_FLAGS)
foreach(_flag
        -fstack-protector-strong
        -fstack-clash-protection
        -Wformat
        -Werror=format-security)
    string(MAKE_C_IDENTIFIER "HAVE${_flag}" _flag_var)
    check_c_compiler_flag("${_flag}" ${_flag_var})
    if(${_flag_var})
        list(APPEND HARDENING_C_FLAGS "${_flag}")
    endif()
endforeach()
add_compile_options(${HARDENING_C_FLAGS})
# Expose GNU libc extensions used by the module (for example strcasestr).
add_compile_definitions(_GNU_SOURCE)
# _FORTIFY_SOURCE requires optimization; only meaningful in non-Debug builds.
add_compile_definitions($<$<NOT:$<CONFIG:Debug>>:_FORTIFY_SOURCE=2>)
# Full RELRO + immediate binding and non-executable stack for all links.
add_link_options(-Wl,-z,relro,-z,now -Wl,-z,noexecstack)

# Include directories
include_directories(${CMAKE_SOURCE_DIR}/include)

# FilesMatch uses Apache-compatible PCRE syntax. Prefer a release-build static
# PCRE2 root when provided by the RPM spec; otherwise use the host package.
set(PCRE2_ROOT "" CACHE PATH "Prefix containing PCRE2 include/ and lib/")
set(LITEHTTPD_PCRE2_INCLUDE_DIRS)
set(LITEHTTPD_PCRE2_LIBRARIES)
set(LITEHTTPD_PCRE2_LIBRARY_DIRS)
set(LITEHTTPD_PCRE2_STATIC OFF)

if(PCRE2_ROOT)
    find_path(LITEHTTPD_PCRE2_INCLUDE_DIR
        NAMES pcre2.h
        PATHS "${PCRE2_ROOT}/include"
        NO_DEFAULT_PATH)
    find_library(LITEHTTPD_PCRE2_LIBRARY
        NAMES pcre2-8 libpcre2-8.a
        PATHS "${PCRE2_ROOT}/lib" "${PCRE2_ROOT}/lib64"
        NO_DEFAULT_PATH)
    if(NOT LITEHTTPD_PCRE2_INCLUDE_DIR OR NOT LITEHTTPD_PCRE2_LIBRARY)
        message(FATAL_ERROR "PCRE2_ROOT=${PCRE2_ROOT} does not contain pcre2.h and libpcre2-8")
    endif()
    set(LITEHTTPD_PCRE2_INCLUDE_DIRS "${LITEHTTPD_PCRE2_INCLUDE_DIR}")
    set(LITEHTTPD_PCRE2_LIBRARIES "${LITEHTTPD_PCRE2_LIBRARY}")
    set(LITEHTTPD_PCRE2_STATIC ON)
else()
    find_package(PkgConfig QUIET)
    if(PkgConfig_FOUND)
        pkg_check_modules(PCRE2 QUIET libpcre2-8)
    endif()
    if(PCRE2_FOUND)
        set(LITEHTTPD_PCRE2_INCLUDE_DIRS ${PCRE2_INCLUDE_DIRS})
        set(LITEHTTPD_PCRE2_LIBRARIES ${PCRE2_LIBRARIES})
        set(LITEHTTPD_PCRE2_LIBRARY_DIRS ${PCRE2_LIBRARY_DIRS})
    else()
        find_path(LITEHTTPD_PCRE2_INCLUDE_DIR NAMES pcre2.h)
        find_library(LITEHTTPD_PCRE2_LIBRARY NAMES pcre2-8)
        if(NOT LITEHTTPD_PCRE2_INCLUDE_DIR OR NOT LITEHTTPD_PCRE2_LIBRARY)
            message(FATAL_ERROR "PCRE2 development files are required (libpcre2-8)")
        endif()
        set(LITEHTTPD_PCRE2_INCLUDE_DIRS "${LITEHTTPD_PCRE2_INCLUDE_DIR}")
        set(LITEHTTPD_PCRE2_LIBRARIES "${LITEHTTPD_PCRE2_LIBRARY}")
    endif()
endif()

function(litehttpd_link_pcre2 target_name)
    target_include_directories(${target_name} PRIVATE ${LITEHTTPD_PCRE2_INCLUDE_DIRS})
    if(LITEHTTPD_PCRE2_LIBRARY_DIRS)
        target_link_directories(${target_name} PRIVATE ${LITEHTTPD_PCRE2_LIBRARY_DIRS})
    endif()
    target_link_libraries(${target_name} ${LITEHTTPD_PCRE2_LIBRARIES})
    if(LITEHTTPD_PCRE2_STATIC)
        target_compile_definitions(${target_name} PRIVATE PCRE2_STATIC)
        get_target_property(_target_type ${target_name} TYPE)
        if(_target_type STREQUAL "SHARED_LIBRARY" OR _target_type STREQUAL "MODULE_LIBRARY")
            target_link_options(${target_name} PRIVATE "-Wl,--exclude-libs,libpcre2-8.a")
        endif()
    endif()
endfunction()

# ---------------------------------------------------------------------------
# Pure-std Rust security core (rust/litehttpd-core -> liblitehttpd_core.a)
# Zero external crates, edition 2021, catch_unwind FFI boundary, statically linked into .so
# ---------------------------------------------------------------------------
find_program(CARGO_EXECUTABLE cargo REQUIRED)
set(LITEHTTPD_RUST_TARGET_DIR "${CMAKE_BINARY_DIR}/rust-target")
if(CMAKE_BUILD_TYPE STREQUAL "Debug")
    set(LITEHTTPD_RUST_PROFILE_DIR "debug")
    set(LITEHTTPD_CARGO_FLAGS "")
else()
    set(LITEHTTPD_RUST_PROFILE_DIR "release")
    set(LITEHTTPD_CARGO_FLAGS "--release")
endif()
set(LITEHTTPD_RUST_CORE_LIB
    "${LITEHTTPD_RUST_TARGET_DIR}/${LITEHTTPD_RUST_PROFILE_DIR}/liblitehttpd_core.a")

file(GLOB LITEHTTPD_RUST_CORE_SOURCES
    "${CMAKE_SOURCE_DIR}/rust/Cargo.toml"
    "${CMAKE_SOURCE_DIR}/rust/Cargo.lock"
    "${CMAKE_SOURCE_DIR}/rust/litehttpd-core/Cargo.toml"
    "${CMAKE_SOURCE_DIR}/rust/litehttpd-core/src/*.rs"
)

add_custom_command(
    OUTPUT "${LITEHTTPD_RUST_CORE_LIB}"
    COMMAND ${CMAKE_COMMAND} -E env "CARGO_TARGET_DIR=${LITEHTTPD_RUST_TARGET_DIR}"
            ${CARGO_EXECUTABLE} build --offline
            --manifest-path "${CMAKE_SOURCE_DIR}/rust/Cargo.toml"
            -p litehttpd-core
            ${LITEHTTPD_CARGO_FLAGS}
    DEPENDS ${LITEHTTPD_RUST_CORE_SOURCES}
    COMMENT "Building pure-std Rust staticlib litehttpd-core (${LITEHTTPD_RUST_PROFILE_DIR})"
    VERBATIM
)
add_custom_target(litehttpd_rust_core ALL DEPENDS "${LITEHTTPD_RUST_CORE_LIB}")

function(litehttpd_link_rust_core target_name)
    add_dependencies(${target_name} litehttpd_rust_core)
    target_link_libraries(${target_name} "${LITEHTTPD_RUST_CORE_LIB}" pthread dl m)
endfunction()

# Explicitly list all C source files split into:
#   - CORE_MODULE_SOURCES: pure policy/parser/dirwalk/executor objects shared by
#     BOTH litehttpd_htaccess.so and the offline CLI simulator litehttpd-explain.
#   - OLS_ONLY_MODULE_SOURCES: OLS server runtime hooks, SHM/UDS/ESI-fetch/stream
#     files linked ONLY into litehttpd_htaccess.so.
set(CORE_MODULE_SOURCES
    src/htaccess_botcrypto.c
    src/htaccess_cache.c
    src/htaccess_cidr.c
    src/htaccess_cidr_table.c
    src/htaccess_client_ip.c
    src/htaccess_directive.c
    src/htaccess_dir_plan.c
    src/htaccess_dirwalker.c
    src/htaccess_exec_acl.c
    src/htaccess_exec_aipolicy.c
    src/htaccess_exec_auth.c
    src/htaccess_exec_cache.c
    src/htaccess_exec_dirindex.c
    src/htaccess_exec_encoding.c
    src/htaccess_exec_env.c
    src/htaccess_exec_error_doc.c
    src/htaccess_exec_expires.c
    src/htaccess_exec_files_match.c
    src/htaccess_exec_forcetype.c
    src/htaccess_exec_handler.c
    src/htaccess_exec_header.c
    src/htaccess_exec_limit.c
    src/htaccess_exec_modsec.c
    src/htaccess_exec_options.c
    src/htaccess_exec_php.c
    src/htaccess_exec_redirect.c
    src/htaccess_exec_require.c
    src/htaccess_exec_verified_bot.c
    src/htaccess_expires.c
    src/htaccess_expr.c
    src/htaccess_metrics.c
    src/htaccess_mod_config.c
    src/htaccess_parser.c
    src/htaccess_policy_integrity.c
    src/htaccess_printer.c
    src/htaccess_regex.c
    src/htaccess_rewrite_native.c
    src/ols_native_api.c
)

set(OLS_ONLY_MODULE_SOURCES
    src/htaccess_esi.c
    src/htaccess_esi_fetch.c
    src/htaccess_exec_altcha.c
    src/htaccess_exec_botchallenge.c
    src/htaccess_exec_brute_force.c
    src/htaccess_exec_edge_auth.c
    src/htaccess_exec_ratelimit.c
    src/htaccess_exec_rewrite.c
    src/htaccess_firewall_client.c
    src/htaccess_req_ctx.c
    src/htaccess_shm.c
    src/htaccess_stream.c
    src/lsiapi_shim.c
    src/mod_htaccess.c
    src/mod_htaccess_esi.c
    src/mod_htaccess_helpers.c
    src/mod_htaccess_resp.c
)

# Shared compile options helper for core objects, .so, and CLI binaries
set(LITEHTTPD_WARN_FLAGS -Wall -Wextra -Wshadow -Wformat=2)
if(NOT "${CMAKE_C_FLAGS}" MATCHES "-fsanitize=")
    check_c_compiler_flag("-Wframe-larger-than=8192" HAVE_WFRAME_LARGER_THAN_8192)
    if(HAVE_WFRAME_LARGER_THAN_8192)
        list(APPEND LITEHTTPD_WARN_FLAGS -Wframe-larger-than=8192)
        check_c_compiler_flag("-Werror=frame-larger-than=8192" HAVE_WERROR_FRAME_LARGER_THAN)
        if(HAVE_WERROR_FRAME_LARGER_THAN)
            list(APPEND LITEHTTPD_WARN_FLAGS -Werror=frame-larger-than=8192)
        endif()
    endif()
endif()
option(LITEHTTPD_STACK_USAGE "Emit compiler -fstack-usage reports for litehttpd targets" OFF)
if(LITEHTTPD_STACK_USAGE)
    check_c_compiler_flag("-fstack-usage" HAVE_FSTACK_USAGE)
    if(HAVE_FSTACK_USAGE)
        list(APPEND LITEHTTPD_WARN_FLAGS -fstack-usage)
    endif()
endif()

# Shared OBJECT library (compiled once, linked into both .so and litehttpd-explain)
add_library(litehttpd_core_objs OBJECT ${CORE_MODULE_SOURCES})
target_include_directories(litehttpd_core_objs PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${LITEHTTPD_PCRE2_INCLUDE_DIRS}
)
target_compile_options(litehttpd_core_objs PRIVATE ${LITEHTTPD_WARN_FLAGS})
if(LITEHTTPD_PCRE2_STATIC)
    target_compile_definitions(litehttpd_core_objs PRIVATE PCRE2_STATIC)
endif()

# Build the shared library (.so)
add_library(litehttpd_htaccess SHARED
    $<TARGET_OBJECTS:litehttpd_core_objs>
    ${OLS_ONLY_MODULE_SOURCES}
)
target_include_directories(litehttpd_htaccess PUBLIC ${CMAKE_SOURCE_DIR}/include)
target_compile_definitions(litehttpd_htaccess PRIVATE MNAME=litehttpd_htaccess)
target_compile_options(litehttpd_htaccess PRIVATE ${LITEHTTPD_WARN_FLAGS})
litehttpd_link_pcre2(litehttpd_htaccess)
litehttpd_link_rust_core(litehttpd_htaccess)
target_link_libraries(litehttpd_htaccess crypt dl)
set_target_properties(litehttpd_htaccess PROPERTIES
    OUTPUT_NAME "litehttpd_htaccess"
    PREFIX ""
    SUFFIX ".so"
)

# Offline .htaccess policy simulator & CI assertion tool (litehttpd-explain)
add_executable(litehttpd-explain
    $<TARGET_OBJECTS:litehttpd_core_objs>
    src/htaccess_explain_session.c
    tools/litehttpd-explain.c
)
target_include_directories(litehttpd-explain PRIVATE ${CMAKE_SOURCE_DIR}/include)
target_compile_definitions(litehttpd-explain PRIVATE LITEHTTPD_VERSION_STR="${PROJECT_VERSION}")
target_compile_options(litehttpd-explain PRIVATE ${LITEHTTPD_WARN_FLAGS})
litehttpd_link_pcre2(litehttpd-explain)
litehttpd_link_rust_core(litehttpd-explain)
target_link_libraries(litehttpd-explain crypt dl)
install(TARGETS litehttpd-explain DESTINATION bin)

# Testing dependencies — only when BUILD_TESTING is ON (default).
# Use -DBUILD_TESTING=OFF to build only the .so without network access.
option(BUILD_TESTING "Build tests (requires network for googletest/rapidcheck)" ON)

if(BUILD_TESTING)
    include(FetchContent)

    FetchContent_Declare(
        googletest
        GIT_REPOSITORY https://github.com/google/googletest.git
        GIT_TAG f8d7d77c06936315286eb55f8de22cd23c188571  # v1.14.0 pinned commit
    )

    FetchContent_Declare(
        rapidcheck
        GIT_REPOSITORY https://github.com/emil-e/rapidcheck.git
        GIT_TAG 2c3c4365aca21ef4e612768fdc95b1ce8b39a651  # pinned commit (rapidcheck has no tagged releases)
    )

    # Prevent GoogleTest from overriding compiler/linker settings on Windows
    set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)

    # Enable RapidCheck Google Test integration (extras/gtest)
    set(RC_ENABLE_GTEST ON CACHE BOOL "" FORCE)

    FetchContent_MakeAvailable(googletest rapidcheck)

    # Enable testing
    enable_testing()

    # Add test subdirectory
    add_subdirectory(tests)
endif()

# Clang libFuzzer targets — opt-in via -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ -DBUILD_FUZZING=ON
option(BUILD_FUZZING "Build Clang libFuzzer targets (requires Clang)" OFF)
if(BUILD_FUZZING)
    enable_testing()
    add_subdirectory(tests/fuzz)
endif()

# Apache config converter tool (litehttpd-confconv)
add_executable(litehttpd-confconv
    tools/ols-confconv.c
    tools/apacheconf_parser.c
    tools/ols_config_writer.c
)
target_include_directories(litehttpd-confconv PRIVATE ${CMAKE_SOURCE_DIR}/tools)
target_compile_options(litehttpd-confconv PRIVATE -Wall -Wextra -Wshadow -Wformat=2)
install(TARGETS litehttpd-confconv DESTINATION bin)
