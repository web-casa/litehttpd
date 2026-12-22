# Fuzz targets: built with Clang + BUILD_FUZZING=ON (libFuzzer + ASan + UBSan).
# Usage:
#   cmake -B build-fuzz -G Ninja \
#         -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ \
#         -DCMAKE_BUILD_TYPE=RelWithDebInfo \
#         -DBUILD_FUZZING=ON -DBUILD_TESTING=OFF
#   cmake --build build-fuzz -j"$(nproc)"
#   ctest --test-dir build-fuzz --output-on-failure
if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang" OR NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "BUILD_FUZZING requires Clang for both C and C++ (libFuzzer)")
endif()
enable_testing()

set(FUZZ_CORE_FLAGS -fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer)
set(FUZZ_TARGET_FLAGS -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer)
set(FUZZ_TARGET_LINK -fsanitize=fuzzer,address,undefined)

add_library(htaccess_fuzz_core STATIC
    ../../src/htaccess_parser.c
    ../../src/htaccess_directive.c
    ../../src/htaccess_expires.c
    ../../src/htaccess_cidr.c
    ../../src/htaccess_client_ip.c
    ../../src/htaccess_expr.c
    ../../src/htaccess_regex.c
    ../../src/htaccess_metrics.c
    ../../src/htaccess_mod_config.c
    ../../src/htaccess_esi.c
    ../../src/htaccess_shm.c
    ../../src/ols_native_api.c
    ../../src/htaccess_req_ctx.c
    ../../src/htaccess_dir_plan.c
    ../../src/htaccess_dirwalker.c
    ../../src/htaccess_cache.c
    ../../src/htaccess_policy_integrity.c
    ../../src/htaccess_exec_verified_bot.c
    ../../src/htaccess_exec_aipolicy.c
    ../../src/htaccess_exec_env.c
    ../../src/htaccess_exec_redirect.c
    ../../src/htaccess_exec_dirindex.c
    ../../src/htaccess_rewrite_native.c
    ../../src/htaccess_exec_cache.c
    ../../src/htaccess_exec_header.c
    ../mock_lsiapi.cpp
)
target_include_directories(htaccess_fuzz_core PUBLIC ../../include ..)
target_compile_definitions(htaccess_fuzz_core PRIVATE MNAME=litehttpd_htaccess HTACCESS_UNIT_TEST)
target_compile_options(htaccess_fuzz_core PRIVATE ${FUZZ_CORE_FLAGS} -Wall -Wextra)
litehttpd_link_pcre2(htaccess_fuzz_core)
litehttpd_link_rust_core(htaccess_fuzz_core)
target_link_libraries(htaccess_fuzz_core crypt)

function(add_fuzz_target name seed_subdir asan_opts)
    add_executable(${name} ${name}.cpp)
    target_compile_options(${name} PRIVATE ${FUZZ_TARGET_FLAGS} -Wall -Wextra)
    target_compile_definitions(${name} PRIVATE HTACCESS_UNIT_TEST FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
    target_link_options(${name} PRIVATE ${FUZZ_TARGET_LINK})
    target_link_libraries(${name} PRIVATE htaccess_fuzz_core)

    set(_work_dir "${CMAKE_CURRENT_BINARY_DIR}/work-${name}")
    file(MAKE_DIRECTORY "${_work_dir}")
    add_test(
        NAME ${name}-smoke
        COMMAND ${name}
            -runs=2000
            -max_len=4096
            -timeout=5
            -artifact_prefix=${CMAKE_CURRENT_BINARY_DIR}/${name}-
            ${_work_dir}
            ${CMAKE_CURRENT_SOURCE_DIR}/${seed_subdir}
    )
    set_tests_properties(${name}-smoke PROPERTIES
        ENVIRONMENT "ASAN_OPTIONS=${asan_opts};UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1"
    )
endfunction()

add_fuzz_target(fuzz_parser corpus "detect_leaks=1")
add_fuzz_target(fuzz_redirect seeds/redirect "detect_leaks=1")
add_fuzz_target(fuzz_cidr seeds/cidr "detect_leaks=1")
add_fuzz_target(fuzz_rewrite_native seeds/rewrite_native "detect_leaks=1")
add_fuzz_target(fuzz_header seeds/header "detect_leaks=1")
# Rust std TLS/runtime allocations can trigger LSan false positives under libFuzzer.
add_fuzz_target(fuzz_rust_ffi seeds/rust_ffi "detect_leaks=0")
add_fuzz_target(fuzz_policysig seeds/policysig "detect_leaks=0")
add_fuzz_target(fuzz_aipolicy seeds/aipolicy "detect_leaks=0")
add_fuzz_target(fuzz_webbotauth seeds/webbotauth "detect_leaks=0")
