/**
 * fuzz_parser.cpp — Fuzzing harness for htaccess_parse()
 *
 * Build with CMake + Clang libFuzzer:
 *   cmake -B build-fuzz -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ \
 *         -DBUILD_FUZZING=ON -DBUILD_TESTING=OFF
 *   cmake --build build-fuzz --target fuzz_parser
 */

#ifdef HTACCESS_UNIT_TEST
#include "../mock_lsiapi.h"
#endif

extern "C" {
#include "htaccess_directive.h"
#include "htaccess_parser.h"
}

#include <cstdint>
#include <cstdlib>
#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Null-terminate the input */
    char *buf = (char *)malloc(size + 1);
    if (!buf)
        return 0;
    if (size > 0)
        memcpy(buf, data, size);
    buf[size] = '\0';

    /* Parse and free — should never crash or leak */
    htaccess_directive_t *dirs = htaccess_parse(buf, size, "<fuzz>");
    if (dirs)
        htaccess_directives_free(dirs);

    free(buf);
#ifdef HTACCESS_UNIT_TEST
    mock_lsiapi::reset_global_state();
#endif
    return 0;
}

/* Standalone mode for AFL or manual testing */
#ifndef __AFL_FUZZ_TESTCASE_LEN
#ifndef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
#include <stdio.h>
int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <input_file>\n", argv[0]);
        return 1;
    }
    FILE *f = fopen(argv[1], "rb");
    if (!f) {
        perror("fopen");
        return 1;
    }
    fseek(f, 0, SEEK_END);
    long len = ftell(f);
    if (len < 0) {
        fclose(f);
        return 1;
    }
    fseek(f, 0, SEEK_SET);
    uint8_t *buf = (uint8_t *)malloc((size_t)len);
    if (!buf) {
        fclose(f);
        return 1;
    }
    size_t nread = fread(buf, 1, (size_t)len, f);
    fclose(f);
    LLVMFuzzerTestOneInput(buf, nread);
    free(buf);
    printf("OK: %s (%ld bytes)\n", argv[1], len);
    return 0;
}
#endif
#endif
