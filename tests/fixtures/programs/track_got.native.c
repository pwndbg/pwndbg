#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void break_here() {};

int main(int argc, char const* argv[]) {
    break_here();

    for (int i = 0; i < 3; i++) {
#if defined(__aarch64__) && defined(__GLIBC__)
        // On AArch64 glibc, puts calls strlen directly. rawmemchr calls memchr
        // through an anonymous IRELATIVE slot for a nonzero search byte.
        puts(rawmemchr("Hello World", 'H'));
#else
        puts("Hello World");
#endif
    }

    break_here();

    srand(1);
    srand(2);

    break_here();

    return 0;
}
