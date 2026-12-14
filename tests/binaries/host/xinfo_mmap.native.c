// This binary is there to test `xinfo` on mappings that are not ELF objects.
//
// The path of a non-ELF file is taken from argv[1], mapped into memory and the
// address of the mapping is stored in `mapped_file`, so a test can run
// `xinfo <mapped_file>` while stopped in `break_here`.

#include <fcntl.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

void *mapped_file = NULL;
size_t mapped_file_size = 0;

void break_here(void) {}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <file>\n", argv[0]);
        return 1;
    }

    int fd = open(argv[1], O_RDONLY);
    if (fd < 0) {
        perror("open");
        return 1;
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        perror("fstat");
        return 1;
    }

    mapped_file_size = (size_t)st.st_size;
    mapped_file = mmap(NULL, mapped_file_size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (mapped_file == MAP_FAILED) {
        perror("mmap");
        return 1;
    }

    break_here();

    return 0;
}
