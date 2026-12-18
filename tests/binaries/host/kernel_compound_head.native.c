#include <stdint.h>

enum pageflags { PG_head = 1 };
enum pageflags keep_pageflags = PG_head;

/* A minimal page descriptor for exercising tagged compound-head addresses. */
struct page {
    union {
        uintptr_t compound_head;
        uintptr_t flags;
    };
};

struct page pages[5];

void break_here(void) {}

int main(void) {
    pages[0].flags = 1 << PG_head;
    pages[1].compound_head = (uintptr_t)&pages[0] | 1;
    pages[2].flags = 1 << PG_head;
    pages[3].compound_head = (uintptr_t)&pages[0] | 1;
    break_here();
    return 0;
}
