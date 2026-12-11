#include <asm/ldt.h>
#include <stdint.h>
#include <sys/syscall.h>
#include <unistd.h>

uint32_t fs_data;
void *gs_base;
long setup_result;

void break_here(void) {}

int main(void) {
    struct user_desc desc = {
        .entry_number = (unsigned int)-1,
        .base_addr = (uintptr_t)&fs_data,
        .limit = 0xfffff,
        .seg_32bit = 1,
        .limit_in_pages = 1,
        .useable = 1,
    };
    unsigned short saved_fs;
    asm volatile("movw %%fs, %0" : "=rm"(saved_fs));

    setup_result = syscall(SYS_set_thread_area, &desc);
    if (setup_result != 0) {
        break_here();
        return 1;
    }

    unsigned short selector = (desc.entry_number << 3) | 3;
    asm volatile("movw %0, %%fs" : : "rm"(selector));
    // Keep libc's GS unchanged; its first TLS word points back to the TLS base.
    asm volatile("movl %%gs:0, %0" : "=r"(gs_base));
    break_here();

    selector = 0;
    asm volatile("movw %0, %%fs" : : "rm"(selector));
    break_here();

    asm volatile("movw %0, %%fs" : : "rm"(saved_fs));
    return 0;
}
