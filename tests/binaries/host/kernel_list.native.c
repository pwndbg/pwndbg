struct list_head {
    struct list_head *next;
    struct list_head *prev;
};

struct entry_zero {
    struct list_head link;
    int value;
};

struct entry_offset {
    int value;
    struct list_head link;
};

struct list_head zero_head = {&zero_head, &zero_head};
struct list_head offset_head = {&offset_head, &offset_head};
struct list_head empty_head = {&empty_head, &empty_head};
struct entry_zero zero_entries[3];
struct entry_offset offset_entries[3];

static void append(struct list_head *head, struct list_head *node) {
    node->prev = head->prev;
    node->next = head;
    head->prev->next = node;
    head->prev = node;
}

void break_here(void) {}

int main(void) {
    for (int i = 0; i < 3; i++) {
        zero_entries[i].value = offset_entries[i].value = 11 * (i + 1);
        append(&zero_head, &zero_entries[i].link);
        append(&offset_head, &offset_entries[i].link);
    }
    break_here();
    return 0;
}
