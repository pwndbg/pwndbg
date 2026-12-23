from __future__ import annotations

from collections.abc import Iterator

import pwndbg
import pwndbg.aglib.memory
import pwndbg.aglib.typeinfo
import pwndbg.dbg_mod


def container_of(ptr: int, typename: str, fieldname: str) -> pwndbg.dbg_mod.Value:
    obj_addr = int(ptr) - pwndbg.aglib.typeinfo.load(typename).offsetof(fieldname)
    return pwndbg.aglib.memory.get_typed_pointer(typename, obj_addr)


def for_each_entry(
    head: pwndbg.dbg_mod.Value, typename: str, field: str
) -> Iterator[pwndbg.dbg_mod.Value]:
    head_addr = int(head.address)
    addr = head["next"]
    addr_int = int(addr)

    if addr_int == head_addr:
        return

    entry_type = pwndbg.aglib.typeinfo.load(typename)
    if entry_type is None:
        raise pwndbg.dbg_mod.DebuggerError(f"Type '{typename}' not found")

    offset = entry_type.offsetof(field)
    if offset is None:
        raise pwndbg.dbg_mod.DebuggerError(f"Cannot determine offset of '{field}' in '{typename}'")

    while addr_int != head_addr:
        yield pwndbg.aglib.memory.get_typed_pointer(entry_type, addr_int - offset)
        addr = addr.dereference()["next"]
        addr_int = int(addr)


def swab(x: int) -> int:
    return int(
        ((x & 0x00000000000000FF) << 56)
        | ((x & 0x000000000000FF00) << 40)
        | ((x & 0x0000000000FF0000) << 24)
        | ((x & 0x00000000FF000000) << 8)
        | ((x & 0x000000FF00000000) >> 8)
        | ((x & 0x0000FF0000000000) >> 24)
        | ((x & 0x00FF000000000000) >> 40)
        | ((x & 0xFF00000000000000) >> 56)
    )


def _arr(x: pwndbg.dbg_mod.Value, n: int) -> pwndbg.dbg_mod.Value:
    """returns the nth element of type x, starting at address of x"""
    ptr = x.address.cast(x.type.pointer())
    return (ptr + n).dereference()


def memdesc_flag_or_int(val: pwndbg.dbg_mod.Value) -> int:
    """
    Return flag integer value from `val` which is either of type `unsigned long`
    or `memdesc_flags_t`.

    Use this to read `flags` variable of `struct slab` and `struct page`.
    """
    # Since kernel v6.18 the flag integer is tucked away in a struct.
    # (https://elixir.bootlin.com/linux/v6.18/source/include/linux/mm_types.h#L79)
    # (https://elixir.bootlin.com/linux/v6.18/source/mm/slab.h#L53)
    if val.type.has_field("f"):
        return int(val["f"])
    return int(val)


def _compound_head_field(page: pwndbg.dbg_mod.Value) -> int:
    # renamed from compound_head to compound_info in linux 7.x
    for name in ("compound_head", "compound_info"):
def _compound_head_field(page: pwndbg.dbg_mod.Value) -> int | None:
    # renamed from compound_head to compound_info in linux 7.x
    for name in ("compound_head", "compound_info"):
        try:
            value = int(page[name])
        except pwndbg.dbg_mod.DebuggerError:
            continue
        if value & 1:
            # Since kernel v7.1 this can be a mask instead of the head's address.
            # https://elixir.bootlin.com/linux/v7.3/source/include/linux/page-flags.h#L202
            # https://elixir.bootlin.com/linux/v7.3/source/arch/arm64/include/asm/memory.h#L51
            if name == "compound_info" and value >= 0xFFFFFFFFC0000000:
                return int(page.address) & value
            return value - 1
        return None
    raise pwndbg.dbg_mod.DebuggerError("struct page has no compound head field")


def compound_head(page: pwndbg.dbg_mod.Value) -> pwndbg.dbg_mod.Value:
    """returns the head page of compound pages"""
    assert page.type.code == pwndbg.dbg_mod.TypeCode.STRUCT and page.type.name_identifier == "page"
    # https://elixir.bootlin.com/linux/v6.2/source/include/linux/page-flags.h#L249
    head = _compound_head_field(page)
    if head is not None:
        return pwndbg.aglib.memory.get_typed_pointer_value(page.type, head)

    pg_headty = pwndbg.aglib.typeinfo.load("enum pageflags")
    assert pg_headty is not None, "Type 'enum pageflags' not found"
    pg_head = pg_headty.enum_member("PG_head")
    assert pg_head is not None, "Type 'enum pageflags' not found"

    # https://elixir.bootlin.com/linux/v6.2/source/include/linux/page-flags.h#L212
    if memdesc_flag_or_int(page["flags"]) & (1 << pg_head):
        next_page = _arr(page, 1)

        head = _compound_head_field(next_page)
        if head is not None:
            return pwndbg.aglib.memory.get_typed_pointer_value(page.type, head)

    return page
