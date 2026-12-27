"""
Looking up addresses for function names / symbols, and
vice-versa.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

import gdb

import pwndbg.lib.cache
from pwndbg.gdblib import gdb_version

# Symbol lookup only throws exceptions on errors, not if it failed to
# look up a symbol. We want to raise these errors so we can handle them
# properly, but there are some we haven't figured out how to fix yet, so
# we ignore those here
skipped_exceptions = (
    # This exception is being thrown by the Go typeinfo tests, we should
    # investigate why this is happening and see if we can explicitly check
    # for it with `gdb.selected_frame()`
    "No frame selected",
    # If we try to look up a TLS variable when there is no TLS, this
    # exception occurs. Ideally we should come up with a way to check for
    # this case before calling `gdb.lookup_symbol`
    "Cannot find thread-local",
)


def resolve_addr(address: int) -> str:
    """
    Retrieve the name for the symbol located at `address`
    Empty string if no symbol
    """
    # We could rewrite this function with gdb.Value+cast:
    # Or with `maint print msymbols`
    #
    # In [17]: hex(gdb.parse_and_eval('&\'malloc\''))
    # Out[17]: '0xf8f7b18065d0'
    #
    # In [18]: str(gdb.Value(0xf8f7b18065d0).cast(gdb.lookup_type("void").pointer()))
    # Out[18]: '0xf8f7b18065d0 <__GI___libc_malloc>'
    #
    # pwndbg> info symbol 0xf8f7b18065d0
    # malloc in section .text of /lib/aarch64-linux-gnu/libc.so.6
    #
    # In [19]: str(gdb.Value(0xf8f7b18065d0+0x15).cast(gdb.lookup_type("void").pointer()))
    # Out[20]: '0xf8f7b18065e5 <__GI___libc_malloc+21>'

    # Note: we do not return "" on `address < pwndbg.aglib.memory.MMAP_MIN_ADDR`
    # because this may be used to find out the symbol name on PIE binaries that weren't started yet
    # and then their symbol addresses can be found by GDB on their (non-rebased) offsets

    # Fast path: GDB's `info symbol` returns 'Numeric constant too large' here
    if address >= ((1 << 64) - 1):
        return ""

    # This sucks, but there's not a GDB API for this.
    # Workaround for a bug with Rust language, see #2094
    try:
        result = gdb.execute(f"info symbol 0x{address:x}", to_string=True, from_tty=False)
    except gdb.error:
        return ""

    if result.startswith("No symbol"):
        return ""

    # If there are newlines, which means that there are multiple symbols for the address
    # then use the first one (see also #1610)
    result = result[: result.index("\n")]

    # See https://sourceware.org/git/?p=binutils-gdb.git;a=blob;hb=d1702fea87aa62dff7de465464097dba63cc8c0f;f=gdb/printcmd.c#l1594 (lines 1594–1624)
    # The most often encountered formats looks like this:
    #   "main in section .text of /bin/bash"
    #   "main + 3 in section .text of /bin/bash"
    #   "system + 1 in section .text of /lib/x86_64-linux-gnu/libc.so.6"
    #   "No symbol matches system-1"
    # But there are some others that we have to account for as well
    if " in section " in result:
        loc_string, _ = result.split(" in section ")
    elif " in load address range of " in result:
        loc_string, _ = result.split(" in load address range of ")
    elif " overlay section " in result:
        result, _ = result.split(" overlay section ")
        loc_string, _ = result.split(" in ")
    else:
        loc_string = ""

    # If there is 'main + 87' we want to replace it with 'main+87' etc.
    return loc_string.replace(" + ", "+")


def _global_static_symbol_to_address(
    obj: gdb.Objfile | None, name: str, domain: Domain
) -> gdb.Value | None:
    try:
        # gdb.lookup_static_symbol Search order:
        # - global static in your module
        # - global static in other module
        symbol_obj = (obj or gdb).lookup_static_symbol(name, domain=DOMAIN_MAPPING[domain])
        if symbol_obj and domain.validate(symbol_obj):
            if _is_unresolved_outside_objfile(obj, symbol_obj, name, domain):
                return None
            return symbol_obj.value().address
    except gdb.error:
        pass
    return None


def _global_exported_symbol_to_address(
    obj: gdb.Objfile | None, name: str, domain: Domain
) -> gdb.Value | None:
    try:
        # gdb.lookup_global_symbol Search order:
        # - global in your module
        # - global in other module
        symbol_obj = (obj or gdb).lookup_global_symbol(name, domain=DOMAIN_MAPPING[domain])
        if symbol_obj and domain.validate(symbol_obj):
            if _is_unresolved_outside_objfile(obj, symbol_obj, name, domain):
                return None
            return symbol_obj.value().address
    except gdb.error:
        pass
    return None


def _frame_any_symbol_to_address(name: str, domain: Domain) -> gdb.Value | None:
    try:
        # gdb.lookup_symbol Search order:
        # - local scope
        # - global in your module
        # - global static in your module
        # - global in other module
        # - global static in other module
        symbol_obj, _ = gdb.lookup_symbol(name, domain=DOMAIN_MAPPING[domain])
        if symbol_obj and domain.validate(symbol_obj):
            if symbol_obj.needs_frame:
                return symbol_obj.value(gdb.selected_frame()).address
            return symbol_obj.value().address
    except gdb.error as e:
        if all(x not in str(e) for x in skipped_exceptions):
            raise e
    return None


def _fallback_any_symbol_to_address(name: str, global_only: bool = False) -> gdb.Value | None:
    try:
        # Unfortunately, `gdb.lookup_symbol` does not seem to handle all
        # symbols, so we need to fallback to using `gdb.parse_and_eval`. See
        # https://sourceware.org/pipermail/gdb/2022-October/050362.html
        # (We tried parsing the output of the `info address` before, but there were some issues. See #1628 and #1666)
        if "\\" in name:
            # Is it possible that happens? Probably not, but just in case
            raise ValueError(f"Symbol {name!r} contains a backslash")
        sanitized_symbol_name = name.replace("'", "\\'")

        # gdb.parse_and_eval Search order:
        # - local scope
        # - global in your module
        # - global static in your module
        # - global in other module
        # - global static in other module

        # global_context is only supported in GDB14+
        if gdb_version[0] >= 14:
            return gdb.parse_and_eval(f"&'{sanitized_symbol_name}'", global_context=global_only)  # type: ignore[call-arg]

        # We use single quotes because this is the intended way in GDB to escape symbol names with
        # spaces and weird characters (e.g. demangled C++ symbol names) (note that double quotes do
        # not mean the same thing, they represent a string rather than a symbol).
        # We use & because otherwise we get an error for data symbols with no debug info, e.g.:
        #   pwndbg> pi gdb.parse_and_eval("'stdout'")
        #   gdb.error: 'stdout' has unknown type; cast it to its declared type
        #   pwndbg> pi gdb.parse_and_eval("&'stdout'")
        #   <gdb.Value object at 0x7f950708e7b0>
        return gdb.parse_and_eval(f"&'{sanitized_symbol_name}'")
    except gdb.error:
        return None


class Domain(Enum):
    ANY = 1
    VARIABLE = 2
    FUNCTION = 3

    def validate(self, sym: gdb.Symbol) -> bool:
        if self == Domain.FUNCTION and gdb_version[0] < 15:
            return sym.is_function

        if self == Domain.VARIABLE:
            # For 'VARIABLE' we need manually filter out
            # We have to check for `is_function`, because TLS variables will return False in `is_variable`
            if sym.is_function:
                return False
        return True


# SYMBOL_FUNCTION_DOMAIN is supported since GDB15+
if gdb_version[0] < 15:
    gdb.SYMBOL_FUNCTION_DOMAIN = gdb.SYMBOL_VAR_DOMAIN  # type: ignore[attr-defined]

DOMAIN_MAPPING = {
    # Gdb supported types:
    # https://sourceware.org/git/?p=binutils-gdb.git&a=blob&hb=e998ba604f8b1498c8ad43f2c19fee097b6131ef&f=gdb%2Fsym-domains.def
    Domain.ANY: gdb.SYMBOL_VAR_DOMAIN,
    # gdb.SYMBOL_VAR_DOMAIN search (due to historical reasons in GDB) includes:
    # - variables
    # - function names
    # - typedef names (!sic, this is not symbol)
    # - enum type values (!sic, this is not symbol)
    # Note: This queries SYMBOL_VAR_DOMAIN, SYMBOL_TYPE_DOMAIN, and SYMBOL_FUNCTION_DOMAIN.
    Domain.VARIABLE: gdb.SYMBOL_VAR_DOMAIN,
    # Specifically for variables. Requires manual filtering to exclude other types.
    Domain.FUNCTION: gdb.SYMBOL_FUNCTION_DOMAIN,  # type: ignore[attr-defined]
    # Specifically for functions.
}

order_prefs = {
    True: (_global_static_symbol_to_address, _global_exported_symbol_to_address),
    False: (_global_exported_symbol_to_address, _global_static_symbol_to_address),
}


_MSYM_LINE_RE = re.compile(r"^\[ *\d+\] (?P<kind>\S) (?P<addr>0x[0-9a-fA-F]+) (?P<body>.+)$")
_MSYM_FUNCTION_KINDS = frozenset(("T", "t", "i"))
_MSYM_VARIABLE_KINDS = frozenset(("D", "d", "B", "b", "A"))
_MSYM_VALID_KINDS = _MSYM_FUNCTION_KINDS | _MSYM_VARIABLE_KINDS
_MSYM_STATIC_KINDS = frozenset(("t", "d", "b"))
_TLS_SECTIONS = frozenset((".tbss", ".tdata"))
_MANGLED_NAME_RE = re.compile(r"^(?:_Z|__Z|_R|_D\d)")
_INFO_ADDR_NODEBUG_RE = re.compile(r"is at (0x[0-9a-fA-F]+) in a file compiled without debugging")
_SOURCE_FILE_SUFFIXES = frozenset(
    (".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".o", ".s", ".S", ".rs", ".go", ".zig")
)


@dataclass(frozen=True, slots=True)
class _MinimalSymbol:
    addr: int
    kind: str
    section: str

    @property
    def is_static(self) -> bool:
        return self.kind in _MSYM_STATIC_KINDS

    @property
    def is_tls(self) -> bool:
        return self.section in _TLS_SECTIONS

    def matches_domain(self, domain: Domain) -> bool:
        if domain == Domain.FUNCTION:
            return self.kind in _MSYM_FUNCTION_KINDS
        if domain == Domain.VARIABLE:
            return self.kind in _MSYM_VARIABLE_KINDS
        return True


def _objfile_filenames(objfile: gdb.Objfile) -> tuple[str, ...]:
    names: list[str] = []
    if objfile.filename:
        names.append(objfile.filename)
    for obj in gdb.selected_inferior().progspace.objfiles():
        if obj.owner == objfile and obj.filename and obj.filename not in names:
            names.append(obj.filename)
    return tuple(names)


def _parse_msymbols_output(
    output: str, expected_filename: str, symbols: dict[str, list[_MinimalSymbol]]
) -> None:
    expected_header = f"Object file {expected_filename}:"
    in_expected = False
    for line in output.splitlines():
        if line.startswith("Object file ") and line.endswith(":"):
            in_expected = line == expected_header
            continue
        if not in_expected or not line.startswith("["):
            continue
        match = _MSYM_LINE_RE.match(line)
        if match is None:
            continue
        kind = match.group("kind")
        if kind not in _MSYM_VALID_KINDS:
            continue

        addr = int(match.group("addr"), 16)
        if kind == "A" and addr == 0:
            continue

        body = match.group("body")
        head, sep, tail = body.partition("  ")
        if " section " in head:
            linkage_name, section = head.rsplit(" section ", 1)
        else:
            linkage_name, section = head, ""

        demangled_name: str | None = None
        if sep:
            if "  " in tail:
                demangled_name = tail.rsplit("  ", 1)[0]
            elif (
                tail
                and _MANGLED_NAME_RE.match(linkage_name) is not None
                and Path(tail).suffix not in _SOURCE_FILE_SUFFIXES
            ):
                demangled_name = tail

        entry = _MinimalSymbol(addr, kind, section)
        for key in (linkage_name, demangled_name):
            if not key:
                continue
            bucket = symbols.setdefault(key, [])
            if entry not in bucket:
                bucket.append(entry)


@pwndbg.lib.cache.cache_until("start", "objfile", "exit")
def _objfile_msymbols(
    inferior_num: int, filenames: tuple[str, ...]
) -> dict[str, tuple[_MinimalSymbol, ...]]:
    symbols: dict[str, list[_MinimalSymbol]] = {}
    for filename in filenames:
        escaped = filename.replace("\\", "\\\\").replace('"', '\\"')
        try:
            output = gdb.execute(
                f'maint print msymbols -objfile "{escaped}"',
                to_string=True,
                from_tty=False,
            )
        except gdb.error:
            continue
        _parse_msymbols_output(output, filename, symbols)
    return {name: tuple(entries) for name, entries in symbols.items()}


def _lookup_minimal_symbols(
    objfile: gdb.Objfile, name: str, domain: Domain
) -> list[_MinimalSymbol]:
    msyms = _objfile_msymbols(gdb.selected_inferior().num, _objfile_filenames(objfile))
    candidates = msyms.get(name)
    if not candidates:
        return []
    return [sym for sym in candidates if sym.matches_domain(domain)]


def _is_unresolved_outside_objfile(
    obj: gdb.Objfile | None, symbol_obj: gdb.Symbol, name: str, domain: Domain
) -> bool:
    if obj is None or symbol_obj.addr_class != gdb.SYMBOL_LOC_UNRESOLVED:
        return False
    if _lookup_minimal_symbols(obj, name, domain):
        return False
    linkage_name = symbol_obj.linkage_name
    return not (
        linkage_name and linkage_name != name and _lookup_minimal_symbols(obj, linkage_name, domain)
    )


def _tls_fallback_matches_objfile(
    objfile: gdb.Objfile, name: str, domain: Domain, expected_addr: int
) -> bool:
    for lookup in (gdb.lookup_global_symbol, gdb.lookup_static_symbol):
        try:
            sym = lookup(name, domain=DOMAIN_MAPPING[domain])
        except gdb.error:
            continue
        if (
            sym is not None
            and sym.addr_class != gdb.SYMBOL_LOC_UNRESOLVED
            and sym.symtab is not None
            and objfile not in (sym.symtab.objfile, sym.symtab.objfile.owner)
        ):
            return False

    if "\n" in name or "\r" in name:
        return True

    try:
        info = gdb.execute(f"info address {name}", to_string=True, from_tty=False)
    except gdb.error:
        return True

    match = _INFO_ADDR_NODEBUG_RE.search(info)
    return not (match is not None and int(match.group(1), 16) != expected_addr)


def _lookup_minimal_symbol(
    objfile: gdb.Objfile,
    name: str,
    *,
    prefer_static: bool,
    domain: Domain,
) -> gdb.Value | None:
    matching = _lookup_minimal_symbols(objfile, name, domain)
    if not matching:
        return None

    matching.sort(key=lambda sym: (sym.is_static != prefer_static, sym.kind == "i"))
    best = matching[0]

    if best.is_tls:
        if not _tls_fallback_matches_objfile(objfile, name, domain, best.addr):
            return None
        return _fallback_any_symbol_to_address(name, global_only=True)

    val = _fallback_any_symbol_to_address(name, global_only=True)
    if val is not None:
        try:
            if int(val) == best.addr:
                return val
        except gdb.error:
            pass

    return gdb.Value(best.addr).cast(gdb.lookup_type("void").pointer())


def lookup_symbol(
    name: str,
    *,
    prefer_static: bool = False,
    domain: Domain = Domain.ANY,
    objfile_endswith: str | None = None,
) -> gdb.Value | None:
    """
    Get the address for `symbol`
    """

    objfile: gdb.Objfile | None = None
    if objfile_endswith is not None:
        for obj in gdb.selected_inferior().progspace.objfiles():
            if obj.owner is not None or not obj.filename:
                continue
            # FIXME: Workaround for #3641
            if obj.filename.endswith(objfile_endswith) or str(
                Path(obj.filename).resolve()
            ).endswith(objfile_endswith):
                objfile = obj
                break
        if objfile is None:
            raise gdb.error(f"Objfile '{objfile_endswith}' not found")

    for func in order_prefs[prefer_static]:
        if (val := func(objfile, name, domain)) is not None:
            return val

    if objfile is not None:
        return _lookup_minimal_symbol(
            objfile,
            name,
            prefer_static=prefer_static,
            domain=domain,
        )

    # FIXME: Due to a bug in GDB, some symbols (e.g., malloc / __GI___libc_malloc)
    #   may return WRONG-ADDRESS when queried.
    #   For more details, see: https://github.com/pwndbg/pwndbg/issues/2613
    #   Can be fixed by using GdbMinimalSymbols: `maint print msymbols`
    return _fallback_any_symbol_to_address(name, global_only=True)


def lookup_frame_symbol(
    name: str,
    *,
    domain: Domain = Domain.ANY,
) -> gdb.Value | None:
    """
    Get the address for local `symbol` from frame, in most time you don't need it
    """

    if (val := _frame_any_symbol_to_address(name, domain)) is not None:
        return val

    # fallback, because of bug in gdb for some symbols eg: malloc / __GI___libc_malloc
    return _fallback_any_symbol_to_address(name, global_only=False)
