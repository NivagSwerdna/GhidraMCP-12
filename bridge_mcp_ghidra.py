# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "requests>=2,<3",
#     "mcp>=1.2.0,<2",
# ]
# ///

import sys
import requests
import argparse
import logging
from urllib.parse import urljoin

from mcp.server.fastmcp import FastMCP

DEFAULT_GHIDRA_SERVER = "http://127.0.0.1:8080/"

logger = logging.getLogger(__name__)

mcp = FastMCP("ghidra-mcp")

# Initialize ghidra_server_url with default value
ghidra_server_url = DEFAULT_GHIDRA_SERVER

def safe_get(endpoint: str, params: dict = None) -> list:
    """
    Perform a GET request with optional query parameters.
    """
    if params is None:
        params = {}

    url = urljoin(ghidra_server_url, endpoint)

    try:
        response = requests.get(url, params=params, timeout=5)
        response.encoding = 'utf-8'
        if response.ok:
            return response.text.splitlines()
        else:
            return [f"Error {response.status_code}: {response.text.strip()}"]
    except Exception as e:
        return [f"Request failed: {str(e)}"]

def safe_post(endpoint: str, data: dict | str) -> str:
    try:
        url = urljoin(ghidra_server_url, endpoint)
        if isinstance(data, dict):
            response = requests.post(url, data=data, timeout=5)
        else:
            response = requests.post(url, data=data.encode("utf-8"), timeout=5)
        response.encoding = 'utf-8'
        if response.ok:
            return response.text.strip()
        else:
            return f"Error {response.status_code}: {response.text.strip()}"
    except Exception as e:
        return f"Request failed: {str(e)}"

@mcp.tool()
def list_methods(offset: int = 0, limit: int = 100) -> list:
    """
    List all function names in the program with pagination.
    """
    return safe_get("methods", {"offset": offset, "limit": limit})

@mcp.tool()
def list_classes(offset: int = 0, limit: int = 100) -> list:
    """
    List all namespace/class names in the program with pagination.
    """
    return safe_get("classes", {"offset": offset, "limit": limit})

@mcp.tool()
def decompile_function(name: str) -> str:
    """
    Decompile a specific function by name and return the decompiled C code.
    """
    return safe_post("decompile", name)

@mcp.tool()
def rename_function(old_name: str, new_name: str) -> str:
    """
    Rename a function by its current name to a new user-defined name.
    """
    return safe_post("renameFunction", {"oldName": old_name, "newName": new_name})

@mcp.tool()
def rename_data(address: str, new_name: str) -> str:
    """
    Rename a data label at the specified address.
    """
    return safe_post("renameData", {"address": address, "newName": new_name})

@mcp.tool()
def list_segments(offset: int = 0, limit: int = 100) -> list:
    """
    List all memory segments in the program with pagination.
    """
    return safe_get("segments", {"offset": offset, "limit": limit})

@mcp.tool()
def list_imports(offset: int = 0, limit: int = 100) -> list:
    """
    List imported symbols in the program with pagination.
    """
    return safe_get("imports", {"offset": offset, "limit": limit})

@mcp.tool()
def list_exports(offset: int = 0, limit: int = 100) -> list:
    """
    List exported functions/symbols with pagination.
    """
    return safe_get("exports", {"offset": offset, "limit": limit})

@mcp.tool()
def list_namespaces(offset: int = 0, limit: int = 100) -> list:
    """
    List all non-global namespaces in the program with pagination.
    """
    return safe_get("namespaces", {"offset": offset, "limit": limit})

@mcp.tool()
def list_data_items(offset: int = 0, limit: int = 100) -> list:
    """
    List defined data labels and their values with pagination.
    """
    return safe_get("data", {"offset": offset, "limit": limit})

@mcp.tool()
def search_functions_by_name(query: str, offset: int = 0, limit: int = 100) -> list:
    """
    Search for functions whose name contains the given substring.
    """
    if not query:
        return ["Error: query string is required"]
    return safe_get("searchFunctions", {"query": query, "offset": offset, "limit": limit})

@mcp.tool()
def rename_variable(function_name: str, old_name: str, new_name: str) -> str:
    """
    Rename a local variable within a function.
    """
    return safe_post("renameVariable", {
        "functionName": function_name,
        "oldName": old_name,
        "newName": new_name
    })

@mcp.tool()
def get_function_by_address(address: str) -> str:
    """
    Get a function by its address.
    """
    return "\n".join(safe_get("get_function_by_address", {"address": address}))

@mcp.tool()
def get_current_address() -> str:
    """
    Get the address currently selected by the user.
    """
    return "\n".join(safe_get("get_current_address"))

@mcp.tool()
def get_current_function() -> str:
    """
    Get the function currently selected by the user.
    """
    return "\n".join(safe_get("get_current_function"))

@mcp.tool()
def list_functions() -> list:
    """
    List all functions in the database.
    """
    return safe_get("list_functions")

@mcp.tool()
def decompile_function_by_address(address: str) -> str:
    """
    Decompile a function at the given address.
    """
    return "\n".join(safe_get("decompile_function", {"address": address}))

@mcp.tool()
def disassemble_function(address: str) -> list:
    """
    Get assembly code (address: instruction; comment) for a function.
    """
    return safe_get("disassemble_function", {"address": address})

@mcp.tool()
def set_decompiler_comment(address: str, comment: str) -> str:
    """
    Set a comment for a given address in the function pseudocode.
    """
    return safe_post("set_decompiler_comment", {"address": address, "comment": comment})

@mcp.tool()
def set_disassembly_comment(address: str, comment: str) -> str:
    """
    Set a comment for a given address in the function disassembly.
    """
    return safe_post("set_disassembly_comment", {"address": address, "comment": comment})

@mcp.tool()
def rename_function_by_address(function_address: str, new_name: str) -> str:
    """
    Rename a function by its address.
    """
    return safe_post("rename_function_by_address", {"function_address": function_address, "new_name": new_name})

@mcp.tool()
def set_function_prototype(function_address: str, prototype: str) -> str:
    """
    Set a function's prototype.
    """
    return safe_post("set_function_prototype", {"function_address": function_address, "prototype": prototype})

@mcp.tool()
def set_local_variable_type(function_address: str, variable_name: str, new_type: str) -> str:
    """
    Set a local variable's type.
    """
    return safe_post("set_local_variable_type", {"function_address": function_address, "variable_name": variable_name, "new_type": new_type})

@mcp.tool()
def get_xrefs_to(address: str, offset: int = 0, limit: int = 100) -> list:
    """
    Get all references to the specified address (xref to).
    
    Args:
        address: Target address in hex format (e.g. "0x1400010a0")
        offset: Pagination offset (default: 0)
        limit: Maximum number of references to return (default: 100)
        
    Returns:
        List of references to the specified address
    """
    return safe_get("xrefs_to", {"address": address, "offset": offset, "limit": limit})

@mcp.tool()
def get_xrefs_from(address: str, offset: int = 0, limit: int = 100) -> list:
    """
    Get all references from the specified address (xref from).
    
    Args:
        address: Source address in hex format (e.g. "0x1400010a0")
        offset: Pagination offset (default: 0)
        limit: Maximum number of references to return (default: 100)
        
    Returns:
        List of references from the specified address
    """
    return safe_get("xrefs_from", {"address": address, "offset": offset, "limit": limit})

@mcp.tool()
def get_function_xrefs(name: str, offset: int = 0, limit: int = 100) -> list:
    """
    Get all references to the specified function by name.
    
    Args:
        name: Function name to search for
        offset: Pagination offset (default: 0)
        limit: Maximum number of references to return (default: 100)
        
    Returns:
        List of references to the specified function
    """
    return safe_get("function_xrefs", {"name": name, "offset": offset, "limit": limit})

@mcp.tool()
def list_strings(offset: int = 0, limit: int = 2000, filter: str = None) -> list:
    """
    List all defined strings in the program with their addresses.
    
    Args:
        offset: Pagination offset (default: 0)
        limit: Maximum number of strings to return (default: 2000)
        filter: Optional filter to match within string content
        
    Returns:
        List of strings with their addresses
    """
    params = {"offset": offset, "limit": limit}
    if filter:
        params["filter"] = filter
    return safe_get("strings", params)

# ---------------------------------------------------------------------------
# Raw memory / label tools
# ---------------------------------------------------------------------------

@mcp.tool()
def read_bytes(address: str, length: int = 16) -> str:
    """
    Read raw bytes from any address, including overlay addresses like
    'UNIPAK_ROM2::618f'.  Returns a two-line response:
      address=<addr> label=<label> length=<n>
      XX XX XX XX ...  (space-separated uppercase hex bytes)

    Args:
        address: Ghidra address string, e.g. "618f" or "UNIPAK_ROM2::618f"
        length:  Number of bytes to read (1-4096, default 16)
    """
    return "\n".join(safe_get("read_bytes", {"address": address, "length": length}))

@mcp.tool()
def read_word(address: str) -> str:
    """
    Read a big-endian 16-bit word from the given address and resolve it as a
    pointer.  Essential for M6800 where all pointers are 2-byte big-endian.
    Returns:
      address=<addr>
      label=<label at addr, if any>
      word=0xNNNN (decimal)
      target_label=<label at target address, if any>

    Args:
        address: Ghidra address string, e.g. "UNIPAK_ROM2::6190"
    """
    return "\n".join(safe_get("read_word", {"address": address}))

@mcp.tool()
def get_label_at(address: str) -> str:
    """
    Get the symbol/label name(s) defined at a specific address.
    Returns:
      primary=<primary symbol name>
      space=<address space name>
      all=<symbol name>   (one line per symbol)

    Args:
        address: Ghidra address string, e.g. "UNIPAK_ROM2::618f"
    """
    return "\n".join(safe_get("get_label_at", {"address": address}))

@mcp.tool()
def list_labels_in_range(start: str, end: str) -> list:
    """
    List all symbols/labels within an address range (inclusive).
    Returns tab-separated address and name, one per line.
    Useful for surveying a data table without reading raw bytes.

    Args:
        start: Start address (inclusive), e.g. "UNIPAK_ROM2::618f"
        end:   End address   (inclusive), e.g. "UNIPAK_ROM2::633f"
    """
    return safe_get("list_labels_in_range", {"start": start, "end": end})

@mcp.tool()
def get_data_at(address: str) -> str:
    """
    Return Ghidra's typed data at a specific address: type, size, value, label.
    Returns:
      address=<addr>
      label=<label>
      type=<data type name>
      size=<bytes>
      value=<value representation>

    Args:
        address: Ghidra address string, e.g. "UNIPAK_ROM2::618f"
    """
    return "\n".join(safe_get("get_data_at", {"address": address}))

@mcp.tool()
def list_data_in_range(start: str, end: str, offset: int = 0, limit: int = 100) -> list:
    """
    List all defined data items within an address range (inclusive).
    Returns tab-separated columns: address, label, type, value — one per line.
    A focused alternative to list_data_items when you know the address range.

    Args:
        start:  Start address (inclusive)
        end:    End address   (inclusive)
        offset: Pagination offset (default 0)
        limit:  Max items to return (default 100)
    """
    return safe_get("list_data_in_range", {"start": start, "end": end,
                                           "offset": offset, "limit": limit})

# ---------------------------------------------------------------------------
# Disassembly tools
# ---------------------------------------------------------------------------

@mcp.tool()
def disassemble_range(start: str, end: str) -> list:
    """
    Disassemble a raw address range regardless of whether it contains a
    defined function.  Essential for M6800 code that Ghidra hasn't wrapped
    in a function, such as jump tables, trampolines, or inline data.
    Returns one instruction per line:
      <address>  <mnemonic operands>  ; comment

    Args:
        start: Start address, e.g. "UNIPAK_ROM2::618f"
        end:   End address,   e.g. "UNIPAK_ROM2::633b"
    """
    return safe_get("disassemble_range", {"start": start, "end": end})

# ---------------------------------------------------------------------------
# Pointer resolution
# ---------------------------------------------------------------------------

@mcp.tool()
def resolve_pointer(address: str) -> str:
    """
    Read the big-endian 16-bit pointer stored at an address and resolve it
    to a label.  One call replaces read_word + get_label_at when walking
    M6800 pointer tables.
    Returns:
      ptr_address=<addr>
      raw_bytes=XX XX
      target=0xNNNN
      target_address=<resolved address>
      target_label=<label at target, if any>

    Args:
        address: Address of the pointer field, e.g. "UNIPAK_ROM2::6190"
    """
    return "\n".join(safe_get("resolve_pointer", {"address": address}))

# ---------------------------------------------------------------------------
# Comment tools
# ---------------------------------------------------------------------------

@mcp.tool()
def get_comment_at(address: str) -> str:
    """
    Read all comment types at a given address.
    Returns:
      address=<addr>
      eol=<end-of-line comment>
      pre=<pre comment>
      plate=<plate comment>
      post=<post comment>
      repeatable=<repeatable comment>
    Empty string for any comment type that is not set.

    Args:
        address: Ghidra address string
    """
    return "\n".join(safe_get("get_comment_at", {"address": address}))

@mcp.tool()
def set_plate_comment(address: str, comment: str) -> str:
    """
    Set a plate comment at the given address.  Plate comments appear as a
    prominent banner block above the instruction in Ghidra's listing view,
    making them the right choice for documenting routine entry points.

    Args:
        address: Address of the routine entry point, e.g. "UNIPAK_ROM2::60b7"
        comment: Documentation text — may span multiple lines
    """
    return safe_post("set_plate_comment", {"address": address, "comment": comment})

# ---------------------------------------------------------------------------
# Search and entry points
# ---------------------------------------------------------------------------

@mcp.tool()
def search_bytes(hex: str, start: str = None, end: str = None, limit: int = 20) -> list:
    """
    Search for a byte pattern across program memory, with optional address
    range scoping.  hex may include spaces, e.g. "A1 6C 20" or "A16C20".
    Returns up to limit matches (default 20, max 200), one per line:
      <address>  <hex bytes>  [label if any]

    Args:
        hex:   Hex byte pattern to search for
        start: Optional start address to restrict search
        end:   Optional end address to restrict search
        limit: Maximum matches to return (default 20)
    """
    params = {"hex": hex, "limit": limit}
    if start:
        params["start"] = start
    if end:
        params["end"] = end
    return safe_get("search_bytes", params)

@mcp.tool()
def get_entry_points() -> list:
    """
    List all entry points and interrupt vectors defined in the program.
    On M6800 firmware this surfaces the reset/IRQ/NMI/SWI vectors immediately.
    Returns tab-separated address, name, and type — one per line.
    """
    return safe_get("get_entry_points")


# ---------------------------------------------------------------------------
# Sentinel-terminated table tools
# ---------------------------------------------------------------------------

@mcp.tool()
def read_until_byte(address: str, terminator: str = "00", max: int = 4096) -> str:
    """
    Read bytes from an address, advancing byte-by-byte, until the specified
    terminator byte is found (or the safety cap is reached).  The terminator
    byte is included in the returned data.

    This is the primary tool for reading any null-terminated or
    sentinel-terminated table without having to guess a buffer size first.

    Returns a two-line response:
      address=<addr>  label=<label>  length=<n>  terminated=<bool>  terminator_at=<addr>
      XX XX XX XX ...  (space-separated uppercase hex bytes)

    Args:
        address:    Ghidra address string, e.g. "UNIPAK_ROM2::618f"
        terminator: One-byte hex value that marks end-of-table, default "00"
        max:        Safety cap — stop after this many bytes even without a
                    terminator, 1–65536, default 4096
    """
    return "\n".join(safe_get("read_until_byte",
                              {"address": address, "terminator": terminator, "max": max}))


@mcp.tool()
def read_struct_array(address: str, stride: int = 4,
                      sentinel: str = "00", max: int = 512) -> str:
    """
    Read a sentinel-terminated array of fixed-size structs from memory and
    return each entry annotated with label information.

    The array ends when the first byte of the next entry equals the sentinel
    value.  For structs with stride >= 3, bytes [1..2] of each entry are
    automatically treated as a big-endian 16-bit address and resolved to a
    label (matching the UNIPAK_FAMILY_ENTRY layout: ID, ADDR_H, ADDR_L, FLAGS).

    Output format — one row per entry:
      [index]  entry_address  B0 B1 B2 B3  [LABEL_AT_B1B2]
    Followed by:
      # total=N  start=<addr>  next=<addr after last entry>

    Args:
        address:  Start address of the first entry, e.g. "UNIPAK_ROM2::618f"
        stride:   Size of each struct in bytes, 1–64, default 4
        sentinel: First-byte value marking end-of-table, default "00"
        max:      Maximum number of entries to parse, 1–4096, default 512
    """
    return "\n".join(safe_get("read_struct_array",
                              {"address": address, "stride": stride,
                               "sentinel": sentinel, "max": max}))


@mcp.tool()
def list_methods_in_range(start: str, end: str,
                          offset: int = 0, limit: int = 200) -> list:
    """
    List all functions whose entry points fall within [start, end] (inclusive).
    Useful for getting a quick inventory of routines in a ROM bank or segment
    without iterating the entire program.

    Returns tab-separated columns per line:
      entry_address  function_name  signature

    Args:
        start:  Start of address range (inclusive), e.g. "UNIPAK_ROM2::6000"
        end:    End of address range   (inclusive), e.g. "UNIPAK_ROM2::7fff"
        offset: Pagination offset (default 0)
        limit:  Maximum entries to return (default 200)
    """
    return safe_get("list_methods_in_range",
                    {"start": start, "end": end, "offset": offset, "limit": limit})


@mcp.tool()
def get_context_at(address: str, radius: int = 256) -> str:
    """
    Orientation snapshot at an address — call this FIRST before reading any
    bytes or disassembly.  Returns everything needed to understand where you
    are and what the natural boundaries of the surrounding region are:

      [address]         — the address itself, its primary label, address space
      [memory_block]    — block name, start, end, size, permissions
      [enclosing_function] — function containing the address, if any
      [prev_label]      — nearest labelled symbol strictly before the address
      [next_label]      — nearest labelled symbol strictly after the address
      [labels_in_radius] — all labels within ±radius bytes, sorted by address
      [prev_data]       — defined data item immediately before the address
      [next_data]       — defined data item immediately at or after the address
      [nearby_functions] — all functions with entry points within ±radius bytes

    This single call replaces the combination of:
      get_label_at + list_labels_in_range + list_methods_in_range +
      get_data_at + read_bytes(to find boundaries)

    Args:
        address: Ghidra address string, e.g. "UNIPAK_ROM2::618f"
        radius:  How many bytes before/after to scan, 1–65536, default 256
    """
    return "\n".join(safe_get("get_context_at", {"address": address, "radius": radius}))


# ---------------------------------------------------------------------------
# Data type introspection and creation
# ---------------------------------------------------------------------------

@mcp.tool()
def list_data_types(filter: str = None, offset: int = 0, limit: int = 100) -> list:
    """
    List all data types registered in the program's DataTypeManager.

    Each line:
      path=<full category path>  kind=<struct|union|enum|typedef|array|pointer|builtin>  size=<bytes>

    Use this before get_data_type or create_struct to discover what types
    already exist and what their exact path names are.

    Args:
        filter: Optional case-insensitive substring to match against type name
        offset: Pagination offset (default 0)
        limit:  Maximum types to return (default 100)
    """
    params: dict = {"offset": offset, "limit": limit}
    if filter:
        params["filter"] = filter
    return safe_get("list_data_types", params)


@mcp.tool()
def get_data_type(name: str) -> str:
    """
    Fully describe a named data type — fields, sizes, offsets, member values.

    For struct/union:  all fields with offset, name, type, byte size
    For enum:          all members with name and numeric value
    For typedef:       the underlying base type
    For array:         element type, count, and element size
    For pointer:       the pointed-to type

    Example output for a struct:
      name=UNIPAK_FAMILY_ENTRY
      path=/UNIPAK_FAMILY_ENTRY
      kind=struct
      size=4
      [fields]
      offset=0  name=family_id   type=uchar   size=1
      offset=1  name=entry_addr  type=ushort  size=2
      offset=3  name=flags       type=uchar   size=1

    Args:
        name: Data type name or path, e.g. "UNIPAK_FAMILY_ENTRY" or "/mytypes/ENTRY"
    """
    return "\n".join(safe_get("get_data_type", {"name": name}))


@mcp.tool()
def create_struct(name: str, fields: str, category: str = "/") -> str:
    """
    Create a new struct data type and register it in Ghidra's DataTypeManager.

    fields is a comma-separated list of   fieldname:typename:size
    where typename is any type known to Ghidra (uchar, ushort, uint, etc. or
    a previously created struct name).  size is only used for raw Undefined
    padding; for named types the size is taken from the type itself.

    Example:
      name="UNIPAK_FAMILY_ENTRY"
      fields="family_id:uchar:1,entry_addr:ushort:2,flags:uchar:1"

    Response confirms each field's resolved offset and size:
      Created struct UNIPAK_FAMILY_ENTRY  size=4  path=/UNIPAK_FAMILY_ENTRY
      field[0] offset=0  family_id   uchar   1
      field[1] offset=1  entry_addr  ushort  2
      field[2] offset=3  flags       uchar   1

    After creating a struct, use apply_data_type_at to stamp it onto addresses
    in the listing.

    Args:
        name:     Name for the new struct
        fields:   Comma-separated field specs:  fieldname:typename[:size]
        category: DataTypeManager category path, default "/"
    """
    return safe_post("create_struct",
                     {"name": name, "fields": fields, "category": category})


@mcp.tool()
def apply_data_type_at(address: str, type_name: str) -> str:
    """
    Stamp a named data type onto an address in Ghidra's listing view.

    This is the equivalent of right-clicking an address in the listing and
    choosing Data → <type>.  After this call, Ghidra renders the raw bytes
    as a structured type with named fields rather than as individual hex bytes.

    Typical workflow for a new table structure:
      1. create_struct(...)              — define the type once
      2. apply_data_type_at(addr, name)  — stamp it at each entry address

    Args:
        address:   Target address, e.g. "UNIPAK_ROM2::618f"
        type_name: Name of an existing type in the DataTypeManager,
                   e.g. "UNIPAK_FAMILY_ENTRY"
    """
    return safe_post("apply_data_type_at",
                     {"address": address, "type_name": type_name})


# ---------------------------------------------------------------------------
# Bulk annotation and instruction-level tools
# ---------------------------------------------------------------------------

@mcp.tool()
def set_comments_bulk(entries: list) -> str:
    """
    Write EOL comments at multiple addresses in a single Ghidra transaction.
    Far more efficient than calling set_disassembly_comment in a loop —
    use this whenever annotating more than one or two sites.

    entries is a list of dicts, each with "address" and "comment":
      [
        {"address": "UNIPAK_ROM2::618f", "comment": "SWI $05 — read_byte"},
        {"address": "UNIPAK_ROM2::6193", "comment": "SWI $06 — write_byte"},
        ...
      ]

    Response: one result line per entry (OK or FAIL), followed by a summary:
      OK   UNIPAK_ROM2::618f
      OK   UNIPAK_ROM2::6193
      FAIL UNIPAK_ROM2::xxxx  <reason>
      ---
      total=N  ok=N  fail=N

    Typical workflow for SWI annotation:
      sites = find_instruction("SWI", start="UNIPAK_ROM2::6000", end="UNIPAK_ROM2::7fff")
      # build entries list from sites + SWI dispatch table lookup
      set_comments_bulk(entries)

    Args:
        entries: List of {"address": str, "comment": str} dicts
    """
    import json
    return safe_post("set_comments_bulk", json.dumps(entries))


@mcp.tool()
def find_instruction(mnemonic: str, start: str = None, end: str = None,
                     limit: int = 500) -> list:
    """
    Find every instruction with a given mnemonic within an optional address
    range.  Returns one tab-separated line per match:

      address  instruction_text  next_byte_hex  existing_eol_comment

    next_byte_hex is the raw byte immediately following the instruction.
    On M6800, SWI is always a single-byte opcode ($3F), so next_byte_hex
    is the software interrupt number — exactly what you need to look up
    the SWI dispatch table and build the comment string.

    existing_eol_comment is empty if no comment is currently set, which
    makes it easy to skip already-annotated sites.

    Example — find all SWI calls in one ROM bank:
      find_instruction("SWI", start="UNIPAK_ROM2::6000", end="UNIPAK_ROM2::7fff")

    Example — find all inter-ROM thunk entries:
      find_instruction("JMP", start="UNIPAK_ROM2::6000", end="UNIPAK_ROM2::7fff")

    Args:
        mnemonic: Instruction mnemonic, case-insensitive, e.g. "SWI", "JMP", "JSR"
        start:    Optional start address to restrict search
        end:      Optional end address to restrict search
        limit:    Maximum results to return (default 500, max 5000)
    """
    params: dict = {"mnemonic": mnemonic, "limit": limit}
    if start:
        params["start"] = start
    if end:
        params["end"] = end
    return safe_get("find_instruction", params)


@mcp.tool()
def get_instruction_at(address: str) -> str:
    """
    Read a single instruction at the given address and return full detail:

      address=UNIPAK_ROM2::618f
      mnemonic=SWI
      operands=
      length=1
      raw_bytes=3F
      next_byte=05
      fall_through=UNIPAK_ROM2::6191
      branch_target=(none)
      flow_type=CALL_TERMINATOR
      eol_comment=

    next_byte is the raw byte immediately after the instruction — the SWI
    operand on M6800.

    branch_target is the resolved destination for branch/jump/call
    instructions, with label name appended if one exists, e.g.:
      UNIPAK_ROM2::75CA  [ALGO_BLOCK_HEADER_UNIPAK_ROM2__75ca]

    Use this for thunk analysis: a single call tells you the instruction,
    its target, the existing comment, and the raw encoding — everything
    needed to decide whether and how to annotate.

    Args:
        address: Ghidra address string, e.g. "UNIPAK_ROM2::618f"
    """
    return "\n".join(safe_get("get_instruction_at", {"address": address}))


def main():
    parser = argparse.ArgumentParser(description="MCP server for Ghidra")
    parser.add_argument("--ghidra-server", type=str, default=DEFAULT_GHIDRA_SERVER,
                        help=f"Ghidra server URL, default: {DEFAULT_GHIDRA_SERVER}")
    parser.add_argument("--mcp-host", type=str, default="127.0.0.1",
                        help="Host to run MCP server on (only used for sse), default: 127.0.0.1")
    parser.add_argument("--mcp-port", type=int,
                        help="Port to run MCP server on (only used for sse), default: 8081")
    parser.add_argument("--transport", type=str, default="stdio", choices=["stdio", "sse"],
                        help="Transport protocol for MCP, default: stdio")
    args = parser.parse_args()

    # Use the global variable to ensure it's properly updated
    global ghidra_server_url
    if args.ghidra_server:
        ghidra_server_url = args.ghidra_server

    if args.transport == "sse":
        try:
            # Set up logging
            log_level = logging.INFO
            logging.basicConfig(level=log_level)
            logging.getLogger().setLevel(log_level)

            # Configure MCP settings
            mcp.settings.log_level = "INFO"
            if args.mcp_host:
                mcp.settings.host = args.mcp_host
            else:
                mcp.settings.host = "127.0.0.1"

            if args.mcp_port:
                mcp.settings.port = args.mcp_port
            else:
                mcp.settings.port = 8081

            logger.info(f"Connecting to Ghidra server at {ghidra_server_url}")
            logger.info(f"Starting MCP server on http://{mcp.settings.host}:{mcp.settings.port}/sse")
            logger.info(f"Using transport: {args.transport}")

            mcp.run(transport="sse")
        except KeyboardInterrupt:
            logger.info("Server stopped by user")
    else:
        mcp.run()

if __name__ == "__main__":
    main()