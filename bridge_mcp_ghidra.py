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
import json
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

# =========================================================================
# EXISTING TOOLS (kept from original)
# =========================================================================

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
    return "\n".join(safe_get("decompile_function_by_address", {"address": address}))

@mcp.tool()
def disassemble_function_by_address(address: str) -> list:
    """
    Get assembly code (address: instruction; comment) for a function at the given address.
    """
    return safe_get("disassemble_function_by_address", {"address": address})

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
    """
    return safe_get("xrefs_to", {"address": address, "offset": offset, "limit": limit})

@mcp.tool()
def get_xrefs_from(address: str, offset: int = 0, limit: int = 100) -> list:
    """
    Get all references from the specified address (xref from).
    """
    return safe_get("xrefs_from", {"address": address, "offset": offset, "limit": limit})

@mcp.tool()
def get_function_xrefs(name: str, offset: int = 0, limit: int = 100) -> list:
    """
    Get all references to the specified function by name.
    """
    return safe_get("function_xrefs", {"name": name, "offset": offset, "limit": limit})

@mcp.tool()
def list_strings(offset: int = 0, limit: int = 2000, filter: str = None) -> list:
    """
    List all defined strings in the program with their addresses.
    """
    params = {"offset": offset, "limit": limit}
    if filter:
        params["filter"] = filter
    return safe_get("strings", params)

# Raw memory / label tools
@mcp.tool()
def read_bytes(address: str, length: int = 16) -> str:
    """
    Read raw bytes from any address, including overlay addresses like
    'UNIPAK_ROM2::618f'.  Returns a two-line response.
    """
    return "\n".join(safe_get("read_bytes", {"address": address, "length": length}))

@mcp.tool()
def read_word(address: str) -> str:
    """
    Read a big-endian 16-bit word from the given address and resolve it as a
    pointer. Essential for M6800 where all pointers are 2-byte big-endian.
    """
    return "\n".join(safe_get("read_word", {"address": address}))

@mcp.tool()
def get_label_at(address: str) -> str:
    """
    Get the symbol/label name(s) defined at a specific address.
    """
    return "\n".join(safe_get("get_label_at", {"address": address}))

@mcp.tool()
def list_labels_in_range(start: str, end: str) -> list:
    """
    List all symbols/labels within an address range (inclusive).
    """
    return safe_get("list_labels_in_range", {"start": start, "end": end})

@mcp.tool()
def get_data_at(address: str) -> str:
    """
    Return Ghidra's typed data at a specific address: type, size, value, label.
    """
    return "\n".join(safe_get("get_data_at", {"address": address}))

@mcp.tool()
def list_data_in_range(start: str, end: str, offset: int = 0, limit: int = 100) -> list:
    """
    List all defined data items within an address range (inclusive).
    """
    return safe_get("list_data_in_range", {"start": start, "end": end,
                                           "offset": offset, "limit": limit})

# Disassembly tools
@mcp.tool()
def disassemble_range(start: str, end: str) -> list:
    """
    Disassemble a raw address range regardless of whether it contains a
    defined function. Essential for M6800 code that Ghidra hasn't wrapped
    in a function.
    """
    return safe_get("disassemble_range", {"start": start, "end": end})

# Pointer resolution
@mcp.tool()
def resolve_pointer(address: str) -> str:
    """
    Read the big-endian 16-bit pointer stored at an address and resolve it
    to a label. One call replaces read_word + get_label_at.
    """
    return "\n".join(safe_get("resolve_pointer", {"address": address}))

# Comment tools
@mcp.tool()
def get_comment_at(address: str) -> str:
    """
    Read all comment types at a given address.
    """
    return "\n".join(safe_get("get_comment_at", {"address": address}))

@mcp.tool()
def set_plate_comment(address: str, comment: str) -> str:
    """
    Set a plate comment at the given address.
    """
    return safe_post("set_plate_comment", {"address": address, "comment": comment})

# Search and entry points
@mcp.tool()
def search_bytes(hex: str, start: str = None, end: str = None, limit: int = 20) -> list:
    """
    Search for a byte pattern across program memory, with optional address
    range scoping.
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
    """
    return safe_get("get_entry_points")

# Sentinel-terminated table tools
@mcp.tool()
def read_until_byte(address: str, terminator: str = "00", max: int = 4096) -> str:
    """
    Read bytes from an address, advancing byte-by-byte, until the specified
    terminator byte is found (or the safety cap is reached).
    """
    return "\n".join(safe_get("read_until_byte",
                              {"address": address, "terminator": terminator, "max": max}))

@mcp.tool()
def read_struct_array(address: str, stride: int = 4,
                      sentinel: str = "00", max: int = 512) -> str:
    """
    Read a sentinel-terminated array of fixed-size structs from memory and
    return each entry annotated with label information.
    """
    return "\n".join(safe_get("read_struct_array",
                              {"address": address, "stride": stride,
                               "sentinel": sentinel, "max": max}))

@mcp.tool()
def list_methods_in_range(start: str, end: str,
                          offset: int = 0, limit: int = 200) -> list:
    """
    List all functions whose entry points fall within [start, end] (inclusive).
    """
    return safe_get("list_methods_in_range",
                    {"start": start, "end": end, "offset": offset, "limit": limit})

@mcp.tool()
def get_context_at(address: str, radius: int = 256) -> str:
    """
    Orientation snapshot at an address — call this FIRST before reading any
    bytes or disassembly.
    """
    return "\n".join(safe_get("get_context_at", {"address": address, "radius": radius}))

# Data type introspection and creation
@mcp.tool()
def list_data_types(filter: str = None, offset: int = 0, limit: int = 100) -> list:
    """
    List all data types registered in the program's DataTypeManager.
    """
    params = {"offset": offset, "limit": limit}
    if filter:
        params["filter"] = filter
    return safe_get("list_data_types", params)

@mcp.tool()
def get_data_type(name: str) -> str:
    """
    Fully describe a named data type — fields, sizes, offsets, member values.
    """
    return "\n".join(safe_get("get_data_type", {"name": name}))

@mcp.tool()
def create_struct(name: str, fields: str, category: str = "/") -> str:
    """
    Create a new struct data type and register it in Ghidra's DataTypeManager.
    """
    return safe_post("create_struct",
                     {"name": name, "fields": fields, "category": category})

@mcp.tool()
def apply_data_type_at(address: str, type_name: str) -> str:
    """
    Stamp a named data type onto an address in Ghidra's listing view.
    """
    return safe_post("apply_data_type_at",
                     {"address": address, "type_name": type_name})

# Bulk annotation
@mcp.tool()
def set_comments_bulk(entries: list) -> str:
    """
    Write EOL comments at multiple addresses in a single Ghidra transaction.
    entries is a list of dicts, each with "address" and "comment".
    """
    return safe_post("set_comments_bulk", json.dumps(entries))

@mcp.tool()
def find_instruction(mnemonic: str, start: str = None, end: str = None,
                     limit: int = 500) -> list:
    """
    Find every instruction with a given mnemonic within an optional address
    range. Returns one tab-separated line per match.
    """
    params = {"mnemonic": mnemonic, "limit": limit}
    if start:
        params["start"] = start
    if end:
        params["end"] = end
    return safe_get("find_instruction", params)

@mcp.tool()
def get_instruction_at(address: str) -> str:
    """
    Read a single instruction at the given address and return full detail.
    """
    return "\n".join(safe_get("get_instruction_at", {"address": address}))

# =========================================================================
# NEW M6800-SPECIFIC ASSEMBLY ANALYSIS TOOLS
# =========================================================================

# 1. Instruction Pattern Analysis
@mcp.tool()
def find_addressing_mode(mode: str, start: str = None, end: str = None) -> list:
    """
    Find all instructions with a specific addressing mode.

    Args:
        mode: Addressing mode - "IMMEDIATE", "DIRECT", "INDEXED", "EXTENDED", "INHERENT", "RELATIVE"
        start: Optional start address
        end: Optional end address
    """
    params = {"mode": mode}
    if start:
        params["start"] = start
    if end:
        params["end"] = end
    return safe_get("find_addressing_mode", params)

@mcp.tool()
def find_indexed_access(start: str = None, end: str = None) -> list:
    """
    Find all instructions using indexed addressing (with ,X).

    Args:
        start: Optional start address
        end: Optional end address
    """
    params = {}
    if start:
        params["start"] = start
    if end:
        params["end"] = end
    return safe_get("find_indexed_access", params)

# 2. Register Usage Analysis
@mcp.tool()
def register_usage(address: str) -> str:
    """
    Track register usage across a function.

    Args:
        address: Function entry address or any address within the function
    """
    return "\n".join(safe_get("register_usage", {"address": address}))

@mcp.tool()
def modifies_register(register: str, start: str = None, end: str = None) -> list:
    """
    Find all instructions that modify a specific register.

    Args:
        register: Register name - "A", "B", "X", "SP", "CC"
        start: Optional start address
        end: Optional end address
    """
    params = {"register": register}
    if start:
        params["start"] = start
    if end:
        params["end"] = end
    return safe_get("modifies_register", params)

@mcp.tool()
def reads_register(register: str, start: str = None, end: str = None) -> list:
    """
    Find all instructions that read a specific register.

    Args:
        register: Register name - "A", "B", "X", "SP", "CC"
        start: Optional start address
        end: Optional end address
    """
    params = {"register": register}
    if start:
        params["start"] = start
    if end:
        params["end"] = end
    return safe_get("reads_register", params)

# 3. Condition Code Analysis
@mcp.tool()
def find_conditional_branches(condition: str = None, start: str = None, end: str = None) -> list:
    """
    Find all conditional branches, optionally filtered by condition.

    Args:
        condition: Optional condition - "EQ", "NE", "CS", "CC", "MI", "PL", "VS", "VC", "HI", "LS", "GE", "LT", "GT", "LE"
        start: Optional start address
        end: Optional end address
    """
    params = {}
    if condition:
        params["condition"] = condition
    if start:
        params["start"] = start
    if end:
        params["end"] = end
    return safe_get("find_conditional_branches", params)

@mcp.tool()
def branch_conditions(address: str, context: int = 10) -> str:
    """
    Analyze condition code usage before a branch.

    Args:
        address: Address of a branch instruction
        context: Number of bytes to look back for condition-affecting instructions
    """
    return "\n".join(safe_get("branch_conditions", {"address": address, "context": context}))

# 4. Stack and Subroutine Analysis
@mcp.tool()
def find_subroutine_calls(type: str = "all", start: str = None, end: str = None) -> list:
    """
    Find all subroutine calls (JSR, BSR).

    Args:
        type: "jsr", "bsr", or "all" (default)
        start: Optional start address
        end: Optional end address
    """
    params = {"type": type}
    if start:
        params["start"] = start
    if end:
        params["end"] = end
    return safe_get("find_subroutine_calls", params)

@mcp.tool()
def stack_analysis(address: str) -> str:
    """
    Analyze stack usage at subroutine boundaries.

    Args:
        address: Function entry address or any address within the function
    """
    return "\n".join(safe_get("stack_analysis", {"address": address}))

@mcp.tool()
def find_prologues(start: str = None, end: str = None) -> list:
    """
    Find function prologues in an address range.

    Args:
        start: Start address
        end: End address
    """
    params = {}
    if start:
        params["start"] = start
    if end:
        params["end"] = end
    return safe_get("find_prologues", params)

# 5. Data Access Patterns
@mcp.tool()
def find_direct_page_access(page: str = None, start: str = None, end: str = None) -> list:
    """
    Find all direct page (zero page) accesses.

    Args:
        page: Optional page number to filter (e.g., "00", "01")
        start: Optional start address
        end: Optional end address
    """
    params = {}
    if page:
        params["page"] = page
    if start:
        params["start"] = start
    if end:
        params["end"] = end
    return safe_get("find_direct_page_access", params)

@mcp.tool()
def accesses_to_range(target_start: str, target_end: str, start: str = None, end: str = None) -> list:
    """
    Find all memory accesses to a specific address range.

    Args:
        target_start: Start of target address range
        target_end: End of target address range
        start: Optional start address for source search
        end: Optional end address for source search
    """
    params = {"target_start": target_start, "target_end": target_end}
    if start:
        params["start"] = start
    if end:
        params["end"] = end
    return safe_get("accesses_to_range", params)

# 6. Control Flow Visualization
@mcp.tool()
def assembly_flow(address: str) -> str:
    """
    Generate a simple control flow graph in text format.

    Args:
        address: Function entry address or any address within the function
    """
    return "\n".join(safe_get("assembly_flow", {"address": address}))

@mcp.tool()
def indirect_jump_targets(address: str) -> str:
    """
    Find all possible jump targets from indirect jumps.

    Args:
        address: Address of an indirect jump instruction (JMP X or JMP [address])
    """
    return "\n".join(safe_get("indirect_jump_targets", {"address": address}))

@mcp.tool()
def trace_paths(from_addr: str, to_addr: str, max_paths: int = 5) -> str:
    """
    Trace all paths between two addresses.

    Args:
        from_addr: Start address
        to_addr: Target address
        max_paths: Maximum number of paths to return (default 5)
    """
    return "\n".join(safe_get("trace_paths", {"from": from_addr, "to": to_addr, "max_paths": max_paths}))

# 7. Instruction Encoding Analysis
@mcp.tool()
def instruction_encoding(start: str, end: str) -> list:
    """
    Get complete instruction encoding table for a range.

    Args:
        start: Start address
        end: End address
    """
    return safe_get("instruction_encoding", {"start": start, "end": end})

@mcp.tool()
def find_illegal_opcodes(start: str, end: str) -> list:
    """
    Find undocumented/illegal opcodes in a range.

    Args:
        start: Start address
        end: End address
    """
    return safe_get("find_illegal_opcodes", {"start": start, "end": end})

# 8. M6800 Assembly Format Conversion
@mcp.tool()
def export_srecords(start: str, end: str, record_length: int = 16) -> str:
    """
    Export a range as Motorola S-record format.

    Args:
        start: Start address
        end: End address
        record_length: Bytes per record (default 16)
    """
    return "\n".join(safe_get("export_srecords", {"start": start, "end": end, "record_length": record_length}))

@mcp.tool()
def assembly_listing(start: str, end: str, show_bytes: bool = True) -> list:
    """
    Generate assembly listing with original addressing.

    Args:
        start: Start address
        end: End address
        show_bytes: Show raw bytes (default True)
    """
    return safe_get("assembly_listing", {"start": start, "end": end, "show_bytes": str(show_bytes).lower()})

# 9. Cross-Reference with Original Assembly
@mcp.tool()
def map_source_to_binary(source_mapping: dict) -> str:
    """
    Map original source lines to binary addresses.

    Args:
        source_mapping: Dictionary with addresses as keys and source lines as values
    """
    return safe_post("map_source_to_binary", {"source_mapping": json.dumps(source_mapping)})

@mcp.tool()
def source_diff(address: str, original_source: str) -> str:
    """
    Generate diff between original source and disassembled code.

    Args:
        address: Function address
        original_source: Original assembly source text
    """
    return safe_post("source_diff", {"address": address, "source": original_source})

# 10. M6800-Specific Detection
@mcp.tool()
def detect_patterns_6800(pattern: str, start: str = None, end: str = None) -> list:
    """
    Detect common M6800 programming patterns.

    Args:
        pattern: Pattern type - "delay_loop", "table_lookup", "bit_test", "math_routine"
        start: Optional start address
        end: Optional end address
    """
    params = {"pattern": pattern}
    if start:
        params["start"] = start
    if end:
        params["end"] = end
    return safe_get("detect_patterns_6800", params)

@mcp.tool()
def find_isrs() -> list:
    """
    Find interrupt service routines by analyzing vector table.
    """
    return safe_get("find_isrs")

@mcp.tool()
def timing_analysis(address: str) -> str:
    """
    Analyze timing-sensitive code (loops, delays).

    Args:
        address: Start address of a potential timing loop
    """
    return "\n".join(safe_get("timing_analysis", {"address": address}))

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

    global ghidra_server_url
    if args.ghidra_server:
        ghidra_server_url = args.ghidra_server

    if args.transport == "sse":
        try:
            log_level = logging.INFO
            logging.basicConfig(level=log_level)
            logging.getLogger().setLevel(log_level)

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
