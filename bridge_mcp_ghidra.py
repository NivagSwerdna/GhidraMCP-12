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