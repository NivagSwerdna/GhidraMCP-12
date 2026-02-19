# Lesson 1: Reverse Engineering with Ghidra + AI (MCP Bridge)

## What You'll Learn
- What reverse engineering is and why it matters
- How compiled binaries work (machine code -> decompiled C)
- Ghidra's decompiler and analysis tools
- The MCP (Model Context Protocol) bridge: letting AI read binaries
- PS2 game decompilation as a case study
- DTrace for runtime observation

## Project Context
Three interconnected projects: GhidraMCP-12 (AI bridge to Ghidra), ps2-claude-eric (PS2 game decompilation), and slack-reverse-engineering (Electron app analysis). Each approaches RE from a different angle.

---

## Part 1: What is Reverse Engineering?

**Forward engineering:** Source code -> Compiler -> Binary
```
int add(int a, int b) {    -->  compiler  -->  89 f8 01 f0 c3
    return a + b;
}
```

**Reverse engineering:** Binary -> Decompiler -> Pseudocode
```
89 f8 01 f0 c3  -->  Ghidra  -->  int FUN_00401000(int param_1, int param_2) {
                                      return param_1 + param_2;
                                  }
```

The decompiler can't recover variable names, comments, or original formatting. That's where human analysis (or AI) comes in — renaming `FUN_00401000` to `add` and `param_1` to `a`.

---

## Part 2: The GhidraMCP Bridge

### Architecture
```
Claude (AI) <--MCP--> bridge_mcp_ghidra.py <--HTTP--> GhidraMCPPlugin.java (inside Ghidra)
```

The bridge exposes Ghidra's analysis as tools that Claude can call:

```python
@mcp.tool()
def decompile_function(name: str) -> str:
    """Decompile a function by name and return C pseudocode"""
    response = requests.post(f"{GHIDRA_URL}/decompile",
        json={"name": name})
    return response.json()["decompiled"]

@mcp.tool()
def rename_function(old_name: str, new_name: str) -> str:
    """Rename a function in the Ghidra database"""
    response = requests.post(f"{GHIDRA_URL}/renameFunction",
        json={"oldName": old_name, "newName": new_name})
    return response.json()["status"]

@mcp.tool()
def list_strings(filter: str = "") -> str:
    """List all string literals in the binary, optionally filtered"""
    response = requests.get(f"{GHIDRA_URL}/strings",
        params={"filter": filter})
    return response.json()
```

**Full tool list:**
| Tool | What it does |
|------|-------------|
| `decompile_function` | Get C pseudocode for a function |
| `rename_function` | Rename FUN_00401000 -> meaningful_name |
| `rename_variable` | Rename param_1 -> player_health |
| `list_methods` | List all functions (with pagination) |
| `list_strings` | All string literals (helps identify purpose) |
| `search_functions_by_name` | Find functions by substring |
| `get_xrefs_to` | Who calls this function? |
| `get_xrefs_from` | What does this function call? |
| `disassemble_function` | Raw assembly listing |
| `set_decompiler_comment` | Add analysis notes |
| `set_function_prototype` | Fix function signature |

### How AI Uses It
```
AI: "Let me look at the string literals to understand this binary"
    -> list_strings(filter="error")
    -> ["Connection error", "File not found", "Invalid password"]

AI: "The string 'Invalid password' is referenced by FUN_004023a0"
    -> decompile_function("FUN_004023a0")
    -> Shows password comparison logic

AI: "This is clearly the login validation function"
    -> rename_function("FUN_004023a0", "validate_login")
    -> rename_variable("FUN_004023a0", "param_1", "username")
    -> rename_variable("FUN_004023a0", "param_2", "password")
```

---

## Part 3: PS2 Game Decompilation

### The Pipeline
```
PS2 ISO  -->  extract_elf.py  -->  ELF binary
                                      |
                         auto_analyze.py (Ghidra headless)
                                      |
                         PS2_AutoLabel.py (pattern matching)
                                      |
                         ExportDecompiled.py
                                      |
                                  decompiled_SLUS_216.c
```

### ISO 9660 Parser (written from scratch)
```python
def extract_elf(iso_path):
    with open(iso_path, 'rb') as f:
        # Primary Volume Descriptor at sector 16
        f.seek(16 * 2048)
        pvd = f.read(2048)

        # Parse SYSTEM.CNF to find boot file
        # "BOOT2 = CDROM0:\SLUS_216.11;1"
        system_cnf = read_file_from_iso(f, "SYSTEM.CNF")
        boot_path = parse_boot2(system_cnf)

        # Extract the ELF
        elf_data = read_file_from_iso(f, boot_path)
        return elf_data
```

### Auto-Labeling with Hardware Register Detection
```java
// PS2PatternAnalyzer.java — Ghidra analyzer
// Detects PS2 hardware register addresses in function bodies

Map<Long, String> hwRegisters = Map.of(
    0x12001000L, "GS_CSR (Graphics Synthesizer)",
    0x10003000L, "GIF_CTRL (GIF Controller)",
    0x10003800L, "VIF0_STAT (Vector Interface 0)",
    0x10008000L, "DMA Ch0 (VIF0)",
    0x1000F200L, "SIO2_CTRL (Controller/Memcard)"
);

// Scan function for lui/ori instruction pairs that load these addresses
// lui $t0, 0x1200  +  ori $t0, $t0, 0x1000  =  address 0x12001000 = GS_CSR
```

When the analyzer finds a function that accesses `0x1000F200` (SIO2_CTRL), it knows that function handles controller input and renames it accordingly.

---

## Part 4: Electron App Analysis (Slack RE)

### The Methodology
```bash
# 1. Find the ASAR archive (Electron's app bundle format)
find /Applications/Slack.app -name "*.asar"

# 2. Extract it
npx asar extract app-arm64.asar extracted/

# 3. Beautify minified code
js-beautify extracted/dist/boot.bundle.cjs > boot.js

# 4. Search for interesting patterns
grep -n "MILITARY\|SECRET\|DEBUG\|token" boot.js
```

### Discoveries
```javascript
// Security modes found in Slack's code:
e[e.NORMAL = 1000] = "NORMAL"
e[e.RESTRICTED = 1001] = "RESTRICTED"
e[e.MILITARY = 1002] = "MILITARY"  // GovSlack / FedRAMP

// Hidden environment variables:
SLACK_DEVELOPER_MENU
SLACK_LOG_LEVEL
SLACK_DISABLE_THROTTLE
```

**Key insight:** Even production apps contain debug code and internal constants. Electron apps are especially transparent because the JavaScript is just minified, not compiled — unlike native binaries where you need a decompiler.

---

## Part 5: DTrace — Runtime Observation

### Trace Every File a Process Opens
```d
#!/usr/sbin/dtrace -s
/* trace-open.d — usage: sudo dtrace -s trace-open.d -p <PID> */

syscall::open*:entry,
syscall::openat*:entry
/pid == $target/
{
    printf("%s opened: %s\n", execname, copyinstr(arg0));
}
```

### Trace Every New Process on the System
```d
#!/usr/sbin/dtrace -s
/* trace-exec.d — system-wide process spawn monitor */

proc:::exec-success
{
    printf("%Y PID=%d PPID=%d CMD=%s\n",
        walltimestamp, pid, ppid, curpsinfo->pr_psargs);
}
```

**DTrace is the kernel-level debugger.** It can observe any system call, function call, or probe point with near-zero overhead. It's how you answer questions like "what files did this process touch?" or "what network connections did it make?" without modifying the program.

---

## Exercises

1. **Decompile a function:** Open any binary in Ghidra, find a function with string references, and rename the function and its parameters based on what you can infer.
2. **Write an MCP tool:** Add a new tool to `bridge_mcp_ghidra.py` that returns the call graph (functions that call X, and functions X calls) as a tree.
3. **Analyze an Electron app:** Pick any Electron app (VS Code, Discord, etc.), extract the ASAR, and document what you find in the minified JavaScript.

## Key Takeaways
- Reverse engineering = understanding software without source code
- Ghidra's decompiler turns machine code into readable C pseudocode
- String literals are the #1 clue for understanding a binary's purpose
- The MCP bridge lets AI assist with the tedious renaming/annotation work
- PS2 hardware register detection automates identifying controller/graphics code
- Electron apps are transparent — ASAR extraction reveals the full source
- DTrace observes running programs at the kernel level without modification
