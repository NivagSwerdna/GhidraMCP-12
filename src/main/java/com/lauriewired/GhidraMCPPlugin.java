package com.lauriewired;

import ghidra.framework.plugintool.Plugin;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.address.GlobalNamespace;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.*;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.LocalSymbolMap;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.pcode.HighFunctionDBUtil.ReturnCommitOption;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.plugin.PluginCategoryNames;
import ghidra.app.services.CodeViewerService;
import ghidra.app.services.ProgramManager;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.cmd.function.SetVariableNameCmd;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.listing.LocalVariableImpl;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;
import ghidra.framework.plugintool.PluginInfo;
import ghidra.framework.plugintool.util.PluginStatus;
import ghidra.program.util.ProgramLocation;
import ghidra.util.Msg;
import ghidra.util.task.ConsoleTaskMonitor;
import ghidra.util.task.TaskMonitor;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.Undefined1DataType;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.Union;
import ghidra.program.model.data.Enum;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.DataUtilities.ClearDataMode;
import ghidra.program.model.listing.Variable;
import ghidra.app.decompiler.component.DecompilerUtils;
import ghidra.app.decompiler.ClangToken;
import ghidra.framework.options.Options;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import javax.swing.SwingUtilities;
import java.io.IOException;
import java.io.OutputStream;
import java.lang.reflect.InvocationTargetException;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;

@PluginInfo(
        status = PluginStatus.RELEASED,
        packageName = ghidra.app.DeveloperPluginPackage.NAME,
        category = PluginCategoryNames.ANALYSIS,
        shortDescription = "HTTP server plugin",
        description = "Starts an embedded HTTP server to expose program data. Port configurable via Tool Options."
)
public class GhidraMCPPlugin extends Plugin {

    private HttpServer server;
    private static final String OPTION_CATEGORY_NAME = "GhidraMCP HTTP Server";
    private static final String PORT_OPTION_NAME = "Server Port";
    private static final int DEFAULT_PORT = 8080;

    public GhidraMCPPlugin(PluginTool tool) {
        super(tool);
        Msg.info(this, "GhidraMCPPlugin loading...");

        // Register the configuration option
        Options options = tool.getOptions(OPTION_CATEGORY_NAME);
        options.registerOption(PORT_OPTION_NAME, DEFAULT_PORT,
                null, // No help location for now
                "The network port number the embedded HTTP server will listen on. " +
                        "Requires Ghidra restart or plugin reload to take effect after changing.");

        try {
            startServer();
        }
        catch (IOException e) {
            Msg.error(this, "Failed to start HTTP server", e);
        }
        Msg.info(this, "GhidraMCPPlugin loaded!");
    }

    private void startServer() throws IOException {
        // Read the configured port
        Options options = tool.getOptions(OPTION_CATEGORY_NAME);
        int port = options.getInt(PORT_OPTION_NAME, DEFAULT_PORT);

        // Stop existing server if running (e.g., if plugin is reloaded)
        if (server != null) {
            Msg.info(this, "Stopping existing HTTP server before starting new one.");
            server.stop(0);
            server = null;
        }

        server = HttpServer.create(new InetSocketAddress(port), 0);

        // Each listing endpoint uses offset & limit from query params:
        server.createContext("/methods", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            int offset = parseIntOrDefault(qparams.get("offset"), 0);
            int limit  = parseIntOrDefault(qparams.get("limit"),  100);
            sendResponse(exchange, getAllFunctionNames(offset, limit));
        });

        server.createContext("/classes", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            int offset = parseIntOrDefault(qparams.get("offset"), 0);
            int limit  = parseIntOrDefault(qparams.get("limit"),  100);
            sendResponse(exchange, getAllClassNames(offset, limit));
        });

        server.createContext("/decompile", exchange -> {
            String name = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            sendResponse(exchange, decompileFunctionByName(name));
        });

        server.createContext("/renameFunction", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            String response = renameFunction(params.get("oldName"), params.get("newName"))
                    ? "Renamed successfully" : "Rename failed";
            sendResponse(exchange, response);
        });

        server.createContext("/renameData", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            renameDataAtAddress(params.get("address"), params.get("newName"));
            sendResponse(exchange, "Rename data attempted");
        });

        server.createContext("/renameVariable", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            String functionName = params.get("functionName");
            String oldName = params.get("oldName");
            String newName = params.get("newName");
            String result = renameVariableInFunction(functionName, oldName, newName);
            sendResponse(exchange, result);
        });

        server.createContext("/segments", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            int offset = parseIntOrDefault(qparams.get("offset"), 0);
            int limit  = parseIntOrDefault(qparams.get("limit"),  100);
            sendResponse(exchange, listSegments(offset, limit));
        });

        server.createContext("/imports", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            int offset = parseIntOrDefault(qparams.get("offset"), 0);
            int limit  = parseIntOrDefault(qparams.get("limit"),  100);
            sendResponse(exchange, listImports(offset, limit));
        });

        server.createContext("/exports", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            int offset = parseIntOrDefault(qparams.get("offset"), 0);
            int limit  = parseIntOrDefault(qparams.get("limit"),  100);
            sendResponse(exchange, listExports(offset, limit));
        });

        server.createContext("/namespaces", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            int offset = parseIntOrDefault(qparams.get("offset"), 0);
            int limit  = parseIntOrDefault(qparams.get("limit"),  100);
            sendResponse(exchange, listNamespaces(offset, limit));
        });

        server.createContext("/data", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            int offset = parseIntOrDefault(qparams.get("offset"), 0);
            int limit  = parseIntOrDefault(qparams.get("limit"),  100);
            sendResponse(exchange, listDefinedData(offset, limit));
        });

        server.createContext("/searchFunctions", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String searchTerm = qparams.get("query");
            int offset = parseIntOrDefault(qparams.get("offset"), 0);
            int limit = parseIntOrDefault(qparams.get("limit"), 100);
            sendResponse(exchange, searchFunctionsByName(searchTerm, offset, limit));
        });

        // New API endpoints based on requirements

        server.createContext("/get_function_by_address", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String address = qparams.get("address");
            sendResponse(exchange, getFunctionByAddress(address));
        });

        server.createContext("/get_current_address", exchange -> {
            sendResponse(exchange, getCurrentAddress());
        });

        server.createContext("/get_current_function", exchange -> {
            sendResponse(exchange, getCurrentFunction());
        });

        server.createContext("/list_functions", exchange -> {
            sendResponse(exchange, listFunctions());
        });

        server.createContext("/decompile_function", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String address = qparams.get("address");
            sendResponse(exchange, decompileFunctionByAddress(address));
        });

        server.createContext("/disassemble_function", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String address = qparams.get("address");
            sendResponse(exchange, disassembleFunction(address));
        });

        server.createContext("/set_decompiler_comment", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            String address = params.get("address");
            String comment = params.get("comment");
            boolean success = setDecompilerComment(address, comment);
            sendResponse(exchange, success ? "Comment set successfully" : "Failed to set comment");
        });

        server.createContext("/set_disassembly_comment", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            String address = params.get("address");
            String comment = params.get("comment");
            boolean success = setDisassemblyComment(address, comment);
            sendResponse(exchange, success ? "Comment set successfully" : "Failed to set comment");
        });

        server.createContext("/set_plate_comment", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            String address = params.get("address");
            String comment = params.get("comment");
            boolean success = setPlateComment(address, comment);
            sendResponse(exchange, success ? "Plate comment set successfully" : "Failed to set plate comment");
        });

        server.createContext("/rename_function_by_address", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            String functionAddress = params.get("function_address");
            String newName = params.get("new_name");
            boolean success = renameFunctionByAddress(functionAddress, newName);
            sendResponse(exchange, success ? "Function renamed successfully" : "Failed to rename function");
        });

        server.createContext("/set_function_prototype", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            String functionAddress = params.get("function_address");
            String prototype = params.get("prototype");

            // Call the set prototype function and get detailed result
            PrototypeResult result = setFunctionPrototype(functionAddress, prototype);

            if (result.isSuccess()) {
                // Even with successful operations, include any warning messages for debugging
                String successMsg = "Function prototype set successfully";
                if (!result.getErrorMessage().isEmpty()) {
                    successMsg += "\n\nWarnings/Debug Info:\n" + result.getErrorMessage();
                }
                sendResponse(exchange, successMsg);
            } else {
                // Return the detailed error message to the client
                sendResponse(exchange, "Failed to set function prototype: " + result.getErrorMessage());
            }
        });

        server.createContext("/set_local_variable_type", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            String functionAddress = params.get("function_address");
            String variableName = params.get("variable_name");
            String newType = params.get("new_type");

            // Capture detailed information about setting the type
            StringBuilder responseMsg = new StringBuilder();
            responseMsg.append("Setting variable type: ").append(variableName)
                    .append(" to ").append(newType)
                    .append(" in function at ").append(functionAddress).append("\n\n");

            // Attempt to find the data type in various categories
            Program program = getCurrentProgram();
            if (program != null) {
                DataTypeManager dtm = program.getDataTypeManager();
                DataType directType = findDataTypeByNameInAllCategories(dtm, newType);
                if (directType != null) {
                    responseMsg.append("Found type: ").append(directType.getPathName()).append("\n");
                } else if (newType.startsWith("P") && newType.length() > 1) {
                    String baseTypeName = newType.substring(1);
                    DataType baseType = findDataTypeByNameInAllCategories(dtm, baseTypeName);
                    if (baseType != null) {
                        responseMsg.append("Found base type for pointer: ").append(baseType.getPathName()).append("\n");
                    } else {
                        responseMsg.append("Base type not found for pointer: ").append(baseTypeName).append("\n");
                    }
                } else {
                    responseMsg.append("Type not found directly: ").append(newType).append("\n");
                }
            }

            // Try to set the type
            boolean success = setLocalVariableType(functionAddress, variableName, newType);

            String successMsg = success ? "Variable type set successfully" : "Failed to set variable type";
            responseMsg.append("\nResult: ").append(successMsg);

            sendResponse(exchange, responseMsg.toString());
        });

        server.createContext("/xrefs_to", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String address = qparams.get("address");
            int offset = parseIntOrDefault(qparams.get("offset"), 0);
            int limit = parseIntOrDefault(qparams.get("limit"), 100);
            sendResponse(exchange, getXrefsTo(address, offset, limit));
        });

        server.createContext("/xrefs_from", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String address = qparams.get("address");
            int offset = parseIntOrDefault(qparams.get("offset"), 0);
            int limit = parseIntOrDefault(qparams.get("limit"), 100);
            sendResponse(exchange, getXrefsFrom(address, offset, limit));
        });

        server.createContext("/function_xrefs", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String name = qparams.get("name");
            int offset = parseIntOrDefault(qparams.get("offset"), 0);
            int limit = parseIntOrDefault(qparams.get("limit"), 100);
            sendResponse(exchange, getFunctionXrefs(name, offset, limit));
        });

        server.createContext("/strings", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            int offset = parseIntOrDefault(qparams.get("offset"), 0);
            int limit = parseIntOrDefault(qparams.get("limit"), 100);
            String filter = qparams.get("filter");
            sendResponse(exchange, listDefinedStrings(offset, limit, filter));
        });

        // Raw memory access endpoints
        server.createContext("/read_bytes", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String address = qparams.get("address");
            int length = parseIntOrDefault(qparams.get("length"), 16);
            sendResponse(exchange, readBytes(address, length));
        });

        server.createContext("/read_word", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String address = qparams.get("address");
            sendResponse(exchange, readWord(address));
        });

        server.createContext("/get_label_at", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String address = qparams.get("address");
            sendResponse(exchange, getLabelAt(address));
        });

        server.createContext("/list_labels_in_range", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String start = qparams.get("start");
            String end   = qparams.get("end");
            sendResponse(exchange, listLabelsInRange(start, end));
        });

        server.createContext("/get_data_at", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String address = qparams.get("address");
            sendResponse(exchange, getDataAt(address));
        });

        server.createContext("/list_data_in_range", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String start  = qparams.get("start");
            String end    = qparams.get("end");
            int offset    = parseIntOrDefault(qparams.get("offset"), 0);
            int limit     = parseIntOrDefault(qparams.get("limit"), 100);
            sendResponse(exchange, listDataInRange(start, end, offset, limit));
        });

        server.createContext("/disassemble_range", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String start = qparams.get("start");
            String end   = qparams.get("end");
            sendResponse(exchange, disassembleRange(start, end));
        });

        server.createContext("/resolve_pointer", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String address = qparams.get("address");
            sendResponse(exchange, resolvePointer(address));
        });

        server.createContext("/get_comment_at", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String address = qparams.get("address");
            sendResponse(exchange, getCommentAt(address));
        });

        server.createContext("/search_bytes", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String hex   = qparams.get("hex");
            String start = qparams.get("start");
            String end   = qparams.get("end");
            int limit    = parseIntOrDefault(qparams.get("limit"), 20);
            sendResponse(exchange, searchBytes(hex, start, end, limit));
        });

        server.createContext("/get_entry_points", exchange -> {
            sendResponse(exchange, getEntryPoints());
        });

        // ---------------------------------------------------------------
        // Sentinel-terminated table tools
        // ---------------------------------------------------------------

        // Read bytes from an address until a specific terminator byte is
        // found (or a hard safety cap is reached).  Returns the full byte
        // blob including the terminator, plus metadata on one header line.
        //
        // GET /read_until_byte?address=UNIPAK_ROM2::618f&terminator=00&max=4096
        server.createContext("/read_until_byte", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String address    = qparams.get("address");
            String termHex    = qparams.get("terminator");
            int    max        = parseIntOrDefault(qparams.get("max"), 4096);
            sendResponse(exchange, readUntilByte(address, termHex, max));
        });

        // Read a sentinel-terminated array of fixed-size structs.
        // Each struct is stride bytes wide; the array ends when the first
        // byte of an entry equals the sentinel value.  Each row is returned
        // as: offset_hex  address  raw_hex_fields  [label at field[1:3] if stride==4]
        //
        // GET /read_struct_array?address=UNIPAK_ROM2::618f&stride=4&sentinel=00&max=512
        server.createContext("/read_struct_array", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String address   = qparams.get("address");
            int    stride    = parseIntOrDefault(qparams.get("stride"),   4);
            String sentHex   = qparams.get("sentinel");
            int    max       = parseIntOrDefault(qparams.get("max"),    512);
            sendResponse(exchange, readStructArray(address, stride, sentHex, max));
        });

        // List all functions whose entry points fall within [start, end].
        // GET /list_methods_in_range?start=UNIPAK_ROM2::6000&end=UNIPAK_ROM2::7fff
        server.createContext("/list_methods_in_range", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String start  = qparams.get("start");
            String end    = qparams.get("end");
            int    offset = parseIntOrDefault(qparams.get("offset"), 0);
            int    limit  = parseIntOrDefault(qparams.get("limit"),  200);
            sendResponse(exchange, listMethodsInRange(start, end, offset, limit));
        });

        // Orientation / context snapshot at an address.
        // Returns memory block, nearby labels, enclosing function, and
        // surrounding defined data — all in one call.
        // GET /get_context_at?address=UNIPAK_ROM2::618f&radius=256
        server.createContext("/get_context_at", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String address = qparams.get("address");
            int    radius  = parseIntOrDefault(qparams.get("radius"), 256);
            sendResponse(exchange, getContextAt(address, radius));
        });

        // ---------------------------------------------------------------
        // Data type introspection and creation tools
        // ---------------------------------------------------------------

        // List all data types in the program's type manager, with optional
        // name filter and pagination.
        // GET /list_data_types?filter=ENTRY&offset=0&limit=100
        server.createContext("/list_data_types", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String filter = qparams.get("filter");
            int offset    = parseIntOrDefault(qparams.get("offset"), 0);
            int limit     = parseIntOrDefault(qparams.get("limit"),  100);
            sendResponse(exchange, listDataTypes(filter, offset, limit));
        });

        // Describe a named data type fully — fields/members for structs/unions/enums,
        // underlying type for typedefs, element type and count for arrays.
        // GET /get_data_type?name=UNIPAK_FAMILY_ENTRY
        server.createContext("/get_data_type", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String name = qparams.get("name");
            sendResponse(exchange, getDataType(name));
        });

        // Create a new struct data type and register it in the type manager.
        // POST body: name=UNIPAK_FAMILY_ENTRY&fields=family_id:uchar:1,entry_addr:ushort:2,flags:uchar:1
        // fields format: comma-separated  fieldname:typename:size_bytes
        // size_bytes is only used for Undefined padding; named types use their own size.
        server.createContext("/create_struct", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            String name        = params.get("name");
            String fieldsSpec  = params.get("fields");
            String category    = params.get("category"); // optional, default "/"
            sendResponse(exchange, createStruct(name, fieldsSpec, category));
        });

        // Apply (stamp) a named data type onto an address in the listing.
        // This makes Ghidra render raw bytes as a structured type.
        // POST body: address=UNIPAK_ROM2::618f&type_name=UNIPAK_FAMILY_ENTRY
        server.createContext("/apply_data_type_at", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            String address  = params.get("address");
            String typeName = params.get("type_name");
            sendResponse(exchange, applyDataTypeAt(address, typeName));
        });

        // ---------------------------------------------------------------
        // Bulk annotation and instruction-level tools
        // ---------------------------------------------------------------

        // Write EOL comments at multiple addresses in a single call.
        // POST body: JSON array  [{"address":"...","comment":"..."},...]
        // Returns a summary line per entry: OK or FAIL.
        server.createContext("/set_comments_bulk", exchange -> {
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            sendResponse(exchange, setCommentsBulk(body));
        });

        // Find every occurrence of a given mnemonic (case-insensitive) within
        // an optional address range.  For each hit returns the address, the
        // full instruction text, the raw byte immediately following the
        // instruction (useful for SWI operand bytes), and any existing EOL comment.
        // GET /find_instruction?mnemonic=SWI&start=UNIPAK_ROM2::6000&end=UNIPAK_ROM2::7fff
        server.createContext("/find_instruction", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String mnemonic = qparams.get("mnemonic");
            String start    = qparams.get("start");
            String end      = qparams.get("end");
            int    limit    = parseIntOrDefault(qparams.get("limit"), 500);
            sendResponse(exchange, findInstruction(mnemonic, start, end, limit));
        });

        // Read a single instruction at an address: mnemonic, operands, byte
        // length, fall-through address, branch target (if any), and raw bytes.
        // GET /get_instruction_at?address=UNIPAK_ROM2::618f
        server.createContext("/get_instruction_at", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String address = qparams.get("address");
            sendResponse(exchange, getInstructionAt(address));
        });

        server.setExecutor(null);
        new Thread(() -> {
            try {
                server.start();
                Msg.info(this, "GhidraMCP HTTP server started on port " + port);
            } catch (Exception e) {
                Msg.error(this, "Failed to start HTTP server on port " + port + ". Port might be in use.", e);
                server = null; // Ensure server isn't considered running
            }
        }, "GhidraMCP-HTTP-Server").start();
    }

    // ----------------------------------------------------------------------------------
    // Pagination-aware listing methods
    // ----------------------------------------------------------------------------------

    private String getAllFunctionNames(int offset, int limit) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        List<String> names = new ArrayList<>();
        for (Function f : program.getFunctionManager().getFunctions(true)) {
            names.add(f.getName());
        }
        return paginateList(names, offset, limit);
    }

    private String getAllClassNames(int offset, int limit) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        Set<String> classNames = new HashSet<>();
        for (Symbol symbol : program.getSymbolTable().getAllSymbols(true)) {
            Namespace ns = symbol.getParentNamespace();
            if (ns != null && !ns.isGlobal()) {
                classNames.add(ns.getName());
            }
        }
        // Convert set to list for pagination
        List<String> sorted = new ArrayList<>(classNames);
        Collections.sort(sorted);
        return paginateList(sorted, offset, limit);
    }

    private String listSegments(int offset, int limit) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        List<String> lines = new ArrayList<>();
        for (MemoryBlock block : program.getMemory().getBlocks()) {
            lines.add(String.format("%s: %s - %s", block.getName(), block.getStart(), block.getEnd()));
        }
        return paginateList(lines, offset, limit);
    }

    private String listImports(int offset, int limit) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        List<String> lines = new ArrayList<>();
        for (Symbol symbol : program.getSymbolTable().getExternalSymbols()) {
            lines.add(symbol.getName() + " -> " + symbol.getAddress());
        }
        return paginateList(lines, offset, limit);
    }

    private String listExports(int offset, int limit) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        SymbolTable table = program.getSymbolTable();
        SymbolIterator it = table.getAllSymbols(true);

        List<String> lines = new ArrayList<>();
        while (it.hasNext()) {
            Symbol s = it.next();
            // On older Ghidra, "export" is recognized via isExternalEntryPoint()
            if (s.isExternalEntryPoint()) {
                lines.add(s.getName() + " -> " + s.getAddress());
            }
        }
        return paginateList(lines, offset, limit);
    }

    private String listNamespaces(int offset, int limit) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        Set<String> namespaces = new HashSet<>();
        for (Symbol symbol : program.getSymbolTable().getAllSymbols(true)) {
            Namespace ns = symbol.getParentNamespace();
            if (ns != null && !(ns instanceof GlobalNamespace)) {
                namespaces.add(ns.getName());
            }
        }
        List<String> sorted = new ArrayList<>(namespaces);
        Collections.sort(sorted);
        return paginateList(sorted, offset, limit);
    }

    private String listDefinedData(int offset, int limit) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        List<String> lines = new ArrayList<>();
        for (MemoryBlock block : program.getMemory().getBlocks()) {
            DataIterator it = program.getListing().getDefinedData(block.getStart(), true);
            while (it.hasNext()) {
                Data data = it.next();
                if (block.contains(data.getAddress())) {
                    String label   = data.getLabel() != null ? data.getLabel() : "(unnamed)";
                    String valRepr = data.getDefaultValueRepresentation();
                    lines.add(String.format("%s: %s = %s",
                            data.getAddress(),
                            escapeNonAscii(label),
                            escapeNonAscii(valRepr)
                    ));
                }
            }
        }
        return paginateList(lines, offset, limit);
    }

    private String searchFunctionsByName(String searchTerm, int offset, int limit) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (searchTerm == null || searchTerm.isEmpty()) return "Search term is required";

        List<String> matches = new ArrayList<>();
        for (Function func : program.getFunctionManager().getFunctions(true)) {
            String name = func.getName();
            // simple substring match
            if (name.toLowerCase().contains(searchTerm.toLowerCase())) {
                matches.add(String.format("%s @ %s", name, func.getEntryPoint()));
            }
        }

        Collections.sort(matches);

        if (matches.isEmpty()) {
            return "No functions matching '" + searchTerm + "'";
        }
        return paginateList(matches, offset, limit);
    }

    // ----------------------------------------------------------------------------------
    // Logic for rename, decompile, etc.
    // ----------------------------------------------------------------------------------

    private String decompileFunctionByName(String name) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(program);
        for (Function func : program.getFunctionManager().getFunctions(true)) {
            if (func.getName().equals(name)) {
                DecompileResults result =
                        decomp.decompileFunction(func, 30, new ConsoleTaskMonitor());
                if (result != null && result.decompileCompleted()) {
                    return result.getDecompiledFunction().getC();
                } else {
                    return "Decompilation failed";
                }
            }
        }
        return "Function not found";
    }

    private boolean renameFunction(String oldName, String newName) {
        Program program = getCurrentProgram();
        if (program == null) return false;

        AtomicBoolean successFlag = new AtomicBoolean(false);
        try {
            SwingUtilities.invokeAndWait(() -> {
                int tx = program.startTransaction("Rename function via HTTP");
                try {
                    for (Function func : program.getFunctionManager().getFunctions(true)) {
                        if (func.getName().equals(oldName)) {
                            func.setName(newName, SourceType.USER_DEFINED);
                            successFlag.set(true);
                            break;
                        }
                    }
                }
                catch (Exception e) {
                    Msg.error(this, "Error renaming function", e);
                }
                finally {
                    successFlag.set(program.endTransaction(tx, successFlag.get()));
                }
            });
        }
        catch (InterruptedException | InvocationTargetException e) {
            Msg.error(this, "Failed to execute rename on Swing thread", e);
        }
        return successFlag.get();
    }

    private void renameDataAtAddress(String addressStr, String newName) {
        Program program = getCurrentProgram();
        if (program == null) return;

        try {
            SwingUtilities.invokeAndWait(() -> {
                int tx = program.startTransaction("Rename data");
                try {
                    Address addr = program.getAddressFactory().getAddress(addressStr);
                    Listing listing = program.getListing();
                    Data data = listing.getDefinedDataAt(addr);
                    if (data != null) {
                        SymbolTable symTable = program.getSymbolTable();
                        Symbol symbol = symTable.getPrimarySymbol(addr);
                        if (symbol != null) {
                            symbol.setName(newName, SourceType.USER_DEFINED);
                        } else {
                            symTable.createLabel(addr, newName, SourceType.USER_DEFINED);
                        }
                    }
                }
                catch (Exception e) {
                    Msg.error(this, "Rename data error", e);
                }
                finally {
                    program.endTransaction(tx, true);
                }
            });
        }
        catch (InterruptedException | InvocationTargetException e) {
            Msg.error(this, "Failed to execute rename data on Swing thread", e);
        }
    }

    private String renameVariableInFunction(String functionName, String oldVarName, String newVarName) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(program);

        Function func = null;
        for (Function f : program.getFunctionManager().getFunctions(true)) {
            if (f.getName().equals(functionName)) {
                func = f;
                break;
            }
        }

        if (func == null) {
            return "Function not found";
        }

        DecompileResults result = decomp.decompileFunction(func, 30, new ConsoleTaskMonitor());
        if (result == null || !result.decompileCompleted()) {
            return "Decompilation failed";
        }

        HighFunction highFunction = result.getHighFunction();
        if (highFunction == null) {
            return "Decompilation failed (no high function)";
        }

        LocalSymbolMap localSymbolMap = highFunction.getLocalSymbolMap();
        if (localSymbolMap == null) {
            return "Decompilation failed (no local symbol map)";
        }

        HighSymbol highSymbol = null;
        Iterator<HighSymbol> symbols = localSymbolMap.getSymbols();
        while (symbols.hasNext()) {
            HighSymbol symbol = symbols.next();
            String symbolName = symbol.getName();

            if (symbolName.equals(oldVarName)) {
                highSymbol = symbol;
            }
            if (symbolName.equals(newVarName)) {
                return "Error: A variable with name '" + newVarName + "' already exists in this function";
            }
        }

        if (highSymbol == null) {
            return "Variable not found";
        }

        boolean commitRequired = checkFullCommit(highSymbol, highFunction);

        final HighSymbol finalHighSymbol = highSymbol;
        final Function finalFunction = func;
        AtomicBoolean successFlag = new AtomicBoolean(false);

        try {
            SwingUtilities.invokeAndWait(() -> {
                int tx = program.startTransaction("Rename variable");
                try {
                    if (commitRequired) {
                        HighFunctionDBUtil.commitParamsToDatabase(highFunction, false,
                                ReturnCommitOption.NO_COMMIT, finalFunction.getSignatureSource());
                    }
                    HighFunctionDBUtil.updateDBVariable(
                            finalHighSymbol,
                            newVarName,
                            null,
                            SourceType.USER_DEFINED
                    );
                    successFlag.set(true);
                }
                catch (Exception e) {
                    Msg.error(this, "Failed to rename variable", e);
                }
                finally {
                    successFlag.set(program.endTransaction(tx, true));
                }
            });
        } catch (InterruptedException | InvocationTargetException e) {
            String errorMsg = "Failed to execute rename on Swing thread: " + e.getMessage();
            Msg.error(this, errorMsg, e);
            return errorMsg;
        }
        return successFlag.get() ? "Variable renamed" : "Failed to rename variable";
    }

    /**
     * Copied from AbstractDecompilerAction.checkFullCommit, it's protected.
     * Compare the given HighFunction's idea of the prototype with the Function's idea.
     * Return true if there is a difference. If a specific symbol is being changed,
     * it can be passed in to check whether or not the prototype is being affected.
     * @param highSymbol (if not null) is the symbol being modified
     * @param hfunction is the given HighFunction
     * @return true if there is a difference (and a full commit is required)
     */
    protected static boolean checkFullCommit(HighSymbol highSymbol, HighFunction hfunction) {
        if (highSymbol != null && !highSymbol.isParameter()) {
            return false;
        }
        Function function = hfunction.getFunction();
        Parameter[] parameters = function.getParameters();
        LocalSymbolMap localSymbolMap = hfunction.getLocalSymbolMap();
        int numParams = localSymbolMap.getNumParams();
        if (numParams != parameters.length) {
            return true;
        }

        for (int i = 0; i < numParams; i++) {
            HighSymbol param = localSymbolMap.getParamSymbol(i);
            if (param.getCategoryIndex() != i) {
                return true;
            }
            VariableStorage storage = param.getStorage();
            // Don't compare using the equals method so that DynamicVariableStorage can match
            if (0 != storage.compareTo(parameters[i].getVariableStorage())) {
                return true;
            }
        }

        return false;
    }

    // ----------------------------------------------------------------------------------
    // New methods to implement the new functionalities
    // ----------------------------------------------------------------------------------

    /**
     * Get function by address
     */
    private String getFunctionByAddress(String addressStr) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (addressStr == null || addressStr.isEmpty()) return "Address is required";

        try {
            Address addr = program.getAddressFactory().getAddress(addressStr);
            Function func = program.getFunctionManager().getFunctionAt(addr);

            if (func == null) return "No function found at address " + addressStr;

            return String.format("Function: %s at %s\nSignature: %s\nEntry: %s\nBody: %s - %s",
                    func.getName(),
                    func.getEntryPoint(),
                    func.getSignature(),
                    func.getEntryPoint(),
                    func.getBody().getMinAddress(),
                    func.getBody().getMaxAddress());
        } catch (Exception e) {
            return "Error getting function: " + e.getMessage();
        }
    }

    /**
     * Get current address selected in Ghidra GUI
     */
    private String getCurrentAddress() {
        CodeViewerService service = tool.getService(CodeViewerService.class);
        if (service == null) return "Code viewer service not available";

        ProgramLocation location = service.getCurrentLocation();
        return (location != null) ? location.getAddress().toString() : "No current location";
    }

    /**
     * Get current function selected in Ghidra GUI
     */
    private String getCurrentFunction() {
        CodeViewerService service = tool.getService(CodeViewerService.class);
        if (service == null) return "Code viewer service not available";

        ProgramLocation location = service.getCurrentLocation();
        if (location == null) return "No current location";

        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        Function func = program.getFunctionManager().getFunctionContaining(location.getAddress());
        if (func == null) return "No function at current location: " + location.getAddress();

        return String.format("Function: %s at %s\nSignature: %s",
                func.getName(),
                func.getEntryPoint(),
                func.getSignature());
    }

    /**
     * List all functions in the database
     */
    private String listFunctions() {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        StringBuilder result = new StringBuilder();
        for (Function func : program.getFunctionManager().getFunctions(true)) {
            result.append(String.format("%s at %s\n",
                    func.getName(),
                    func.getEntryPoint()));
        }

        return result.toString();
    }

    /**
     * Gets a function at the given address or containing the address
     * @return the function or null if not found
     */
    private Function getFunctionForAddress(Program program, Address addr) {
        Function func = program.getFunctionManager().getFunctionAt(addr);
        if (func == null) {
            func = program.getFunctionManager().getFunctionContaining(addr);
        }
        return func;
    }

    /**
     * Decompile a function at the given address
     */
    private String decompileFunctionByAddress(String addressStr) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (addressStr == null || addressStr.isEmpty()) return "Address is required";

        try {
            Address addr = program.getAddressFactory().getAddress(addressStr);
            Function func = getFunctionForAddress(program, addr);
            if (func == null) return "No function found at or containing address " + addressStr;

            DecompInterface decomp = new DecompInterface();
            decomp.openProgram(program);
            DecompileResults result = decomp.decompileFunction(func, 30, new ConsoleTaskMonitor());

            return (result != null && result.decompileCompleted())
                    ? result.getDecompiledFunction().getC()
                    : "Decompilation failed";
        } catch (Exception e) {
            return "Error decompiling function: " + e.getMessage();
        }
    }

    /**
     * Get assembly code for a function
     */
    private String disassembleFunction(String addressStr) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (addressStr == null || addressStr.isEmpty()) return "Address is required";

        try {
            Address addr = program.getAddressFactory().getAddress(addressStr);
            Function func = getFunctionForAddress(program, addr);
            if (func == null) return "No function found at or containing address " + addressStr;

            StringBuilder result = new StringBuilder();
            Listing listing = program.getListing();
            Address start = func.getEntryPoint();
            Address end = func.getBody().getMaxAddress();

            InstructionIterator instructions = listing.getInstructions(start, true);
            while (instructions.hasNext()) {
                Instruction instr = instructions.next();
                if (instr.getAddress().compareTo(end) > 0) {
                    break; // Stop if we've gone past the end of the function
                }
                String comment = listing.getComment(CodeUnit.EOL_COMMENT, instr.getAddress());
                comment = (comment != null) ? "; " + comment : "";

                result.append(String.format("%s: %s %s\n",
                        instr.getAddress(),
                        instr.toString(),
                        comment));
            }

            return result.toString();
        } catch (Exception e) {
            return "Error disassembling function: " + e.getMessage();
        }
    }

    /**
     * Set a comment using the specified comment type (PRE_COMMENT or EOL_COMMENT)
     */
    private boolean setCommentAtAddress(String addressStr, String comment, int commentType, String transactionName) {
        Program program = getCurrentProgram();
        if (program == null) return false;
        if (addressStr == null || addressStr.isEmpty() || comment == null) return false;

        AtomicBoolean success = new AtomicBoolean(false);

        try {
            SwingUtilities.invokeAndWait(() -> {
                int tx = program.startTransaction(transactionName);
                try {
                    Address addr = program.getAddressFactory().getAddress(addressStr);
                    program.getListing().setComment(addr, commentType, comment);
                    success.set(true);
                } catch (Exception e) {
                    Msg.error(this, "Error setting " + transactionName.toLowerCase(), e);
                } finally {
                    success.set(program.endTransaction(tx, success.get()));
                }
            });
        } catch (InterruptedException | InvocationTargetException e) {
            Msg.error(this, "Failed to execute " + transactionName.toLowerCase() + " on Swing thread", e);
        }

        return success.get();
    }

    /**
     * Set a comment for a given address in the function pseudocode
     */
    private boolean setDecompilerComment(String addressStr, String comment) {
        return setCommentAtAddress(addressStr, comment, CodeUnit.PRE_COMMENT, "Set decompiler comment");
    }

    /**
     * Set a comment for a given address in the function disassembly
     */
    private boolean setDisassemblyComment(String addressStr, String comment) {
        return setCommentAtAddress(addressStr, comment, CodeUnit.EOL_COMMENT, "Set disassembly comment");
    }

    /**
     * Set a plate comment at the given address — appears as a banner above the instruction
     * or data in the listing view, making it ideal for documenting routine entry points.
     */
    private boolean setPlateComment(String addressStr, String comment) {
        return setCommentAtAddress(addressStr, comment, CodeUnit.PLATE_COMMENT, "Set plate comment");
    }

    /**
     * Class to hold the result of a prototype setting operation
     */
    private static class PrototypeResult {
        private final boolean success;
        private final String errorMessage;

        public PrototypeResult(boolean success, String errorMessage) {
            this.success = success;
            this.errorMessage = errorMessage;
        }

        public boolean isSuccess() {
            return success;
        }

        public String getErrorMessage() {
            return errorMessage;
        }
    }

    /**
     * Rename a function by its address
     */
    private boolean renameFunctionByAddress(String functionAddrStr, String newName) {
        Program program = getCurrentProgram();
        if (program == null) return false;
        if (functionAddrStr == null || functionAddrStr.isEmpty() ||
                newName == null || newName.isEmpty()) {
            return false;
        }

        AtomicBoolean success = new AtomicBoolean(false);

        try {
            SwingUtilities.invokeAndWait(() -> {
                performFunctionRename(program, functionAddrStr, newName, success);
            });
        } catch (InterruptedException | InvocationTargetException e) {
            Msg.error(this, "Failed to execute rename function on Swing thread", e);
        }

        return success.get();
    }

    /**
     * Helper method to perform the actual function rename within a transaction
     */
    private void performFunctionRename(Program program, String functionAddrStr, String newName, AtomicBoolean success) {
        int tx = program.startTransaction("Rename function by address");
        try {
            Address addr = program.getAddressFactory().getAddress(functionAddrStr);
            Function func = getFunctionForAddress(program, addr);

            if (func == null) {
                Msg.error(this, "Could not find function at address: " + functionAddrStr);
                return;
            }

            func.setName(newName, SourceType.USER_DEFINED);
            success.set(true);
        } catch (Exception e) {
            Msg.error(this, "Error renaming function by address", e);
        } finally {
            program.endTransaction(tx, success.get());
        }
    }

    /**
     * Set a function's prototype with proper error handling using ApplyFunctionSignatureCmd
     */
    private PrototypeResult setFunctionPrototype(String functionAddrStr, String prototype) {
        // Input validation
        Program program = getCurrentProgram();
        if (program == null) return new PrototypeResult(false, "No program loaded");
        if (functionAddrStr == null || functionAddrStr.isEmpty()) {
            return new PrototypeResult(false, "Function address is required");
        }
        if (prototype == null || prototype.isEmpty()) {
            return new PrototypeResult(false, "Function prototype is required");
        }

        final StringBuilder errorMessage = new StringBuilder();
        final AtomicBoolean success = new AtomicBoolean(false);

        try {
            SwingUtilities.invokeAndWait(() ->
                    applyFunctionPrototype(program, functionAddrStr, prototype, success, errorMessage));
        } catch (InterruptedException | InvocationTargetException e) {
            String msg = "Failed to set function prototype on Swing thread: " + e.getMessage();
            errorMessage.append(msg);
            Msg.error(this, msg, e);
        }

        return new PrototypeResult(success.get(), errorMessage.toString());
    }

    /**
     * Helper method that applies the function prototype within a transaction
     */
    private void applyFunctionPrototype(Program program, String functionAddrStr, String prototype,
                                        AtomicBoolean success, StringBuilder errorMessage) {
        try {
            // Get the address and function
            Address addr = program.getAddressFactory().getAddress(functionAddrStr);
            Function func = getFunctionForAddress(program, addr);

            if (func == null) {
                String msg = "Could not find function at address: " + functionAddrStr;
                errorMessage.append(msg);
                Msg.error(this, msg);
                return;
            }

            Msg.info(this, "Setting prototype for function " + func.getName() + ": " + prototype);

            // Store original prototype as a comment for reference
            addPrototypeComment(program, func, prototype);

            // Use ApplyFunctionSignatureCmd to parse and apply the signature
            parseFunctionSignatureAndApply(program, addr, prototype, success, errorMessage);

        } catch (Exception e) {
            String msg = "Error setting function prototype: " + e.getMessage();
            errorMessage.append(msg);
            Msg.error(this, msg, e);
        }
    }

    /**
     * Add a comment showing the prototype being set
     */
    private void addPrototypeComment(Program program, Function func, String prototype) {
        int txComment = program.startTransaction("Add prototype comment");
        try {
            program.getListing().setComment(
                    func.getEntryPoint(),
                    CodeUnit.PLATE_COMMENT,
                    "Setting prototype: " + prototype
            );
        } finally {
            program.endTransaction(txComment, true);
        }
    }

    /**
     * Parse and apply the function signature with error handling
     */
    private void parseFunctionSignatureAndApply(Program program, Address addr, String prototype,
                                                AtomicBoolean success, StringBuilder errorMessage) {
        // Use ApplyFunctionSignatureCmd to parse and apply the signature
        int txProto = program.startTransaction("Set function prototype");
        try {
            // Get data type manager
            DataTypeManager dtm = program.getDataTypeManager();

            // Get data type manager service
            ghidra.app.services.DataTypeManagerService dtms =
                    tool.getService(ghidra.app.services.DataTypeManagerService.class);

            // Create function signature parser
            ghidra.app.util.parser.FunctionSignatureParser parser =
                    new ghidra.app.util.parser.FunctionSignatureParser(dtm, dtms);

            // Parse the prototype into a function signature
            ghidra.program.model.data.FunctionDefinitionDataType sig = parser.parse(null, prototype);

            if (sig == null) {
                String msg = "Failed to parse function prototype";
                errorMessage.append(msg);
                Msg.error(this, msg);
                return;
            }

            // Create and apply the command
            ghidra.app.cmd.function.ApplyFunctionSignatureCmd cmd =
                    new ghidra.app.cmd.function.ApplyFunctionSignatureCmd(
                            addr, sig, SourceType.USER_DEFINED);

            // Apply the command to the program
            boolean cmdResult = cmd.applyTo(program, new ConsoleTaskMonitor());

            if (cmdResult) {
                success.set(true);
                Msg.info(this, "Successfully applied function signature");
            } else {
                String msg = "Command failed: " + cmd.getStatusMsg();
                errorMessage.append(msg);
                Msg.error(this, msg);
            }
        } catch (Exception e) {
            String msg = "Error applying function signature: " + e.getMessage();
            errorMessage.append(msg);
            Msg.error(this, msg, e);
        } finally {
            program.endTransaction(txProto, success.get());
        }
    }

    /**
     * Set a local variable's type using HighFunctionDBUtil.updateDBVariable
     */
    private boolean setLocalVariableType(String functionAddrStr, String variableName, String newType) {
        // Input validation
        Program program = getCurrentProgram();
        if (program == null) return false;
        if (functionAddrStr == null || functionAddrStr.isEmpty() ||
                variableName == null || variableName.isEmpty() ||
                newType == null || newType.isEmpty()) {
            return false;
        }

        AtomicBoolean success = new AtomicBoolean(false);

        try {
            SwingUtilities.invokeAndWait(() ->
                    applyVariableType(program, functionAddrStr, variableName, newType, success));
        } catch (InterruptedException | InvocationTargetException e) {
            Msg.error(this, "Failed to execute set variable type on Swing thread", e);
        }

        return success.get();
    }

    /**
     * Helper method that performs the actual variable type change
     */
    private void applyVariableType(Program program, String functionAddrStr,
                                   String variableName, String newType, AtomicBoolean success) {
        try {
            // Find the function
            Address addr = program.getAddressFactory().getAddress(functionAddrStr);
            Function func = getFunctionForAddress(program, addr);

            if (func == null) {
                Msg.error(this, "Could not find function at address: " + functionAddrStr);
                return;
            }

            DecompileResults results = decompileFunction(func, program);
            if (results == null || !results.decompileCompleted()) {
                return;
            }

            ghidra.program.model.pcode.HighFunction highFunction = results.getHighFunction();
            if (highFunction == null) {
                Msg.error(this, "No high function available");
                return;
            }

            // Find the symbol by name
            HighSymbol symbol = findSymbolByName(highFunction, variableName);
            if (symbol == null) {
                Msg.error(this, "Could not find variable '" + variableName + "' in decompiled function");
                return;
            }

            // Get high variable
            HighVariable highVar = symbol.getHighVariable();
            if (highVar == null) {
                Msg.error(this, "No HighVariable found for symbol: " + variableName);
                return;
            }

            Msg.info(this, "Found high variable for: " + variableName +
                    " with current type " + highVar.getDataType().getName());

            // Find the data type
            DataTypeManager dtm = program.getDataTypeManager();
            DataType dataType = resolveDataType(dtm, newType);

            if (dataType == null) {
                Msg.error(this, "Could not resolve data type: " + newType);
                return;
            }

            Msg.info(this, "Using data type: " + dataType.getName() + " for variable " + variableName);

            // Apply the type change in a transaction
            updateVariableType(program, symbol, dataType, success);

        } catch (Exception e) {
            Msg.error(this, "Error setting variable type: " + e.getMessage());
        }
    }

    /**
     * Find a high symbol by name in the given high function
     */
    private HighSymbol findSymbolByName(ghidra.program.model.pcode.HighFunction highFunction, String variableName) {
        Iterator<HighSymbol> symbols = highFunction.getLocalSymbolMap().getSymbols();
        while (symbols.hasNext()) {
            HighSymbol s = symbols.next();
            if (s.getName().equals(variableName)) {
                return s;
            }
        }
        return null;
    }

    /**
     * Decompile a function and return the results
     */
    private DecompileResults decompileFunction(Function func, Program program) {
        // Set up decompiler for accessing the decompiled function
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(program);
        decomp.setSimplificationStyle("decompile"); // Full decompilation

        // Decompile the function
        DecompileResults results = decomp.decompileFunction(func, 60, new ConsoleTaskMonitor());

        if (!results.decompileCompleted()) {
            Msg.error(this, "Could not decompile function: " + results.getErrorMessage());
            return null;
        }

        return results;
    }

    /**
     * Apply the type update in a transaction
     */
    private void updateVariableType(Program program, HighSymbol symbol, DataType dataType, AtomicBoolean success) {
        int tx = program.startTransaction("Set variable type");
        try {
            // Use HighFunctionDBUtil to update the variable with the new type
            HighFunctionDBUtil.updateDBVariable(
                    symbol,                // The high symbol to modify
                    symbol.getName(),      // Keep original name
                    dataType,              // The new data type
                    SourceType.USER_DEFINED // Mark as user-defined
            );

            success.set(true);
            Msg.info(this, "Successfully set variable type using HighFunctionDBUtil");
        } catch (Exception e) {
            Msg.error(this, "Error setting variable type: " + e.getMessage());
        } finally {
            program.endTransaction(tx, success.get());
        }
    }

    /**
     * Get all references to a specific address (xref to)
     */
    private String getXrefsTo(String addressStr, int offset, int limit) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (addressStr == null || addressStr.isEmpty()) return "Address is required";

        try {
            Address addr = program.getAddressFactory().getAddress(addressStr);
            ReferenceManager refManager = program.getReferenceManager();

            ReferenceIterator refIter = refManager.getReferencesTo(addr);

            List<String> refs = new ArrayList<>();
            while (refIter.hasNext()) {
                Reference ref = refIter.next();
                Address fromAddr = ref.getFromAddress();
                RefType refType = ref.getReferenceType();

                Function fromFunc = program.getFunctionManager().getFunctionContaining(fromAddr);
                String funcInfo = (fromFunc != null) ? " in " + fromFunc.getName() : "";

                refs.add(String.format("From %s%s [%s]", fromAddr, funcInfo, refType.getName()));
            }

            return paginateList(refs, offset, limit);
        } catch (Exception e) {
            return "Error getting references to address: " + e.getMessage();
        }
    }

    /**
     * Get all references from a specific address (xref from)
     */
    private String getXrefsFrom(String addressStr, int offset, int limit) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (addressStr == null || addressStr.isEmpty()) return "Address is required";

        try {
            Address addr = program.getAddressFactory().getAddress(addressStr);
            ReferenceManager refManager = program.getReferenceManager();

            Reference[] references = refManager.getReferencesFrom(addr);

            List<String> refs = new ArrayList<>();
            for (Reference ref : references) {
                Address toAddr = ref.getToAddress();
                RefType refType = ref.getReferenceType();

                String targetInfo = "";
                Function toFunc = program.getFunctionManager().getFunctionAt(toAddr);
                if (toFunc != null) {
                    targetInfo = " to function " + toFunc.getName();
                } else {
                    Data data = program.getListing().getDataAt(toAddr);
                    if (data != null) {
                        targetInfo = " to data " + (data.getLabel() != null ? data.getLabel() : data.getPathName());
                    }
                }

                refs.add(String.format("To %s%s [%s]", toAddr, targetInfo, refType.getName()));
            }

            return paginateList(refs, offset, limit);
        } catch (Exception e) {
            return "Error getting references from address: " + e.getMessage();
        }
    }

    /**
     * Get all references to a specific function by name
     */
    private String getFunctionXrefs(String functionName, int offset, int limit) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        if (functionName == null || functionName.isEmpty()) return "Function name is required";

        try {
            List<String> refs = new ArrayList<>();
            FunctionManager funcManager = program.getFunctionManager();
            for (Function function : funcManager.getFunctions(true)) {
                if (function.getName().equals(functionName)) {
                    Address entryPoint = function.getEntryPoint();
                    ReferenceIterator refIter = program.getReferenceManager().getReferencesTo(entryPoint);

                    while (refIter.hasNext()) {
                        Reference ref = refIter.next();
                        Address fromAddr = ref.getFromAddress();
                        RefType refType = ref.getReferenceType();

                        Function fromFunc = funcManager.getFunctionContaining(fromAddr);
                        String funcInfo = (fromFunc != null) ? " in " + fromFunc.getName() : "";

                        refs.add(String.format("From %s%s [%s]", fromAddr, funcInfo, refType.getName()));
                    }
                }
            }

            if (refs.isEmpty()) {
                return "No references found to function: " + functionName;
            }

            return paginateList(refs, offset, limit);
        } catch (Exception e) {
            return "Error getting function references: " + e.getMessage();
        }
    }

    // ----------------------------------------------------------------------------------
    // Raw memory / label access methods
    // ----------------------------------------------------------------------------------

    /**
     * Read raw bytes from any address, including overlay addresses like "UNIPAK_ROM2::618f".
     * Returns a plain-text response of the form:
     *   address=UNIPAK_ROM2::618f label=FAMILY_PIN_TABLE length=172
     *   A1 6C 20 03 A2 6C 28 05 ...
     *
     * The two-line format keeps it easy to parse in the Python bridge and for human reading.
     */
    private String readBytes(String addressStr, int length) {
        if (addressStr == null || addressStr.isEmpty()) return "Address is required";

        // Cap to avoid enormous responses
        if (length < 1)    length = 1;
        if (length > 4096) length = 4096;

        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        try {
            Address addr = program.getAddressFactory().getAddress(addressStr);
            if (addr == null) return "Invalid address: " + addressStr;

            Memory memory = program.getMemory();
            byte[] buf = new byte[length];
            int bytesRead;
            try {
                bytesRead = memory.getBytes(addr, buf);
            } catch (MemoryAccessException e) {
                return "Memory access error at " + addressStr + ": " + e.getMessage();
            }

            // Primary label at start address (empty string if none)
            String label = "";
            Symbol sym = program.getSymbolTable().getPrimarySymbol(addr);
            if (sym != null) label = sym.getName();

            // Build space-separated uppercase hex string
            StringBuilder hex = new StringBuilder();
            for (int i = 0; i < bytesRead; i++) {
                if (i > 0) hex.append(' ');
                hex.append(String.format("%02X", buf[i] & 0xFF));
            }

            return String.format("address=%s label=%s length=%d\n%s",
                    addressStr, label, bytesRead, hex.toString());

        } catch (Exception e) {
            return "Error reading bytes: " + e.getMessage();
        }
    }

    /**
     * Return the primary symbol name (and all symbol names) at a given address.
     * Response is plain text, one item per line:
     *   primary=FAMILY_PIN_TABLE
     *   space=UNIPAK_ROM2
     *   all=FAMILY_PIN_TABLE
     */
    private String getLabelAt(String addressStr) {
        if (addressStr == null || addressStr.isEmpty()) return "Address is required";

        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        try {
            Address addr = program.getAddressFactory().getAddress(addressStr);
            if (addr == null) return "Invalid address: " + addressStr;

            SymbolTable symTable = program.getSymbolTable();
            Symbol primary = symTable.getPrimarySymbol(addr);
            String primaryName = (primary != null) ? primary.getName() : "(none)";
            String spaceName = addr.getAddressSpace().getName();

            Symbol[] allSyms = symTable.getSymbols(addr);
            StringBuilder sb = new StringBuilder();
            sb.append("primary=").append(primaryName).append('\n');
            sb.append("space=").append(spaceName).append('\n');
            for (Symbol s : allSyms) {
                sb.append("all=").append(s.getName()).append('\n');
            }
            return sb.toString().trim();

        } catch (Exception e) {
            return "Error getting label: " + e.getMessage();
        }
    }

    /**
     * List all symbols in an address range (inclusive).
     * Response is plain text, one symbol per line:
     *   UNIPAK_ROM2::618f  FAMILY_PIN_TABLE
     *   UNIPAK_ROM2::6193  (unnamed)
     *   ...
     */
    private String listLabelsInRange(String startStr, String endStr) {
        if (startStr == null || startStr.isEmpty()) return "Start address is required";
        if (endStr   == null || endStr.isEmpty())   return "End address is required";

        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        try {
            Address startAddr = program.getAddressFactory().getAddress(startStr);
            Address endAddr   = program.getAddressFactory().getAddress(endStr);
            if (startAddr == null) return "Invalid start address: " + startStr;
            if (endAddr   == null) return "Invalid end address: "   + endStr;

            SymbolTable symTable = program.getSymbolTable();
            SymbolIterator iter = symTable.getSymbolIterator(startAddr, true);

            StringBuilder sb = new StringBuilder();
            while (iter.hasNext()) {
                Symbol sym = iter.next();
                if (sym.getAddress().compareTo(endAddr) > 0) break;
                String name = sym.getName();
                if (name == null || name.isEmpty()) name = "(unnamed)";
                sb.append(sym.getAddress()).append('\t').append(escapeNonAscii(name)).append('\n');
            }

            return sb.length() > 0 ? sb.toString().trim() : "No labels found in range";

        } catch (Exception e) {
            return "Error listing labels: " + e.getMessage();
        }
    }

    /**
     * Return Ghidra's typed data at a specific address: type, size, value, and label.
     * Response:
     *   address=UNIPAK_ROM2::618f
     *   label=FAMILY_PIN_TABLE
     *   type=word
     *   size=2
     *   value=0x6C20
     */
    private String getDataAt(String addressStr) {
        if (addressStr == null || addressStr.isEmpty()) return "Address is required";

        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        try {
            Address addr = program.getAddressFactory().getAddress(addressStr);
            if (addr == null) return "Invalid address: " + addressStr;

            Listing listing = program.getListing();
            Data data = listing.getDataAt(addr);

            String label = "";
            Symbol sym = program.getSymbolTable().getPrimarySymbol(addr);
            if (sym != null) label = sym.getName();

            if (data == null) {
                try {
                    byte b = program.getMemory().getByte(addr);
                    return String.format("address=%s\nlabel=%s\ntype=undefined\nsize=1\nvalue=0x%02X",
                            addressStr, label, b & 0xFF);
                } catch (MemoryAccessException e) {
                    return String.format("address=%s\nlabel=%s\ntype=undefined\nsize=?\nvalue=?",
                            addressStr, label);
                }
            }

            String typeName  = data.getDataType().getName();
            int    size      = data.getLength();
            String valueRepr = escapeNonAscii(data.getDefaultValueRepresentation());

            return String.format("address=%s\nlabel=%s\ntype=%s\nsize=%d\nvalue=%s",
                    addressStr, label, typeName, size, valueRepr);

        } catch (Exception e) {
            return "Error getting data: " + e.getMessage();
        }
    }

    /**
     * List all defined data items within an address range (inclusive), with pagination.
     * Response: tab-separated columns — address, label, type, value — one per line.
     */
    private String listDataInRange(String startStr, String endStr, int offset, int limit) {
        if (startStr == null || startStr.isEmpty()) return "Start address is required";
        if (endStr   == null || endStr.isEmpty())   return "End address is required";

        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        try {
            Address startAddr = program.getAddressFactory().getAddress(startStr);
            Address endAddr   = program.getAddressFactory().getAddress(endStr);
            if (startAddr == null) return "Invalid start address: " + startStr;
            if (endAddr   == null) return "Invalid end address: "   + endStr;

            Listing listing = program.getListing();
            DataIterator it = listing.getDefinedData(startAddr, true);

            List<String> lines = new ArrayList<>();
            while (it.hasNext()) {
                Data data = it.next();
                if (data.getAddress().compareTo(endAddr) > 0) break;
                String lbl      = data.getLabel() != null ? data.getLabel() : "(unnamed)";
                String typeName = data.getDataType().getName();
                String val      = escapeNonAscii(data.getDefaultValueRepresentation());
                lines.add(String.format("%s\t%s\t%s\t%s",
                        data.getAddress(), escapeNonAscii(lbl), typeName, val));
            }

            if (lines.isEmpty()) return "No defined data in range";
            return paginateList(lines, offset, limit);

        } catch (Exception e) {
            return "Error listing data in range: " + e.getMessage();
        }
    }

    /**
     * Disassemble a raw address range, whether or not it contains a defined function.
     * This is the key tool for M6800 code that isn't wrapped in a Ghidra function,
     * including jump tables and trampolines between labelled functions.
     *
     * Response: one instruction per line:
     *   UNIPAK_ROM2::618f  LDX #0x6193   ; optional comment
     */
    private String disassembleRange(String startStr, String endStr) {
        if (startStr == null || startStr.isEmpty()) return "Start address is required";
        if (endStr   == null || endStr.isEmpty())   return "End address is required";

        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        try {
            Address startAddr = program.getAddressFactory().getAddress(startStr);
            Address endAddr   = program.getAddressFactory().getAddress(endStr);
            if (startAddr == null) return "Invalid start address: " + startStr;
            if (endAddr   == null) return "Invalid end address: "   + endStr;

            Listing listing = program.getListing();
            InstructionIterator instructions = listing.getInstructions(startAddr, true);

            StringBuilder result = new StringBuilder();
            while (instructions.hasNext()) {
                Instruction instr = instructions.next();
                if (instr.getAddress().compareTo(endAddr) > 0) break;

                String comment = listing.getComment(CodeUnit.EOL_COMMENT, instr.getAddress());
                String commentStr = (comment != null && !comment.isEmpty()) ? " ; " + comment : "";

                result.append(String.format("%s\t%s%s\n",
                        instr.getAddress(), instr.toString(), commentStr));
            }

            return result.length() > 0 ? result.toString().trim() : "No instructions found in range";

        } catch (Exception e) {
            return "Error disassembling range: " + e.getMessage();
        }
    }

    /**
     * Read the big-endian 16-bit pointer stored at an address and resolve it to a label.
     * Combines read_word + get_label_at into one call — the natural operation when
     * walking M6800 pointer tables.
     *
     * Response:
     *   ptr_address=UNIPAK_ROM2::6190
     *   raw_bytes=6C 20
     *   target=0x6C20
     *   target_address=UNIPAK_ROM2::6c20
     *   target_label=SOME_FUNCTION
     */
    private String resolvePointer(String addressStr) {
        if (addressStr == null || addressStr.isEmpty()) return "Address is required";

        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        try {
            Address addr = program.getAddressFactory().getAddress(addressStr);
            if (addr == null) return "Invalid address: " + addressStr;

            Memory memory = program.getMemory();
            byte[] buf = new byte[2];
            try {
                memory.getBytes(addr, buf);
            } catch (MemoryAccessException e) {
                return "Memory access error at " + addressStr + ": " + e.getMessage();
            }

            int wordVal = ((buf[0] & 0xFF) << 8) | (buf[1] & 0xFF);

            // Try same overlay space first, then default space
            Address targetAddr = null;
            String  targetLabel = "";

            AddressSpace[] spaces = new AddressSpace[]{
                    addr.getAddressSpace(),
                    program.getAddressFactory().getDefaultAddressSpace()
            };
            for (AddressSpace space : spaces) {
                try {
                    Address candidate = space.getAddress(wordVal);
                    Symbol sym = program.getSymbolTable().getPrimarySymbol(candidate);
                    if (sym != null) {
                        targetAddr  = candidate;
                        targetLabel = sym.getName();
                        break;
                    }
                    if (targetAddr == null) targetAddr = candidate;
                } catch (Exception ignored) { }
            }

            String targetAddrStr = (targetAddr != null)
                    ? targetAddr.toString()
                    : String.format("0x%04X", wordVal);

            return String.format(
                    "ptr_address=%s\nraw_bytes=%02X %02X\ntarget=0x%04X\ntarget_address=%s\ntarget_label=%s",
                    addressStr, buf[0] & 0xFF, buf[1] & 0xFF, wordVal, targetAddrStr, targetLabel);

        } catch (Exception e) {
            return "Error resolving pointer: " + e.getMessage();
        }
    }

    /**
     * Read all comment types at a given address.
     * Complements the existing set_decompiler_comment / set_disassembly_comment endpoints.
     *
     * Response:
     *   address=UNIPAK_ROM2::618f
     *   eol=end-of-line comment (or empty)
     *   pre=pre comment
     *   plate=plate comment
     *   post=post comment
     *   repeatable=repeatable comment
     */
    private String getCommentAt(String addressStr) {
        if (addressStr == null || addressStr.isEmpty()) return "Address is required";

        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        try {
            Address addr = program.getAddressFactory().getAddress(addressStr);
            if (addr == null) return "Invalid address: " + addressStr;

            Listing listing = program.getListing();
            String eol        = listing.getComment(CodeUnit.EOL_COMMENT,        addr);
            String pre        = listing.getComment(CodeUnit.PRE_COMMENT,        addr);
            String plate      = listing.getComment(CodeUnit.PLATE_COMMENT,      addr);
            String post       = listing.getComment(CodeUnit.POST_COMMENT,       addr);
            String repeatable = listing.getComment(CodeUnit.REPEATABLE_COMMENT, addr);

            return String.format("address=%s\neol=%s\npre=%s\nplate=%s\npost=%s\nrepeatable=%s",
                    addressStr,
                    eol        != null ? escapeNonAscii(eol)        : "",
                    pre        != null ? escapeNonAscii(pre)        : "",
                    plate      != null ? escapeNonAscii(plate)      : "",
                    post       != null ? escapeNonAscii(post)       : "",
                    repeatable != null ? escapeNonAscii(repeatable) : "");

        } catch (Exception e) {
            return "Error getting comments: " + e.getMessage();
        }
    }

    /**
     * Read the big-endian 16-bit word at an address and return its value and any
     * label at that value treated as an address.
     * Simpler than resolve_pointer when you just want the numeric value.
     *
     * Response:
     *   address=UNIPAK_ROM2::6190
     *   label=
     *   word=0x6C20 (27680)
     *   target_label=SOME_FUNCTION
     */
    private String readWord(String addressStr) {
        if (addressStr == null || addressStr.isEmpty()) return "Address is required";

        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        try {
            Address addr = program.getAddressFactory().getAddress(addressStr);
            if (addr == null) return "Invalid address: " + addressStr;

            Memory memory = program.getMemory();
            byte[] buf = new byte[2];
            try {
                memory.getBytes(addr, buf);
            } catch (MemoryAccessException e) {
                return "Memory access error at " + addressStr + ": " + e.getMessage();
            }

            int wordVal = ((buf[0] & 0xFF) << 8) | (buf[1] & 0xFF);

            String label = "";
            Symbol sym = program.getSymbolTable().getPrimarySymbol(addr);
            if (sym != null) label = sym.getName();

            // Try to find a label at the target value as an address
            String targetLabel = "";
            for (AddressSpace space : new AddressSpace[]{
                    addr.getAddressSpace(),
                    program.getAddressFactory().getDefaultAddressSpace()}) {
                try {
                    Address tgt = space.getAddress(wordVal);
                    Symbol ts = program.getSymbolTable().getPrimarySymbol(tgt);
                    if (ts != null) { targetLabel = ts.getName(); break; }
                } catch (Exception ignored) { }
            }

            return String.format("address=%s\nlabel=%s\nword=0x%04X (%d)\ntarget_label=%s",
                    addressStr, label, wordVal, wordVal, targetLabel);

        } catch (Exception e) {
            return "Error reading word: " + e.getMessage();
        }
    }

    /**
     * Search for a byte pattern within an optional address range.
     * hex is a hex string with or without spaces, e.g. "A1 6C 20" or "A16C20".
     * start/end are optional; if omitted the entire program is searched.
     * Returns up to limit matches (default 20, max 200).
     *
     * Response: one match per line:
     *   UNIPAK_ROM2::618f  A1 6C 20  [FAMILY_PIN_TABLE]
     */
    private String searchBytes(String hexPattern, String startStr, String endStr, int limit) {
        if (hexPattern == null || hexPattern.isEmpty()) return "hex pattern is required";

        hexPattern = hexPattern.replaceAll("\\s+", "").toUpperCase();
        if (hexPattern.length() % 2 != 0) return "hex pattern must have an even number of hex digits";

        byte[] pattern = new byte[hexPattern.length() / 2];
        try {
            for (int i = 0; i < pattern.length; i++) {
                pattern[i] = (byte) Integer.parseInt(hexPattern.substring(i * 2, i * 2 + 2), 16);
            }
        } catch (NumberFormatException e) {
            return "Invalid hex pattern: " + e.getMessage();
        }

        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        try {
            Memory memory = program.getMemory();

            Address startAddr = null;
            Address endAddr   = null;
            if (startStr != null && !startStr.isEmpty())
                startAddr = program.getAddressFactory().getAddress(startStr);
            if (endStr   != null && !endStr.isEmpty())
                endAddr   = program.getAddressFactory().getAddress(endStr);

            // Build search set from all initialized blocks, filtered to range
            AddressSet searchSet = new AddressSet();
            for (MemoryBlock block : memory.getBlocks()) {
                if (!block.isInitialized()) continue;
                Address bs = block.getStart();
                Address be = block.getEnd();
                if (startAddr != null && be.compareTo(startAddr)  < 0) continue;
                if (endAddr   != null && bs.compareTo(endAddr)    > 0) continue;
                Address from = (startAddr != null && bs.compareTo(startAddr) < 0) ? startAddr : bs;
                Address to   = (endAddr   != null && be.compareTo(endAddr)   > 0) ? endAddr   : be;
                try { searchSet.addRange(from, to); } catch (Exception ignored) { }
            }

            if (limit < 1)   limit = 1;
            if (limit > 200) limit = 200;

            // Build display hex string once
            StringBuilder hexDisplay = new StringBuilder();
            for (int i = 0; i < pattern.length; i++) {
                if (i > 0) hexDisplay.append(' ');
                hexDisplay.append(String.format("%02X", pattern[i] & 0xFF));
            }

            List<String> matches = new ArrayList<>();
            Address searchFrom = searchSet.isEmpty() ? null : searchSet.getMinAddress();

            while (searchFrom != null && matches.size() < limit) {
                Address found = memory.findBytes(searchFrom, pattern, null, true, new ConsoleTaskMonitor());
                if (found == null) break;

                String lbl = "";
                Symbol sym = program.getSymbolTable().getPrimarySymbol(found);
                if (sym != null) lbl = "  [" + sym.getName() + "]";

                matches.add(String.format("%s\t%s%s", found, hexDisplay.toString(), lbl));

                try { searchFrom = found.add(1); }
                catch (Exception e) { break; }
            }

            if (matches.isEmpty()) return "No matches found for pattern: " + hexPattern;
            return String.join("\n", matches);

        } catch (Exception e) {
            return "Error searching bytes: " + e.getMessage();
        }
    }

    /**
     * List all entry points and interrupt vectors defined in the program.
     * On M6800 firmware this immediately surfaces the reset/IRQ/NMI/SWI vectors.
     *
     * Response: one entry per line:
     *   address  name  [type]
     */
    private String getEntryPoints() {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        SymbolTable symTable = program.getSymbolTable();
        SymbolIterator it = symTable.getAllSymbols(true);

        Set<String> seenAddrs = new HashSet<>();
        List<String> lines = new ArrayList<>();

        while (it.hasNext()) {
            Symbol sym = it.next();
            String name = sym.getName().toUpperCase();
            boolean isEntryPoint = sym.isExternalEntryPoint();
            boolean isVector =
                    name.contains("VECTOR") || name.contains("RESET") ||
                            name.contains("IRQ")    || name.contains("NMI")   ||
                            name.contains("SWI")    || name.contains("RST")   ||
                            name.contains("ENTRY");

            if (isEntryPoint || isVector) {
                String addrStr = sym.getAddress().toString();
                if (seenAddrs.add(addrStr)) {
                    lines.add(String.format("%s\t%s\t[%s]",
                            sym.getAddress(),
                            escapeNonAscii(sym.getName()),
                            sym.getSymbolType().toString()));
                }
            }
        }

        if (lines.isEmpty()) return "No entry points or vectors found";
        Collections.sort(lines);
        return String.join("\n", lines);
    }


    // ----------------------------------------------------------------------------------
    // Sentinel-terminated table tools
    // ----------------------------------------------------------------------------------

    /**
     * Read bytes from a start address, advancing one byte at a time, until
     * the specified terminator byte is encountered OR the safety cap {@code max}
     * is reached.  The terminator byte itself is included in the returned data.
     *
     * Response (plain text):
     *   address=UNIPAK_ROM2::618f  label=FAMILY_PIN_TABLE  length=213  terminated=true  terminator_at=UNIPAK_ROM2::633b
     *   01 75 7C 00 05 75 CA 00 ... 00
     *
     * Query params:
     *   address    – start address (required)
     *   terminator – one-byte hex value to stop at, default "00"
     *   max        – safety cap in bytes, 1–65536, default 4096
     */
    private String readUntilByte(String addressStr, String terminatorHex, int max) {
        if (addressStr == null || addressStr.isEmpty()) return "Address is required";

        // Parse terminator
        int termValue = 0x00;
        if (terminatorHex != null && !terminatorHex.isEmpty()) {
            try {
                termValue = Integer.parseInt(terminatorHex.replaceAll("\\s+", ""), 16) & 0xFF;
            } catch (NumberFormatException e) {
                return "Invalid terminator hex value: " + terminatorHex;
            }
        }

        if (max < 1)     max = 1;
        if (max > 65536) max = 65536;

        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        try {
            Address startAddr = program.getAddressFactory().getAddress(addressStr);
            if (startAddr == null) return "Invalid address: " + addressStr;

            Memory memory = program.getMemory();

            // Read one byte at a time until terminator or cap
            List<Byte> collected = new ArrayList<>();
            Address    current   = startAddr;
            boolean    terminated = false;
            Address    termAddr   = null;

            for (int i = 0; i < max; i++) {
                byte b;
                try {
                    b = memory.getByte(current);
                } catch (MemoryAccessException e) {
                    break; // ran off initialized memory
                }
                collected.add(b);
                if ((b & 0xFF) == termValue) {
                    terminated = true;
                    termAddr   = current;
                    break;
                }
                try { current = current.add(1); }
                catch (Exception e) { break; }
            }

            // Primary label at start
            String label = "";
            Symbol sym = program.getSymbolTable().getPrimarySymbol(startAddr);
            if (sym != null) label = sym.getName();

            // Build hex string
            StringBuilder hex = new StringBuilder();
            for (int i = 0; i < collected.size(); i++) {
                if (i > 0) hex.append(' ');
                hex.append(String.format("%02X", collected.get(i) & 0xFF));
            }

            String termAddrStr = (termAddr != null) ? termAddr.toString() : "(not found)";

            return String.format(
                    "address=%s  label=%s  length=%d  terminated=%b  terminator_at=%s\n%s",
                    addressStr, label, collected.size(), terminated, termAddrStr, hex.toString());

        } catch (Exception e) {
            return "Error in read_until_byte: " + e.getMessage();
        }
    }

    /**
     * Read a sentinel-terminated array of fixed-size structs from memory.
     * The array ends when the first byte of the next entry equals the sentinel.
     *
     * For each entry, the response contains one row:
     *   index  entry_address  raw_hex_bytes  [addr_label if bytes 1-2 resolve to a known symbol]
     *
     * Followed by a summary line:
     *   total=N  start=...  end=...  (one past last entry)
     *
     * Query params:
     *   address   – start address of the first entry (required)
     *   stride    – struct size in bytes, 1–64, default 4
     *   sentinel  – one-byte hex value that marks end-of-table, default "00"
     *   max       – maximum number of entries to return, 1–4096, default 512
     *
     * Label resolution (when stride == 4):
     *   Bytes [1..2] are treated as a big-endian 16-bit pointer; if a symbol
     *   exists at that address it is appended as [LABEL] for quick navigation.
     *   This matches the UNIPAK_FAMILY_ENTRY layout exactly.
     */
    private String readStructArray(String addressStr, int stride, String sentinelHex, int max) {
        if (addressStr == null || addressStr.isEmpty()) return "Address is required";

        // Parse sentinel
        int sentValue = 0x00;
        if (sentinelHex != null && !sentinelHex.isEmpty()) {
            try {
                sentValue = Integer.parseInt(sentinelHex.replaceAll("\\s+", ""), 16) & 0xFF;
            } catch (NumberFormatException e) {
                return "Invalid sentinel hex value: " + sentinelHex;
            }
        }

        if (stride < 1)  stride = 1;
        if (stride > 64) stride = 64;
        if (max < 1)     max    = 1;
        if (max > 4096)  max    = 4096;

        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        try {
            Address baseAddr = program.getAddressFactory().getAddress(addressStr);
            if (baseAddr == null) return "Invalid address: " + addressStr;

            Memory     memory   = program.getMemory();
            SymbolTable symTbl  = program.getSymbolTable();
            byte[]     rowBuf   = new byte[stride];
            StringBuilder sb    = new StringBuilder();

            // Header
            String startLabel = "";
            Symbol startSym = symTbl.getPrimarySymbol(baseAddr);
            if (startSym != null) startLabel = startSym.getName();
            sb.append(String.format("# Struct array at %s (%s)  stride=%d  sentinel=$%02X%n",
                    addressStr, startLabel, stride, sentValue));
            sb.append(String.format("%-6s  %-28s  %-s%n", "INDEX", "ADDRESS", "BYTES  [LABEL]"));

            Address current = baseAddr;
            int     count   = 0;

            while (count < max) {
                // Peek first byte to check sentinel
                byte firstByte;
                try {
                    firstByte = memory.getByte(current);
                } catch (MemoryAccessException e) {
                    sb.append(String.format("# Ran off initialized memory after %d entries at %s%n",
                            count, current));
                    break;
                }

                if ((firstByte & 0xFF) == sentValue) {
                    // Terminator found – record its address
                    sb.append(String.format("# Terminator $%02X at %s%n", sentValue, current));
                    break;
                }

                // Read full stride
                int bytesRead;
                try {
                    bytesRead = memory.getBytes(current, rowBuf);
                } catch (MemoryAccessException e) {
                    sb.append(String.format("# Memory read failed at %s: %s%n",
                            current, e.getMessage()));
                    break;
                }

                // Build hex display
                StringBuilder hexPart = new StringBuilder();
                for (int i = 0; i < bytesRead; i++) {
                    if (i > 0) hexPart.append(' ');
                    hexPart.append(String.format("%02X", rowBuf[i] & 0xFF));
                }

                // Optional label resolution:
                // For stride==4 treat bytes[1..2] as a big-endian pointer (UNIPAK_FAMILY_ENTRY layout).
                // For any stride >= 3 we attempt bytes[1..2] as a pointer.
                String labelInfo = "";
                if (stride >= 3 && bytesRead >= 3) {
                    int ptrVal = ((rowBuf[1] & 0xFF) << 8) | (rowBuf[2] & 0xFF);
                    // Try same address space first, then default space
                    for (AddressSpace space : new AddressSpace[]{
                            current.getAddressSpace(),
                            program.getAddressFactory().getDefaultAddressSpace()}) {
                        try {
                            Address ptrAddr = space.getAddress(ptrVal);
                            Symbol  ptrSym  = symTbl.getPrimarySymbol(ptrAddr);
                            if (ptrSym != null) {
                                labelInfo = "  [" + ptrSym.getName() + "]";
                                break;
                            }
                        } catch (Exception ignored) { }
                    }
                }

                sb.append(String.format("[%04d]  %-28s  %s%s%n",
                        count, current.toString(), hexPart.toString(), labelInfo));

                count++;
                try { current = current.add(stride); }
                catch (Exception e) { break; }
            }

            sb.append(String.format("# total=%d  start=%s  next=%s",
                    count, addressStr, current));

            return sb.toString();

        } catch (Exception e) {
            return "Error in read_struct_array: " + e.getMessage();
        }
    }

    /**
     * List all functions whose entry points fall within [startStr, endStr] (inclusive).
     * Returns one function per line:
     *   address  name  signature
     */
    private String listMethodsInRange(String startStr, String endStr, int offset, int limit) {
        if (startStr == null || startStr.isEmpty()) return "Start address is required";
        if (endStr   == null || endStr.isEmpty())   return "End address is required";

        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        try {
            Address startAddr = program.getAddressFactory().getAddress(startStr);
            Address endAddr   = program.getAddressFactory().getAddress(endStr);
            if (startAddr == null) return "Invalid start address: " + startStr;
            if (endAddr   == null) return "Invalid end address: "   + endStr;

            List<String> lines = new ArrayList<>();
            for (Function func : program.getFunctionManager().getFunctions(startAddr, true)) {
                Address entry = func.getEntryPoint();
                if (entry.compareTo(endAddr) > 0) break;
                lines.add(String.format("%s\t%s\t%s",
                        entry,
                        escapeNonAscii(func.getName()),
                        escapeNonAscii(func.getSignature().toString())));
            }

            if (lines.isEmpty()) return "No functions found in range";
            return paginateList(lines, offset, limit);

        } catch (Exception e) {
            return "Error listing methods in range: " + e.getMessage();
        }
    }

    /**
     * Orientation snapshot at an address.  Returns everything needed to
     * understand where you are before touching any bytes:
     *
     *   [address]
     *   address=UNIPAK_ROM2::618f
     *   label=FAMILY_PIN_TABLE
     *   space=UNIPAK_ROM2
     *
     *   [memory_block]
     *   name=UNIPAK_ROM2
     *   start=UNIPAK_ROM2::6000
     *   end=UNIPAK_ROM2::7fff
     *   size=8192
     *   permissions=r-x
     *
     *   [enclosing_function]
     *   none  (or: name / entry / signature)
     *
     *   [prev_label]   — nearest label strictly before the address
     *   [next_label]   — nearest label strictly after the address
     *
     *   [labels_in_radius]
     *   UNIPAK_ROM2::618f  FAMILY_PIN_TABLE
     *   UNIPAK_ROM2::6364  FAMILY_DEFINITION_TABLE
     *   ...
     *
     *   [prev_data]    — defined data item immediately before the address
     *   [next_data]    — defined data item immediately at or after the address
     *
     *   [nearby_functions]
     *   UNIPAK_ROM2::6000  some_func  void some_func()
     *   ...
     *
     * Query params:
     *   address – target address (required)
     *   radius  – how many bytes before/after to scan for labels, data, and
     *             functions.  1–65536, default 256.
     */
    private String getContextAt(String addressStr, int radius) {
        if (addressStr == null || addressStr.isEmpty()) return "Address is required";
        if (radius < 1)     radius = 1;
        if (radius > 65536) radius = 65536;

        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        try {
            Address addr = program.getAddressFactory().getAddress(addressStr);
            if (addr == null) return "Invalid address: " + addressStr;

            StringBuilder sb = new StringBuilder();

            // ── [address] ──────────────────────────────────────────────────
            sb.append("[address]\n");
            sb.append("address=").append(addr).append('\n');
            Symbol primary = program.getSymbolTable().getPrimarySymbol(addr);
            sb.append("label=").append(primary != null ? primary.getName() : "(none)").append('\n');
            sb.append("space=").append(addr.getAddressSpace().getName()).append('\n');
            sb.append('\n');

            // ── [memory_block] ─────────────────────────────────────────────
            sb.append("[memory_block]\n");
            MemoryBlock block = program.getMemory().getBlock(addr);
            if (block == null) {
                sb.append("none\n");
            } else {
                sb.append("name=").append(block.getName()).append('\n');
                sb.append("start=").append(block.getStart()).append('\n');
                sb.append("end=").append(block.getEnd()).append('\n');
                sb.append("size=").append(block.getSize()).append('\n');
                sb.append("permissions=")
                        .append(block.isRead()    ? "r" : "-")
                        .append(block.isWrite()   ? "w" : "-")
                        .append(block.isExecute() ? "x" : "-")
                        .append('\n');
            }
            sb.append('\n');

            // ── [enclosing_function] ────────────────────────────────────────
            sb.append("[enclosing_function]\n");
            Function enclosing = program.getFunctionManager().getFunctionContaining(addr);
            if (enclosing == null) {
                sb.append("none\n");
            } else {
                sb.append("name=").append(escapeNonAscii(enclosing.getName())).append('\n');
                sb.append("entry=").append(enclosing.getEntryPoint()).append('\n');
                sb.append("signature=").append(escapeNonAscii(enclosing.getSignature().toString())).append('\n');
            }
            sb.append('\n');

            // ── [labels_in_radius] — sorted, with prev/next identified ─────
            Address scanStart = null;
            Address scanEnd   = null;
            try { scanStart = addr.subtract(radius); } catch (Exception e) {
                scanStart = (block != null) ? block.getStart() : addr;
            }
            try { scanEnd = addr.add(radius); } catch (Exception e) {
                scanEnd = (block != null) ? block.getEnd() : addr;
            }

            SymbolTable symTable = program.getSymbolTable();
            List<String> labelLines = new ArrayList<>();
            String prevLabelLine = null;
            String nextLabelLine = null;

            SymbolIterator symIter = symTable.getSymbolIterator(scanStart, true);
            while (symIter.hasNext()) {
                Symbol sym = symIter.next();
                if (sym.getAddress().compareTo(scanEnd) > 0) break;
                String line = sym.getAddress() + "\t" + escapeNonAscii(sym.getName());
                labelLines.add(line);
                // Track the immediately preceding and following labels
                if (sym.getAddress().compareTo(addr) < 0) prevLabelLine = line;
                else if (sym.getAddress().compareTo(addr) > 0 && nextLabelLine == null) nextLabelLine = line;
            }

            sb.append("[prev_label]\n");
            sb.append(prevLabelLine != null ? prevLabelLine : "none").append('\n');
            sb.append('\n');

            sb.append("[next_label]\n");
            sb.append(nextLabelLine != null ? nextLabelLine : "none").append('\n');
            sb.append('\n');

            sb.append("[labels_in_radius]\n");
            if (labelLines.isEmpty()) sb.append("none\n");
            else for (String l : labelLines) sb.append(l).append('\n');
            sb.append('\n');

            // ── [prev_data] / [next_data] ───────────────────────────────────
            Listing listing = program.getListing();

            sb.append("[prev_data]\n");
            Data prevData = listing.getDefinedDataBefore(addr);
            if (prevData == null || (block != null && !block.contains(prevData.getAddress()))) {
                sb.append("none\n");
            } else {
                String lbl = prevData.getLabel() != null ? prevData.getLabel() : "(unnamed)";
                sb.append(String.format("%s\t%s\t%s\t%s\n",
                        prevData.getAddress(),
                        escapeNonAscii(lbl),
                        prevData.getDataType().getName(),
                        escapeNonAscii(prevData.getDefaultValueRepresentation())));
            }
            sb.append('\n');

            sb.append("[next_data]\n");
            Data nextData = listing.getDefinedDataAfter(addr);
            if (nextData == null || (block != null && !block.contains(nextData.getAddress()))) {
                sb.append("none\n");
            } else {
                String lbl = nextData.getLabel() != null ? nextData.getLabel() : "(unnamed)";
                sb.append(String.format("%s\t%s\t%s\t%s\n",
                        nextData.getAddress(),
                        escapeNonAscii(lbl),
                        nextData.getDataType().getName(),
                        escapeNonAscii(nextData.getDefaultValueRepresentation())));
            }
            sb.append('\n');

            // ── [nearby_functions] ──────────────────────────────────────────
            sb.append("[nearby_functions]\n");
            List<String> funcLines = new ArrayList<>();
            for (Function f : program.getFunctionManager().getFunctions(scanStart, true)) {
                if (f.getEntryPoint().compareTo(scanEnd) > 0) break;
                funcLines.add(String.format("%s\t%s\t%s",
                        f.getEntryPoint(),
                        escapeNonAscii(f.getName()),
                        escapeNonAscii(f.getSignature().toString())));
            }
            if (funcLines.isEmpty()) sb.append("none\n");
            else for (String l : funcLines) sb.append(l).append('\n');

            return sb.toString().trim();

        } catch (Exception e) {
            return "Error in get_context_at: " + e.getMessage();
        }
    }

    // ----------------------------------------------------------------------------------
    // Data type introspection and creation
    // ----------------------------------------------------------------------------------

    /**
     * List all data types registered in the program's DataTypeManager.
     * Optional filter is a case-insensitive substring match on the type name.
     *
     * Response: one type per line:
     *   path=<category path>/<name>  kind=<struct|union|enum|typedef|array|pointer|builtin>  size=<bytes>
     */
    private String listDataTypes(String filter, int offset, int limit) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        DataTypeManager dtm = program.getDataTypeManager();
        List<String> lines = new ArrayList<>();

        Iterator<DataType> it = dtm.getAllDataTypes();
        while (it.hasNext()) {
            DataType dt = it.next();
            if (filter != null && !filter.isEmpty() &&
                    !dt.getName().toLowerCase().contains(filter.toLowerCase())) continue;

            String kind;
            if      (dt instanceof Structure)  kind = "struct";
            else if (dt instanceof Union)       kind = "union";
            else if (dt instanceof Enum)        kind = "enum";
            else if (dt instanceof TypeDef)     kind = "typedef";
            else if (dt instanceof Array)       kind = "array";
            else if (dt instanceof PointerDataType) kind = "pointer";
            else                                kind = "builtin";

            int size = -1;
            try { size = dt.getLength(); } catch (Exception ignored) {}

            lines.add(String.format("path=%s  kind=%s  size=%d",
                    dt.getPathName(), kind, size));
        }

        Collections.sort(lines);
        if (lines.isEmpty()) return filter != null
                ? "No data types matching '" + filter + "'"
                : "No data types found";
        return paginateList(lines, offset, limit);
    }

    /**
     * Fully describe a named data type.
     *
     * For struct/union: lists every field with offset, name, type, size.
     * For enum:         lists every member with name and value.
     * For typedef:      shows the underlying base type.
     * For array:        shows element type and count.
     * For pointer:      shows the pointed-to type.
     *
     * Response example for a struct:
     *   name=UNIPAK_FAMILY_ENTRY
     *   path=/UNIPAK_FAMILY_ENTRY
     *   kind=struct
     *   size=4
     *   [fields]
     *   offset=0  name=family_id  type=uchar  size=1
     *   offset=1  name=entry_addr  type=ushort  size=2
     *   offset=3  name=flags  type=uchar  size=1
     */
    private String getDataType(String typeName) {
        if (typeName == null || typeName.isEmpty()) return "Type name is required";

        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        DataTypeManager dtm = program.getDataTypeManager();

        // Try exact path first, then search all categories
        DataType dt = dtm.getDataType("/" + typeName);
        if (dt == null) dt = findDataTypeByNameInAllCategories(dtm, typeName);
        if (dt == null) return "Data type not found: " + typeName;

        StringBuilder sb = new StringBuilder();
        sb.append("name=").append(dt.getName()).append('\n');
        sb.append("path=").append(dt.getPathName()).append('\n');

        if (dt instanceof Structure) {
            Structure s = (Structure) dt;
            sb.append("kind=struct\n");
            sb.append("size=").append(s.getLength()).append('\n');
            sb.append("[fields]\n");
            for (ghidra.program.model.data.DataTypeComponent c : s.getDefinedComponents()) {
                String fname = c.getFieldName() != null ? c.getFieldName() : "(padding)";
                sb.append(String.format("offset=%-4d  name=%-24s  type=%-20s  size=%d\n",
                        c.getOffset(),
                        fname,
                        c.getDataType().getName(),
                        c.getLength()));
            }

        } else if (dt instanceof Union) {
            Union u = (Union) dt;
            sb.append("kind=union\n");
            sb.append("size=").append(u.getLength()).append('\n');
            sb.append("[members]\n");
            for (ghidra.program.model.data.DataTypeComponent c : u.getDefinedComponents()) {
                String fname = c.getFieldName() != null ? c.getFieldName() : "(unnamed)";
                sb.append(String.format("name=%-24s  type=%-20s  size=%d\n",
                        fname,
                        c.getDataType().getName(),
                        c.getLength()));
            }

        } else if (dt instanceof Enum) {
            Enum e = (Enum) dt;
            sb.append("kind=enum\n");
            sb.append("size=").append(e.getLength()).append('\n');
            sb.append("[members]\n");
            for (String mname : e.getNames()) {
                sb.append(String.format("name=%-32s  value=0x%X (%d)\n",
                        mname, e.getValue(mname), e.getValue(mname)));
            }

        } else if (dt instanceof TypeDef) {
            TypeDef td = (TypeDef) dt;
            sb.append("kind=typedef\n");
            sb.append("size=").append(td.getLength()).append('\n');
            sb.append("base_type=").append(td.getBaseDataType().getPathName()).append('\n');

        } else if (dt instanceof Array) {
            Array a = (Array) dt;
            sb.append("kind=array\n");
            sb.append("size=").append(a.getLength()).append('\n');
            sb.append("element_type=").append(a.getDataType().getPathName()).append('\n');
            sb.append("element_count=").append(a.getNumElements()).append('\n');
            sb.append("element_size=").append(a.getElementLength()).append('\n');

        } else if (dt instanceof PointerDataType) {
            sb.append("kind=pointer\n");
            sb.append("size=").append(dt.getLength()).append('\n');
            DataType pointed = ((PointerDataType) dt).getDataType();
            sb.append("points_to=").append(pointed != null ? pointed.getPathName() : "void").append('\n');

        } else {
            sb.append("kind=builtin\n");
            sb.append("size=").append(dt.getLength()).append('\n');
            sb.append("description=").append(dt.getDescription()).append('\n');
        }

        return sb.toString().trim();
    }

    /**
     * Create a new struct data type in the program's DataTypeManager.
     *
     * fieldsSpec is a comma-separated list of   fieldname:typename:size
     * where size is only used when typename is not a known named type
     * (i.e. for explicit Undefined padding).  For named types the size
     * is taken from the type itself.
     *
     * Example:
     *   name=UNIPAK_FAMILY_ENTRY
     *   fields=family_id:uchar:1,entry_addr:ushort:2,flags:uchar:1
     *   category=/   (optional, defaults to root)
     *
     * Response:
     *   Created struct UNIPAK_FAMILY_ENTRY  size=4  path=/UNIPAK_FAMILY_ENTRY
     *   field[0] offset=0  family_id  uchar  1
     *   field[1] offset=1  entry_addr  ushort  2
     *   field[2] offset=3  flags  uchar  1
     */
    private String createStruct(String name, String fieldsSpec, String category) {
        if (name == null || name.isEmpty())       return "Struct name is required";
        if (fieldsSpec == null || fieldsSpec.isEmpty()) return "fields spec is required";

        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        final StringBuilder result = new StringBuilder();
        final AtomicBoolean success = new AtomicBoolean(false);

        try {
            SwingUtilities.invokeAndWait(() -> {
                int tx = program.startTransaction("Create struct " + name);
                try {
                    DataTypeManager dtm = program.getDataTypeManager();
                    CategoryPath catPath = (category != null && !category.isEmpty())
                            ? new CategoryPath(category) : CategoryPath.ROOT;

                    StructureDataType struct = new StructureDataType(catPath, name, 0, dtm);

                    String[] fieldDefs = fieldsSpec.split(",");
                    int fieldIndex = 0;
                    for (String fieldDef : fieldDefs) {
                        fieldDef = fieldDef.trim();
                        String[] parts = fieldDef.split(":");
                        if (parts.length < 2) {
                            result.append("Warning: skipping malformed field spec '").append(fieldDef).append("'\n");
                            continue;
                        }
                        String fname    = parts[0].trim();
                        String ftypeName = parts[1].trim();
                        int    fsize    = parts.length >= 3 ? parseIntOrDefault(parts[2].trim(), 1) : 1;

                        DataType ftype = resolveDataType(dtm, ftypeName);
                        if (ftype == null) {
                            result.append("Warning: unknown type '").append(ftypeName)
                                    .append("' for field '").append(fname).append("', using undefined\n");
                            ftype = new Undefined1DataType();
                            fsize = 1;
                        } else {
                            // Use the type's own length unless it is variable-length
                            int typeLen = ftype.getLength();
                            if (typeLen > 0) fsize = typeLen;
                        }

                        int offset = struct.getLength(); // append at end
                        struct.add(ftype, fsize, fname, null);
                        result.append(String.format("field[%d] offset=%d  %s  %s  %d\n",
                                fieldIndex, offset, fname, ftype.getName(), fsize));
                        fieldIndex++;
                    }

                    // Register in the manager (replace on conflict)
                    DataType resolved = dtm.addDataType(struct, DataTypeConflictHandler.REPLACE_HANDLER);
                    result.insert(0, String.format("Created struct %s  size=%d  path=%s\n",
                            resolved.getName(), resolved.getLength(), resolved.getPathName()));
                    success.set(true);

                } catch (Exception e) {
                    result.append("Error creating struct: ").append(e.getMessage());
                    Msg.error(this, "Error creating struct", e);
                } finally {
                    program.endTransaction(tx, success.get());
                }
            });
        } catch (InterruptedException | InvocationTargetException e) {
            return "Failed to create struct on Swing thread: " + e.getMessage();
        }

        return result.toString().trim();
    }

    /**
     * Apply (stamp) a named data type at a specific address in the listing.
     * This makes Ghidra render the raw bytes as a structured type — identical
     * to right-clicking in the listing and choosing "Data → <type>".
     *
     * POST params:
     *   address   – target address
     *   type_name – name of an existing type in the DataTypeManager
     *
     * Response:
     *   Applied UNIPAK_FAMILY_ENTRY (4 bytes) at UNIPAK_ROM2::618f
     */
    private String applyDataTypeAt(String addressStr, String typeName) {
        if (addressStr == null || addressStr.isEmpty()) return "Address is required";
        if (typeName   == null || typeName.isEmpty())   return "Type name is required";

        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        final StringBuilder result = new StringBuilder();
        final AtomicBoolean success = new AtomicBoolean(false);

        try {
            SwingUtilities.invokeAndWait(() -> {
                int tx = program.startTransaction("Apply data type " + typeName + " at " + addressStr);
                try {
                    Address addr = program.getAddressFactory().getAddress(addressStr);
                    if (addr == null) {
                        result.append("Invalid address: ").append(addressStr);
                        return;
                    }

                    DataTypeManager dtm = program.getDataTypeManager();
                    DataType dt = dtm.getDataType("/" + typeName);
                    if (dt == null) dt = findDataTypeByNameInAllCategories(dtm, typeName);
                    if (dt == null) {
                        result.append("Data type not found: ").append(typeName);
                        return;
                    }

                    DataUtilities.createData(program, addr, dt, -1,
                            ClearDataMode.CLEAR_ALL_CONFLICT_DATA);

                    result.append(String.format("Applied %s (%d bytes) at %s",
                            dt.getName(), dt.getLength(), addressStr));
                    success.set(true);

                } catch (Exception e) {
                    result.append("Error applying data type: ").append(e.getMessage());
                    Msg.error(this, "Error applying data type", e);
                } finally {
                    program.endTransaction(tx, success.get());
                }
            });
        } catch (InterruptedException | InvocationTargetException e) {
            return "Failed to apply data type on Swing thread: " + e.getMessage();
        }

        return result.toString().trim();
    }

    // ----------------------------------------------------------------------------------
    // Bulk annotation and instruction-level tools
    // ----------------------------------------------------------------------------------

    /**
     * Write EOL comments at multiple addresses in a single transaction.
     *
     * Request body: a JSON array of objects, each with "address" and "comment":
     *   [{"address":"UNIPAK_ROM2::618f","comment":"SWI $05 — read_byte"},
     *    {"address":"UNIPAK_ROM2::6193","comment":"SWI $06 — write_byte"},
     *    ...]
     *
     * Response: one result line per entry:
     *   OK   UNIPAK_ROM2::618f
     *   OK   UNIPAK_ROM2::6193
     *   FAIL UNIPAK_ROM2::xxxx  <reason>
     *   ---
     *   total=N  ok=N  fail=N
     */
    private String setCommentsBulk(String jsonBody) {
        if (jsonBody == null || jsonBody.trim().isEmpty()) return "Request body is required";

        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        // Minimal hand-rolled JSON array parser — avoids adding a JSON library
        // dependency.  Expects the exact format described above.
        // Entries: [{"address":"...","comment":"..."}, ...]
        List<String[]> entries = new ArrayList<>(); // [address, comment]
        try {
            String s = jsonBody.trim();
            if (!s.startsWith("[")) return "Body must be a JSON array";
            s = s.substring(1);
            if (s.endsWith("]")) s = s.substring(0, s.length() - 1);

            // Split on },{  — works as long as comments don't contain that sequence.
            // For robustness we unescape \\n and \\t in comment values.
            for (String chunk : s.split("\\},\\s*\\{")) {
                chunk = chunk.replaceAll("^\\{|\\}$", "").trim();
                String addr    = extractJsonString(chunk, "address");
                String comment = extractJsonString(chunk, "comment");
                if (addr != null && comment != null) {
                    entries.add(new String[]{addr, comment});
                }
            }
        } catch (Exception e) {
            return "Failed to parse JSON body: " + e.getMessage();
        }

        if (entries.isEmpty()) return "No valid entries found in JSON body";

        final int[]        counts  = {0, 0}; // [ok, fail]
        final StringBuilder result = new StringBuilder();

        try {
            SwingUtilities.invokeAndWait(() -> {
                int tx = program.startTransaction("Bulk set EOL comments");
                try {
                    Listing listing = program.getListing();
                    for (String[] entry : entries) {
                        String addrStr  = entry[0];
                        String comment  = entry[1];
                        // Unescape common JSON escape sequences
                        comment = comment.replace("\\n", "\n")
                                .replace("\\t", "\t")
                                .replace("\\\"", "\"")
                                .replace("\\\\", "\\");
                        try {
                            Address addr = program.getAddressFactory().getAddress(addrStr);
                            if (addr == null) throw new Exception("Invalid address");
                            listing.setComment(addr, CodeUnit.EOL_COMMENT, comment);
                            result.append("OK   ").append(addrStr).append('\n');
                            counts[0]++;
                        } catch (Exception e) {
                            result.append("FAIL ").append(addrStr)
                                    .append("  ").append(e.getMessage()).append('\n');
                            counts[1]++;
                        }
                    }
                } finally {
                    program.endTransaction(tx, true);
                }
            });
        } catch (InterruptedException | InvocationTargetException e) {
            return "Failed to execute bulk comment on Swing thread: " + e.getMessage();
        }

        result.append("---\ntotal=").append(entries.size())
                .append("  ok=").append(counts[0])
                .append("  fail=").append(counts[1]);
        return result.toString().trim();
    }

    /**
     * Minimal helper: extract a string value for a given key from a flat
     * JSON object fragment (no nesting).  Returns null if not found.
     * e.g. extractJsonString('"address":"foo","comment":"bar"', "address") → "foo"
     */
    private String extractJsonString(String chunk, String key) {
        String search = "\"" + key + "\"";
        int ki = chunk.indexOf(search);
        if (ki < 0) return null;
        int colon = chunk.indexOf(':', ki + search.length());
        if (colon < 0) return null;
        int q1 = chunk.indexOf('"', colon + 1);
        if (q1 < 0) return null;
        // Find closing quote, respecting backslash escapes
        int q2 = q1 + 1;
        while (q2 < chunk.length()) {
            if (chunk.charAt(q2) == '\\') { q2 += 2; continue; }
            if (chunk.charAt(q2) == '"')  break;
            q2++;
        }
        if (q2 >= chunk.length()) return null;
        return chunk.substring(q1 + 1, q2);
    }

    /**
     * Find every instruction with a given mnemonic in an optional address range.
     *
     * For each match returns a tab-separated line:
     *   address  instruction_text  next_byte_hex  existing_eol_comment
     *
     * next_byte_hex is the raw byte immediately following the instruction —
     * for M6800 SWI this is the software interrupt number.
     * "existing_eol_comment" is empty string if no comment is set.
     *
     * Query params:
     *   mnemonic – instruction mnemonic to match, case-insensitive (required)
     *   start    – optional start address
     *   end      – optional end address
     *   limit    – max results, default 500
     */
    private String findInstruction(String mnemonic, String startStr, String endStr, int limit) {
        if (mnemonic == null || mnemonic.isEmpty()) return "mnemonic is required";
        if (limit < 1)   limit = 1;
        if (limit > 5000) limit = 5000;

        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        try {
            Address startAddr = null;
            Address endAddr   = null;
            if (startStr != null && !startStr.isEmpty())
                startAddr = program.getAddressFactory().getAddress(startStr);
            if (endStr   != null && !endStr.isEmpty())
                endAddr   = program.getAddressFactory().getAddress(endStr);

            Listing  listing = program.getListing();
            Memory   memory  = program.getMemory();
            String   mnUpper = mnemonic.trim().toUpperCase();

            InstructionIterator it = (startAddr != null)
                    ? listing.getInstructions(startAddr, true)
                    : listing.getInstructions(true);

            List<String> lines = new ArrayList<>();

            while (it.hasNext() && lines.size() < limit) {
                Instruction instr = it.next();
                if (endAddr != null && instr.getAddress().compareTo(endAddr) > 0) break;

                if (!instr.getMnemonicString().toUpperCase().equals(mnUpper)) continue;

                // Raw byte immediately after this instruction
                String nextByteHex = "--";
                try {
                    Address nextAddr = instr.getAddress().add(instr.getLength());
                    nextByteHex = String.format("%02X", memory.getByte(nextAddr) & 0xFF);
                } catch (Exception ignored) {}

                // Existing EOL comment
                String comment = listing.getComment(CodeUnit.EOL_COMMENT, instr.getAddress());
                if (comment == null) comment = "";

                lines.add(String.format("%s\t%-12s\t%s\t%s",
                        instr.getAddress(),
                        instr.toString(),
                        nextByteHex,
                        escapeNonAscii(comment)));
            }

            if (lines.isEmpty()) return "No " + mnemonic + " instructions found";
            return String.join("\n", lines);

        } catch (Exception e) {
            return "Error finding instructions: " + e.getMessage();
        }
    }

    /**
     * Read a single instruction at the given address and return full detail:
     *
     *   address=UNIPAK_ROM2::618f
     *   mnemonic=SWI
     *   operands=
     *   length=1
     *   raw_bytes=3F
     *   next_byte=05
     *   fall_through=UNIPAK_ROM2::6191
     *   branch_target=(none)
     *   flow_type=CALL_TERMINATOR
     *   eol_comment=
     *
     * "next_byte" is the byte immediately after the instruction — the SWI
     * operand on M6800.  "branch_target" is the resolved destination for
     * branch/jump/call instructions, "(none)" otherwise.
     */
    private String getInstructionAt(String addressStr) {
        if (addressStr == null || addressStr.isEmpty()) return "Address is required";

        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        try {
            Address addr = program.getAddressFactory().getAddress(addressStr);
            if (addr == null) return "Invalid address: " + addressStr;

            Listing listing = program.getListing();
            Instruction instr = listing.getInstructionAt(addr);
            if (instr == null) return "No instruction at address: " + addressStr;

            // Raw bytes
            int len = instr.getLength();
            byte[] raw = new byte[len];
            program.getMemory().getBytes(addr, raw);
            StringBuilder rawHex = new StringBuilder();
            for (int i = 0; i < len; i++) {
                if (i > 0) rawHex.append(' ');
                rawHex.append(String.format("%02X", raw[i] & 0xFF));
            }

            // Byte immediately following instruction
            String nextByte = "--";
            try {
                nextByte = String.format("%02X",
                        program.getMemory().getByte(addr.add(len)) & 0xFF);
            } catch (Exception ignored) {}

            // Fall-through address
            Address fallThrough = instr.getFallThrough();

            // Branch / call target — first flow destination that isn't fall-through
            String branchTarget = "(none)";
            for (Address flow : instr.getFlows()) {
                if (fallThrough == null || !flow.equals(fallThrough)) {
                    // Try to resolve a label
                    Symbol sym = program.getSymbolTable().getPrimarySymbol(flow);
                    branchTarget = (sym != null)
                            ? flow.toString() + "  [" + sym.getName() + "]"
                            : flow.toString();
                    break;
                }
            }

            // Operands as a single string
            StringBuilder ops = new StringBuilder();
            for (int i = 0; i < instr.getNumOperands(); i++) {
                if (i > 0) ops.append(", ");
                ops.append(instr.getDefaultOperandRepresentation(i));
            }

            String comment = listing.getComment(CodeUnit.EOL_COMMENT, addr);

            return String.format(
                    "address=%s\nmnemonic=%s\noperands=%s\nlength=%d\nraw_bytes=%s\n" +
                            "next_byte=%s\nfall_through=%s\nbranch_target=%s\nflow_type=%s\neol_comment=%s",
                    addr,
                    instr.getMnemonicString(),
                    ops.toString(),
                    len,
                    rawHex.toString(),
                    nextByte,
                    fallThrough != null ? fallThrough.toString() : "(none)",
                    branchTarget,
                    instr.getFlowType().toString(),
                    comment != null ? escapeNonAscii(comment) : "");

        } catch (Exception e) {
            return "Error getting instruction: " + e.getMessage();
        }
    }

    private String listDefinedStrings(int offset, int limit, String filter) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        List<String> lines = new ArrayList<>();
        DataIterator dataIt = program.getListing().getDefinedData(true);

        while (dataIt.hasNext()) {
            Data data = dataIt.next();

            if (data != null && isStringData(data)) {
                String value = data.getValue() != null ? data.getValue().toString() : "";

                if (filter == null || value.toLowerCase().contains(filter.toLowerCase())) {
                    String escapedValue = escapeString(value);
                    lines.add(String.format("%s: \"%s\"", data.getAddress(), escapedValue));
                }
            }
        }

        return paginateList(lines, offset, limit);
    }

    /**
     * Check if the given data is a string type
     */
    private boolean isStringData(Data data) {
        if (data == null) return false;

        DataType dt = data.getDataType();
        String typeName = dt.getName().toLowerCase();
        return typeName.contains("string") || typeName.contains("char") || typeName.equals("unicode");
    }

    /**
     * Escape special characters in a string for display
     */
    private String escapeString(String input) {
        if (input == null) return "";

        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            if (c >= 32 && c < 127) {
                sb.append(c);
            } else if (c == '\n') {
                sb.append("\\n");
            } else if (c == '\r') {
                sb.append("\\r");
            } else if (c == '\t') {
                sb.append("\\t");
            } else {
                sb.append(String.format("\\x%02x", (int)c & 0xFF));
            }
        }
        return sb.toString();
    }

    /**
     * Resolves a data type by name, handling common types and pointer types
     * @param dtm The data type manager
     * @param typeName The type name to resolve
     * @return The resolved DataType, or null if not found
     */
    private DataType resolveDataType(DataTypeManager dtm, String typeName) {
        // First try to find exact match in all categories
        DataType dataType = findDataTypeByNameInAllCategories(dtm, typeName);
        if (dataType != null) {
            Msg.info(this, "Found exact data type match: " + dataType.getPathName());
            return dataType;
        }

        // Check for Windows-style pointer types (PXXX)
        if (typeName.startsWith("P") && typeName.length() > 1) {
            String baseTypeName = typeName.substring(1);

            // Special case for PVOID
            if (baseTypeName.equals("VOID")) {
                return new PointerDataType(dtm.getDataType("/void"));
            }

            // Try to find the base type
            DataType baseType = findDataTypeByNameInAllCategories(dtm, baseTypeName);
            if (baseType != null) {
                return new PointerDataType(baseType);
            }

            Msg.warn(this, "Base type not found for " + typeName + ", defaulting to void*");
            return new PointerDataType(dtm.getDataType("/void"));
        }

        // Handle common built-in types
        switch (typeName.toLowerCase()) {
            case "int":
            case "long":
                return dtm.getDataType("/int");
            case "uint":
            case "unsigned int":
            case "unsigned long":
            case "dword":
                return dtm.getDataType("/uint");
            case "short":
                return dtm.getDataType("/short");
            case "ushort":
            case "unsigned short":
            case "word":
                return dtm.getDataType("/ushort");
            case "char":
            case "byte":
                return dtm.getDataType("/char");
            case "uchar":
            case "unsigned char":
                return dtm.getDataType("/uchar");
            case "longlong":
            case "__int64":
                return dtm.getDataType("/longlong");
            case "ulonglong":
            case "unsigned __int64":
                return dtm.getDataType("/ulonglong");
            case "bool":
            case "boolean":
                return dtm.getDataType("/bool");
            case "void":
                return dtm.getDataType("/void");
            default:
                // Try as a direct path
                DataType directType = dtm.getDataType("/" + typeName);
                if (directType != null) {
                    return directType;
                }

                // Fallback to int if we couldn't find it
                Msg.warn(this, "Unknown type: " + typeName + ", defaulting to int");
                return dtm.getDataType("/int");
        }
    }

    /**
     * Find a data type by name in all categories/folders of the data type manager
     * This searches through all categories rather than just the root
     */
    private DataType findDataTypeByNameInAllCategories(DataTypeManager dtm, String typeName) {
        // Try exact match first
        DataType result = searchByNameInAllCategories(dtm, typeName);
        if (result != null) {
            return result;
        }

        // Try lowercase
        return searchByNameInAllCategories(dtm, typeName.toLowerCase());
    }

    /**
     * Helper method to search for a data type by name in all categories
     */
    private DataType searchByNameInAllCategories(DataTypeManager dtm, String name) {
        // Get all data types from the manager
        Iterator<DataType> allTypes = dtm.getAllDataTypes();
        while (allTypes.hasNext()) {
            DataType dt = allTypes.next();
            // Check if the name matches exactly (case-sensitive)
            if (dt.getName().equals(name)) {
                return dt;
            }
            // For case-insensitive, we want an exact match except for case
            if (dt.getName().equalsIgnoreCase(name)) {
                return dt;
            }
        }
        return null;
    }

    // ----------------------------------------------------------------------------------
    // Utility: parse query params, parse post params, pagination, etc.
    // ----------------------------------------------------------------------------------

    /**
     * Parse query parameters from the URL, e.g. ?offset=10&limit=100
     */
    private Map<String, String> parseQueryParams(HttpExchange exchange) {
        Map<String, String> result = new HashMap<>();
        String query = exchange.getRequestURI().getQuery(); // e.g. offset=10&limit=100
        if (query != null) {
            String[] pairs = query.split("&");
            for (String p : pairs) {
                String[] kv = p.split("=");
                if (kv.length == 2) {
                    // URL decode parameter values
                    try {
                        String key = URLDecoder.decode(kv[0], StandardCharsets.UTF_8);
                        String value = URLDecoder.decode(kv[1], StandardCharsets.UTF_8);
                        result.put(key, value);
                    } catch (Exception e) {
                        Msg.error(this, "Error decoding URL parameter", e);
                    }
                }
            }
        }
        return result;
    }

    /**
     * Parse post body form params, e.g. oldName=foo&newName=bar
     */
    private Map<String, String> parsePostParams(HttpExchange exchange) throws IOException {
        byte[] body = exchange.getRequestBody().readAllBytes();
        String bodyStr = new String(body, StandardCharsets.UTF_8);
        Map<String, String> params = new HashMap<>();
        for (String pair : bodyStr.split("&")) {
            String[] kv = pair.split("=");
            if (kv.length == 2) {
                // URL decode parameter values
                try {
                    String key = URLDecoder.decode(kv[0], StandardCharsets.UTF_8);
                    String value = URLDecoder.decode(kv[1], StandardCharsets.UTF_8);
                    params.put(key, value);
                } catch (Exception e) {
                    Msg.error(this, "Error decoding URL parameter", e);
                }
            }
        }
        return params;
    }

    /**
     * Convert a list of strings into one big newline-delimited string, applying offset & limit.
     */
    private String paginateList(List<String> items, int offset, int limit) {
        int start = Math.max(0, offset);
        int end   = Math.min(items.size(), offset + limit);

        if (start >= items.size()) {
            return ""; // no items in range
        }
        List<String> sub = items.subList(start, end);
        return String.join("\n", sub);
    }

    /**
     * Parse an integer from a string, or return defaultValue if null/invalid.
     */
    private int parseIntOrDefault(String val, int defaultValue) {
        if (val == null) return defaultValue;
        try {
            return Integer.parseInt(val);
        }
        catch (NumberFormatException e) {
            return defaultValue;
        }
    }

    /**
     * Escape non-ASCII chars to avoid potential decode issues.
     */
    private String escapeNonAscii(String input) {
        if (input == null) return "";
        StringBuilder sb = new StringBuilder();
        for (char c : input.toCharArray()) {
            if (c >= 32 && c < 127) {
                sb.append(c);
            }
            else {
                sb.append("\\x");
                sb.append(Integer.toHexString(c & 0xFF));
            }
        }
        return sb.toString();
    }

    public Program getCurrentProgram() {
        ProgramManager pm = tool.getService(ProgramManager.class);
        return pm != null ? pm.getCurrentProgram() : null;
    }

    private void sendResponse(HttpExchange exchange, String response) throws IOException {
        byte[] bytes = response.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "text/plain; charset=utf-8");
        exchange.sendResponseHeaders(200, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    @Override
    public void dispose() {
        if (server != null) {
            Msg.info(this, "Stopping GhidraMCP HTTP server...");
            server.stop(1); // Stop with a small delay (e.g., 1 second) for connections to finish
            server = null; // Nullify the reference
            Msg.info(this, "GhidraMCP HTTP server stopped.");
        }
        super.dispose();
    }
}