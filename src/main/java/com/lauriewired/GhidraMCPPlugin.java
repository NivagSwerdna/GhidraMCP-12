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

        Options options = tool.getOptions(OPTION_CATEGORY_NAME);
        options.registerOption(PORT_OPTION_NAME, DEFAULT_PORT,
                null,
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
        Options options = tool.getOptions(OPTION_CATEGORY_NAME);
        int port = options.getInt(PORT_OPTION_NAME, DEFAULT_PORT);

        if (server != null) {
            Msg.info(this, "Stopping existing HTTP server before starting new one.");
            server.stop(0);
            server = null;
        }

        server = HttpServer.create(new InetSocketAddress(port), 0);

        // Existing endpoints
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

        // New API endpoints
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

        server.createContext("/decompile_function_by_address", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String address = qparams.get("address");
            sendResponse(exchange, decompileFunctionByAddress(address));
        });

        server.createContext("/disassemble_function_by_address", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String address = qparams.get("address");
            sendResponse(exchange, disassembleFunctionByAddress(address));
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

            PrototypeResult result = setFunctionPrototype(functionAddress, prototype);

            if (result.isSuccess()) {
                String successMsg = "Function prototype set successfully";
                if (!result.getErrorMessage().isEmpty()) {
                    successMsg += "\n\nWarnings/Debug Info:\n" + result.getErrorMessage();
                }
                sendResponse(exchange, successMsg);
            } else {
                sendResponse(exchange, "Failed to set function prototype: " + result.getErrorMessage());
            }
        });

        server.createContext("/set_local_variable_type", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            String functionAddress = params.get("function_address");
            String variableName = params.get("variable_name");
            String newType = params.get("new_type");

            StringBuilder responseMsg = new StringBuilder();
            responseMsg.append("Setting variable type: ").append(variableName)
                    .append(" to ").append(newType)
                    .append(" in function at ").append(functionAddress).append("\n\n");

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

        // Sentinel-terminated table tools
        server.createContext("/read_until_byte", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String address    = qparams.get("address");
            String termHex    = qparams.get("terminator");
            int    max        = parseIntOrDefault(qparams.get("max"), 4096);
            sendResponse(exchange, readUntilByte(address, termHex, max));
        });

        server.createContext("/read_struct_array", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String address   = qparams.get("address");
            int    stride    = parseIntOrDefault(qparams.get("stride"),   4);
            String sentHex   = qparams.get("sentinel");
            int    max       = parseIntOrDefault(qparams.get("max"),    512);
            sendResponse(exchange, readStructArray(address, stride, sentHex, max));
        });

        server.createContext("/list_methods_in_range", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String start  = qparams.get("start");
            String end    = qparams.get("end");
            int    offset = parseIntOrDefault(qparams.get("offset"), 0);
            int    limit  = parseIntOrDefault(qparams.get("limit"),  200);
            sendResponse(exchange, listMethodsInRange(start, end, offset, limit));
        });

        server.createContext("/get_context_at", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String address = qparams.get("address");
            int    radius  = parseIntOrDefault(qparams.get("radius"), 256);
            sendResponse(exchange, getContextAt(address, radius));
        });

        // Data type introspection and creation tools
        server.createContext("/list_data_types", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String filter = qparams.get("filter");
            int offset    = parseIntOrDefault(qparams.get("offset"), 0);
            int limit     = parseIntOrDefault(qparams.get("limit"),  100);
            sendResponse(exchange, listDataTypes(filter, offset, limit));
        });

        server.createContext("/get_data_type", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String name = qparams.get("name");
            sendResponse(exchange, getDataType(name));
        });

        server.createContext("/create_struct", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            String name        = params.get("name");
            String fieldsSpec  = params.get("fields");
            String category    = params.get("category");
            sendResponse(exchange, createStruct(name, fieldsSpec, category));
        });

        server.createContext("/apply_data_type_at", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            String address  = params.get("address");
            String typeName = params.get("type_name");
            sendResponse(exchange, applyDataTypeAt(address, typeName));
        });

        // Bulk annotation and instruction-level tools
        server.createContext("/set_comments_bulk", exchange -> {
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            sendResponse(exchange, setCommentsBulk(body));
        });

        server.createContext("/find_instruction", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String mnemonic = qparams.get("mnemonic");
            String start    = qparams.get("start");
            String end      = qparams.get("end");
            int    limit    = parseIntOrDefault(qparams.get("limit"), 500);
            sendResponse(exchange, findInstruction(mnemonic, start, end, limit));
        });

        server.createContext("/get_instruction_at", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String address = qparams.get("address");
            sendResponse(exchange, getInstructionAt(address));
        });

        // =========================================================================
        // NEW M6800-SPECIFIC ASSEMBLY ANALYSIS ENDPOINTS
        // =========================================================================

        // 1. Instruction Pattern Analysis
        server.createContext("/find_addressing_mode", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String mode = qparams.get("mode");
            String start = qparams.get("start");
            String end = qparams.get("end");
            sendResponse(exchange, findInstructionsByAddressingMode(mode, start, end));
        });

        server.createContext("/find_indexed_access", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String start = qparams.get("start");
            String end = qparams.get("end");
            sendResponse(exchange, findIndexedInstructions(start, end));
        });

        // 2. Register Usage Analysis
        server.createContext("/register_usage", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String functionAddress = qparams.get("address");
            sendResponse(exchange, analyzeRegisterUsage(functionAddress));
        });

        server.createContext("/modifies_register", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String register = qparams.get("register");
            String start = qparams.get("start");
            String end = qparams.get("end");
            sendResponse(exchange, findInstructionsModifyingRegister(register, start, end));
        });

        server.createContext("/reads_register", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String register = qparams.get("register");
            String start = qparams.get("start");
            String end = qparams.get("end");
            sendResponse(exchange, findInstructionsReadingRegister(register, start, end));
        });

        // 3. Condition Code Analysis
        server.createContext("/find_conditional_branches", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String condition = qparams.get("condition");
            String start = qparams.get("start");
            String end = qparams.get("end");
            sendResponse(exchange, findConditionalBranches(condition, start, end));
        });

        server.createContext("/branch_conditions", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String address = qparams.get("address");
            int contextBytes = parseIntOrDefault(qparams.get("context"), 10);
            sendResponse(exchange, analyzeBranchConditions(address, contextBytes));
        });

        // 4. Stack and Subroutine Analysis
        server.createContext("/find_subroutine_calls", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String type = qparams.get("type");
            String start = qparams.get("start");
            String end = qparams.get("end");
            sendResponse(exchange, findSubroutineCalls(type, start, end));
        });

        server.createContext("/stack_analysis", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String functionAddress = qparams.get("address");
            sendResponse(exchange, analyzeStackUsage(functionAddress));
        });

        server.createContext("/find_prologues", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String start = qparams.get("start");
            String end = qparams.get("end");
            sendResponse(exchange, findFunctionPrologues(start, end));
        });

        // 5. Data Access Patterns
        server.createContext("/find_direct_page_access", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String page = qparams.get("page");
            String start = qparams.get("start");
            String end = qparams.get("end");
            sendResponse(exchange, findDirectPageAccess(page, start, end));
        });

        server.createContext("/accesses_to_range", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String targetStart = qparams.get("target_start");
            String targetEnd = qparams.get("target_end");
            String start = qparams.get("start");
            String end = qparams.get("end");
            sendResponse(exchange, findAccessesToRange(targetStart, targetEnd, start, end));
        });

        // 6. Control Flow Visualization
        server.createContext("/assembly_flow", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String functionAddress = qparams.get("address");
            sendResponse(exchange, generateAssemblyFlowGraph(functionAddress));
        });

        server.createContext("/indirect_jump_targets", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String address = qparams.get("address");
            sendResponse(exchange, resolveIndirectJumpTargets(address));
        });

        server.createContext("/trace_paths", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String fromAddr = qparams.get("from");
            String toAddr = qparams.get("to");
            int maxPaths = parseIntOrDefault(qparams.get("max_paths"), 5);
            sendResponse(exchange, findPathsBetween(fromAddr, toAddr, maxPaths));
        });

        // 7. Instruction Encoding Analysis
        server.createContext("/instruction_encoding", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String start = qparams.get("start");
            String end = qparams.get("end");
            sendResponse(exchange, getInstructionEncodings(start, end));
        });

        server.createContext("/find_illegal_opcodes", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String start = qparams.get("start");
            String end = qparams.get("end");
            sendResponse(exchange, findIllegalOpcodes(start, end));
        });

        // 8. M6800 Assembly Format Conversion
        server.createContext("/export_srecords", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String start = qparams.get("start");
            String end = qparams.get("end");
            int recordLength = parseIntOrDefault(qparams.get("record_length"), 16);
            sendResponse(exchange, exportAsSRecords(start, end, recordLength));
        });

        server.createContext("/assembly_listing", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String start = qparams.get("start");
            String end = qparams.get("end");
            boolean showBytes = Boolean.parseBoolean(qparams.get("show_bytes"));
            sendResponse(exchange, generateAssemblyListing(start, end, showBytes));
        });

        // 9. Cross-Reference with Original Assembly
        server.createContext("/map_source_to_binary", exchange -> {
            Map<String, String> params = parsePostParams(exchange);
            String sourceJson = params.get("source_mapping");
            sendResponse(exchange, mapSourceToBinary(sourceJson));
        });

        server.createContext("/source_diff", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String functionAddress = qparams.get("address");
            String originalSource = qparams.get("source");
            sendResponse(exchange, diffWithOriginalSource(functionAddress, originalSource));
        });

        // 10. M6800-Specific Detection
        server.createContext("/detect_patterns_6800", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String pattern = qparams.get("pattern");
            String start = qparams.get("start");
            String end = qparams.get("end");
            sendResponse(exchange, detectM6800Patterns(pattern, start, end));
        });

        server.createContext("/find_isrs", exchange -> {
            sendResponse(exchange, findInterruptServiceRoutines());
        });

        server.createContext("/timing_analysis", exchange -> {
            Map<String, String> qparams = parseQueryParams(exchange);
            String address = qparams.get("address");
            sendResponse(exchange, analyzeTimingLoop(address));
        });

        server.setExecutor(null);
        new Thread(() -> {
            try {
                server.start();
                Msg.info(this, "GhidraMCP HTTP server started on port " + port);
            } catch (Exception e) {
                Msg.error(this, "Failed to start HTTP server on port " + port + ". Port might be in use.", e);
                server = null;
            }
        }, "GhidraMCP-HTTP-Server").start();
    }

    // =========================================================================
    // EXISTING METHODS (kept as-is from original)
    // =========================================================================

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
            if (0 != storage.compareTo(parameters[i].getVariableStorage())) {
                return true;
            }
        }

        return false;
    }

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

    private String getCurrentAddress() {
        CodeViewerService service = tool.getService(CodeViewerService.class);
        if (service == null) return "Code viewer service not available";

        ProgramLocation location = service.getCurrentLocation();
        return (location != null) ? location.getAddress().toString() : "No current location";
    }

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

    private Function getFunctionForAddress(Program program, Address addr) {
        Function func = program.getFunctionManager().getFunctionAt(addr);
        if (func == null) {
            func = program.getFunctionManager().getFunctionContaining(addr);
        }
        return func;
    }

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

    private String disassembleFunctionByAddress(String addressStr) {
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
                    break;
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

    private boolean setDecompilerComment(String addressStr, String comment) {
        return setCommentAtAddress(addressStr, comment, CodeUnit.PRE_COMMENT, "Set decompiler comment");
    }

    private boolean setDisassemblyComment(String addressStr, String comment) {
        return setCommentAtAddress(addressStr, comment, CodeUnit.EOL_COMMENT, "Set disassembly comment");
    }

    private boolean setPlateComment(String addressStr, String comment) {
        return setCommentAtAddress(addressStr, comment, CodeUnit.PLATE_COMMENT, "Set plate comment");
    }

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

    private PrototypeResult setFunctionPrototype(String functionAddrStr, String prototype) {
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

    private void applyFunctionPrototype(Program program, String functionAddrStr, String prototype,
                                        AtomicBoolean success, StringBuilder errorMessage) {
        try {
            Address addr = program.getAddressFactory().getAddress(functionAddrStr);
            Function func = getFunctionForAddress(program, addr);

            if (func == null) {
                String msg = "Could not find function at address: " + functionAddrStr;
                errorMessage.append(msg);
                Msg.error(this, msg);
                return;
            }

            Msg.info(this, "Setting prototype for function " + func.getName() + ": " + prototype);

            addPrototypeComment(program, func, prototype);

            parseFunctionSignatureAndApply(program, addr, prototype, success, errorMessage);

        } catch (Exception e) {
            String msg = "Error setting function prototype: " + e.getMessage();
            errorMessage.append(msg);
            Msg.error(this, msg, e);
        }
    }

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

    private void parseFunctionSignatureAndApply(Program program, Address addr, String prototype,
                                                AtomicBoolean success, StringBuilder errorMessage) {
        int txProto = program.startTransaction("Set function prototype");
        try {
            DataTypeManager dtm = program.getDataTypeManager();

            ghidra.app.services.DataTypeManagerService dtms =
                    tool.getService(ghidra.app.services.DataTypeManagerService.class);

            ghidra.app.util.parser.FunctionSignatureParser parser =
                    new ghidra.app.util.parser.FunctionSignatureParser(dtm, dtms);

            ghidra.program.model.data.FunctionDefinitionDataType sig = parser.parse(null, prototype);

            if (sig == null) {
                String msg = "Failed to parse function prototype";
                errorMessage.append(msg);
                Msg.error(this, msg);
                return;
            }

            ghidra.app.cmd.function.ApplyFunctionSignatureCmd cmd =
                    new ghidra.app.cmd.function.ApplyFunctionSignatureCmd(
                            addr, sig, SourceType.USER_DEFINED);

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

    private boolean setLocalVariableType(String functionAddrStr, String variableName, String newType) {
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

    private void applyVariableType(Program program, String functionAddrStr,
                                   String variableName, String newType, AtomicBoolean success) {
        try {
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

            HighSymbol symbol = findSymbolByName(highFunction, variableName);
            if (symbol == null) {
                Msg.error(this, "Could not find variable '" + variableName + "' in decompiled function");
                return;
            }

            HighVariable highVar = symbol.getHighVariable();
            if (highVar == null) {
                Msg.error(this, "No HighVariable found for symbol: " + variableName);
                return;
            }

            Msg.info(this, "Found high variable for: " + variableName +
                    " with current type " + highVar.getDataType().getName());

            DataTypeManager dtm = program.getDataTypeManager();
            DataType dataType = resolveDataType(dtm, newType);

            if (dataType == null) {
                Msg.error(this, "Could not resolve data type: " + newType);
                return;
            }

            Msg.info(this, "Using data type: " + dataType.getName() + " for variable " + variableName);

            updateVariableType(program, symbol, dataType, success);

        } catch (Exception e) {
            Msg.error(this, "Error setting variable type: " + e.getMessage());
        }
    }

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

    private DecompileResults decompileFunction(Function func, Program program) {
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(program);
        decomp.setSimplificationStyle("decompile");

        DecompileResults results = decomp.decompileFunction(func, 60, new ConsoleTaskMonitor());

        if (!results.decompileCompleted()) {
            Msg.error(this, "Could not decompile function: " + results.getErrorMessage());
            return null;
        }

        return results;
    }

    private void updateVariableType(Program program, HighSymbol symbol, DataType dataType, AtomicBoolean success) {
        int tx = program.startTransaction("Set variable type");
        try {
            HighFunctionDBUtil.updateDBVariable(
                    symbol,
                    symbol.getName(),
                    dataType,
                    SourceType.USER_DEFINED
            );

            success.set(true);
            Msg.info(this, "Successfully set variable type using HighFunctionDBUtil");
        } catch (Exception e) {
            Msg.error(this, "Error setting variable type: " + e.getMessage());
        } finally {
            program.endTransaction(tx, success.get());
        }
    }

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

    private boolean isStringData(Data data) {
        if (data == null) return false;

        DataType dt = data.getDataType();
        String typeName = dt.getName().toLowerCase();
        return typeName.contains("string") || typeName.contains("char") || typeName.equals("unicode");
    }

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

    private String readBytes(String addressStr, int length) {
        if (addressStr == null || addressStr.isEmpty()) return "Address is required";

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

            String label = "";
            Symbol sym = program.getSymbolTable().getPrimarySymbol(addr);
            if (sym != null) label = sym.getName();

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

    private String readUntilByte(String addressStr, String terminatorHex, int max) {
        if (addressStr == null || addressStr.isEmpty()) return "Address is required";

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

            List<Byte> collected = new ArrayList<>();
            Address    current   = startAddr;
            boolean    terminated = false;
            Address    termAddr   = null;

            for (int i = 0; i < max; i++) {
                byte b;
                try {
                    b = memory.getByte(current);
                } catch (MemoryAccessException e) {
                    break;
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

            String label = "";
            Symbol sym = program.getSymbolTable().getPrimarySymbol(startAddr);
            if (sym != null) label = sym.getName();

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

    private String readStructArray(String addressStr, int stride, String sentinelHex, int max) {
        if (addressStr == null || addressStr.isEmpty()) return "Address is required";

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

            String startLabel = "";
            Symbol startSym = symTbl.getPrimarySymbol(baseAddr);
            if (startSym != null) startLabel = startSym.getName();
            sb.append(String.format("# Struct array at %s (%s)  stride=%d  sentinel=$%02X%n",
                    addressStr, startLabel, stride, sentValue));
            sb.append(String.format("%-6s  %-28s  %s%n", "INDEX", "ADDRESS", "BYTES  [LABEL]"));

            Address current = baseAddr;
            int     count   = 0;

            while (count < max) {
                byte firstByte;
                try {
                    firstByte = memory.getByte(current);
                } catch (MemoryAccessException e) {
                    sb.append(String.format("# Ran off initialized memory after %d entries at %s%n",
                            count, current));
                    break;
                }

                if ((firstByte & 0xFF) == sentValue) {
                    sb.append(String.format("# Terminator $%02X at %s%n", sentValue, current));
                    break;
                }

                int bytesRead;
                try {
                    bytesRead = memory.getBytes(current, rowBuf);
                } catch (MemoryAccessException e) {
                    sb.append(String.format("# Memory read failed at %s: %s%n",
                            current, e.getMessage()));
                    break;
                }

                StringBuilder hexPart = new StringBuilder();
                for (int i = 0; i < bytesRead; i++) {
                    if (i > 0) hexPart.append(' ');
                    hexPart.append(String.format("%02X", rowBuf[i] & 0xFF));
                }

                String labelInfo = "";
                if (stride >= 3 && bytesRead >= 3) {
                    int ptrVal = ((rowBuf[1] & 0xFF) << 8) | (rowBuf[2] & 0xFF);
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
                    count, addressStr, current.toString()));

            return sb.toString();

        } catch (Exception e) {
            return "Error in read_struct_array: " + e.getMessage();
        }
    }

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

            sb.append("[address]\n");
            sb.append("address=").append(addr).append('\n');
            Symbol primary = program.getSymbolTable().getPrimarySymbol(addr);
            sb.append("label=").append(primary != null ? primary.getName() : "(none)").append('\n');
            sb.append("space=").append(addr.getAddressSpace().getName()).append('\n');
            sb.append('\n');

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

    private String getDataType(String typeName) {
        if (typeName == null || typeName.isEmpty()) return "Type name is required";

        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        DataTypeManager dtm = program.getDataTypeManager();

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
                            int typeLen = ftype.getLength();
                            if (typeLen > 0) fsize = typeLen;
                        }

                        int offset = struct.getLength();
                        struct.add(ftype, fsize, fname, null);
                        result.append(String.format("field[%d] offset=%d  %s  %s  %d\n",
                                fieldIndex, offset, fname, ftype.getName(), fsize));
                        fieldIndex++;
                    }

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

    private String setCommentsBulk(String jsonBody) {
        if (jsonBody == null || jsonBody.trim().isEmpty()) return "Request body is required";

        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";

        List<String[]> entries = new ArrayList<>();
        try {
            String s = jsonBody.trim();
            if (!s.startsWith("[")) return "Body must be a JSON array";
            s = s.substring(1);
            if (s.endsWith("]")) s = s.substring(0, s.length() - 1);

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

        final int[]        counts  = {0, 0};
        final StringBuilder result = new StringBuilder();

        try {
            SwingUtilities.invokeAndWait(() -> {
                int tx = program.startTransaction("Bulk set EOL comments");
                try {
                    Listing listing = program.getListing();
                    for (String[] entry : entries) {
                        String addrStr  = entry[0];
                        String comment  = entry[1];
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

    private String extractJsonString(String chunk, String key) {
        String search = "\"" + key + "\"";
        int ki = chunk.indexOf(search);
        if (ki < 0) return null;
        int colon = chunk.indexOf(':', ki + search.length());
        if (colon < 0) return null;
        int q1 = chunk.indexOf('"', colon + 1);
        if (q1 < 0) return null;
        int q2 = q1 + 1;
        while (q2 < chunk.length()) {
            if (chunk.charAt(q2) == '\\') { q2 += 2; continue; }
            if (chunk.charAt(q2) == '"')  break;
            q2++;
        }
        if (q2 >= chunk.length()) return null;
        return chunk.substring(q1 + 1, q2);
    }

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

                String nextByteHex = "--";
                try {
                    Address nextAddr = instr.getAddress().add(instr.getLength());
                    nextByteHex = String.format("%02X", memory.getByte(nextAddr) & 0xFF);
                } catch (Exception ignored) {}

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

            int len = instr.getLength();
            byte[] raw = new byte[len];
            program.getMemory().getBytes(addr, raw);
            StringBuilder rawHex = new StringBuilder();
            for (int i = 0; i < len; i++) {
                if (i > 0) rawHex.append(' ');
                rawHex.append(String.format("%02X", raw[i] & 0xFF));
            }

            String nextByte = "--";
            try {
                nextByte = String.format("%02X",
                        program.getMemory().getByte(addr.add(len)) & 0xFF);
            } catch (Exception ignored) {}

            Address fallThrough = instr.getFallThrough();

            String branchTarget = "(none)";
            if (instr.getFlows() != null) {
                for (Address flow : instr.getFlows()) {
                    if (fallThrough == null || !flow.equals(fallThrough)) {
                        Symbol sym = program.getSymbolTable().getPrimarySymbol(flow);
                        branchTarget = (sym != null)
                                ? flow.toString() + "  [" + sym.getName() + "]"
                                : flow.toString();
                        break;
                    }
                }
            }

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

    // =========================================================================
    // NEW M6800-SPECIFIC ASSEMBLY ANALYSIS METHODS
    // =========================================================================

    // 1. Instruction Pattern Analysis
    private String findInstructionsByAddressingMode(String mode, String startStr, String endStr) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        
        try {
            Address startAddr = (startStr != null) ? program.getAddressFactory().getAddress(startStr) : null;
            Address endAddr = (endStr != null) ? program.getAddressFactory().getAddress(endStr) : null;
            
            Listing listing = program.getListing();
            InstructionIterator it = (startAddr != null) 
                ? listing.getInstructions(startAddr, true) 
                : listing.getInstructions(true);
            
            List<String> results = new ArrayList<>();
            String modeUpper = mode.toUpperCase();
            
            while (it.hasNext()) {
                Instruction instr = it.next();
                if (endAddr != null && instr.getAddress().compareTo(endAddr) > 0) break;
                
                String addrMode = getAddressingMode(instr);
                if (addrMode.equals(modeUpper)) {
                    results.add(String.format("%s\t%s\t[%s]",
                            instr.getAddress(),
                            instr.toString(),
                            addrMode));
                }
            }
            
            return results.isEmpty() ? "No instructions found with addressing mode: " + mode : String.join("\n", results);
        } catch (Exception e) {
            return "Error finding instructions by addressing mode: " + e.getMessage();
        }
    }

    private String getAddressingMode(Instruction instr) {
        String mnemonic = instr.getMnemonicString();
        String operands = instr.toString();
        
        if (operands.contains("#")) return "IMMEDIATE";
        if (operands.contains(",X")) return "INDEXED";
        if (operands.matches(".*\\$[0-9A-F]{4}.*")) return "EXTENDED";
        if (operands.matches(".*\\$[0-9A-F]{2}.*")) return "DIRECT";
        if (mnemonic.matches("(ABA|CBA|CLC|CLI|CLV|DAA|DES|DEX|INX|INS|NOP|RTS|RTI|SWI|TAB|TBA|TPA)")) return "INHERENT";
        if (operands.contains("*") || operands.matches(".*\\$[0-9A-F]{2}.*")) return "RELATIVE";
        
        return "UNKNOWN";
    }

    private String findIndexedInstructions(String startStr, String endStr) {
        return findInstructionsByAddressingMode("INDEXED", startStr, endStr);
    }

    // 2. Register Usage Analysis
    private String analyzeRegisterUsage(String functionAddress) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        
        try {
            Address addr = program.getAddressFactory().getAddress(functionAddress);
            Function func = getFunctionForAddress(program, addr);
            if (func == null) return "Function not found at address: " + functionAddress;
            
            Map<String, List<String>> regReads = new HashMap<>();
            Map<String, List<String>> regWrites = new HashMap<>();
            
            InstructionIterator it = program.getListing().getInstructions(func.getEntryPoint(), true);
            Address endAddr = func.getBody().getMaxAddress();
            
            while (it.hasNext()) {
                Instruction instr = it.next();
                if (instr.getAddress().compareTo(endAddr) > 0) break;
                
                String[] regs = getRegistersInInstruction(instr);
                for (String reg : regs[0].split(",")) {
                    if (!reg.isEmpty()) {
                        regReads.computeIfAbsent(reg, k -> new ArrayList<>()).add(instr.getAddress().toString());
                    }
                }
                for (String reg : regs[1].split(",")) {
                    if (!reg.isEmpty()) {
                        regWrites.computeIfAbsent(reg, k -> new ArrayList<>()).add(instr.getAddress().toString());
                    }
                }
            }
            
            StringBuilder result = new StringBuilder();
            result.append("Function at ").append(functionAddress).append(":\n");
            
            Set<String> allRegs = new HashSet<>();
            allRegs.addAll(regReads.keySet());
            allRegs.addAll(regWrites.keySet());
            
            for (String reg : allRegs) {
                result.append("Register ").append(reg).append(":\n");
                if (regWrites.containsKey(reg)) {
                    result.append("  Modified at: ").append(String.join(", ", regWrites.get(reg))).append("\n");
                }
                if (regReads.containsKey(reg)) {
                    result.append("  Read at: ").append(String.join(", ", regReads.get(reg))).append("\n");
                }
            }
            
            return result.toString();
        } catch (Exception e) {
            return "Error analyzing register usage: " + e.getMessage();
        }
    }

    private String[] getRegistersInInstruction(Instruction instr) {
        String text = instr.toString();
        String reads = "";
        String writes = "";
        
        if (text.contains("LDA")) writes = "A";
        if (text.contains("STA")) reads = "A";
        if (text.contains("LDB")) writes = "B";
        if (text.contains("STB")) reads = "B";
        if (text.contains("LDX")) writes = "X";
        if (text.contains("STX")) reads = "X";
        if (text.contains("INS") || text.contains("DES")) writes = "SP";
        if (text.contains("TSX") || text.contains("TXS")) { reads = "SP,X"; writes = "SP,X"; }
        if (text.contains("INX") || text.contains("DEX")) { reads = "X"; writes = "X"; }
        if (text.contains("ABA")) { reads = "A,B"; writes = "A"; }
        if (text.contains("TAB")) { reads = "A"; writes = "B"; }
        if (text.contains("TBA")) { reads = "B"; writes = "A"; }
        
        return new String[]{reads, writes};
    }

    private String findInstructionsModifyingRegister(String register, String startStr, String endStr) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        
        try {
            Address startAddr = (startStr != null) ? program.getAddressFactory().getAddress(startStr) : null;
            Address endAddr = (endStr != null) ? program.getAddressFactory().getAddress(endStr) : null;
            
            Listing listing = program.getListing();
            InstructionIterator it = (startAddr != null) 
                ? listing.getInstructions(startAddr, true) 
                : listing.getInstructions(true);
            
            List<String> results = new ArrayList<>();
            String regUpper = register.toUpperCase();
            
            while (it.hasNext()) {
                Instruction instr = it.next();
                if (endAddr != null && instr.getAddress().compareTo(endAddr) > 0) break;
                
                String[] regs = getRegistersInInstruction(instr);
                if (regs[1].contains(regUpper)) {
                    results.add(String.format("%s\t%s\t[modifies %s]",
                            instr.getAddress(),
                            instr.toString(),
                            regUpper));
                }
            }
            
            return results.isEmpty() ? "No instructions modifying register " + register : String.join("\n", results);
        } catch (Exception e) {
            return "Error finding instructions modifying register: " + e.getMessage();
        }
    }

    private String findInstructionsReadingRegister(String register, String startStr, String endStr) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        
        try {
            Address startAddr = (startStr != null) ? program.getAddressFactory().getAddress(startStr) : null;
            Address endAddr = (endStr != null) ? program.getAddressFactory().getAddress(endStr) : null;
            
            Listing listing = program.getListing();
            InstructionIterator it = (startAddr != null) 
                ? listing.getInstructions(startAddr, true) 
                : listing.getInstructions(true);
            
            List<String> results = new ArrayList<>();
            String regUpper = register.toUpperCase();
            
            while (it.hasNext()) {
                Instruction instr = it.next();
                if (endAddr != null && instr.getAddress().compareTo(endAddr) > 0) break;
                
                String[] regs = getRegistersInInstruction(instr);
                if (regs[0].contains(regUpper)) {
                    results.add(String.format("%s\t%s\t[reads %s]",
                            instr.getAddress(),
                            instr.toString(),
                            regUpper));
                }
            }
            
            return results.isEmpty() ? "No instructions reading register " + register : String.join("\n", results);
        } catch (Exception e) {
            return "Error finding instructions reading register: " + e.getMessage();
        }
    }

    // 3. Condition Code Analysis
    private String findConditionalBranches(String condition, String startStr, String endStr) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        
        Map<String, String> branchMnemonics = new HashMap<>();
        branchMnemonics.put("EQ", "BEQ");
        branchMnemonics.put("NE", "BNE");
        branchMnemonics.put("CS", "BCS");
        branchMnemonics.put("CC", "BCC");
        branchMnemonics.put("MI", "BMI");
        branchMnemonics.put("PL", "BPL");
        branchMnemonics.put("VS", "BVS");
        branchMnemonics.put("VC", "BVC");
        branchMnemonics.put("HI", "BHI");
        branchMnemonics.put("LS", "BLS");
        branchMnemonics.put("GE", "BGE");
        branchMnemonics.put("LT", "BLT");
        branchMnemonics.put("GT", "BGT");
        branchMnemonics.put("LE", "BLE");
        
        try {
            Address startAddr = (startStr != null) ? program.getAddressFactory().getAddress(startStr) : null;
            Address endAddr = (endStr != null) ? program.getAddressFactory().getAddress(endStr) : null;
            
            Listing listing = program.getListing();
            InstructionIterator it = (startAddr != null) 
                ? listing.getInstructions(startAddr, true) 
                : listing.getInstructions(true);
            
            List<String> results = new ArrayList<>();
            String targetMnemonic = branchMnemonics.getOrDefault(condition.toUpperCase(), condition.toUpperCase());
            
            while (it.hasNext()) {
                Instruction instr = it.next();
                if (endAddr != null && instr.getAddress().compareTo(endAddr) > 0) break;
                
                if (instr.getMnemonicString().equalsIgnoreCase(targetMnemonic)) {
                    results.add(String.format("%s\t%s",
                            instr.getAddress(),
                            instr.toString()));
                }
            }
            
            return results.isEmpty() ? "No " + targetMnemonic + " instructions found" : String.join("\n", results);
        } catch (Exception e) {
            return "Error finding conditional branches: " + e.getMessage();
        }
    }

    private String analyzeBranchConditions(String addressStr, int contextBytes) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        
        try {
            Address addr = program.getAddressFactory().getAddress(addressStr);
            Instruction instr = program.getListing().getInstructionAt(addr);
            if (instr == null) return "No instruction at address: " + addressStr;
            
            StringBuilder result = new StringBuilder();
            result.append("Branch at ").append(addr).append(": ").append(instr.toString()).append("\n\n");
            result.append("Previous instructions that affect condition codes:\n");
            
            // Look back for instructions that affect condition codes
            Address current = addr;
            for (int i = 0; i < contextBytes; i++) {
                try {
                    current = current.subtract(1);
                    Instruction prev = program.getListing().getInstructionAt(current);
                    if (prev == null) continue;
                    
                    String mnemonic = prev.getMnemonicString();
                    if (affectsConditionCodes(mnemonic)) {
                        result.append(String.format("%s\t%s\t[affects CC]\n",
                                prev.getAddress(), prev.toString()));
                    }
                } catch (Exception e) {
                    break;
                }
            }
            
            return result.toString();
        } catch (Exception e) {
            return "Error analyzing branch conditions: " + e.getMessage();
        }
    }

    private boolean affectsConditionCodes(String mnemonic) {
        String[] ccAffecting = {"ABA", "ADC", "ADD", "AND", "ASL", "ASR", "BIT", "CBA", "CMP", "COM", 
                                 "DAA", "DEC", "EOR", "INC", "LDA", "LDB", "LDX", "LSR", "NEG", "ORA",
                                 "ROL", "ROR", "SBA", "SBC", "SUB", "TAB", "TBA", "TST"};
        for (String m : ccAffecting) {
            if (mnemonic.equals(m)) return true;
        }
        return false;
    }

    // 4. Stack and Subroutine Analysis
    private String findSubroutineCalls(String type, String startStr, String endStr) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        
        try {
            Address startAddr = (startStr != null) ? program.getAddressFactory().getAddress(startStr) : null;
            Address endAddr = (endStr != null) ? program.getAddressFactory().getAddress(endStr) : null;
            
            Listing listing = program.getListing();
            InstructionIterator it = (startAddr != null) 
                ? listing.getInstructions(startAddr, true) 
                : listing.getInstructions(true);
            
            List<String> results = new ArrayList<>();
            String typeUpper = type.toUpperCase();
            
            while (it.hasNext()) {
                Instruction instr = it.next();
                if (endAddr != null && instr.getAddress().compareTo(endAddr) > 0) break;
                
                String mnemonic = instr.getMnemonicString();
                if (typeUpper.equals("ALL") || typeUpper.equals("JSR") && mnemonic.equals("JSR") ||
                    typeUpper.equals("BSR") && mnemonic.equals("BSR")) {
                    
                    Address target = null;
                    if (instr.getFlows() != null && instr.getFlows().length > 0) {
                        target = instr.getFlows()[0];
                    }
                    
                    String targetStr = (target != null) ? target.toString() : "unknown";
                    results.add(String.format("%s\t%s\t-> %s",
                            instr.getAddress(),
                            instr.toString(),
                            targetStr));
                }
            }
            
            return results.isEmpty() ? "No subroutine calls found" : String.join("\n", results);
        } catch (Exception e) {
            return "Error finding subroutine calls: " + e.getMessage();
        }
    }

    private String analyzeStackUsage(String functionAddress) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        
        try {
            Address addr = program.getAddressFactory().getAddress(functionAddress);
            Function func = getFunctionForAddress(program, addr);
            if (func == null) return "Function not found at address: " + functionAddress;
            
            int stackBytesPushed = 0;
            int stackBytesPopped = 0;
            List<String> stackOps = new ArrayList<>();
            
            InstructionIterator it = program.getListing().getInstructions(func.getEntryPoint(), true);
            Address endAddr = func.getBody().getMaxAddress();
            
            while (it.hasNext()) {
                Instruction instr = it.next();
                if (instr.getAddress().compareTo(endAddr) > 0) break;
                
                String mnemonic = instr.getMnemonicString();
                if (mnemonic.equals("PSHA") || mnemonic.equals("PSHB")) {
                    stackBytesPushed += 1;
                    stackOps.add(instr.getAddress() + ": " + instr.toString());
                } else if (mnemonic.equals("PULA") || mnemonic.equals("PULB")) {
                    stackBytesPopped += 1;
                    stackOps.add(instr.getAddress() + ": " + instr.toString());
                } else if (mnemonic.equals("DES")) {
                    stackBytesPushed += 1;
                    stackOps.add(instr.getAddress() + ": " + instr.toString() + " [decrement stack]");
                } else if (mnemonic.equals("INS")) {
                    stackBytesPopped += 1;
                    stackOps.add(instr.getAddress() + ": " + instr.toString() + " [increment stack]");
                }
            }
            
            StringBuilder result = new StringBuilder();
            result.append("Stack usage analysis for function at ").append(functionAddress).append(":\n");
            result.append("Bytes pushed: ").append(stackBytesPushed).append("\n");
            result.append("Bytes popped: ").append(stackBytesPopped).append("\n");
            result.append("Net change: ").append(stackBytesPushed - stackBytesPopped).append("\n\n");
            result.append("Stack operations:\n");
            for (String op : stackOps) {
                result.append("  ").append(op).append("\n");
            }
            
            return result.toString();
        } catch (Exception e) {
            return "Error analyzing stack usage: " + e.getMessage();
        }
    }

    private String findFunctionPrologues(String startStr, String endStr) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        
        try {
            Address startAddr = (startStr != null) ? program.getAddressFactory().getAddress(startStr) : null;
            Address endAddr = (endStr != null) ? program.getAddressFactory().getAddress(endStr) : null;
            
            List<String> results = new ArrayList<>();
            for (Function func : program.getFunctionManager().getFunctions(startAddr, true)) {
                Address entry = func.getEntryPoint();
                if (endAddr != null && entry.compareTo(endAddr) > 0) break;
                
                Instruction instr = program.getListing().getInstructionAt(entry);
                if (instr != null) {
                    // Common M6800 prologues: DES (allocate stack), PSHA/PSHB (save registers)
                    String prologue = instr.toString();
                    Address next = entry;
                    for (int i = 0; i < 3; i++) {
                        try {
                            next = next.add(instr.getLength());
                            instr = program.getListing().getInstructionAt(next);
                            if (instr != null) {
                                prologue += " ; " + instr.toString();
                            }
                        } catch (Exception e) {
                            break;
                        }
                    }
                    
                    results.add(String.format("%s\t%s\t%s",
                            entry,
                            func.getName(),
                            prologue));
                }
            }
            
            return results.isEmpty() ? "No functions found in range" : String.join("\n", results);
        } catch (Exception e) {
            return "Error finding function prologues: " + e.getMessage();
        }
    }

    // 5. Data Access Patterns
    private String findDirectPageAccess(String page, String startStr, String endStr) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        
        try {
            Address startAddr = (startStr != null) ? program.getAddressFactory().getAddress(startStr) : null;
            Address endAddr = (endStr != null) ? program.getAddressFactory().getAddress(endStr) : null;
            
            Listing listing = program.getListing();
            InstructionIterator it = (startAddr != null) 
                ? listing.getInstructions(startAddr, true) 
                : listing.getInstructions(true);
            
            List<String> results = new ArrayList<>();
            
            while (it.hasNext()) {
                Instruction instr = it.next();
                if (endAddr != null && instr.getAddress().compareTo(endAddr) > 0) break;
                
                String text = instr.toString();
                if (text.matches(".*\\$[0-9A-F]{2}.*") && !text.contains("#") && !text.contains(",X")) {
                    // Extract the direct page address
                    String[] parts = text.split("\\$");
                    for (int i = 1; i < parts.length; i++) {
                        String addrPart = parts[i].substring(0, Math.min(2, parts[i].length()));
                        if (page == null || addrPart.equalsIgnoreCase(page)) {
                            results.add(String.format("%s\t%s\t[direct page $%s]",
                                    instr.getAddress(),
                                    instr.toString(),
                                    addrPart));
                            break;
                        }
                    }
                }
            }
            
            return results.isEmpty() ? "No direct page accesses found" : String.join("\n", results);
        } catch (Exception e) {
            return "Error finding direct page access: " + e.getMessage();
        }
    }

    private String findAccessesToRange(String targetStartStr, String targetEndStr, String startStr, String endStr) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        
        try {
            Address targetStart = program.getAddressFactory().getAddress(targetStartStr);
            Address targetEnd = program.getAddressFactory().getAddress(targetEndStr);
            Address startAddr = (startStr != null) ? program.getAddressFactory().getAddress(startStr) : null;
            Address endAddr = (endStr != null) ? program.getAddressFactory().getAddress(endStr) : null;
            
            List<String> results = new ArrayList<>();
            
            ReferenceManager refManager = program.getReferenceManager();
            AddressIterator refIter = refManager.getReferenceSourceIterator(startAddr != null ? startAddr : targetStart, true);
            
            while (refIter.hasNext()) {
                Address fromAddr = refIter.next();
                if (endAddr != null && fromAddr.compareTo(endAddr) > 0) break;
                
                Reference[] refs = refManager.getReferencesFrom(fromAddr);
                for (Reference ref : refs) {
                    Address toAddr = ref.getToAddress();
                    if (toAddr.compareTo(targetStart) >= 0 && toAddr.compareTo(targetEnd) <= 0) {
                        Instruction instr = program.getListing().getInstructionAt(fromAddr);
                        if (instr != null) {
                            results.add(String.format("%s\t%s\t-> %s",
                                    fromAddr,
                                    instr.toString(),
                                    toAddr));
                        }
                    }
                }
            }
            
            return results.isEmpty() ? "No accesses to range found" : String.join("\n", results);
        } catch (Exception e) {
            return "Error finding accesses to range: " + e.getMessage();
        }
    }

    // 6. Control Flow Visualization
    private String generateAssemblyFlowGraph(String functionAddress) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        
        try {
            Address addr = program.getAddressFactory().getAddress(functionAddress);
            Function func = getFunctionForAddress(program, addr);
            if (func == null) return "Function not found at address: " + functionAddress;
            
            Map<String, List<String>> graph = new LinkedHashMap<>();
            Address endAddr = func.getBody().getMaxAddress();
            
            InstructionIterator it = program.getListing().getInstructions(func.getEntryPoint(), true);
            
            while (it.hasNext()) {
                Instruction instr = it.next();
                if (instr.getAddress().compareTo(endAddr) > 0) break;
                
                String from = instr.getAddress().toString();
                List<String> targets = new ArrayList<>();
                
                // Add fall-through if not a terminal instruction
                if (!instr.getFlowType().isTerminal()) {
                    Address fallThrough = instr.getFallThrough();
                    if (fallThrough != null && fallThrough.compareTo(endAddr) <= 0) {
                        targets.add(fallThrough.toString() + " [fall-through]");
                    }
                }
                
                // Add branch targets
                if (instr.getFlows() != null) {
                    for (Address flow : instr.getFlows()) {
                        if (flow.compareTo(endAddr) <= 0) {
                            targets.add(flow.toString() + " [branch]");
                        }
                    }
                }
                
                if (!targets.isEmpty()) {
                    graph.put(from, targets);
                }
            }
            
            StringBuilder result = new StringBuilder();
            result.append("Control Flow Graph for function at ").append(functionAddress).append(":\n\n");
            for (Map.Entry<String, List<String>> entry : graph.entrySet()) {
                result.append(entry.getKey()).append(" -> ");
                result.append(String.join(", ", entry.getValue()));
                result.append("\n");
            }
            
            return result.toString();
        } catch (Exception e) {
            return "Error generating assembly flow graph: " + e.getMessage();
        }
    }

    private String resolveIndirectJumpTargets(String addressStr) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        
        try {
            Address addr = program.getAddressFactory().getAddress(addressStr);
            Instruction instr = program.getListing().getInstructionAt(addr);
            if (instr == null) return "No instruction at address: " + addressStr;
            
            String text = instr.toString();
            StringBuilder result = new StringBuilder();
            result.append("Indirect jump at ").append(addr).append(": ").append(instr.toString()).append("\n\n");
            
            // Look for JMP X or JMP [address] patterns
            if (text.contains("JMP") && (text.contains(",X") || text.matches(".*\\[.*\\].*"))) {
                result.append("Possible targets from analysis:\n");
                
                // Try to find the jump table by following X register initialization
                Address current = addr;
                for (int i = 0; i < 20; i++) {
                    try {
                        current = current.subtract(1);
                        Instruction prev = program.getListing().getInstructionAt(current);
                        if (prev == null) continue;
                        
                        String prevText = prev.toString();
                        if (prevText.contains("LDX") && prevText.contains("#")) {
                            // Found X initialization - likely the jump table base
                            String[] parts = prevText.split("#\\$");
                            if (parts.length > 1) {
                                String tableAddr = parts[1].split(" ")[0];
                                result.append("  Jump table base: $").append(tableAddr).append("\n");
                                
                                // Try to read potential jump targets
                                try {
                                    Address tableBase = program.getAddressFactory().getAddress("0x" + tableAddr);
                                    for (int j = 0; j < 16; j++) {
                                        Address entry = tableBase.add(j * 2);
                                        byte[] buf = new byte[2];
                                        program.getMemory().getBytes(entry, buf);
                                        int target = ((buf[0] & 0xFF) << 8) | (buf[1] & 0xFF);
                                        Address targetAddr = program.getAddressFactory().getAddress("0x" + Integer.toHexString(target));
                                        Symbol sym = program.getSymbolTable().getPrimarySymbol(targetAddr);
                                        String symName = (sym != null) ? " [" + sym.getName() + "]" : "";
                                        result.append(String.format("    Entry %d at %s: $%04X -> %s%s\n",
                                                j, entry, target, targetAddr, symName));
                                    }
                                } catch (Exception e) {
                                    result.append("    Could not read jump table entries\n");
                                }
                            }
                            break;
                        }
                    } catch (Exception e) {
                        break;
                    }
                }
            }
                }
            }
            
            return result.toString();
        } catch (Exception e) {
            return "Error resolving indirect jump targets: " + e.getMessage();
        }
    }

    private String findPathsBetween(String fromAddrStr, String toAddrStr, int maxPaths) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        
        try {
            Address fromAddr = program.getAddressFactory().getAddress(fromAddrStr);
            Address toAddr = program.getAddressFactory().getAddress(toAddrStr);
            
            Function fromFunc = getFunctionForAddress(program, fromAddr);
            Function toFunc = getFunctionForAddress(program, toAddr);
            
            if (fromFunc == null || toFunc == null) {
                return "One or both addresses not in functions";
            }
            
            StringBuilder result = new StringBuilder();
            result.append("Finding paths from ").append(fromAddrStr).append(" to ").append(toAddrStr).append("\n\n");
            
            // Simple BFS to find call paths
            Map<Address, List<Address>> callGraph = new HashMap<>();
            
            // Build call graph for relevant functions
            Set<Function> visited = new HashSet<>();
            Queue<Function> queue = new LinkedList<>();
            queue.add(fromFunc);
            visited.add(fromFunc);
            
            while (!queue.isEmpty()) {
                Function current = queue.poll();
                List<Address> callees = new ArrayList<>();
                
                ReferenceIterator refIter = program.getReferenceManager().getReferencesFrom(current.getEntryPoint());
                while (refIter.hasNext()) {
                    Reference ref = refIter.next();
                    if (ref.getReferenceType().isCall()) {
                        Address to = ref.getToAddress();
                        Function callee = program.getFunctionManager().getFunctionAt(to);
                        if (callee != null) {
                            callees.add(to);
                            if (!visited.contains(callee)) {
                                visited.add(callee);
                                queue.add(callee);
                            }
                        }
                    }
                }
                if (!callees.isEmpty()) {
                    callGraph.put(current.getEntryPoint(), callees);
                }
            }
            
            // Find paths using DFS
            List<List<Address>> paths = new ArrayList<>();
            findPathsDFS(callGraph, fromAddr, toAddr, new ArrayList<>(), paths, maxPaths);
            
            if (paths.isEmpty()) {
                result.append("No paths found\n");
            } else {
                for (int i = 0; i < Math.min(paths.size(), maxPaths); i++) {
                    List<Address> path = paths.get(i);
                    result.append("Path ").append(i+1).append(":\n");
                    for (int j = 0; j < path.size(); j++) {
                        Address addr = path.get(j);
                        Function func = program.getFunctionManager().getFunctionAt(addr);
                        String indent = "  ".repeat(j);
                        result.append(indent).append("-> ").append(addr);
                        if (func != null) {
                            result.append(" (").append(func.getName()).append(")");
                        }
                        result.append("\n");
                    }
                    result.append("\n");
                }
            }
            
            return result.toString();
        } catch (Exception e) {
            return "Error finding paths: " + e.getMessage();
        }
    }

    private void findPathsDFS(Map<Address, List<Address>> graph, Address current, Address target, 
                              List<Address> path, List<List<Address>> paths, int maxPaths) {
        if (paths.size() >= maxPaths) return;
        
        path.add(current);
        
        if (current.equals(target)) {
            paths.add(new ArrayList<>(path));
        } else if (graph.containsKey(current)) {
            for (Address next : graph.get(current)) {
                if (!path.contains(next)) { // Avoid cycles
                    findPathsDFS(graph, next, target, path, paths, maxPaths);
                }
            }
        }
        
        path.remove(path.size() - 1);
    }

    // 7. Instruction Encoding Analysis
    private String getInstructionEncodings(String startStr, String endStr) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        
        try {
            Address startAddr = program.getAddressFactory().getAddress(startStr);
            Address endAddr = program.getAddressFactory().getAddress(endStr);
            
            Listing listing = program.getListing();
            InstructionIterator it = listing.getInstructions(startAddr, true);
            
            StringBuilder result = new StringBuilder();
            result.append("Address\t\tBytes\t\tInstruction\n");
            result.append("-------\t\t-----\t\t-----------\n");
            
            while (it.hasNext()) {
                Instruction instr = it.next();
                if (instr.getAddress().compareTo(endAddr) > 0) break;
                
                int len = instr.getLength();
                byte[] bytes = new byte[len];
                program.getMemory().getBytes(instr.getAddress(), bytes);
                
                StringBuilder bytesStr = new StringBuilder();
                for (int i = 0; i < len; i++) {
                    if (i > 0) bytesStr.append(' ');
                    bytesStr.append(String.format("%02X", bytes[i] & 0xFF));
                }
                
                result.append(String.format("%s\t%s\t\t%s\n",
                        instr.getAddress(),
                        bytesStr.toString(),
                        instr.toString()));
            }
            
            return result.toString();
        } catch (Exception e) {
            return "Error getting instruction encodings: " + e.getMessage();
        }
    }

    private String findIllegalOpcodes(String startStr, String endStr) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        
        // M6800 illegal/undocumented opcodes
        Set<String> legalOpcodes = new HashSet<>(Arrays.asList(
            "ABA", "ADC", "ADD", "AND", "ASL", "ASR", "BCC", "BCS", "BEQ", "BGE",
            "BGT", "BHI", "BIT", "BLE", "BLS", "BLT", "BMI", "BNE", "BPL", "BRA",
            "BSR", "BVC", "BVS", "CBA", "CLC", "CLI", "CLR", "CLV", "CMP", "COM",
            "CPX", "DAA", "DEC", "DES", "DEX", "EOR", "INC", "INS", "INX", "JMP",
            "JSR", "LDA", "LDB", "LDS", "LDX", "LSR", "NEG", "NOP", "ORA", "PSHA",
            "PSHB", "PULA", "PULB", "ROL", "ROR", "RTI", "RTS", "SBA", "SBC", "SEC",
            "SEI", "SEV", "STA", "STB", "STS", "STX", "SUB", "SWI", "TAB", "TAP",
            "TBA", "TPA", "TST", "TSX", "TXS", "WAI"
        ));
        
        try {
            Address startAddr = program.getAddressFactory().getAddress(startStr);
            Address endAddr = program.getAddressFactory().getAddress(endStr);
            
            Listing listing = program.getListing();
            InstructionIterator it = listing.getInstructions(startAddr, true);
            
            List<String> results = new ArrayList<>();
            
            while (it.hasNext()) {
                Instruction instr = it.next();
                if (instr.getAddress().compareTo(endAddr) > 0) break;
                
                String mnemonic = instr.getMnemonicString();
                if (!legalOpcodes.contains(mnemonic)) {
                    results.add(String.format("%s\t%s\t[ILLEGAL?]",
                            instr.getAddress(),
                            instr.toString()));
                }
            }
            
            return results.isEmpty() ? "No illegal opcodes found" : String.join("\n", results);
        } catch (Exception e) {
            return "Error finding illegal opcodes: " + e.getMessage();
        }
    }

    // 8. M6800 Assembly Format Conversion
    private String exportAsSRecords(String startStr, String endStr, int recordLength) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        
        try {
            Address startAddr = program.getAddressFactory().getAddress(startStr);
            Address endAddr = program.getAddressFactory().getAddress(endStr);
            
            Memory memory = program.getMemory();
            long start = startAddr.getOffset();
            long end = endAddr.getOffset();
            long length = end - start + 1;
            
            StringBuilder result = new StringBuilder();
            
            // S0 header record
            result.append("S00F0000").append("M6800_EXPORT").append("\n");
            
            // Data records (S1 for 16-bit address)
            long addr = start;
            while (addr <= end) {
                int recordLen = Math.min(recordLength, (int)(end - addr + 1));
                byte[] data = new byte[recordLen];
                try {
                    memory.getBytes(program.getAddressFactory().getAddress(startStr + (addr - start)), data);
                } catch (Exception e) {
                    break;
                }
                
                // Calculate checksum
                int checksum = recordLen + 3 + (int)((addr >> 8) & 0xFF) + (int)(addr & 0xFF);
                for (byte b : data) {
                    checksum += (b & 0xFF);
                }
                checksum = (~checksum) & 0xFF;
                
                // Build S-record
                StringBuilder srec = new StringBuilder();
                srec.append("S1");
                srec.append(String.format("%02X", recordLen + 3));
                srec.append(String.format("%04X", addr));
                for (byte b : data) {
                    srec.append(String.format("%02X", b & 0xFF));
                }
                srec.append(String.format("%02X", checksum));
                
                result.append(srec.toString()).append("\n");
                addr += recordLen;
            }
            
            // S9 termination record
            result.append("S9030000FC\n");
            
            return result.toString();
        } catch (Exception e) {
            return "Error exporting as S-records: " + e.getMessage();
        }
    }

    private String generateAssemblyListing(String startStr, String endStr, boolean showBytes) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        
        try {
            Address startAddr = program.getAddressFactory().getAddress(startStr);
            Address endAddr = program.getAddressFactory().getAddress(endStr);
            
            Listing listing = program.getListing();
            InstructionIterator it = listing.getInstructions(startAddr, true);
            
            StringBuilder result = new StringBuilder();
            
            while (it.hasNext()) {
                Instruction instr = it.next();
                if (instr.getAddress().compareTo(endAddr) > 0) break;
                
                String comment = listing.getComment(CodeUnit.EOL_COMMENT, instr.getAddress());
                String commentStr = (comment != null && !comment.isEmpty()) ? " ; " + comment : "";
                
                if (showBytes) {
                    int len = instr.getLength();
                    byte[] bytes = new byte[len];
                    program.getMemory().getBytes(instr.getAddress(), bytes);
                    
                    StringBuilder bytesStr = new StringBuilder();
                    for (int i = 0; i < len; i++) {
                        bytesStr.append(String.format("%02X", bytes[i] & 0xFF));
                        if (i < len - 1) bytesStr.append(' ');
                    }
                    
                    result.append(String.format("%s: %-12s %-24s%s\n",
                            instr.getAddress(),
                            bytesStr.toString(),
                            instr.toString(),
                            commentStr));
                } else {
                    result.append(String.format("%s: %-24s%s\n",
                            instr.getAddress(),
                            instr.toString(),
                            commentStr));
                }
            }
            
            return result.toString();
        } catch (Exception e) {
            return "Error generating assembly listing: " + e.getMessage();
        }
    }

    // 9. Cross-Reference with Original Assembly
    private String mapSourceToBinary(String sourceJson) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        
        // Simple implementation - would need proper JSON parsing in production
        // For now, just return a placeholder
        return "Source mapping not fully implemented. Would map addresses to source lines.";
    }

    private String diffWithOriginalSource(String functionAddress, String originalSource) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        
        try {
            Address addr = program.getAddressFactory().getAddress(functionAddress);
            Function func = getFunctionForAddress(program, addr);
            if (func == null) return "Function not found at address: " + functionAddress;
            
            // Get disassembly
            StringBuilder disassembly = new StringBuilder();
            InstructionIterator it = program.getListing().getInstructions(func.getEntryPoint(), true);
            Address endAddr = func.getBody().getMaxAddress();
            
            while (it.hasNext()) {
                Instruction instr = it.next();
                if (instr.getAddress().compareTo(endAddr) > 0) break;
                disassembly.append(instr.toString()).append("\n");
            }
            
            // Simple line-by-line diff (in production, use a proper diff algorithm)
            String[] origLines = originalSource.split("\n");
            String[] disLines = disassembly.toString().split("\n");
            
            StringBuilder result = new StringBuilder();
            result.append("Diff for function at ").append(functionAddress).append(":\n\n");
            
            int maxLines = Math.max(origLines.length, disLines.length);
            for (int i = 0; i < maxLines; i++) {
                String orig = (i < origLines.length) ? origLines[i] : "";
                String dis = (i < disLines.length) ? disLines[i] : "";
                
                if (orig.equals(dis)) {
                    result.append(String.format("  %3d: %s\n", i+1, orig));
                } else {
                    result.append(String.format("- %3d: %s\n", i+1, orig));
                    result.append(String.format("+ %3d: %s\n", i+1, dis));
                }
            }
            
            return result.toString();
        } catch (Exception e) {
            return "Error diffing with original source: " + e.getMessage();
        }
    }

    // 10. M6800-Specific Detection
    private String detectM6800Patterns(String pattern, String startStr, String endStr) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        
        try {
            Address startAddr = (startStr != null) ? program.getAddressFactory().getAddress(startStr) : null;
            Address endAddr = (endStr != null) ? program.getAddressFactory().getAddress(endStr) : null;
            
            Listing listing = program.getListing();
            InstructionIterator it = (startAddr != null) 
                ? listing.getInstructions(startAddr, true) 
                : listing.getInstructions(true);
            
            List<String> results = new ArrayList<>();
            String patternLower = pattern.toLowerCase();
            
            while (it.hasNext()) {
                Instruction instr = it.next();
                if (endAddr != null && instr.getAddress().compareTo(endAddr) > 0) break;
                
                switch (patternLower) {
                    case "delay_loop":
                        // Look for decrement and branch patterns
                        if (detectDelayLoop(instr)) {
                            results.add(String.format("%s\t%s\t[delay loop]",
                                    instr.getAddress(), instr.toString()));
                        }
                        break;
                    case "table_lookup":
                        // Look for indexed addressing with constant base
                        if (detectTableLookup(instr)) {
                            results.add(String.format("%s\t%s\t[table lookup]",
                                    instr.getAddress(), instr.toString()));
                        }
                        break;
                    case "bit_test":
                        // Look for BIT instructions
                        if (instr.getMnemonicString().equals("BIT")) {
                            results.add(String.format("%s\t%s\t[bit test]",
                                    instr.getAddress(), instr.toString()));
                        }
                        break;
                    case "math_routine":
                        // Look for sequences of arithmetic operations
                        if (detectMathRoutine(instr)) {
                            results.add(String.format("%s\t%s\t[math routine]",
                                    instr.getAddress(), instr.toString()));
                        }
                        break;
                }
            }
            
            return results.isEmpty() ? "No patterns found" : String.join("\n", results);
        } catch (Exception e) {
            return "Error detecting M6800 patterns: " + e.getMessage();
        }
    }

    private boolean detectDelayLoop(Instruction instr) {
        String mnemonic = instr.getMnemonicString();
        return mnemonic.equals("DEX") || mnemonic.equals("BNE");
    }

    private boolean detectTableLookup(Instruction instr) {
        String text = instr.toString();
        return text.contains("LDA") && text.contains(",X") && !text.contains("#");
    }

    private boolean detectMathRoutine(Instruction instr) {
        String mnemonic = instr.getMnemonicString();
        return mnemonic.equals("ABA") || mnemonic.equals("SBA") || 
               mnemonic.equals("ADD") || mnemonic.equals("SUB") ||
               mnemonic.equals("MUL"); // MUL is on 6809/6811, not 6800
    }

    private String findInterruptServiceRoutines() {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        
        List<String> results = new ArrayList<>();
        
        // Check interrupt vectors (usually at FFF8-FFFF on M6800)
        try {
            Address vectorBase = program.getAddressFactory().getAddress("0xFFF8");
            String[] vectorNames = {"SWI", "NMI", "RESET", "IRQ"};
            
            for (int i = 0; i < 4; i++) {
                Address vectorAddr = vectorBase.add(i * 2);
                byte[] buf = new byte[2];
                program.getMemory().getBytes(vectorAddr, buf);
                int target = ((buf[0] & 0xFF) << 8) | (buf[1] & 0xFF);
                
                Address targetAddr = program.getAddressFactory().getAddress("0x" + Integer.toHexString(target));
                Function isr = program.getFunctionManager().getFunctionAt(targetAddr);
                
                results.add(String.format("%s vector at %s: $%04X -> %s",
                        vectorNames[i],
                        vectorAddr,
                        target,
                        isr != null ? isr.getName() : targetAddr.toString()));
            }
        } catch (Exception e) {
            results.add("Could not read interrupt vectors: " + e.getMessage());
        }
        
        return String.join("\n", results);
    }

    private String analyzeTimingLoop(String addressStr) {
        Program program = getCurrentProgram();
        if (program == null) return "No program loaded";
        
        try {
            Address addr = program.getAddressFactory().getAddress(addressStr);
            Instruction startInstr = program.getListing().getInstructionAt(addr);
            if (startInstr == null) return "No instruction at address: " + addressStr;
            
            // Look for loop patterns
            int loopDepth = 0;
            int totalCycles = 0;
            Map<String, Integer> cycleCounts = new HashMap<>();
            cycleCounts.put("NOP", 2);
            cycleCounts.put("DEX", 2);
            cycleCounts.put("BNE", 4); // 4 if branch taken, 2 if not
            cycleCounts.put("BRA", 4);
            cycleCounts.put("JMP", 3);
            cycleCounts.put("JSR", 9);
            cycleCounts.put("RTS", 5);
            cycleCounts.put("LDX", 3);
            cycleCounts.put("LDA", 2);
            cycleCounts.put("STA", 2);
            cycleCounts.put("INX", 2);
            cycleCounts.put("CPX", 4);
            
            StringBuilder result = new StringBuilder();
            result.append("Timing analysis starting at ").append(addr).append(":\n\n");
            
            Instruction current = startInstr;
            Set<Address> seen = new HashSet<>();
            
            while (current != null && !seen.contains(current.getAddress())) {
                seen.add(current.getAddress());
                String mnemonic = current.getMnemonicString();
                int cycles = cycleCounts.getOrDefault(mnemonic, 2); // Default 2 cycles for most
                
                result.append(String.format("%s: %-24s [%d cycles]\n",
                        current.getAddress(),
                        current.toString(),
                        cycles));
                
                totalCycles += cycles;
                
                // Check for loop termination
                if (mnemonic.equals("BNE") || mnemonic.equals("BEQ")) {
                    loopDepth++;
                } else if (mnemonic.equals("RTS") || mnemonic.equals("RTI")) {
                    break;
                }
                
                // Get next instruction
                Address next = current.getFallThrough();
                if (next != null) {
                    current = program.getListing().getInstructionAt(next);
                } else {
                    current = null;
                }
            }
            
            result.append("\nTotal cycles: ").append(totalCycles);
            if (loopDepth > 0) {
                result.append(" (loop depth: ").append(loopDepth).append(")");
            }
            
            return result.toString();
        } catch (Exception e) {
            return "Error analyzing timing loop: " + e.getMessage();
        }
    }

    // Helper method to resolve data types (already in original)
    private DataType resolveDataType(DataTypeManager dtm, String typeName) {
        DataType dataType = findDataTypeByNameInAllCategories(dtm, typeName);
        if (dataType != null) {
            Msg.info(this, "Found exact data type match: " + dataType.getPathName());
            return dataType;
        }

        if (typeName.startsWith("P") && typeName.length() > 1) {
            String baseTypeName = typeName.substring(1);
            if (baseTypeName.equals("VOID")) {
                return new PointerDataType(dtm.getDataType("/void"));
            }
            DataType baseType = findDataTypeByNameInAllCategories(dtm, baseTypeName);
            if (baseType != null) {
                return new PointerDataType(baseType);
            }
            Msg.warn(this, "Base type not found for " + typeName + ", defaulting to void*");
            return new PointerDataType(dtm.getDataType("/void"));
        }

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
                DataType directType = dtm.getDataType("/" + typeName);
                if (directType != null) {
                    return directType;
                }
                Msg.warn(this, "Unknown type: " + typeName + ", defaulting to int");
                return dtm.getDataType("/int");
        }
    }

    private DataType findDataTypeByNameInAllCategories(DataTypeManager dtm, String typeName) {
        DataType result = searchByNameInAllCategories(dtm, typeName);
        if (result != null) {
            return result;
        }
        return searchByNameInAllCategories(dtm, typeName.toLowerCase());
    }

    private DataType searchByNameInAllCategories(DataTypeManager dtm, String name) {
        Iterator<DataType> allTypes = dtm.getAllDataTypes();
        while (allTypes.hasNext()) {
            DataType dt = allTypes.next();
            if (dt.getName().equals(name)) {
                return dt;
            }
            if (dt.getName().equalsIgnoreCase(name)) {
                return dt;
            }
        }
        return null;
    }

    // Utility methods
    private Map<String, String> parseQueryParams(HttpExchange exchange) {
        Map<String, String> result = new HashMap<>();
        String query = exchange.getRequestURI().getQuery();
        if (query != null) {
            String[] pairs = query.split("&");
            for (String p : pairs) {
                String[] kv = p.split("=");
                if (kv.length == 2) {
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

    private Map<String, String> parsePostParams(HttpExchange exchange) throws IOException {
        byte[] body = exchange.getRequestBody().readAllBytes();
        String bodyStr = new String(body, StandardCharsets.UTF_8);
        Map<String, String> params = new HashMap<>();
        for (String pair : bodyStr.split("&")) {
            String[] kv = pair.split("=");
            if (kv.length == 2) {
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

    private String paginateList(List<String> items, int offset, int limit) {
        int start = Math.max(0, offset);
        int end   = Math.min(items.size(), offset + limit);

        if (start >= items.size()) {
            return "";
        }
        List<String> sub = items.subList(start, end);
        return String.join("\n", sub);
    }

    private int parseIntOrDefault(String val, int defaultValue) {
        if (val == null) return defaultValue;
        try {
            return Integer.parseInt(val);
        }
        catch (NumberFormatException e) {
            return defaultValue;
        }
    }

    private double parseDoubleOrDefault(String val, double defaultValue) {
        if (val == null) return defaultValue;
        try {
            return Double.parseDouble(val);
        }
        catch (NumberFormatException e) {
            return defaultValue;
        }
    }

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
            server.stop(1);
            server = null;
            Msg.info(this, "GhidraMCP HTTP server stopped.");
        }
        super.dispose();
    }
}

            
