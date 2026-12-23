// Finds calls to dangerous C functions, checks whether their arguments are constants,
// and writes the decompiled callers as JSON. Used by the FirmScope pipeline in headless mode.
//@category FirmScope
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.StringDataInstance;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

public class FirmScopeTriage extends GhidraScript {
    // function name -> index of the argument that matters
    static final Map<String, Integer> SINKS = new HashMap<>();
    static final Map<String, Integer> WEIGHT = new HashMap<>();
    static final Set<String> SOURCES = new HashSet<>(Arrays.asList("recv", "recvfrom", "recvmsg", "read", "fgets", "fread",
        "getenv", "gets", "scanf", "sscanf", "fscanf", "accept", "SSL_read", "websGetVar", "httpd_get_param", "get_cgi",
        "nvram_get", "nvram_safe_get", "cJSON_Parse", "cJSON_GetObjectItem", "http_parser_getEnv", "strtok", "getopt"));
    static {
        for (String s : new String[] {"system", "popen", "doSystemCmd", "twsystem", "util_execSystem", "do_system", "CsteSystem"}) {
            SINKS.put(s, 0); WEIGHT.put(s, 10);
        }
        for (String s : new String[] {"execl", "execlp", "execv", "execvp", "execve"}) { SINKS.put(s, 0); WEIGHT.put(s, 4); }
        for (String s : new String[] {"strcpy", "strcat", "stpcpy"}) { SINKS.put(s, 1); WEIGHT.put(s, 3); }
        for (String s : new String[] {"sprintf", "vsprintf"}) { SINKS.put(s, 1); WEIGHT.put(s, 3); }
        SINKS.put("gets", 0); WEIGHT.put("gets", 10);
        SINKS.put("sscanf", 1); WEIGHT.put("sscanf", 2);
    }

    private String sinkName(Function f) {
        if (f == null) return null;
        Function t = f.isThunk() ? f.getThunkedFunction(true) : f;
        String n = t.getName();
        while (n.startsWith("_")) n = n.substring(1);
        return n;
    }

    private void collect(Function f, String name, Map<Function, Set<String>> out, Set<Function> seen) {
        if (!seen.add(f)) return;
        for (Function c : f.getCallingFunctions(monitor)) {
            if (c.isThunk()) collect(c, name, out, seen);
            else out.computeIfAbsent(c, k -> new TreeSet<>()).add(name);
        }
    }

    private String stringAt(long value) {
        try {
            Address a = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(value);
            if (!currentProgram.getMemory().contains(a)) return null;
            Data d = getDataAt(a);
            if (d != null && d.hasStringValue()) return String.valueOf(d.getValue());
            StringBuilder s = new StringBuilder();
            for (int i = 0; i < 240; i++) {
                byte b = getByte(a.add(i));
                if (b == 0) return s.length() > 0 ? s.toString() : null;
                if (b < 9 || b == 127) return null;
                s.append((char) b);
            }
            return s.toString();
        } catch (Exception e) { return null; }
    }

    // Follows copies and pointer arithmetic back to a constant, or says what kind of value it is.
    // Value of an address that is fixed in the program, also when it is "pointer from the table + offset" (MIPS).
    private Long fixed(Varnode v, int depth) {
        if (v == null || depth > 8) return null;
        if (v.isConstant()) return v.getOffset();
        if (v.isAddress()) {
            ghidra.program.model.symbol.Symbol y = getSymbolAt(v.getAddress());
            if (y == null || !y.getName().startsWith("PTR_") || v.getSize() != 4) return null;
            try { return getInt(v.getAddress()) & 0xffffffffL; } catch (Exception e) { return null; }
        }
        PcodeOp def = v.getDef();
        if (def == null) return null;
        switch (def.getOpcode()) {
            case PcodeOp.COPY: case PcodeOp.CAST: return fixed(def.getInput(0), depth + 1);
            case PcodeOp.INT_ADD: case PcodeOp.PTRSUB: case PcodeOp.PTRADD: {
                Long a = fixed(def.getInput(0), depth + 1), b = fixed(def.getInput(1), depth + 1);
                if (a == null || b == null) return null;
                return (a + b * (def.getOpcode() == PcodeOp.PTRADD ? def.getInput(2).getOffset() : 1)) & 0xffffffffL;
            }
            default: return null;
        }
    }

    private String[] describe(Varnode v, int depth) {
        if (v == null || depth > 8) return new String[] {"variable", ""};
        if (depth == 0 && !v.isConstant()) {
            Long at = fixed(v, 0);
            String s = at == null ? null : stringAt(at);
            if (s != null) return new String[] {"string", s};
        }
        if (v.isConstant() || v.isAddress()) {
            String s = stringAt(v.getOffset());
            return new String[] {s != null ? "string" : v.isConstant() ? "number" : "global", s != null ? s : "0x" + Long.toHexString(v.getOffset())};
        }
        PcodeOp def = v.getDef();
        if (def == null) return new String[] {v.getHigh() instanceof HighParam ? "parameter" : "variable", name(v)};
        switch (def.getOpcode()) {
            case PcodeOp.COPY: case PcodeOp.CAST: case PcodeOp.INT_ZEXT: case PcodeOp.INT_SEXT:
                return describe(def.getInput(0), depth + 1);
            case PcodeOp.PTRSUB: {
                Varnode base = def.getInput(0);
                if (base.isRegister()) return new String[] {"stack buffer", name(v)};
                if (base.isConstant() && def.getInput(1).isConstant()) {
                    long at = base.getOffset() + def.getInput(1).getOffset();
                    String s = stringAt(at);
                    return new String[] {s != null ? "string" : "global", s != null ? s : "0x" + Long.toHexString(at)};
                }
                return new String[] {"variable", name(v)};
            }
            case PcodeOp.CALL: case PcodeOp.CALLIND: {
                String n = calleeOf(def);
                return new String[] {"return value", n == null ? "" : n + "()"};
            }
            case PcodeOp.PTRADD: case PcodeOp.INT_ADD:
                return new String[] {describe(def.getInput(0), depth + 1)[0].equals("stack buffer") ? "stack buffer" : "variable", name(v)};
            default: return new String[] {"variable", name(v)};
        }
    }

    private String name(Varnode v) {
        HighVariable h = v.getHigh();
        return h == null || h.getName() == null ? "" : h.getName();
    }

    // Name of the called function. MIPS and ARM library calls often go through a pointer table (CALLIND).
    private String calleeOf(PcodeOp op) {
        if (op.getOpcode() == PcodeOp.CALL) return sinkName(getFunctionAt(op.getInput(0).getAddress()));
        Varnode v = op.getInput(0);
        for (int i = 0; i < 6 && v != null; i++) {
            Address slot = v.isAddress() ? v.getAddress() : null;
            PcodeOp def = v.getDef();
            if (slot == null && def != null && def.getOpcode() == PcodeOp.LOAD && def.getInput(1).isConstant())
                slot = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(def.getInput(1).getOffset());
            if (slot != null) {
                for (ghidra.program.model.symbol.Reference r : getReferencesFrom(slot)) {
                    Function f = getFunctionAt(r.getToAddress());
                    if (f != null) return sinkName(f);
                }
                ghidra.program.model.symbol.Symbol y = getSymbolAt(slot);
                if (y == null) return null;
                java.util.regex.Matcher m = java.util.regex.Pattern.compile("^PTR_+(.+?)_[0-9a-f]{6,}$").matcher(y.getName());
                return m.matches() ? m.group(1) : null;
            }
            if (def == null || (def.getOpcode() != PcodeOp.CAST && def.getOpcode() != PcodeOp.COPY)) return null;
            v = def.getInput(0);
        }
        return null;
    }

    private static String q(String s) {
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            if (c == '"' || c == '\\') b.append('\\').append(c);
            else if (c == '\n') b.append("\\n");
            else if (c == '\t') b.append("\\t");
            else if (c < 32 || c > 126) b.append(String.format("\\u%04x", (int) c));
            else b.append(c);
        }
        return b.append('"').toString();
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        int limit = args.length > 1 ? Integer.parseInt(args[1]) : 40;
        Map<Function, Set<String>> callers = new LinkedHashMap<>();
        FunctionManager fm = currentProgram.getFunctionManager();
        List<Function> all = new ArrayList<>();
        for (Function f : fm.getFunctions(true)) all.add(f);
        for (Function f : fm.getExternalFunctions()) all.add(f);
        for (Function f : all) {
            String n = sinkName(f);
            if (SINKS.containsKey(n)) collect(f, n, callers, new HashSet<>());
        }
        List<Function> order = new ArrayList<>(callers.keySet());
        Map<Function, Integer> rank = new HashMap<>();
        for (Function f : order) {
            int w = 0;
            for (String s : callers.get(f)) w += WEIGHT.get(s);
            for (Function c : f.getCalledFunctions(monitor)) if (SOURCES.contains(sinkName(c))) w += 4;
            rank.put(f, w);
        }
        order.sort((a, b) -> rank.get(b) != rank.get(a).intValue() ? rank.get(b) - rank.get(a) : a.getEntryPoint().compareTo(b.getEntryPoint()));

        DecompInterface dec = new DecompInterface();
        dec.openProgram(currentProgram);
        StringBuilder js = new StringBuilder("{\"program\":" + q(currentProgram.getName()) + ",\"language\":" + q(currentProgram.getLanguageID().toString())
            + ",\"functions\":" + fm.getFunctionCount() + ",\"callers\":" + order.size() + ",\"results\":[");
        int done = 0;
        for (Function f : order) {
            if (monitor.isCancelled() || done >= limit) break;
            DecompileResults r = dec.decompileFunction(f, 25, monitor);
            if (r == null || !r.decompileCompleted() || r.getHighFunction() == null) continue;
            StringBuilder calls = new StringBuilder();
            Iterator<PcodeOpAST> ops = r.getHighFunction().getPcodeOps();
            Set<String> sources = new TreeSet<>();
            while (ops.hasNext()) {
                PcodeOpAST op = ops.next();
                if (op.getOpcode() != PcodeOp.CALL && op.getOpcode() != PcodeOp.CALLIND) continue;
                String callee = calleeOf(op);
                if (callee == null) continue;
                if (SOURCES.contains(callee)) sources.add(callee);
                if (!SINKS.containsKey(callee)) continue;
                StringBuilder as = new StringBuilder();
                for (int i = 1; i < op.getNumInputs() && i < 8; i++) {
                    String[] d = describe(op.getInput(i), 0);
                    as.append(i > 1 ? "," : "").append("{\"kind\":" + q(d[0]) + ",\"value\":" + q(d[1]) + "}");
                }
                calls.append(calls.length() > 0 ? "," : "").append("{\"callee\":" + q(callee) + ",\"at\":" + q(op.getSeqnum().getTarget().toString())
                    + ",\"arg\":" + SINKS.get(callee) + ",\"args\":[" + as + "]}");
            }
            String code = r.getDecompiledFunction().getC();
            if (code.length() > 24000) code = code.substring(0, 24000) + "\n/* shortened */\n";
            List<String> up = new ArrayList<>();
            for (Function c : f.getCallingFunctions(monitor)) if (up.size() < 8) up.add(q(c.getName()));
            js.append(done > 0 ? "," : "").append("{\"name\":" + q(f.getName()) + ",\"entry\":" + q(f.getEntryPoint().toString()) + ",\"rank\":" + rank.get(f)
                + ",\"size\":" + f.getBody().getNumAddresses() + ",\"calledBy\":[" + String.join(",", up) + "],\"sources\":[");
            int k = 0;
            for (String s : sources) js.append(k++ > 0 ? "," : "").append(q(s));
            js.append("],\"calls\":[" + calls + "],\"code\":" + q(code) + "}");
            done++;
            println("FIRMSCOPE " + done + "/" + Math.min(limit, order.size()) + " " + f.getName());
        }
        js.append("]}");
        try (Writer w = new OutputStreamWriter(new FileOutputStream(args[0]), StandardCharsets.UTF_8)) { w.write(js.toString()); }
        println("FIRMSCOPE finished");
    }
}
