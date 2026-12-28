// Emit raw pseudocode for one authored training helper.
//@category AAR
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

public class OffsetEvidence extends GhidraScript {
    @Override
    public void run() throws Exception {
        Function target = null;
        var functions = currentProgram.getFunctionManager().getFunctions(true);
        while (functions.hasNext()) {
            Function f = functions.next();
            if (!f.isExternal() && f.getName().equals("record_offset")) {
                if (target != null) throw new IllegalStateException("duplicate helper");
                target = f;
            }
        }
        if (target == null) throw new IllegalStateException("training helper missing");
        DecompInterface d = new DecompInterface();
        try {
            d.toggleCCode(true);
            if (!d.openProgram(currentProgram)) throw new IllegalStateException("open failed");
            DecompileResults r = d.decompileFunction(target, 30, monitor);
            if (!r.decompileCompleted() || r.getDecompiledFunction() == null)
                throw new IllegalStateException("decompilation failed");
            byte[] raw = r.getDecompiledFunction().getC().getBytes(StandardCharsets.UTF_8);
            if (raw.length < 12 || raw.length >= 4096) throw new IllegalStateException("size");
            println("OFFSET_RAW=" + Base64.getEncoder().encodeToString(raw));
        } finally {
            d.dispose();
        }
    }
}
