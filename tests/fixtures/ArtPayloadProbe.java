import dalvik.system.PathClassLoader;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Paths;

// Only this driver is on the launch classpath. Each invocation gets one
// payload container, one native search directory and a bounded input file.
public final class ArtPayloadProbe {
    public static void main(String[] args) throws Exception {
        PathClassLoader loader = new PathClassLoader(
            args[0], args[1], ClassLoader.getSystemClassLoader());
        Class<?> bridge = loader.loadClass("org.sempersupra.aar.golden.jni.NativePayloadStats");
        if (bridge.getClassLoader() != loader) throw new IllegalStateException("unexpected loader");
        Object instance = bridge.getField("INSTANCE").get(null);
        Method analyze = bridge.getMethod("analyze", byte[].class);
        Class<?> stats = analyze.getReturnType();
        // The JVM name of the Kotlin ULong getter includes a compiler suffix.
        Method fingerprint = null;
        for (Method method : stats.getDeclaredMethods()) {
            if (method.getName().startsWith("getFnv1a64") &&
                    method.getParameterCount() == 0 && method.getReturnType() == long.class) {
                if (fingerprint != null) throw new IllegalStateException("ambiguous fingerprint");
                fingerprint = method;
            }
        }
        if (fingerprint == null) throw new IllegalStateException("missing fingerprint");
        int index = 0;
        for (String line : Files.readAllLines(Paths.get(args[2]))) {
            byte[] data = android.util.Base64.decode(line, android.util.Base64.DEFAULT);
            Object result = analyze.invoke(instance, (Object) data);
            StringBuilder output = new StringBuilder("AAR ").append(index++).append(" ")
                .append(Long.toUnsignedString((Long) fingerprint.invoke(result)));
            for (String name : new String[]{"Length", "ZeroCount", "AsciiCount", "LongestRun", "DistinctBytes"}) {
                output.append(" ").append(stats.getMethod("get" + name).invoke(result));
            }
            System.out.println(output);
        }
    }
}
