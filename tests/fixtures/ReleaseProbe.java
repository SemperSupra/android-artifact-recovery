import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Base64;

// The original and each candidate run in different processes.
public final class ReleaseProbe {
    private static String text(Object value) {
        return Base64.getEncoder().encodeToString(value.toString().getBytes(StandardCharsets.UTF_8));
    }

    private static Object get(Object instance, String name) throws Exception {
        return instance.getClass().getMethod("get" + name).invoke(instance);
    }

    private static void kotlin(String file) throws Exception {
        Class<?> type = Class.forName("org.sempersupra.aar.golden.kotlin.GoldenRecordFingerprint");
        Object object = type.getField("INSTANCE").get(null);
        Method run = type.getMethod("fingerprint", String.class);
        int i = 0;
        for (String line : Files.readAllLines(Paths.get(file))) {
            String input = new String(Base64.getDecoder().decode(line), StandardCharsets.UTF_8);
            Object result = run.invoke(object, input);
            System.out.println("K " + (i++) + " " + text(get(result, "Canonical")) + " " +
                get(result, "Sha256") + " " + get(result, "RecordCount") + " " + get(result, "UniqueKeyCount"));
        }
    }

    private static void jni(String file, String container, String nativeDir, String getter) throws Exception {
        ClassLoader loader = (ClassLoader) Class.forName("dalvik.system.PathClassLoader")
            .getConstructor(String.class, String.class, ClassLoader.class)
            .newInstance(container, nativeDir, ClassLoader.getSystemClassLoader());
        Class<?> type = loader.loadClass("org.sempersupra.aar.golden.jni.NativePayloadStats");
        if (type.getClassLoader() != loader) throw new IllegalStateException("unexpected loader");
        Object object = type.getField("INSTANCE").get(null);
        Method run = type.getMethod("analyze", byte[].class);
        Method value = run.getReturnType().getDeclaredMethod(getter);
        if (value.getReturnType() != long.class) throw new IllegalStateException("getter type");
        System.out.println("GETTER " + value.getName());
        int i = 0;
        for (String line : Files.readAllLines(Paths.get(file))) {
            byte[] data = Base64.getDecoder().decode(line);
            Object result = run.invoke(object, (Object) data);
            Object copy = run.invoke(object, (Object) data);
            if (result == copy) throw new IllegalStateException("same instance");
            StringBuilder output = new StringBuilder("AAR ").append(i).append(" ")
                .append(Long.toUnsignedString((Long) value.invoke(result)));
            for (String name : new String[]{"Length", "ZeroCount", "AsciiCount", "LongestRun", "DistinctBytes"}) {
                output.append(" ").append(get(result, name));
            }
            System.out.println(output);
            System.out.println("OBJECT " + (i++) + " " + result.hashCode() + " " + text(result)
                + " " + result.equals(copy) + " " + copy.equals(result) + " " + result.equals(null));
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 1) kotlin(args[0]);
        else if (args.length == 4) jni(args[0], args[1], args[2], args[3]);
        else throw new IllegalArgumentException("probe arguments");
    }
}
