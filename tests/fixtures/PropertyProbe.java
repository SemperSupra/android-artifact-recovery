import java.lang.invoke.MethodType;
import java.lang.reflect.Method;
import kotlin.Metadata;
import kotlin.metadata.KmProperty;
import kotlin.metadata.jvm.JvmExtensionsKt;
import kotlin.metadata.jvm.JvmMethodSignature;
import kotlin.metadata.jvm.KotlinClassMetadata;

// Source-built JVM class files only. Do not initialize any application class.
public final class PropertyProbe {
    public static void main(String[] args) throws Exception {
        Class<?> type = Class.forName(args[0], false, PropertyProbe.class.getClassLoader());
        Metadata meta = type.getAnnotation(Metadata.class);
        if (meta == null) throw new IllegalStateException("missing metadata");
        KotlinClassMetadata.Class data = (KotlinClassMetadata.Class) KotlinClassMetadata.readStrict(meta);
        for (KmProperty p : data.getKmClass().getProperties()) {
            JvmMethodSignature s = JvmExtensionsKt.getGetterSignature(p);
            if (s == null) throw new IllegalStateException("no getter");
            System.out.println("getter\t" + p.getName() + "\t" + s.getName() + ":" + s.getDescriptor());
        }
        for (Method method : type.getDeclaredMethods()) {
            if (method.getName().startsWith("get") && method.getParameterCount() == 0) {
                String descriptor = MethodType.methodType(method.getReturnType()).toMethodDescriptorString();
                System.out.println("method\t" + type.getName() + "\t" + method.getName() + ":" + descriptor);
            }
        }
    }
}
