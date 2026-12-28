package golden;

import java.lang.reflect.Method;

// Compiled independently. The target implementation is never in the driver.
public final class Probe {
    public static void main(String[] args) throws Exception {
        Method method = Class.forName("golden." + args[0]).getMethod("value", int.class);
        for (int i = 1; i < args.length; i++) {
            int input = Integer.parseInt(args[i]);
            int output = (Integer) method.invoke(null, input);
            System.out.println("ROW " + input + " " + output);
        }
    }
}
