package golden;

public final class Clamp {
    public static int value(int x) {
        if (x > 127) return 127;
        if (x < -128) return -128;
        return x;
    }
}
