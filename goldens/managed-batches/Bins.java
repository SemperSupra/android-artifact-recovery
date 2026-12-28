package golden;

public final class Bins {
    public static int value(int x) {
        if (x < 0) return -1;
        if (x == 0) return 0;
        return 1 + (x - 1) / 24;
    }
}
