package golden;

public final class Ratio {
    private static int divide(int divisor) {
        if (divisor < 0) throw new IllegalArgumentException();
        return 1200 / divisor;
    }

    public static int value(int x) {
        try {
            return divide(x);
        } catch (ArithmeticException zero) {
            return -2;
        } catch (IllegalArgumentException negative) {
            return -1;
        }
    }
}
