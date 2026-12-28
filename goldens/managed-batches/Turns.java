package golden;

public final class Turns {
    private static int direction(int left, int right) {
        if (left < right) return 1;
        if (left > right) return -1;
        return 0;
    }

    public static int value(int x) {
        if (x < 0) return -1;
        int previous = 0;
        int turns = 0;
        while (x >= 10) {
            int next = direction((x / 10) % 10, x % 10);
            if (next != 0) {
                if (previous != 0 && previous != next) turns++;
                previous = next;
            }
            x /= 10;
        }
        return turns;
    }
}
