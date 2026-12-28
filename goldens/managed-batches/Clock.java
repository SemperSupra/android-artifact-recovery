package golden;

public final class Clock {
    public static int value(int x) {
        int minute = x % 1440;
        if (minute < 0) minute += 1440;
        return minute;
    }
}
