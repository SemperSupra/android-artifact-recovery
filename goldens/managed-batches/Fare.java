package golden;

public final class Fare {
    // The first ten minutes are free. Charge per started quarter hour.
    public static int value(int minutes) {
        if (minutes < 0 || minutes > 1440) return -1;
        if (minutes <= 10) return 0;
        int units = (minutes - 10 + 14) / 15;
        if (units <= 4) return units * 125;
        return Math.min(1800, 500 + (units - 4) * 75);
    }
}
