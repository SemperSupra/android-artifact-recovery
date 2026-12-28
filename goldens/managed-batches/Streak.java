package golden;

public final class Streak {
    // Longest run of the same decimal digit. Zero has one digit.
    public static int value(int number) {
        if (number < 0) return -1;
        int previous = -1;
        int length = 0;
        int best = 0;
        do {
            int digit = number % 10;
            length = digit == previous ? length + 1 : 1;
            if (length > best) best = length;
            previous = digit;
            number /= 10;
        } while (number > 0);
        return best;
    }
}
