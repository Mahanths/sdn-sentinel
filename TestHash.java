import java.util.Objects;
public class TestHash {
    public static void main(String[] args) {
        String mac = "00:00:00:00:00:01";
        long hash = Objects.hashCode(mac.toUpperCase().trim()) & 0x0000FFFFFFFFFFFFL;
        long cookie = 0x4700000000000000L | hash;
        System.out.println(Long.toHexString(cookie));
    }
}
