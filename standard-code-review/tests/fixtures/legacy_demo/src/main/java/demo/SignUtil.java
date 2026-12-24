package demo;

public class SignUtil {
    private static final String HMAC_SHA1_ALGORITHM = "HmacSHA1";

    public static String getH5Secret(String tradeMode) {
        return tradeMode;
    }

    public static String calSign(String secret, String data, String sigVersion) {
        String algorithm = !"2".equals(sigVersion) ? HMAC_SHA1_ALGORITHM : "HmacSHA256";
        return algorithm + secret + data;
    }
}
