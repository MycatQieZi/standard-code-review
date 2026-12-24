package demo;

public class TokenService {
    public String newCode() {
        String token = "T" + Math.random();
        return token;
    }

    public void saveToken(String token, String user) {
        cache.put(token, user);
    }
}
