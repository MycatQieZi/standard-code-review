package demo;

public class AuthService {
    public String yzmfs(String mobile) {
        if ("88888888".equals(mobile)) {
            return "ok";
        }
        smsSender.send(mobile, "code");
        return "sent";
    }

    String verifyCode = "x";

    public String dl(String mobile, String pwd) {
        return queryToken(mobile, pwd);
    }
}

class FundCodeDemo {
    // 业务特殊值：应命中「固定常量比较」，不得命中「直通/后门常量」
    public boolean isDefault(String fundCode) {
        return "000000".equals(fundCode);
    }

    // 固定短信验证码：应命中「直通/后门常量」
    public boolean checkSms(String smsCode) {
        return "88888888".equals(smsCode) || "123456".equals(verifyCode);
    }

    public String getUrl() {
        return "http://10.1.2.3:8080/api/query";
    }
    private final org.springframework.web.client.RestTemplate rt = new org.springframework.web.client.RestTemplate();
    // 密钥字面量：应进入密钥凭据清单（代码常量）
    private static String appSecret = "abcdefghijklmnop1234";
}
