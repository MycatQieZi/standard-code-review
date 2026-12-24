package demo;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * D12 敏感信息泄露测试夹具
 */
public class ResponseLeak {
    
    private static final Logger log = LoggerFactory.getLogger(ResponseLeak.class);
    
    // D12-01: 响应对象包含敏感字段
    public static class UserResponse {
        private String username;
        private String password; // 敏感字段
        private String certNo;   // 敏感字段
        private String mobile;   // 敏感字段
        
        public String getUsername() { return username; }
        public String getPassword() { return password; }
        public String getCertNo() { return certNo; }
        public String getMobile() { return mobile; }
    }
    
    // D12-02: 异常堆栈直接返回
    public void badErrorHandling(javax.servlet.http.HttpServletResponse response) {
        try {
            throw new RuntimeException("test error");
        } catch (Exception e) {
            e.printStackTrace();
            response.getWriter().write(e.getMessage()); // 直接写入响应流
        }
    }
    
    // D12-04: 日志打印完整敏感信息
    public void logSensitiveInfo(String certNo, String password) {
        log.info("User certNo: " + certNo);
        log.info("User password: " + password);
    }
}

class ResponseLeakMore {
    private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(ResponseLeakMore.class);

    // D12-04b：占位符打印敏感变量（历史漏报：旧正则只认 "+" 拼接）
    void tokenInLog(String token, String mobile) {
        log.info(">>>>>>>>token = {}", token);
        log.debug("user mobile:{}, ok", mobile);
    }

    // D12-06：整体序列化入参对象进日志（口令字段随之落盘）
    void wholeObject(Object loginIn, Object payOut) {
        log.info("login req:{}", com.alibaba.fastjson.JSON.toJSONString(loginIn));
        log.warn("pay result = " + com.alibaba.fastjson.JSONObject.toJSONString(payOut));
    }

    // 已脱敏：不得命中
    void masked(Object payIn) {
        log.info("pay req:{}", DataMaskUtils.maskJsonString(com.alibaba.fastjson.JSON.toJSONString(payIn)));
        log.info("token = {}", DataMaskUtils.mask("abc"));
    }
}
