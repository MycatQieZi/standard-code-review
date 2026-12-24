package demo;

import java.text.SimpleDateFormat;
import java.io.FileInputStream;
import java.io.IOException;

/**
 * D13 代码级缺陷测试夹具
 */
public class BugPatterns {
    
    // D13-01: 异常吞噬返回原值
    public String badCatch(String input) {
        try {
            return input.toUpperCase();
        } catch (Exception e) {
            return input; // 直接返回，未记录日志
        }
    }
    
    // D13-02: 链式 getX().equals
    public boolean badEquals(Object obj) {
        return obj.getClass().getName().equals("test"); // 如果 obj 为 null 会 NPE，符合 .getXXX().equals() 模式
    }
    
    // D13-03: 资源未关闭
    public void unclosedResource(String path) throws IOException {
        FileInputStream fis = new FileInputStream(path);
        fis.read();
        // 没有 close
    }
    
    // D13-04: static SimpleDateFormat
    private static final SimpleDateFormat SDF = new SimpleDateFormat("yyyy-MM-dd");
    
    public String formatDate(java.util.Date date) {
        return SDF.format(date);
    }
}
