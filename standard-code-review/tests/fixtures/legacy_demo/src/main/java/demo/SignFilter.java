package demo;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class SignFilter {
    public void doFilter(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String clientSig = request.getHeader("signature");
        String sigVersion = request.getHeader("sigVersion");
        String sig = "";
        try {
            String secret = SignUtil.getH5Secret(request.getHeader("tradeMode"));
            sig = SignUtil.calSign(secret, "p", sigVersion);
        } catch (Exception e) {
            log.error("sign error", e);
        }
        if (!sig.equals(clientSig)) {
            response.sendError(401);
            return;
        }
    }
}
