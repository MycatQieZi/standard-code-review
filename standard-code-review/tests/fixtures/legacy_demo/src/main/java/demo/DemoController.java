package demo;

import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import javax.servlet.http.HttpServletRequest;

@RestController
public class DemoController {
    @CrossOrigin
    @RequestMapping("/api/forward")
    public String forward(@RequestBody String body, HttpServletRequest request) {
        return restTemplate.postForObject("http://upstream.example.com/api", body, String.class);
    }

    @RequestMapping("/api/profile")
    public String profile(ProfileIn in) {
        return queryProfile(in.getCustNo());
    }

    @ControllerToken
    @RequestMapping("/api/secure")
    public String secure() {
        return "ok";
    }
}
