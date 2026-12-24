package demo;

import javax.xml.parsers.DocumentBuilderFactory;

public class SinkService {
    public void query(String userInput) {
        String sql = "select * from t where name = '" + userInput + "'";
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
    }
}
